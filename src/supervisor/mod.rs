use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::resource::{Resource, getrlimit, rlim_t, setrlimit};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::{Pid, setpgid};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::signal::unix::{SignalKind, signal};

use crate::error::{McprunError, Result};
use crate::policy::SandboxPolicy;
use crate::sandbox::PreparedSandbox;

const MAX_FD_SCAN_LIMIT: i32 = 65_536;
const DEFAULT_NOFILE_CAP: rlim_t = 4096;
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(20);

#[derive(Clone, Copy)]
struct ResourceLimits {
    nofile: Option<(rlim_t, rlim_t)>,
    address_space: Option<(rlim_t, rlim_t)>,
    nproc: Option<(rlim_t, rlim_t)>,
}

pub struct SupervisedChild {
    child: Child,
    pgid: Pid,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    exit_status: Option<ExitStatus>,
    temp_dir: Option<PathBuf>,
}

impl SupervisedChild {
    pub fn spawn(policy: &SandboxPolicy) -> Result<Self> {
        let (mut cmd, temp_dir) = build_command_with_sandbox(policy)?;
        let mut child = cmd.spawn().map_err(|source| McprunError::Spawn {
            command: policy.command.clone(),
            source,
        })?;

        let raw_pid = child
            .id()
            .ok_or_else(|| McprunError::Supervisor("spawned child has no PID".to_string()))?;
        let pgid = Pid::from_raw(raw_pid as i32);

        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        Ok(Self {
            child,
            pgid,
            stdin,
            stdout,
            stderr,
            exit_status: None,
            temp_dir,
        })
    }

    pub fn pgid(&self) -> Pid {
        self.pgid
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.stderr.take()
    }

    pub async fn wait(&mut self) -> Result<ExitStatus> {
        if let Some(status) = self.exit_status {
            return Ok(status);
        }
        let status = self.child.wait().await?;
        self.exit_status = Some(status);
        Ok(status)
    }

    pub async fn terminate(&mut self) -> Result<ExitStatus> {
        if let Some(status) = self.exit_status {
            return Ok(status);
        }

        send_group_signal(self.pgid, Signal::SIGTERM);

        match tokio::time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, self.child.wait()).await {
            Ok(Ok(status)) => {
                send_group_signal(self.pgid, Signal::SIGKILL);
                self.exit_status = Some(status);
                Ok(status)
            }
            Ok(Err(err)) => Err(McprunError::Io(err)),
            Err(_) => {
                send_group_signal(self.pgid, Signal::SIGKILL);
                let status = self.child.wait().await?;
                self.exit_status = Some(status);
                Ok(status)
            }
        }
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        if self.exit_status.is_none() {
            send_group_signal(self.pgid, Signal::SIGKILL);
            let _ = self.child.try_wait();
        }
        if let Some(ref dir) = self.temp_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

pub async fn shutdown_signal() {
    let mut sigterm = signal(SignalKind::terminate()).ok();

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            if let Some(ref mut stream) = sigterm {
                stream.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

fn send_group_signal(pgid: Pid, sig: Signal) {
    if let Err(err) = killpg(pgid, sig)
        && err != Errno::ESRCH
    {
        tracing::warn!(pgid = pgid.as_raw(), signal = ?sig, error = %err, "failed to signal process group");
    }
}

pub fn resolve_command(command: &str, allowed_env: &HashMap<String, String>) -> Result<PathBuf> {
    if command.is_empty() {
        return Err(McprunError::CommandResolution {
            command: command.to_string(),
            source: io::Error::new(ErrorKind::InvalidInput, "command cannot be empty"),
        });
    }

    let cmd_path = Path::new(command);
    if command.contains(std::path::MAIN_SEPARATOR) {
        if is_executable(cmd_path) {
            return Ok(cmd_path.to_path_buf());
        }
        return Err(McprunError::CommandResolution {
            command: command.to_string(),
            source: io::Error::new(ErrorKind::NotFound, "executable not found at path"),
        });
    }

    let search_path: OsString = match allowed_env.get("PATH") {
        Some(path) => OsString::from(path),
        None => std::env::var_os("PATH").unwrap_or_default(),
    };

    for dir in std::env::split_paths(&search_path) {
        let candidate = dir.join(command);
        if is_executable(&candidate) {
            return Ok(candidate);
        }
    }

    Err(McprunError::CommandResolution {
        command: command.to_string(),
        source: io::Error::new(ErrorKind::NotFound, "command not found in PATH"),
    })
}

pub fn build_command(policy: &SandboxPolicy) -> Result<Command> {
    build_command_with_sandbox(policy).map(|(cmd, _)| cmd)
}

fn build_command_with_sandbox(policy: &SandboxPolicy) -> Result<(Command, Option<PathBuf>)> {
    let resolved = resolve_command(&policy.command, &policy.allowed_env_vars)?;
    let max_fd = query_max_fd();
    let limits = compute_resource_limits(policy);
    let sandbox = PreparedSandbox::prepare(policy)?;
    let temp_dir = sandbox.temp_dir().map(Path::to_path_buf);
    let (exec_program, exec_args) = sandbox.wrap_command(resolved, &policy.args);

    let mut cmd = Command::new(exec_program);
    cmd.args(&exec_args)
        .env_clear()
        .envs(&policy.allowed_env_vars)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    unsafe {
        cmd.pre_exec(move || pre_exec_setup(max_fd, limits, &sandbox));
    }

    Ok((cmd, temp_dir))
}

fn query_max_fd() -> i32 {
    match getrlimit(Resource::RLIMIT_NOFILE) {
        Ok((soft, _)) => {
            if soft > MAX_FD_SCAN_LIMIT as u64 {
                MAX_FD_SCAN_LIMIT
            } else {
                soft as i32
            }
        }
        Err(_) => 1024,
    }
}

fn compute_resource_limits(policy: &SandboxPolicy) -> ResourceLimits {
    let nofile = match getrlimit(Resource::RLIMIT_NOFILE) {
        Ok((soft, hard)) => {
            let capped_soft = soft.min(DEFAULT_NOFILE_CAP).min(hard);
            if capped_soft < soft {
                Some((capped_soft, hard))
            } else {
                None
            }
        }
        Err(_) => None,
    };

    let address_space = policy.max_memory_bytes.map(|bytes| {
        let requested = bytes as rlim_t;
        match getrlimit(Resource::RLIMIT_AS) {
            Ok((_, hard)) => {
                let capped = requested.min(hard);
                (capped, capped)
            }
            Err(_) => (requested, requested),
        }
    });

    let nproc = policy.max_processes.map(|procs| {
        let requested = procs as rlim_t;
        let mut current = nix::libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let rc = unsafe { nix::libc::getrlimit(nix::libc::RLIMIT_NPROC, &mut current) };
        if rc == 0 {
            let capped = requested.min(current.rlim_max);
            (capped, capped)
        } else {
            (requested, requested)
        }
    });

    ResourceLimits {
        nofile,
        address_space,
        nproc,
    }
}

fn pre_exec_setup(max_fd: i32, limits: ResourceLimits, sandbox: &PreparedSandbox) -> io::Result<()> {
    setpgid(Pid::from_raw(0), Pid::from_raw(0))
        .map_err(|err| io::Error::from_raw_os_error(err as i32))?;

    #[cfg(target_os = "linux")]
    {
        let rc = unsafe { nix::libc::prctl(nix::libc::PR_SET_PDEATHSIG, nix::libc::SIGKILL, 0, 0, 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    unsafe { sandbox.apply_pre_exec() }?;
    apply_resource_limits(limits)?;
    close_fds_above_stdio(max_fd);

    Ok(())
}

fn apply_resource_limits(limits: ResourceLimits) -> io::Result<()> {
    if let Some((soft, hard)) = limits.nofile {
        setrlimit(Resource::RLIMIT_NOFILE, soft, hard)
            .map_err(|err| io::Error::from_raw_os_error(err as i32))?;
    }

    if let Some((soft, hard)) = limits.address_space
        && let Err(err) = setrlimit(Resource::RLIMIT_AS, soft, hard)
    {
        #[cfg(target_os = "macos")]
        if err != Errno::EINVAL {
            return Err(io::Error::from_raw_os_error(err as i32));
        }

        #[cfg(not(target_os = "macos"))]
        return Err(io::Error::from_raw_os_error(err as i32));
    }

    if let Some((soft, hard)) = limits.nproc {
        let rlim = nix::libc::rlimit {
            rlim_cur: soft,
            rlim_max: hard,
        };
        let rc = unsafe { nix::libc::setrlimit(nix::libc::RLIMIT_NPROC, &rlim) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(())
}

fn close_fds_above_stdio(max_fd: i32) {
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe {
            nix::libc::syscall(
                nix::libc::SYS_close_range,
                3 as nix::libc::c_uint,
                u32::MAX,
                0 as nix::libc::c_uint,
            )
        };
        if rc == 0 {
            return;
        }
    }

    let mut fd = 3;
    while fd < max_fd {
        unsafe {
            nix::libc::close(fd);
        }
        fd += 1;
    }
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    metadata.is_file() && (metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::time::Instant;
    use tokio::io::{AsyncBufReadExt, BufReader};

    use crate::policy::NetworkMode;

    fn policy_for(command: &str, args: Vec<&str>, env: Vec<(&str, &str)>) -> SandboxPolicy {
        SandboxPolicy {
            read_only_paths: Vec::new(),
            read_write_paths: Vec::new(),
            network_mode: NetworkMode::AllowAll,
            profile: None,
            unsafe_allow_sensitive: false,
            allowed_env_vars: env
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            internal_env_keys: Vec::new(),
            redact_env_secrets: true,
            allowed_tools: None,
            denied_tools: Vec::new(),
            max_memory_bytes: None,
            max_processes: None,
            audit_log: None,
            server_name: None,
            command: command.to_string(),
            args: args.into_iter().map(String::from).collect(),
        }
    }

    #[tokio::test]
    async fn env_clear_leaves_child_environment_empty() {
        let policy = policy_for("env", vec![], vec![]);
        let mut cmd = build_command(&policy).unwrap();
        let output = cmd.output().await.unwrap();

        assert!(output.status.success());
        assert!(output.stdout.is_empty());
    }

    #[tokio::test]
    async fn env_clear_passes_only_allowed_vars() {
        let policy = policy_for("env", vec![], vec![("FOO", "bar")]);
        let mut cmd = build_command(&policy).unwrap();
        let output = cmd.output().await.unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(stdout.trim(), "FOO=bar");
    }

    #[test]
    fn resolve_command_rejects_missing_binary() {
        let env = HashMap::new();
        let err = resolve_command("mcprun_nonexistent_binary_12345", &env).unwrap_err();
        assert!(matches!(err, McprunError::CommandResolution { .. }));
    }

    #[test]
    fn resolve_command_accepts_explicit_path() {
        let env = HashMap::new();
        let resolved = resolve_command("/usr/bin/env", &env).unwrap();
        assert_eq!(resolved, PathBuf::from("/usr/bin/env"));
    }

    #[test]
    fn resolve_command_prefers_allowed_env_path() {
        let mut env = HashMap::new();
        env.insert("PATH".to_string(), "/nonexistent_dir_only".to_string());
        let err = resolve_command("env", &env).unwrap_err();
        assert!(matches!(err, McprunError::CommandResolution { .. }));
    }

    #[tokio::test]
    async fn pre_exec_places_child_in_own_process_group() {
        let policy = policy_for("cat", vec![], vec![]);
        let mut supervised = SupervisedChild::spawn(&policy).unwrap();
        let child_pid = supervised.pgid().as_raw();
        let child_pgid = nix::unistd::getpgid(Some(Pid::from_raw(child_pid)))
            .unwrap()
            .as_raw();
        let parent_pgid = nix::unistd::getpgrp().as_raw();

        supervised.terminate().await.unwrap();

        assert_eq!(child_pid, child_pgid);
        assert_ne!(child_pgid, parent_pgid);
    }

    #[tokio::test]
    async fn pre_exec_closes_inherited_fds_above_stdio() {
        let file = std::fs::File::open("/dev/null").unwrap();
        let raw_fd = file.as_raw_fd();
        assert!(raw_fd > 2);

        let rc = unsafe { nix::libc::fcntl(raw_fd, nix::libc::F_SETFD, 0) };
        assert_eq!(rc, 0);

        let script = format!("exec <&{raw_fd} 2>/dev/null && echo OPEN || echo CLOSED");
        let policy = policy_for("bash", vec!["-c", &script], vec![]);
        let mut cmd = build_command(&policy).unwrap();
        let output = cmd.output().await.unwrap();

        drop(file);
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(stdout.trim(), "CLOSED");
    }

    #[tokio::test]
    async fn pre_exec_enforces_rlimit_as_when_configured() {
        let limit_mb: u64 = 256;
        let mut policy = policy_for("sh", vec!["-c", "ulimit -v"], vec![]);
        policy.max_memory_bytes = Some(limit_mb * 1024 * 1024);

        let mut cmd = build_command(&policy).unwrap();
        let output = cmd.output().await.unwrap();

        assert!(output.status.success());

        #[cfg(target_os = "linux")]
        {
            let stdout = String::from_utf8(output.stdout).unwrap();
            let reported_kb: u64 = stdout.trim().parse().unwrap();
            assert_eq!(reported_kb, limit_mb * 1024);
        }
    }

    #[tokio::test]
    async fn pre_exec_caps_rlimit_nofile() {
        let policy = policy_for("sh", vec!["-c", "ulimit -n"], vec![]);
        let mut cmd = build_command(&policy).unwrap();
        let output = cmd.output().await.unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        let reported_nofile: u64 = stdout.trim().parse().unwrap();
        assert!(reported_nofile <= DEFAULT_NOFILE_CAP);
    }

    #[tokio::test]
    async fn pre_exec_enforces_rlimit_nproc_when_configured() {
        let mut policy = policy_for("bash", vec!["-c", "ulimit -u"], vec![]);
        policy.max_processes = Some(64);

        let mut cmd = build_command(&policy).unwrap();
        let output = cmd.output().await.unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        let reported_procs: u32 = stdout.trim().parse().unwrap();
        assert_eq!(reported_procs, 64);
    }

    #[cfg(target_os = "linux")]
    fn collect_descendant_pids(root_pid: i32) -> Vec<Pid> {
        let mut children_map: HashMap<i32, Vec<i32>> = HashMap::new();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let Ok(pid) = name.parse::<i32>() else {
                    continue;
                };
                if let Ok(stat) = std::fs::read_to_string(entry.path().join("stat"))
                    && let Some(rparen) = stat.rfind(')')
                {
                    let rest = stat[rparen + 1..].trim_start();
                    let mut fields = rest.split_whitespace();
                    let _state = fields.next();
                    if let Some(ppid_str) = fields.next()
                        && let Ok(ppid) = ppid_str.parse::<i32>()
                    {
                        children_map.entry(ppid).or_default().push(pid);
                    }
                }
            }
        }

        let mut result = Vec::new();
        let mut queue = vec![root_pid];
        while let Some(curr) = queue.pop() {
            if let Some(kids) = children_map.get(&curr) {
                for &kid in kids {
                    result.push(Pid::from_raw(kid));
                    queue.push(kid);
                }
            }
        }
        result
    }

    #[tokio::test]
    async fn terminate_kills_entire_process_group_under_50ms() {
        let policy = policy_for("sh", vec!["-c", "sleep 60 & echo $!; wait"], vec![]);
        let mut supervised = SupervisedChild::spawn(&policy).unwrap();
        let child_pid = supervised.pgid();
        let stdout = supervised.take_stdout().unwrap();

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();

        #[cfg(target_os = "linux")]
        let tracked_pids = {
            let mut pids = collect_descendant_pids(child_pid.as_raw());
            pids.push(child_pid);
            pids
        };
        #[cfg(not(target_os = "linux"))]
        let tracked_pids = vec![
            child_pid,
            Pid::from_raw(line.trim().parse::<i32>().unwrap()),
        ];

        let start = Instant::now();
        let _ = supervised.terminate().await.unwrap();
        while start.elapsed() < Duration::from_millis(50) {
            if tracked_pids
                .iter()
                .all(|&pid| nix::sys::signal::kill(pid, None) == Err(Errno::ESRCH))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let elapsed = start.elapsed();

        assert!(elapsed < Duration::from_millis(50));
        for pid in tracked_pids {
            assert_eq!(nix::sys::signal::kill(pid, None), Err(Errno::ESRCH));
        }
    }

    #[tokio::test]
    async fn drop_guard_kills_process_group_on_early_drop() {
        let policy = policy_for("sh", vec!["-c", "sleep 60 & echo $!; wait"], vec![]);
        let mut supervised = SupervisedChild::spawn(&policy).unwrap();
        let root_pid = supervised.pgid();
        let stdout = supervised.take_stdout().unwrap();

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();

        #[cfg(target_os = "linux")]
        let tracked_pids = {
            let mut pids = collect_descendant_pids(root_pid.as_raw());
            pids.push(root_pid);
            pids
        };
        #[cfg(not(target_os = "linux"))]
        let tracked_pids = vec![
            root_pid,
            Pid::from_raw(line.trim().parse::<i32>().unwrap()),
        ];

        drop(supervised);
        tokio::time::sleep(Duration::from_millis(15)).await;

        for pid in tracked_pids {
            assert_eq!(nix::sys::signal::kill(pid, None), Err(Errno::ESRCH));
        }
    }
}
