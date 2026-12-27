use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use nix::sys::resource::{Resource, getrlimit, rlim_t, setrlimit};
use nix::unistd::{Pid, setpgid};
use tokio::process::Command;

use crate::error::{McprunError, Result};
use crate::policy::RunPolicy;

const MAX_FD_SCAN_LIMIT: i32 = 65_536;
const DEFAULT_NOFILE_CAP: rlim_t = 4096;

#[derive(Clone, Copy)]
struct ResourceLimits {
    nofile: Option<(rlim_t, rlim_t)>,
    address_space: Option<(rlim_t, rlim_t)>,
    nproc: Option<(rlim_t, rlim_t)>,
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

pub fn build_command(policy: &RunPolicy) -> Result<Command> {
    let resolved = resolve_command(&policy.command, &policy.allowed_env_vars)?;
    let max_fd = query_max_fd();
    let limits = compute_resource_limits(policy);

    let mut cmd = Command::new(resolved);
    cmd.args(&policy.args)
        .env_clear()
        .envs(&policy.allowed_env_vars)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    unsafe {
        cmd.pre_exec(move || pre_exec_setup(max_fd, limits));
    }

    Ok(cmd)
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

fn compute_resource_limits(policy: &RunPolicy) -> ResourceLimits {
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

fn pre_exec_setup(max_fd: i32, limits: ResourceLimits) -> io::Result<()> {
    setpgid(Pid::from_raw(0), Pid::from_raw(0))
        .map_err(|err| io::Error::from_raw_os_error(err as i32))?;

    #[cfg(target_os = "linux")]
    {
        let rc = unsafe { nix::libc::prctl(nix::libc::PR_SET_PDEATHSIG, nix::libc::SIGKILL, 0, 0, 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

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
        if err != nix::errno::Errno::EINVAL {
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

    fn policy_for(command: &str, args: Vec<&str>, env: Vec<(&str, &str)>) -> RunPolicy {
        RunPolicy {
            allowed_env_vars: env
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            max_memory_bytes: None,
            max_processes: None,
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
        let mut cmd = build_command(&policy).unwrap();
        let mut child = cmd.spawn().unwrap();
        let child_pid = child.id().unwrap() as i32;
        let child_pgid = nix::unistd::getpgid(Some(Pid::from_raw(child_pid)))
            .unwrap()
            .as_raw();
        let parent_pgid = nix::unistd::getpgrp().as_raw();

        let _ = child.kill().await;
        let _ = child.wait().await;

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
        let policy = policy_for("sh", vec!["-c", &script], vec![]);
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
        let mut policy = policy_for("sh", vec!["-c", "ulimit -u"], vec![]);
        policy.max_processes = Some(64);

        let mut cmd = build_command(&policy).unwrap();
        let output = cmd.output().await.unwrap();

        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        let reported_procs: u32 = stdout.trim().parse().unwrap();
        assert_eq!(reported_procs, 64);
    }
}
