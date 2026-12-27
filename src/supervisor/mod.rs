use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use nix::sys::resource::{Resource, getrlimit};
use nix::unistd::{Pid, setpgid};
use tokio::process::Command;

use crate::error::{McprunError, Result};
use crate::policy::RunPolicy;

const MAX_FD_SCAN_LIMIT: i32 = 65_536;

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

    let mut cmd = Command::new(resolved);
    cmd.args(&policy.args)
        .env_clear()
        .envs(&policy.allowed_env_vars)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    unsafe {
        cmd.pre_exec(move || pre_exec_setup(max_fd));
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

fn pre_exec_setup(max_fd: i32) -> io::Result<()> {
    setpgid(Pid::from_raw(0), Pid::from_raw(0))
        .map_err(|err| io::Error::from_raw_os_error(err as i32))?;

    #[cfg(target_os = "linux")]
    {
        let rc = unsafe { nix::libc::prctl(nix::libc::PR_SET_PDEATHSIG, nix::libc::SIGKILL, 0, 0, 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    close_fds_above_stdio(max_fd);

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
}
