#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
pub mod macos;

use std::io;
use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::policy::SandboxPolicy;

pub trait SandboxDriver: Sized + Send + Sync {
    fn prepare(policy: &SandboxPolicy) -> Result<Self>;
    unsafe fn apply_pre_exec(&self) -> io::Result<()>;

    fn wrap_command(&self, program: PathBuf, args: &[String]) -> (PathBuf, Vec<String>) {
        (program, args.to_vec())
    }

    fn temp_dir(&self) -> Option<&Path> {
        None
    }
}

#[cfg(target_os = "linux")]
type PlatformSandbox = linux::LinuxSandbox;

#[cfg(target_os = "macos")]
type PlatformSandbox = macos::MacosSandbox;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
type PlatformSandbox = NoopSandbox;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
struct NoopSandbox;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl SandboxDriver for NoopSandbox {
    fn prepare(policy: &SandboxPolicy) -> Result<Self> {
        if !policy.read_only_paths.is_empty()
            || !policy.read_write_paths.is_empty()
            || policy.network_mode != crate::policy::NetworkMode::AllowAll
        {
            tracing::debug!("sandbox enforcement is not implemented on this platform");
        }
        Ok(Self)
    }

    unsafe fn apply_pre_exec(&self) -> io::Result<()> {
        Ok(())
    }
}

pub struct PreparedSandbox(PlatformSandbox);

impl PreparedSandbox {
    pub fn prepare(policy: &SandboxPolicy) -> Result<Self> {
        PlatformSandbox::prepare(policy).map(Self)
    }

    pub unsafe fn apply_pre_exec(&self) -> io::Result<()> {
        unsafe { self.0.apply_pre_exec() }
    }

    pub fn wrap_command(&self, program: PathBuf, args: &[String]) -> (PathBuf, Vec<String>) {
        self.0.wrap_command(program, args)
    }

    pub fn temp_dir(&self) -> Option<&Path> {
        self.0.temp_dir()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::NetworkMode;
    use std::collections::HashMap;

    #[test]
    fn prepares_and_applies_sandbox_driver() {
        let policy = SandboxPolicy {
            read_only_paths: Vec::new(),
            read_write_paths: Vec::new(),
            network_mode: NetworkMode::AllowAll,
            profile: None,
            unsafe_allow_sensitive: false,
            allowed_env_vars: HashMap::new(),
            internal_env_keys: Vec::new(),
            redact_env_secrets: true,
            allowed_tools: None,
            denied_tools: Vec::new(),
            max_memory_bytes: None,
            max_processes: None,
            audit_log: None,
            server_name: None,
            command: "true".to_string(),
            args: Vec::new(),
        };

        let prepared = PreparedSandbox::prepare(&policy).unwrap();
        let _: &(dyn Send + Sync) = &prepared;
        if let Some(dir) = prepared.temp_dir() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
