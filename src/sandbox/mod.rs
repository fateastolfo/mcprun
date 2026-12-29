#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
pub mod macos;

use std::io;

use crate::error::Result;
use crate::policy::SandboxPolicy;

pub trait SandboxDriver: Sized + Send + Sync {
    fn prepare(policy: &SandboxPolicy) -> Result<Self>;
    unsafe fn apply_pre_exec(&self) -> io::Result<()>;
}

#[cfg(target_os = "linux")]
type PlatformSandbox = linux::LinuxSandbox;

#[cfg(not(target_os = "linux"))]
type PlatformSandbox = NoopSandbox;

#[cfg(not(target_os = "linux"))]
struct NoopSandbox;

#[cfg(not(target_os = "linux"))]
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
            max_memory_bytes: None,
            max_processes: None,
            command: "true".to_string(),
            args: Vec::new(),
        };

        let prepared = PreparedSandbox::prepare(&policy).unwrap();
        let _: &(dyn Send + Sync) = &prepared;
    }
}
