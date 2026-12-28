use std::io;

use crate::error::Result;
use crate::policy::SandboxPolicy;
use crate::sandbox::SandboxDriver;

pub struct LinuxSandbox;

impl SandboxDriver for LinuxSandbox {
    fn prepare(_policy: &SandboxPolicy) -> Result<Self> {
        Ok(Self)
    }

    unsafe fn apply_pre_exec(&self) -> io::Result<()> {
        Ok(())
    }
}
