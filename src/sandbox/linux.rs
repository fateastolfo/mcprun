use std::io;

use landlock::{ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr};

use crate::error::{McprunError, Result};
use crate::policy::SandboxPolicy;
use crate::sandbox::SandboxDriver;

const MIN_LANDLOCK_KERNEL: (u32, u32) = (5, 13);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockProbe {
    Available(i32),
    DisabledAtBoot,
    NotImplemented,
}

pub struct LinuxSandbox;

impl SandboxDriver for LinuxSandbox {
    fn prepare(_policy: &SandboxPolicy) -> Result<Self> {
        let _abi = ensure_landlock_available()?;
        Ok(Self)
    }

    unsafe fn apply_pre_exec(&self) -> io::Result<()> {
        Ok(())
    }
}

pub fn ensure_landlock_available() -> Result<ABI> {
    let osrelease = read_osrelease();
    let probe = probe_landlock();
    validate_landlock_probe(osrelease.as_deref(), probe)
}

fn validate_landlock_probe(osrelease: Option<&str>, probe: LandlockProbe) -> Result<ABI> {
    let parsed_version = osrelease.and_then(parse_kernel_version);

    if let Some((major, minor)) = parsed_version
        && (major, minor) < MIN_LANDLOCK_KERNEL
    {
        return Err(format_landlock_unavailable_error(osrelease, probe));
    }

    match probe {
        LandlockProbe::Available(raw_abi) => {
            let abi = ABI::from(raw_abi);
            if abi == ABI::Unsupported {
                return Err(format_landlock_unavailable_error(osrelease, probe));
            }
            let probe_ruleset = Ruleset::default()
                .handle_access(AccessFs::from_all(ABI::V1))
                .and_then(|r| r.set_compatibility(CompatLevel::HardRequirement).create());
            if probe_ruleset.is_err() {
                return Err(format_landlock_unavailable_error(
                    osrelease,
                    LandlockProbe::DisabledAtBoot,
                ));
            }
            Ok(abi)
        }
        LandlockProbe::DisabledAtBoot | LandlockProbe::NotImplemented => {
            Err(format_landlock_unavailable_error(osrelease, probe))
        }
    }
}

fn read_osrelease() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
}

fn parse_kernel_version(osrelease: &str) -> Option<(u32, u32)> {
    let mut parts = osrelease.trim().split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let minor: u32 = minor_digits.parse().ok()?;
    Some((major, minor))
}

fn probe_landlock() -> LandlockProbe {
    let rc = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_landlock_create_ruleset,
            std::ptr::null::<nix::libc::c_void>(),
            0usize,
            1u32,
        )
    };
    if rc >= 0 {
        return LandlockProbe::Available(rc as i32);
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(nix::libc::EOPNOTSUPP) => LandlockProbe::DisabledAtBoot,
        _ => LandlockProbe::NotImplemented,
    }
}

fn format_landlock_unavailable_error(osrelease: Option<&str>, probe: LandlockProbe) -> McprunError {
    let kernel = osrelease.unwrap_or("unknown");
    let reason = match (osrelease.and_then(parse_kernel_version), probe) {
        (Some((major, minor)), _) if (major, minor) < MIN_LANDLOCK_KERNEL => {
            format!("kernel {kernel} is older than the minimum required 5.13 for Landlock")
        }
        (_, LandlockProbe::DisabledAtBoot) => {
            format!("Landlock LSM is built into kernel {kernel} but disabled at boot (EOPNOTSUPP)")
        }
        (_, LandlockProbe::NotImplemented) => {
            format!("Landlock LSM is not available in kernel {kernel} (ENOSYS)")
        }
        (_, LandlockProbe::Available(_)) => {
            format!("Landlock LSM failed compatibility probe on kernel {kernel}")
        }
    };

    McprunError::Sandbox(format!(
        "{reason}; verify active LSMs in /sys/kernel/security/lsm and ensure `lsm=landlock` is enabled in kernel boot parameters (/proc/cmdline)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_version_strings() {
        assert_eq!(parse_kernel_version("6.12.122+deb13-cloud-arm64"), Some((6, 12)));
        assert_eq!(parse_kernel_version("5.13.0"), Some((5, 13)));
        assert_eq!(parse_kernel_version("5.10.198-1-lts"), Some((5, 10)));
        assert_eq!(parse_kernel_version("invalid"), None);
    }

    #[test]
    fn formats_actionable_error_when_landlock_disabled_or_old_kernel() {
        let disabled = validate_landlock_probe(
            Some("6.1.0-18-amd64"),
            LandlockProbe::DisabledAtBoot,
        )
        .unwrap_err();
        let disabled_msg = disabled.to_string();
        assert!(disabled_msg.contains("disabled at boot"));
        assert!(disabled_msg.contains("lsm=landlock"));
        assert!(disabled_msg.contains("/sys/kernel/security/lsm"));

        let old_kernel = validate_landlock_probe(
            Some("5.10.0-28-amd64"),
            LandlockProbe::NotImplemented,
        )
        .unwrap_err();
        let old_msg = old_kernel.to_string();
        assert!(old_msg.contains("5.10.0-28-amd64"));
        assert!(old_msg.contains("5.13"));
        assert!(old_msg.contains("lsm=landlock"));
    }

    #[test]
    fn detects_landlock_abi_on_supported_linux_kernel() {
        let abi = ensure_landlock_available().unwrap();
        assert!(abi >= ABI::V1);
    }
}
