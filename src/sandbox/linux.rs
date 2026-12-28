use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError,
};

use crate::error::{McprunError, Result};
use crate::policy::{NetworkMode, SandboxPolicy};
use crate::sandbox::SandboxDriver;

const MIN_LANDLOCK_KERNEL: (u32, u32) = (5, 13);
const TARGET_LANDLOCK_ABI: ABI = ABI::V5;

const SYSTEM_READ_ONLY_PATHS: [&str; 13] = [
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/etc/ssl",
    "/etc/ld.so.cache",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    "/etc/alternatives",
    "/proc",
];

const DEV_READ_ONLY_PATHS: [&str; 5] = [
    "/dev",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockProbe {
    Available(i32),
    DisabledAtBoot,
    NotImplemented,
}

pub struct LinuxSandbox {
    ruleset_fd: Option<OwnedFd>,
}

impl SandboxDriver for LinuxSandbox {
    fn prepare(policy: &SandboxPolicy) -> Result<Self> {
        let _abi = ensure_landlock_available()?;
        let ruleset_fd = build_landlock_ruleset(policy)?;
        Ok(Self { ruleset_fd })
    }

    unsafe fn apply_pre_exec(&self) -> io::Result<()> {
        let rc =
            unsafe { nix::libc::prctl(nix::libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        if let Some(ref fd) = self.ruleset_fd {
            let rc = unsafe {
                nix::libc::syscall(
                    nix::libc::SYS_landlock_restrict_self,
                    fd.as_raw_fd(),
                    0u32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }

        Ok(())
    }
}

fn build_landlock_ruleset(policy: &SandboxPolicy) -> Result<Option<OwnedFd>> {
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(TARGET_LANDLOCK_ABI))
        .map_err(map_ruleset_err)?;

    if policy.network_mode == NetworkMode::DenyAll {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(ABI::V4))
            .map_err(map_ruleset_err)?;
    }

    let mut created = ruleset.create().map_err(map_ruleset_err)?;

    let ro_dir_access = AccessFs::from_read(TARGET_LANDLOCK_ABI);
    let rw_dir_access = AccessFs::from_all(TARGET_LANDLOCK_ABI);
    let rw_dev_access = AccessFs::ReadFile | AccessFs::WriteFile;

    let mut seen_ro = Vec::new();
    for raw in SYSTEM_READ_ONLY_PATHS {
        if let Ok(canon) = std::fs::canonicalize(raw)
            && !seen_ro.contains(&canon)
        {
            seen_ro.push(canon);
        }
    }
    for path in &policy.read_only_paths {
        if !seen_ro.contains(path) {
            seen_ro.push(path.clone());
        }
    }

    for path in &seen_ro {
        created = add_path_rule_if_exists(created, path, ro_dir_access)?;
    }

    for raw in DEV_READ_ONLY_PATHS {
        let p = Path::new(raw);
        if raw == "/dev" {
            created = add_path_rule_if_exists(created, p, AccessFs::ReadDir | AccessFs::ReadFile)?;
        } else {
            created = add_path_rule_if_exists(created, p, AccessFs::ReadFile.into())?;
        }
    }
    created = add_path_rule_if_exists(created, Path::new("/dev/null"), rw_dev_access)?;

    let mut seen_rw: Vec<PathBuf> = Vec::new();
    if let Ok(canon_tmp) = std::fs::canonicalize("/tmp") {
        seen_rw.push(canon_tmp);
    }
    for path in &policy.read_write_paths {
        if !seen_rw.contains(path) {
            seen_rw.push(path.clone());
        }
    }

    for path in &seen_rw {
        created = add_path_rule_if_exists(created, path, rw_dir_access)?;
    }

    Ok(created.into())
}

fn add_path_rule_if_exists(
    created: landlock::RulesetCreated,
    path: &Path,
    dir_access: BitFlags<AccessFs>,
) -> Result<landlock::RulesetCreated> {
    let metadata = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(created),
        Err(err) => {
            return Err(McprunError::Sandbox(format!(
                "failed to stat Landlock rule path '{}': {err}",
                path.display()
            )));
        }
    };

    let effective_access = if metadata.is_dir() {
        dir_access
    } else {
        dir_access & AccessFs::from_file(TARGET_LANDLOCK_ABI)
    };

    if effective_access.is_empty() {
        return Ok(created);
    }

    let path_fd = PathFd::new(path).map_err(|err| {
        McprunError::Sandbox(format!(
            "failed to open Landlock rule path '{}': {err}",
            path.display()
        ))
    })?;

    created
        .add_rule(PathBeneath::new(path_fd, effective_access))
        .map_err(map_ruleset_err)
}

fn map_ruleset_err(err: RulesetError) -> McprunError {
    McprunError::Sandbox(format!("Landlock ruleset configuration failed: {err}"))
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
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mcprun_linux_test_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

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

    #[test]
    fn prepares_landlock_ruleset_fd_before_fork() {
        let root = make_temp_dir("ruleset");
        let ro_file = root.join("config.txt");
        let rw_dir = root.join("work");
        std::fs::write(&ro_file, "ok").unwrap();
        std::fs::create_dir_all(&rw_dir).unwrap();

        let policy = SandboxPolicy {
            read_only_paths: vec![std::fs::canonicalize(&ro_file).unwrap()],
            read_write_paths: vec![std::fs::canonicalize(&rw_dir).unwrap()],
            network_mode: NetworkMode::DenyAll,
            profile: None,
            unsafe_allow_sensitive: false,
            allowed_env_vars: HashMap::new(),
            internal_env_keys: Vec::new(),
            max_memory_bytes: None,
            max_processes: None,
            command: "true".to_string(),
            args: Vec::new(),
        };

        let sandbox = LinuxSandbox::prepare(&policy).unwrap();
        assert!(sandbox.ruleset_fd.is_some());

        std::fs::remove_dir_all(&root).unwrap();
    }
}
