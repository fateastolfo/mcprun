use std::collections::BTreeMap;
use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError,
};
use nix::sched::CloneFlags;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch};

use crate::error::{McprunError, Result};
use crate::policy::{NetworkMode, SandboxPolicy};
use crate::sandbox::SandboxDriver;

const MIN_LANDLOCK_KERNEL: (u32, u32) = (5, 13);
const TARGET_LANDLOCK_ABI: ABI = ABI::V5;
const LANDLOCK_RULE_PATH_BENEATH: nix::libc::c_int = 1;

const PATH_SETGROUPS: &CStr = c"/proc/self/setgroups";
const PATH_UID_MAP: &CStr = c"/proc/self/uid_map";
const PATH_GID_MAP: &CStr = c"/proc/self/gid_map";
const PATH_ROOT: &CStr = c"/";
const PATH_TMP: &CStr = c"/tmp";
const FS_TMPFS: &CStr = c"tmpfs";
const PATH_PROC: &CStr = c"/proc";
const FS_PROC: &CStr = c"proc";
const SETGROUPS_DENY: &[u8] = b"deny";

const SYSTEM_READ_ONLY_PATHS: [&str; 13] = [
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/etc/ssl/certs",
    "/etc/ssl/openssl.cnf",
    "/etc/ld.so.cache",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    "/etc/alternatives",
];

const DEV_READ_ONLY_PATHS: [&str; 5] = [
    "/dev",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
];

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockProbe {
    Available(i32),
    DisabledAtBoot,
    NotImplemented,
}

pub struct LinuxSandbox {
    ruleset_fd: Option<OwnedFd>,
    seccomp_bpf: BpfProgram,
    ro_access_bits: u64,
    rw_access_bits: u64,
    uid_map: String,
    gid_map: String,
    deny_net: bool,
}

impl SandboxDriver for LinuxSandbox {
    fn prepare(policy: &SandboxPolicy) -> Result<Self> {
        let detected_abi = ensure_landlock_available()?;
        let effective_abi = detected_abi.min(TARGET_LANDLOCK_ABI);
        let ro_access_bits = AccessFs::from_read(effective_abi).bits();
        let rw_access_bits = AccessFs::from_all(effective_abi).bits();
        let ruleset_fd = build_landlock_ruleset(policy)?;
        let seccomp_bpf = build_seccomp_bpf()?;
        let uid = nix::unistd::getuid().as_raw();
        let gid = nix::unistd::getgid().as_raw();
        let uid_map = format!("0 {uid} 1\n");
        let gid_map = format!("0 {gid} 1\n");
        let deny_net = policy.network_mode == NetworkMode::DenyAll;

        Ok(Self {
            ruleset_fd,
            seccomp_bpf,
            ro_access_bits,
            rw_access_bits,
            uid_map,
            gid_map,
            deny_net,
        })
    }

    unsafe fn apply_pre_exec(&self) -> io::Result<()> {
        let rc =
            unsafe { nix::libc::prctl(nix::libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut clone_flags =
            CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID;
        if self.deny_net {
            clone_flags |= CloneFlags::CLONE_NEWNET;
        }

        let rc = unsafe { nix::libc::unshare(clone_flags.bits()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        unsafe {
            write_proc_file(PATH_SETGROUPS, SETGROUPS_DENY)?;
            write_proc_file(PATH_UID_MAP, self.uid_map.as_bytes())?;
            write_proc_file(PATH_GID_MAP, self.gid_map.as_bytes())?;
        }

        let rc = unsafe {
            nix::libc::mount(
                std::ptr::null(),
                PATH_ROOT.as_ptr(),
                std::ptr::null(),
                nix::libc::MS_REC | nix::libc::MS_PRIVATE,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let rc = unsafe {
            nix::libc::mount(
                FS_TMPFS.as_ptr(),
                PATH_TMP.as_ptr(),
                FS_TMPFS.as_ptr(),
                nix::libc::MS_NOSUID | nix::libc::MS_NODEV,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let child_pid = unsafe { nix::libc::fork() };
        if child_pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if child_pid > 0 {
            unsafe { run_pid_namespace_shim(child_pid) };
        }

        let rc = unsafe {
            nix::libc::prctl(nix::libc::PR_SET_PDEATHSIG, nix::libc::SIGKILL, 0, 0, 0)
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let _ = unsafe {
            nix::libc::mount(
                FS_PROC.as_ptr(),
                PATH_PROC.as_ptr(),
                FS_PROC.as_ptr(),
                nix::libc::MS_NOSUID | nix::libc::MS_NODEV | nix::libc::MS_NOEXEC,
                std::ptr::null(),
            )
        };

        if let Some(ref fd) = self.ruleset_fd {
            let raw_ruleset_fd = fd.as_raw_fd();
            unsafe {
                add_mounted_landlock_rule(raw_ruleset_fd, PATH_TMP, self.rw_access_bits)?;
                add_mounted_landlock_rule(raw_ruleset_fd, PATH_PROC, self.ro_access_bits)?;
            }

            let rc = unsafe {
                nix::libc::syscall(
                    nix::libc::SYS_landlock_restrict_self,
                    raw_ruleset_fd,
                    0u32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }

        seccompiler::apply_filter(&self.seccomp_bpf).map_err(|err| match err {
            seccompiler::Error::Prctl(io_err) | seccompiler::Error::Seccomp(io_err) => io_err,
            _ => io::Error::from_raw_os_error(nix::libc::EINVAL),
        })?;

        Ok(())
    }
}

fn build_seccomp_bpf() -> Result<BpfProgram> {
    let arch: TargetArch = std::env::consts::ARCH.try_into().map_err(|err| {
        McprunError::Sandbox(format!(
            "unsupported architecture '{}' for seccomp-bpf: {err}",
            std::env::consts::ARCH
        ))
    })?;

    let blocked_syscalls: [i64; 21] = [
        nix::libc::SYS_ptrace,
        nix::libc::SYS_mount,
        nix::libc::SYS_umount2,
        nix::libc::SYS_pivot_root,
        nix::libc::SYS_open_tree,
        nix::libc::SYS_move_mount,
        nix::libc::SYS_fsopen,
        nix::libc::SYS_fsconfig,
        nix::libc::SYS_fsmount,
        nix::libc::SYS_fspick,
        nix::libc::SYS_bpf,
        nix::libc::SYS_kexec_load,
        nix::libc::SYS_kexec_file_load,
        nix::libc::SYS_init_module,
        nix::libc::SYS_finit_module,
        nix::libc::SYS_io_uring_setup,
        nix::libc::SYS_io_uring_enter,
        nix::libc::SYS_io_uring_register,
        nix::libc::SYS_keyctl,
        nix::libc::SYS_add_key,
        nix::libc::SYS_request_key,
    ];

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall_nr in blocked_syscalls {
        rules.insert(syscall_nr, Vec::new());
    }

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(nix::libc::EPERM as u32),
        arch,
    )
    .map_err(|err| McprunError::Sandbox(format!("failed to build seccomp filter: {err}")))?;

    filter
        .try_into()
        .map_err(|err| McprunError::Sandbox(format!("failed to compile seccomp BPF: {err}")))
}

unsafe fn add_mounted_landlock_rule(
    ruleset_fd: i32,
    path: &CStr,
    allowed_access: u64,
) -> io::Result<()> {
    let path_fd = unsafe { nix::libc::open(path.as_ptr(), nix::libc::O_PATH | nix::libc::O_CLOEXEC) };
    if path_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let attr = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: path_fd,
    };

    let rc = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_landlock_add_rule,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    let err = io::Error::last_os_error();
    unsafe {
        nix::libc::close(path_fd);
    }

    if rc != 0 {
        return Err(err);
    }
    Ok(())
}

unsafe fn write_proc_file(path: &CStr, data: &[u8]) -> io::Result<()> {
    let fd = unsafe { nix::libc::open(path.as_ptr(), nix::libc::O_WRONLY | nix::libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut written = 0;
    while written < data.len() {
        let rc = unsafe {
            nix::libc::write(
                fd,
                data[written..].as_ptr().cast(),
                data.len() - written,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            unsafe {
                nix::libc::close(fd);
            }
            return Err(err);
        }
        written += rc as usize;
    }

    unsafe {
        nix::libc::close(fd);
    }
    Ok(())
}

unsafe fn run_pid_namespace_shim(child_pid: nix::libc::pid_t) -> ! {
    unsafe {
        nix::libc::signal(nix::libc::SIGTERM, nix::libc::SIG_IGN);
        nix::libc::signal(nix::libc::SIGINT, nix::libc::SIG_IGN);
        nix::libc::close(0);
        nix::libc::close(1);
        nix::libc::close(2);
        let rc = nix::libc::syscall(
            nix::libc::SYS_close_range,
            3 as nix::libc::c_uint,
            u32::MAX,
            0 as nix::libc::c_uint,
        );
        if rc != 0 {
            let mut fd = 3;
            while fd < 1024 {
                nix::libc::close(fd);
                fd += 1;
            }
        }
    }

    let mut status: nix::libc::c_int = 0;
    loop {
        let waited = unsafe { nix::libc::waitpid(child_pid, &mut status, 0) };
        if waited < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            unsafe { nix::libc::_exit(1) };
        }
        break;
    }

    if nix::libc::WIFEXITED(status) {
        unsafe { nix::libc::_exit(nix::libc::WEXITSTATUS(status)) };
    }
    if nix::libc::WIFSIGNALED(status) {
        let sig = nix::libc::WTERMSIG(status);
        unsafe {
            nix::libc::signal(sig, nix::libc::SIG_DFL);
            nix::libc::raise(sig);
            nix::libc::_exit(128 + sig);
        }
    }
    unsafe { nix::libc::_exit(1) };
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

        let sandbox = LinuxSandbox::prepare(&policy).unwrap();
        assert!(sandbox.ruleset_fd.is_some());
        assert!(!sandbox.seccomp_bpf.is_empty());
        assert!(!sandbox.uid_map.is_empty());
        assert!(!sandbox.gid_map.is_empty());
        assert!(sandbox.deny_net);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn builds_nonempty_seccomp_bpf_filter_for_host_arch() {
        let bpf = build_seccomp_bpf().unwrap();
        assert!(!bpf.is_empty());
    }
}
