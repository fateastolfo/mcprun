use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{McprunError, Result};
use crate::policy::{NetworkMode, SandboxPolicy};
use crate::sandbox::SandboxDriver;

const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

const FORBIDDEN_SBPL_CHARS: [char; 7] = ['"', '(', ')', '\\', '\n', '\r', '\0'];

const MACOS_SYSTEM_READ_ONLY_PATHS: [&str; 11] = [
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library",
    "/opt/homebrew",
    "/usr/local",
    "/private/etc/ssl",
    "/private/etc/localtime",
    "/private/var/db/timezone",
    "/private/var/select",
];

static TMPDIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct GeneratedProfile {
    pub sbpl: String,
    pub tmpdir: PathBuf,
}

pub struct MacosSandbox {
    sbpl: String,
    tmpdir: PathBuf,
}

impl SandboxDriver for MacosSandbox {
    fn prepare(policy: &SandboxPolicy) -> Result<Self> {
        ensure_sandbox_exec_exists(Path::new(SANDBOX_EXEC_PATH))?;
        let generated = generate_sbpl_profile(policy)?;
        Ok(Self {
            sbpl: generated.sbpl,
            tmpdir: generated.tmpdir,
        })
    }

    unsafe fn apply_pre_exec(&self) -> io::Result<()> {
        Ok(())
    }

    fn wrap_command(&self, program: PathBuf, args: &[String]) -> (PathBuf, Vec<String>) {
        let mut wrapped = Vec::with_capacity(args.len() + 4);
        wrapped.push("-p".to_string());
        wrapped.push(self.sbpl.clone());
        wrapped.push("--".to_string());
        wrapped.push(program.to_string_lossy().into_owned());
        wrapped.extend(args.iter().cloned());
        (PathBuf::from(SANDBOX_EXEC_PATH), wrapped)
    }

    fn temp_dir(&self) -> Option<&Path> {
        Some(&self.tmpdir)
    }
}

pub fn ensure_sandbox_exec_exists(path: &Path) -> Result<()> {
    let metadata = std::fs::metadata(path).map_err(|err| {
        McprunError::Sandbox(format!(
            "macOS Seatbelt binary '{}' is unavailable: {err}",
            path.display()
        ))
    })?;
    if !metadata.is_file() || (metadata.permissions().mode() & 0o111 == 0) {
        return Err(McprunError::Sandbox(format!(
            "macOS Seatbelt binary '{}' is not executable",
            path.display()
        )));
    }
    Ok(())
}

pub fn validate_sbpl_path(path: &Path) -> Result<String> {
    let raw = path.to_str().ok_or_else(|| {
        McprunError::Sandbox(format!(
            "path '{}' contains invalid UTF-8 for SBPL profile",
            path.display()
        ))
    })?;
    ensure_safe_sbpl_str(raw)?;

    let canonical = std::fs::canonicalize(path).map_err(|err| {
        McprunError::Sandbox(format!(
            "failed to canonicalize SBPL path '{}': {err}",
            path.display()
        ))
    })?;

    let canonical_str = canonical.to_str().ok_or_else(|| {
        McprunError::Sandbox(format!(
            "canonical path '{}' contains invalid UTF-8 for SBPL profile",
            canonical.display()
        ))
    })?;
    ensure_safe_sbpl_str(canonical_str)?;

    Ok(canonical_str.to_string())
}

fn ensure_safe_sbpl_str(value: &str) -> Result<()> {
    if let Some(ch) = value.chars().find(|c| FORBIDDEN_SBPL_CHARS.contains(c)) {
        return Err(McprunError::Sandbox(format!(
            "path '{value}' contains forbidden SBPL character {ch:?}"
        )));
    }
    Ok(())
}

pub fn create_session_tmpdir() -> Result<PathBuf> {
    let seq = TMPDIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = Path::new("/private/tmp");
    let candidate = if base.is_dir() {
        base.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    let dir = candidate.join(format!("mcprun-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|err| {
        McprunError::Sandbox(format!(
            "failed to create isolated TMPDIR '{}': {err}",
            dir.display()
        ))
    })?;
    std::fs::canonicalize(&dir).map_err(|err| {
        McprunError::Sandbox(format!(
            "failed to canonicalize isolated TMPDIR '{}': {err}",
            dir.display()
        ))
    })
}

pub fn generate_sbpl_profile(policy: &SandboxPolicy) -> Result<GeneratedProfile> {
    let tmpdir = create_session_tmpdir()?;
    let sbpl = build_sbpl_profile(policy, &tmpdir)?;
    Ok(GeneratedProfile { sbpl, tmpdir })
}

pub fn build_sbpl_profile(policy: &SandboxPolicy, tmpdir: &Path) -> Result<String> {
    let mut lines = vec![
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow process-exec)".to_string(),
        "(allow process-fork)".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow mach-lookup)".to_string(),
        "(allow signal (target same-sandbox))".to_string(),
        "(allow process-info* (target same-sandbox))".to_string(),
        "(allow file-read-metadata)".to_string(),
        "(allow file-read-data (literal \"/\"))".to_string(),
        "(allow file-map-executable)".to_string(),
        "(allow file-read* file-write* (literal \"/dev/null\"))".to_string(),
        "(allow file-read* (literal \"/dev/urandom\") (literal \"/dev/random\") (literal \"/dev/zero\"))".to_string(),
    ];

    let mut ro_paths = Vec::new();
    for sys_path in MACOS_SYSTEM_READ_ONLY_PATHS {
        let candidate = Path::new(sys_path);
        if candidate.exists() {
            let validated = validate_sbpl_path(candidate)?;
            if !ro_paths.contains(&validated) {
                ro_paths.push(validated);
            }
        }
    }
    for path in &policy.read_only_paths {
        let validated = validate_sbpl_path(path)?;
        if !ro_paths.contains(&validated) {
            ro_paths.push(validated);
        }
    }

    for path in &ro_paths {
        lines.push(format!("(allow file-read* (subpath \"{path}\"))"));
    }

    let mut rw_paths = Vec::new();
    let validated_tmp = validate_sbpl_path(tmpdir)?;
    rw_paths.push(validated_tmp);
    for path in &policy.read_write_paths {
        let validated = validate_sbpl_path(path)?;
        if !rw_paths.contains(&validated) {
            rw_paths.push(validated);
        }
    }

    for path in &rw_paths {
        lines.push(format!("(allow file-read* file-write* (subpath \"{path}\"))"));
    }

    append_network_rules(&policy.network_mode, &mut lines)?;

    Ok(lines.join("\n"))
}

fn append_network_rules(mode: &NetworkMode, lines: &mut Vec<String>) -> Result<()> {
    match mode {
        NetworkMode::DenyAll => {}
        NetworkMode::AllowAll => {
            lines.push("(allow network*)".to_string());
        }
        NetworkMode::AllowLocalhost => {
            lines.push("(allow network-outbound (remote ip \"localhost:*\"))".to_string());
            lines.push("(allow network-inbound (local ip \"localhost:*\"))".to_string());
            lines.push("(allow network-bind (local ip \"localhost:*\"))".to_string());
        }
        NetworkMode::AllowHosts(hosts) => {
            if hosts.is_empty() {
                return Ok(());
            }
            let mut ip_targets = Vec::with_capacity(hosts.len());
            let mut all_ips = true;
            for host in hosts {
                ensure_safe_sbpl_str(host)?;
                if let Some(formatted) = format_sbpl_ip_target(host) {
                    ip_targets.push(formatted);
                } else {
                    all_ips = false;
                }
            }
            if all_ips {
                for target in ip_targets {
                    lines.push(format!("(allow network-outbound (remote ip \"{target}\"))"));
                }
            } else {
                lines.push("(allow network-outbound)".to_string());
            }
        }
    }
    Ok(())
}

fn format_sbpl_ip_target(host: &str) -> Option<String> {
    if host.parse::<IpAddr>().is_ok() {
        return Some(format!("{host}:*"));
    }
    if host.parse::<SocketAddr>().is_ok() {
        return Some(host.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = PathBuf::from("/tmp").join(format!(
            "mcprun_macos_test_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn base_policy(network_mode: NetworkMode) -> SandboxPolicy {
        SandboxPolicy {
            read_only_paths: Vec::new(),
            read_write_paths: Vec::new(),
            network_mode,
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
        }
    }

    #[test]
    fn canonicalizes_tmp_path_to_private_tmp() {
        let dir = make_temp_dir("canon");
        let file = dir.join("sample.txt");
        std::fs::write(&file, "ok").unwrap();

        let raw_tmp_path = PathBuf::from("/tmp")
            .join(dir.file_name().unwrap())
            .join("sample.txt");
        let validated = validate_sbpl_path(&raw_tmp_path).unwrap();
        assert!(validated.starts_with("/private/tmp/"));
        assert!(validated.ends_with("/sample.txt"));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_sbpl_injection_payloads() {
        let payloads = [
            r#"") (allow file-write* (subpath "/"))"#,
            "/tmp/foo\"bar",
            "/tmp/foo(bar",
            "/tmp/foo)bar",
            "/tmp/foo\\bar",
            "/tmp/foo\nbar",
            "/tmp/foo\rbar",
            "/tmp/foo\0bar",
        ];

        for payload in payloads {
            let err = validate_sbpl_path(Path::new(payload)).unwrap_err();
            assert!(
                matches!(err, McprunError::Sandbox(ref msg) if msg.contains("forbidden SBPL character")),
                "unexpected error for {payload:?}: {err}"
            );
        }
    }

    #[test]
    fn rejects_symlink_resolving_to_forbidden_sbpl_characters() {
        let dir = make_temp_dir("symlink_inject");
        let evil_target = dir.join("evil)dir");
        std::fs::create_dir_all(&evil_target).unwrap();
        let clean_link = dir.join("innocent_link");
        symlink(&evil_target, &clean_link).unwrap();

        let err = validate_sbpl_path(&clean_link).unwrap_err();
        assert!(
            matches!(err, McprunError::Sandbox(ref msg) if msg.contains("forbidden SBPL character")),
            "unexpected error: {err}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn generates_deny_all_sbpl_profile_with_ro_rw_and_tmpdir() {
        let root = make_temp_dir("deny_all");
        let ro_dir = root.join("ro");
        let rw_dir = root.join("rw");
        let tmp_dir = root.join("tmp");
        std::fs::create_dir_all(&ro_dir).unwrap();
        std::fs::create_dir_all(&rw_dir).unwrap();
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let mut policy = base_policy(NetworkMode::DenyAll);
        policy.read_only_paths = vec![ro_dir.clone()];
        policy.read_write_paths = vec![rw_dir.clone()];

        let sbpl = build_sbpl_profile(&policy, &tmp_dir).unwrap();
        let canon_ro = std::fs::canonicalize(&ro_dir).unwrap();
        let canon_rw = std::fs::canonicalize(&rw_dir).unwrap();
        let canon_tmp = std::fs::canonicalize(&tmp_dir).unwrap();

        assert!(sbpl.starts_with("(version 1)\n(deny default)\n"));
        assert!(sbpl.contains("(allow process-exec)"));
        assert!(sbpl.contains("(allow process-fork)"));
        assert!(sbpl.contains("(allow sysctl-read)"));
        assert!(sbpl.contains("(allow mach-lookup)"));
        assert!(sbpl.contains("(allow file-read-metadata)"));
        assert!(sbpl.contains(&format!("(allow file-read* (subpath \"{}\"))", canon_ro.display())));
        assert!(sbpl.contains(&format!(
            "(allow file-read* file-write* (subpath \"{}\"))",
            canon_rw.display()
        )));
        assert!(sbpl.contains(&format!(
            "(allow file-read* file-write* (subpath \"{}\"))",
            canon_tmp.display()
        )));
        assert!(!sbpl.contains("(allow network"));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn generates_localhost_and_allow_hosts_sbpl_rules() {
        let root = make_temp_dir("net_modes");
        let tmp_dir = root.join("tmp");
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let localhost_sbpl =
            build_sbpl_profile(&base_policy(NetworkMode::AllowLocalhost), &tmp_dir).unwrap();
        assert!(localhost_sbpl.contains("(allow network-outbound (remote ip \"localhost:*\"))"));
        assert!(localhost_sbpl.contains("(allow network-inbound (local ip \"localhost:*\"))"));
        assert!(localhost_sbpl.contains("(allow network-bind (local ip \"localhost:*\"))"));

        let ip_hosts_sbpl = build_sbpl_profile(
            &base_policy(NetworkMode::AllowHosts(vec![
                "127.0.0.1".to_string(),
                "10.0.0.1:443".to_string(),
            ])),
            &tmp_dir,
        )
        .unwrap();
        assert!(ip_hosts_sbpl.contains("(allow network-outbound (remote ip \"127.0.0.1:*\"))"));
        assert!(ip_hosts_sbpl.contains("(allow network-outbound (remote ip \"10.0.0.1:443\"))"));
        assert!(!ip_hosts_sbpl.contains("(allow network-inbound"));

        let dns_hosts_sbpl = build_sbpl_profile(
            &base_policy(NetworkMode::AllowHosts(vec!["github.com".to_string()])),
            &tmp_dir,
        )
        .unwrap();
        assert!(dns_hosts_sbpl.contains("(allow network-outbound)"));
        assert!(!dns_hosts_sbpl.contains("(allow network-inbound"));

        let all_sbpl = build_sbpl_profile(&base_policy(NetworkMode::AllowAll), &tmp_dir).unwrap();
        assert!(all_sbpl.contains("(allow network*)"));

        let err = build_sbpl_profile(
            &base_policy(NetworkMode::AllowHosts(vec![
                "github.com\") (allow file-write* (subpath \"/\")".to_string(),
            ])),
            &tmp_dir,
        )
        .unwrap_err();
        assert!(matches!(err, McprunError::Sandbox(_)));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_missing_sandbox_exec_binary_with_diagnostic() {
        let err = ensure_sandbox_exec_exists(Path::new("/nonexistent/sandbox-exec")).unwrap_err();
        assert!(matches!(err, McprunError::Sandbox(ref msg) if msg.contains("unavailable")));
    }

    #[test]
    fn wraps_command_with_sandbox_exec_invocation() {
        let sandbox = MacosSandbox::prepare(&base_policy(NetworkMode::DenyAll)).unwrap();
        let (program, args) = sandbox.wrap_command(
            PathBuf::from("/bin/ls"),
            &["./workspace".to_string()],
        );
        assert_eq!(program, PathBuf::from("/usr/bin/sandbox-exec"));
        assert_eq!(args[0], "-p");
        assert!(args[1].contains("(version 1)"));
        assert_eq!(args[2], "--");
        assert_eq!(args[3], "/bin/ls");
        assert_eq!(args[4], "./workspace");
        if let Some(dir) = sandbox.temp_dir() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
