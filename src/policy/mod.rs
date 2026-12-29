pub mod config;
pub mod profiles;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cli::RunArgs;
use crate::error::{McprunError, Result};

const BYTES_PER_MIB: u64 = 1024 * 1024;
const SENSITIVE_HOME_DIRS: [&str; 3] = [".ssh", ".aws", ".gnupg"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkMode {
    DenyAll,
    AllowAll,
    AllowLocalhost,
    AllowHosts(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeProfile {
    Uvx,
    Npx,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub read_only_paths: Vec<PathBuf>,
    pub read_write_paths: Vec<PathBuf>,
    pub network_mode: NetworkMode,
    pub profile: Option<RuntimeProfile>,
    pub unsafe_allow_sensitive: bool,
    pub allowed_env_vars: HashMap<String, String>,
    pub internal_env_keys: Vec<String>,
    pub max_memory_bytes: Option<u64>,
    pub max_processes: Option<u32>,
    pub command: String,
    pub args: Vec<String>,
}

impl SandboxPolicy {
    pub fn redacted_env_vars(&self) -> HashMap<String, String> {
        self.allowed_env_vars
            .iter()
            .filter(|(k, _)| !self.internal_env_keys.contains(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn from_run_args(args: RunArgs) -> Result<Self> {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self::from_run_args_with_home(args, home.as_deref())
    }

    pub fn from_run_args_with_home(args: RunArgs, home: Option<&Path>) -> Result<Self> {
        if args.cmd.is_empty() {
            return Err(McprunError::Policy("command cannot be empty".to_string()));
        }

        let max_memory_bytes = match args.max_memory_mb {
            Some(mb) => Some(
                mb.checked_mul(BYTES_PER_MIB)
                    .ok_or_else(|| McprunError::Policy("max_memory_mb overflows u64".to_string()))?,
            ),
            None => None,
        };

        let sensitive = sensitive_bases(home);
        let mut read_only_paths = canonicalize_and_validate_paths(
            &args.allow_read,
            args.unsafe_allow_sensitive,
            &sensitive,
        )?;
        let mut read_write_paths = canonicalize_and_validate_paths(
            &args.allow_write,
            args.unsafe_allow_sensitive,
            &sensitive,
        )?;

        let network_mode = if args.deny_net {
            NetworkMode::DenyAll
        } else {
            NetworkMode::AllowAll
        };

        let mut allowed_env_vars = HashMap::with_capacity(args.env.len() + 1);
        for (key, value) in args.env {
            allowed_env_vars.insert(key, value);
        }

        let mut internal_env_keys = Vec::new();
        let profile = profiles::resolve_profile(args.profile, &args.cmd);
        if let Some(active_profile) = profile {
            for path in profiles::profile_read_only_paths(active_profile, home) {
                if !read_only_paths.contains(&path) {
                    read_only_paths.push(path);
                }
            }
            let scoped =
                profiles::prepare_scoped_cache(active_profile, &args.cmd, &args.args, home)?;
            if !read_write_paths.contains(&scoped.dir) {
                read_write_paths.push(scoped.dir.clone());
            }
            if !allowed_env_vars.contains_key(scoped.env_key) {
                allowed_env_vars.insert(
                    scoped.env_key.to_string(),
                    scoped.dir.to_string_lossy().into_owned(),
                );
                internal_env_keys.push(scoped.env_key.to_string());
            }
            if !allowed_env_vars.contains_key("HOME") {
                allowed_env_vars.insert(
                    "HOME".to_string(),
                    scoped.dir.to_string_lossy().into_owned(),
                );
                internal_env_keys.push("HOME".to_string());
            }
            #[cfg(target_os = "macos")]
            if !allowed_env_vars.contains_key("TMPDIR") {
                let profile_tmp = scoped.dir.join("tmp");
                std::fs::create_dir_all(&profile_tmp).map_err(|err| {
                    McprunError::Policy(format!(
                        "failed to create profile TMPDIR '{}': {err}",
                        profile_tmp.display()
                    ))
                })?;
                allowed_env_vars.insert(
                    "TMPDIR".to_string(),
                    profile_tmp.to_string_lossy().into_owned(),
                );
                internal_env_keys.push("TMPDIR".to_string());
            }
            if !allowed_env_vars.contains_key("PATH")
                && let Some(safe_path) = build_profile_path(&args.cmd)
            {
                allowed_env_vars.insert("PATH".to_string(), safe_path);
                internal_env_keys.push("PATH".to_string());
            }
            if network_mode == NetworkMode::DenyAll {
                let (offline_key, offline_val) = match active_profile {
                    RuntimeProfile::Uvx => ("UV_OFFLINE", "1"),
                    RuntimeProfile::Npx => ("npm_config_offline", "true"),
                };
                if !allowed_env_vars.contains_key(offline_key) {
                    allowed_env_vars.insert(offline_key.to_string(), offline_val.to_string());
                    internal_env_keys.push(offline_key.to_string());
                }
            }
        }

        Ok(Self {
            read_only_paths,
            read_write_paths,
            network_mode,
            profile,
            unsafe_allow_sensitive: args.unsafe_allow_sensitive,
            allowed_env_vars,
            internal_env_keys,
            max_memory_bytes,
            max_processes: args.max_processes,
            command: args.cmd,
            args: args.args,
        })
    }
}

impl TryFrom<RunArgs> for SandboxPolicy {
    type Error = McprunError;

    fn try_from(args: RunArgs) -> Result<Self> {
        Self::from_run_args(args)
    }
}

fn build_profile_path(command: &str) -> Option<String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let cmd_path = Path::new(command);
    if cmd_path.is_absolute()
        && let Some(parent) = cmd_path.parent()
    {
        dirs.push(parent.to_path_buf());
    } else if let Some(host_path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&host_path) {
            if dir.join(command).is_file() && !dirs.contains(&dir) {
                dirs.push(dir);
                break;
            }
        }
    }

    #[cfg(target_os = "macos")]
    let sys_dirs: [&str; 4] = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"];
    #[cfg(not(target_os = "macos"))]
    let sys_dirs: [&str; 3] = ["/usr/local/bin", "/usr/bin", "/bin"];

    for sys_dir in sys_dirs {
        let p = PathBuf::from(sys_dir);
        if p.exists() && !dirs.contains(&p) {
            dirs.push(p);
        }
    }

    std::env::join_paths(dirs)
        .ok()
        .map(|s| s.to_string_lossy().into_owned())
}

fn canonicalize_and_validate_paths(
    raw_paths: &[PathBuf],
    unsafe_allow_sensitive: bool,
    sensitive: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let mut resolved = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        let canonical = std::fs::canonicalize(raw).map_err(|err| {
            McprunError::Policy(format!(
                "failed to canonicalize path '{}': {err}",
                raw.display()
            ))
        })?;

        if !unsafe_allow_sensitive {
            ensure_not_sensitive(&canonical, sensitive)?;
        }

        if !resolved.contains(&canonical) {
            resolved.push(canonical);
        }
    }
    Ok(resolved)
}

fn sensitive_bases(home: Option<&Path>) -> Vec<PathBuf> {
    let mut bases = Vec::new();
    let etc = PathBuf::from("/etc");
    if let Ok(canon_etc) = std::fs::canonicalize(&etc)
        && canon_etc != etc
    {
        bases.push(canon_etc);
    }
    bases.push(etc);

    if let Some(home_dir) = home {
        let canon_home = std::fs::canonicalize(home_dir).unwrap_or_else(|_| home_dir.to_path_buf());
        for subdir in SENSITIVE_HOME_DIRS {
            let candidate = canon_home.join(subdir);
            if let Ok(canon_sub) = std::fs::canonicalize(&candidate)
                && canon_sub != candidate
            {
                bases.push(canon_sub);
            }
            bases.push(candidate);
        }
    }

    bases
}

fn ensure_not_sensitive(canonical: &Path, sensitive: &[PathBuf]) -> Result<()> {
    if canonical == Path::new("/") {
        return Err(McprunError::Policy(
            "refusing to grant access to sensitive path '/' without --unsafe-allow-sensitive"
                .to_string(),
        ));
    }

    for base in sensitive {
        if canonical == base || canonical.starts_with(base) {
            return Err(McprunError::Policy(format!(
                "refusing to grant access to sensitive path '{}' without --unsafe-allow-sensitive",
                canonical.display()
            )));
        }
        if base.starts_with(canonical) {
            return Err(McprunError::Policy(format!(
                "refusing to grant access to '{}' because it exposes sensitive path '{}' without --unsafe-allow-sensitive",
                canonical.display(),
                base.display()
            )));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Commands};
    use clap::Parser;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mcprun_policy_test_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn base_run_args(cmd: &str) -> RunArgs {
        RunArgs {
            env: Vec::new(),
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            deny_net: false,
            profile: None,
            unsafe_allow_sensitive: false,
            max_memory_mb: None,
            max_processes: None,
            verbose: false,
            cmd: cmd.to_string(),
            args: Vec::new(),
        }
    }

    #[test]
    fn converts_cli_run_args_to_policy() {
        let cli = Cli::try_parse_from([
            "mcprun",
            "run",
            "--env",
            "API_KEY=secret",
            "--env",
            "FOO=bar",
            "--deny-net",
            "--profile",
            "npx",
            "--max-memory-mb",
            "256",
            "--max-processes",
            "16",
            "--",
            "npx",
            "-y",
            "@modelcontextprotocol/server-everything",
        ])
        .unwrap();

        let fake_home = make_temp_dir("cli_convert");
        let Commands::Run(args) = cli.command;
        let policy = SandboxPolicy::from_run_args_with_home(args, Some(&fake_home)).unwrap();

        assert_eq!(policy.redacted_env_vars().len(), 2);
        assert!(policy.allowed_env_vars.contains_key("npm_config_cache"));
        assert_eq!(
            policy.allowed_env_vars.get("HOME"),
            policy.allowed_env_vars.get("npm_config_cache")
        );
        std::fs::remove_dir_all(&fake_home).unwrap();
        assert_eq!(
            policy.allowed_env_vars.get("API_KEY").map(String::as_str),
            Some("secret")
        );
        assert_eq!(
            policy.allowed_env_vars.get("FOO").map(String::as_str),
            Some("bar")
        );
        assert_eq!(policy.network_mode, NetworkMode::DenyAll);
        assert_eq!(policy.profile, Some(RuntimeProfile::Npx));
        assert!(!policy.unsafe_allow_sensitive);
        assert_eq!(policy.max_memory_bytes, Some(256 * 1024 * 1024));
        assert_eq!(policy.max_processes, Some(16));
        assert_eq!(policy.command, "npx");
        assert_eq!(
            policy.args,
            vec![
                "-y".to_string(),
                "@modelcontextprotocol/server-everything".to_string(),
            ]
        );
    }

    #[test]
    fn duplicate_env_key_uses_last_value() {
        let mut args = base_run_args("env");
        args.env = vec![
            ("KEY".to_string(), "first".to_string()),
            ("KEY".to_string(), "second".to_string()),
        ];

        let policy = SandboxPolicy::try_from(args).unwrap();
        assert_eq!(
            policy.allowed_env_vars.get("KEY").map(String::as_str),
            Some("second")
        );
    }

    #[test]
    fn rejects_empty_command() {
        let args = base_run_args("");
        let err = SandboxPolicy::try_from(args).unwrap_err();
        assert!(matches!(err, McprunError::Policy(_)));
    }

    #[test]
    fn rejects_memory_limit_overflow() {
        let mut args = base_run_args("cat");
        args.max_memory_mb = Some(u64::MAX);
        let err = SandboxPolicy::try_from(args).unwrap_err();
        assert!(matches!(err, McprunError::Policy(_)));
    }

    #[test]
    fn canonicalizes_and_deduplicates_allowed_paths() {
        let root = make_temp_dir("canon");
        let docs = root.join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        let link = root.join("docs_link");
        symlink(&docs, &link).unwrap();

        let mut args = base_run_args("cat");
        args.allow_read = vec![docs.clone(), link];
        args.allow_write = vec![docs.clone()];

        let policy = SandboxPolicy::from_run_args_with_home(args, Some(&root)).unwrap();
        let canon_docs = std::fs::canonicalize(&docs).unwrap();
        assert_eq!(policy.read_only_paths, vec![canon_docs.clone()]);
        assert_eq!(policy.read_write_paths, vec![canon_docs]);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_nonexistent_allowed_path() {
        let mut args = base_run_args("cat");
        args.allow_read = vec![PathBuf::from("/nonexistent/mcprun/path/does/not/exist")];

        let err = SandboxPolicy::from_run_args_with_home(args, None).unwrap_err();
        assert!(matches!(err, McprunError::Policy(_)));
    }

    #[test]
    fn rejects_symlink_to_etc_shadow_unless_unsafe_override() {
        let root = make_temp_dir("etc_shadow");
        let shadow_link = root.join("shadow_link");
        if Path::new("/etc/shadow").exists() {
            symlink("/etc/shadow", &shadow_link).unwrap();
        } else {
            symlink("/etc/passwd", &shadow_link).unwrap();
        }

        let mut blocked_args = base_run_args("cat");
        blocked_args.allow_read = vec![shadow_link.clone()];
        let err = SandboxPolicy::from_run_args_with_home(blocked_args, Some(&root)).unwrap_err();
        assert!(matches!(err, McprunError::Policy(_)));

        let mut allowed_args = base_run_args("cat");
        allowed_args.allow_read = vec![shadow_link];
        allowed_args.unsafe_allow_sensitive = true;
        let policy = SandboxPolicy::from_run_args_with_home(allowed_args, Some(&root)).unwrap();
        assert_eq!(policy.read_only_paths.len(), 1);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_symlink_to_sensitive_home_dirs_unless_unsafe_override() {
        let root = make_temp_dir("home_ssh");
        let fake_home = root.join("home");
        let ssh_dir = fake_home.join(".ssh");
        let aws_dir = fake_home.join(".aws");
        let gnupg_dir = fake_home.join(".gnupg");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        std::fs::create_dir_all(&aws_dir).unwrap();
        std::fs::create_dir_all(&gnupg_dir).unwrap();

        let ssh_link = root.join("ssh_link");
        symlink(&ssh_dir, &ssh_link).unwrap();

        for target in [
            ssh_link.clone(),
            aws_dir,
            gnupg_dir,
            fake_home.clone(),
            PathBuf::from("/"),
            PathBuf::from("/etc"),
        ] {
            let mut args = base_run_args("cat");
            args.allow_read = vec![target];
            let err =
                SandboxPolicy::from_run_args_with_home(args, Some(&fake_home)).unwrap_err();
            assert!(matches!(err, McprunError::Policy(_)));
        }

        let mut write_args = base_run_args("cat");
        write_args.allow_write = vec![ssh_link.clone()];
        assert!(matches!(
            SandboxPolicy::from_run_args_with_home(write_args, Some(&fake_home)),
            Err(McprunError::Policy(_))
        ));

        let mut allowed_args = base_run_args("cat");
        allowed_args.allow_read = vec![ssh_link];
        allowed_args.unsafe_allow_sensitive = true;
        let policy =
            SandboxPolicy::from_run_args_with_home(allowed_args, Some(&fake_home)).unwrap();
        assert_eq!(policy.read_only_paths, vec![std::fs::canonicalize(&ssh_dir).unwrap()]);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn auto_detects_profile_and_expands_runtime_paths_in_policy() {
        let fake_home = make_temp_dir("profile_policy");
        let uv_dir = fake_home.join(".local/share/uv");
        std::fs::create_dir_all(&uv_dir).unwrap();

        let args = base_run_args("uvx");
        let policy = SandboxPolicy::from_run_args_with_home(args, Some(&fake_home)).unwrap();
        assert_eq!(policy.profile, Some(RuntimeProfile::Uvx));
        assert!(
            policy
                .read_only_paths
                .contains(&std::fs::canonicalize(&uv_dir).unwrap())
        );

        let mut none_args = base_run_args("uvx");
        none_args.profile = Some(crate::cli::ProfileArg::None);
        let none_policy =
            SandboxPolicy::from_run_args_with_home(none_args, Some(&fake_home)).unwrap();
        assert_eq!(none_policy.profile, None);
        assert!(
            !none_policy
                .read_only_paths
                .contains(&std::fs::canonicalize(&uv_dir).unwrap())
        );

        std::fs::remove_dir_all(&fake_home).unwrap();
    }

    #[test]
    fn injects_scoped_cache_dir_and_respects_user_env_override() {
        let fake_home = make_temp_dir("scoped_policy");
        let mut args_a = base_run_args("uvx");
        args_a.args = vec!["server-a".to_string()];
        let mut args_b = base_run_args("uvx");
        args_b.args = vec!["server-b".to_string()];

        let policy_a = SandboxPolicy::from_run_args_with_home(args_a, Some(&fake_home)).unwrap();
        let policy_b = SandboxPolicy::from_run_args_with_home(args_b, Some(&fake_home)).unwrap();

        let cache_a = policy_a.allowed_env_vars.get("UV_CACHE_DIR").unwrap();
        let cache_b = policy_b.allowed_env_vars.get("UV_CACHE_DIR").unwrap();
        assert_ne!(cache_a, cache_b);
        assert!(policy_a.read_write_paths.contains(&PathBuf::from(cache_a)));
        assert!(policy_b.read_write_paths.contains(&PathBuf::from(cache_b)));
        assert!(policy_a.redacted_env_vars().is_empty());

        #[cfg(target_os = "macos")]
        {
            let tmpdir_a = PathBuf::from(policy_a.allowed_env_vars.get("TMPDIR").unwrap());
            assert!(tmpdir_a.starts_with(cache_a));
            assert!(tmpdir_a.is_dir());
            assert!(!policy_a.read_only_paths.contains(&std::fs::canonicalize(&fake_home).unwrap()));
        }

        let mut override_args = base_run_args("npx");
        override_args.env = vec![("npm_config_cache".to_string(), "/custom/npm-cache".to_string())];
        let override_policy =
            SandboxPolicy::from_run_args_with_home(override_args, Some(&fake_home)).unwrap();
        assert_eq!(
            override_policy
                .allowed_env_vars
                .get("npm_config_cache")
                .map(String::as_str),
            Some("/custom/npm-cache")
        );
        assert_eq!(
            override_policy
                .redacted_env_vars()
                .get("npm_config_cache")
                .map(String::as_str),
            Some("/custom/npm-cache")
        );

        let mut deny_net_uvx = base_run_args("uvx");
        deny_net_uvx.deny_net = true;
        let deny_uvx_policy =
            SandboxPolicy::from_run_args_with_home(deny_net_uvx, Some(&fake_home)).unwrap();
        assert_eq!(
            deny_uvx_policy
                .allowed_env_vars
                .get("UV_OFFLINE")
                .map(String::as_str),
            Some("1")
        );

        let mut deny_net_npx = base_run_args("npx");
        deny_net_npx.deny_net = true;
        let deny_npx_policy =
            SandboxPolicy::from_run_args_with_home(deny_net_npx, Some(&fake_home)).unwrap();
        assert_eq!(
            deny_npx_policy
                .allowed_env_vars
                .get("npm_config_offline")
                .map(String::as_str),
            Some("true")
        );

        std::fs::remove_dir_all(&fake_home).unwrap();
    }
}
