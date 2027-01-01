pub mod config;
pub mod profiles;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cli::{ProfileArg, RunArgs};
use crate::error::{McprunError, Result};
use crate::lifecycle::store::ArtifactStore;
use crate::lifecycle::warm::extract_npx_package;
use config::{ConfigProfile, McprunConfig, ServerConfig};

const BYTES_PER_MIB: u64 = 1024 * 1024;
const DEFAULT_CONFIG_FILENAME: &str = "mcprun.toml";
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
    pub redact_env_secrets: bool,
    pub allowed_tools: Option<Vec<String>>,
    pub denied_tools: Vec<String>,
    pub max_memory_bytes: Option<u64>,
    pub max_processes: Option<u32>,
    pub audit_log: Option<PathBuf>,
    pub server_name: Option<String>,
    pub command: String,
    pub args: Vec<String>,
}

impl SandboxPolicy {
    pub fn redacted_env_vars(&self) -> HashMap<String, String> {
        if !self.redact_env_secrets {
            return HashMap::new();
        }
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
        let cwd = std::env::current_dir().ok();
        Self::from_run_args_with_context(args, home.as_deref(), cwd.as_deref(), &|key| {
            std::env::var(key).ok()
        })
    }

    pub fn from_run_args_with_home(args: RunArgs, home: Option<&Path>) -> Result<Self> {
        Self::from_run_args_with_context(args, home, None, &|key| std::env::var(key).ok())
    }

    pub fn from_run_args_with_context<F>(
        args: RunArgs,
        home: Option<&Path>,
        cwd: Option<&Path>,
        host_env_lookup: &F,
    ) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let loaded_config = discover_config(args.config.as_deref(), args.server.as_deref(), cwd)?;

        let (selected_server, cmd_from_shorthand): (Option<&ServerConfig>, bool) =
            match (&loaded_config, args.server.as_deref()) {
                (Some(loaded), Some(server_name)) => {
                    let srv = loaded.config.servers.get(server_name).ok_or_else(|| {
                        McprunError::Policy(format!(
                            "server '{server_name}' not found in '{}'",
                            loaded.path.display()
                        ))
                    })?;
                    (Some(srv), false)
                }
                (None, Some(server_name)) => {
                    return Err(McprunError::Policy(format!(
                        "server '{server_name}' requested, but no mcprun.toml was found"
                    )));
                }
                (Some(loaded), None) => {
                    if let Some(ref candidate) = args.cmd
                        && args.args.is_empty()
                        && let Some(srv) = loaded.config.servers.get(candidate)
                    {
                        (Some(srv), true)
                    } else {
                        (None, false)
                    }
                }
                (None, None) => (None, false),
            };

        let server_name_for_store = args
            .server
            .clone()
            .or_else(|| if cmd_from_shorthand { args.cmd.clone() } else { None });

        let (mut command, mut cmd_args) = match (args.cmd, selected_server, cmd_from_shorthand) {
            (Some(_), Some(srv), true) => (srv.command.clone(), srv.args.clone()),
            (Some(cli_cmd), Some(_), false) => {
                if cli_cmd.is_empty() {
                    return Err(McprunError::Policy("command cannot be empty".to_string()));
                }
                let final_args = if args.args.is_empty() {
                    selected_server.map(|s| s.args.clone()).unwrap_or_default()
                } else {
                    args.args
                };
                (cli_cmd, final_args)
            }
            (Some(cli_cmd), None, _) => (cli_cmd, args.args),
            (None, Some(srv), _) => {
                let final_args = if args.args.is_empty() {
                    srv.args.clone()
                } else {
                    args.args
                };
                (srv.command.clone(), final_args)
            }
            (None, None, _) => {
                return Err(McprunError::Policy(
                    "either a command or --server must be specified".to_string(),
                ));
            }
        };

        if command.is_empty() {
            return Err(McprunError::Policy("command cannot be empty".to_string()));
        }

        let defaults = loaded_config.as_ref().map(|c| &c.config.defaults);
        let effective_max_memory_mb = args
            .max_memory_mb
            .or_else(|| defaults.and_then(|d| d.max_memory_mb));
        let max_memory_bytes = match effective_max_memory_mb {
            Some(mb) => Some(
                mb.checked_mul(BYTES_PER_MIB)
                    .ok_or_else(|| McprunError::Policy("max_memory_mb overflows u64".to_string()))?,
            ),
            None => None,
        };
        let max_processes = args
            .max_processes
            .or_else(|| defaults.and_then(|d| d.max_processes));
        let redact_env_secrets = defaults
            .and_then(|d| d.redact_env_secrets)
            .unwrap_or(true);

        let sensitive = sensitive_bases(home);
        let config_dir = loaded_config.as_ref().map(|c| c.dir.as_path());

        let raw_read_paths: Vec<PathBuf> = if !args.allow_read.is_empty() {
            args.allow_read
        } else if let Some(srv) = selected_server {
            resolve_config_paths(&srv.allow_read, config_dir)
        } else {
            Vec::new()
        };

        let raw_write_paths: Vec<PathBuf> = if !args.allow_write.is_empty() {
            args.allow_write
        } else if let Some(srv) = selected_server {
            resolve_config_paths(&srv.allow_write, config_dir)
        } else {
            Vec::new()
        };

        let mut read_only_paths = canonicalize_and_validate_paths(
            &raw_read_paths,
            args.unsafe_allow_sensitive,
            &sensitive,
        )?;
        let mut read_write_paths = canonicalize_and_validate_paths(
            &raw_write_paths,
            args.unsafe_allow_sensitive,
            &sensitive,
        )?;

        let two_phase = args.two_phase
            || selected_server
                .and_then(|s| s.two_phase)
                .or_else(|| defaults.and_then(|d| d.two_phase))
                .unwrap_or(false);

        let cli_deny_net = args.deny_net.then_some(true);
        let explicit_allow_net = selected_server.and_then(|s| s.deny_net) == Some(false)
            || selected_server
                .map(|s| !s.allow_hosts.is_empty())
                .unwrap_or(false);
        let deny_net = cli_deny_net
            .or_else(|| selected_server.and_then(|s| s.deny_net))
            .or_else(|| defaults.and_then(|d| d.deny_net))
            .unwrap_or(two_phase && !explicit_allow_net);

        let network_mode = if deny_net {
            NetworkMode::DenyAll
        } else if let Some(srv) = selected_server
            && !srv.allow_hosts.is_empty()
        {
            NetworkMode::AllowHosts(srv.allow_hosts.clone())
        } else if two_phase && !explicit_allow_net {
            NetworkMode::DenyAll
        } else {
            NetworkMode::AllowAll
        };

        let mut allowed_env_vars = HashMap::with_capacity(
            args.env.len() + selected_server.map(|s| s.pass_env.len()).unwrap_or(0) + 1,
        );
        if let Some(srv) = selected_server {
            for var_name in &srv.pass_env {
                if let Some(val) = host_env_lookup(var_name) {
                    allowed_env_vars.insert(var_name.clone(), val);
                } else {
                    tracing::warn!(var = %var_name, "pass_env variable is not set on host");
                }
            }
        }
        for (key, value) in args.env {
            allowed_env_vars.insert(key, value);
        }

        let effective_profile_arg = args.profile.or_else(|| {
            selected_server
                .and_then(|s| s.profile)
                .map(config_profile_to_arg)
        });

        let mut internal_env_keys = Vec::new();
        let profile = profiles::resolve_profile(effective_profile_arg, &command);
        if two_phase {
            let active_profile = profile.ok_or_else(|| {
                McprunError::Policy(
                    "two-phase execution requires a uvx or npx runtime profile".to_string(),
                )
            })?;
            for path in profiles::profile_read_only_paths(active_profile, home) {
                if !read_only_paths.contains(&path) {
                    read_only_paths.push(path);
                }
            }
            let store = ArtifactStore::for_server(
                server_name_for_store.as_deref(),
                active_profile,
                &command,
                &cmd_args,
                home,
            );
            store.verify_manifest(&command, &cmd_args, active_profile)?;
            let store_root = std::fs::canonicalize(store.root_path()).map_err(|err| {
                McprunError::Policy(format!(
                    "failed to canonicalize artifact store '{}': {err}",
                    store.root_path().display()
                ))
            })?;
            if !read_only_paths.contains(&store_root) {
                read_only_paths.push(store_root.clone());
            }

            let mut extra_path_dir: Option<PathBuf> = None;
            match active_profile {
                RuntimeProfile::Uvx => {
                    if !cmd_args.iter().any(|a| a == "--offline") {
                        cmd_args.insert(0, "--offline".to_string());
                    }
                    insert_internal_env(
                        &mut allowed_env_vars,
                        &mut internal_env_keys,
                        "UV_CACHE_DIR",
                        store.uv_cache_dir().to_string_lossy().into_owned(),
                    );
                    insert_internal_env(
                        &mut allowed_env_vars,
                        &mut internal_env_keys,
                        "UV_TOOL_DIR",
                        store.uv_tool_dir().to_string_lossy().into_owned(),
                    );
                    insert_internal_env(
                        &mut allowed_env_vars,
                        &mut internal_env_keys,
                        "UV_TOOL_BIN_DIR",
                        store.uv_tool_dir().join("bin").to_string_lossy().into_owned(),
                    );
                    insert_internal_env(
                        &mut allowed_env_vars,
                        &mut internal_env_keys,
                        "UV_OFFLINE",
                        "1".to_string(),
                    );
                }
                RuntimeProfile::Npx => {
                    insert_internal_env(
                        &mut allowed_env_vars,
                        &mut internal_env_keys,
                        "npm_config_offline",
                        "true".to_string(),
                    );
                    insert_internal_env(
                        &mut allowed_env_vars,
                        &mut internal_env_keys,
                        "npm_config_cache",
                        store.npm_cache_dir().to_string_lossy().into_owned(),
                    );
                    insert_internal_env(
                        &mut allowed_env_vars,
                        &mut internal_env_keys,
                        "npm_config_prefix",
                        store.npm_prefix_dir().to_string_lossy().into_owned(),
                    );
                    let bin_dir = store_root
                        .join("npm-prefix")
                        .join("node_modules")
                        .join(".bin");
                    if let Some((resolved_bin, remaining_args)) =
                        resolve_npx_store_binary(&command, &cmd_args, &bin_dir)
                    {
                        command = resolved_bin;
                        cmd_args = remaining_args;
                    } else if !cmd_args.iter().any(|a| a == "--offline") {
                        cmd_args.insert(0, "--offline".to_string());
                    }
                    if bin_dir.is_dir() {
                        extra_path_dir = Some(bin_dir);
                    }
                }
            }

            if !allowed_env_vars.contains_key("PATH")
                && let Some(safe_path) = build_profile_path(&command)
            {
                let final_path = match extra_path_dir {
                    Some(dir) => format!("{}:{safe_path}", dir.display()),
                    None => safe_path,
                };
                allowed_env_vars.insert("PATH".to_string(), final_path);
                internal_env_keys.push("PATH".to_string());
            }
        } else if let Some(active_profile) = profile {
            for path in profiles::profile_read_only_paths(active_profile, home) {
                if !read_only_paths.contains(&path) {
                    read_only_paths.push(path);
                }
            }
            let scoped =
                profiles::prepare_scoped_cache(active_profile, &command, &cmd_args, home)?;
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
                && let Some(safe_path) = build_profile_path(&command)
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

        let allowed_tools = selected_server.and_then(|s| s.allowed_tools.clone());
        let denied_tools = selected_server
            .map(|s| s.denied_tools.clone())
            .unwrap_or_default();

        let audit_log = args
            .audit_log
            .or_else(|| {
                selected_server
                    .and_then(|s| s.audit_log.as_ref())
                    .map(|p| resolve_config_path(p, config_dir))
            })
            .or_else(|| {
                defaults
                    .and_then(|d| d.audit_log.as_ref())
                    .map(|p| resolve_config_path(p, config_dir))
            });

        Ok(Self {
            read_only_paths,
            read_write_paths,
            network_mode,
            profile,
            unsafe_allow_sensitive: args.unsafe_allow_sensitive,
            allowed_env_vars,
            internal_env_keys,
            redact_env_secrets,
            allowed_tools,
            denied_tools,
            max_memory_bytes,
            max_processes,
            audit_log,
            server_name: server_name_for_store,
            command,
            args: cmd_args,
        })
    }
}

pub(crate) struct LoadedConfig {
    pub config: McprunConfig,
    pub path: PathBuf,
    pub dir: PathBuf,
}

pub(crate) fn discover_config(
    explicit_path: Option<&Path>,
    server: Option<&str>,
    cwd: Option<&Path>,
) -> Result<Option<LoadedConfig>> {
    let candidate = if let Some(path) = explicit_path {
        if path.is_relative()
            && let Some(base) = cwd
        {
            base.join(path)
        } else {
            path.to_path_buf()
        }
    } else {
        let default_path = match cwd {
            Some(base) => base.join(DEFAULT_CONFIG_FILENAME),
            None => PathBuf::from(DEFAULT_CONFIG_FILENAME),
        };
        if !default_path.exists() {
            if server.is_some() {
                return Err(McprunError::Policy(format!(
                    "default config '{}' not found for --server",
                    default_path.display()
                )));
            }
            return Ok(None);
        }
        default_path
    };

    let canonical_path = std::fs::canonicalize(&candidate).map_err(|err| {
        McprunError::Policy(format!(
            "failed to locate config file '{}': {err}",
            candidate.display()
        ))
    })?;
    let dir = canonical_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let config = McprunConfig::from_file(&canonical_path)?;

    Ok(Some(LoadedConfig {
        config,
        path: canonical_path,
        dir,
    }))
}

fn resolve_config_path(path: &Path, config_dir: Option<&Path>) -> PathBuf {
    if path.is_relative()
        && let Some(dir) = config_dir
    {
        dir.join(path)
    } else {
        path.to_path_buf()
    }
}

fn resolve_config_paths(paths: &[PathBuf], config_dir: Option<&Path>) -> Vec<PathBuf> {
    paths
        .iter()
        .map(|p| resolve_config_path(p, config_dir))
        .collect()
}

pub(crate) fn config_profile_to_arg(profile: ConfigProfile) -> ProfileArg {
    match profile {
        ConfigProfile::Uvx => ProfileArg::Uvx,
        ConfigProfile::Npx => ProfileArg::Npx,
        ConfigProfile::None => ProfileArg::None,
    }
}

impl TryFrom<RunArgs> for SandboxPolicy {
    type Error = McprunError;

    fn try_from(args: RunArgs) -> Result<Self> {
        Self::from_run_args(args)
    }
}

pub(crate) fn build_profile_path(command: &str) -> Option<String> {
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

fn insert_internal_env(
    allowed_env_vars: &mut HashMap<String, String>,
    internal_env_keys: &mut Vec<String>,
    key: &str,
    value: String,
) {
    if !allowed_env_vars.contains_key(key) {
        allowed_env_vars.insert(key.to_string(), value);
        internal_env_keys.push(key.to_string());
    }
}

fn resolve_npx_store_binary(
    command: &str,
    args: &[String],
    bin_dir: &Path,
) -> Option<(String, Vec<String>)> {
    if Path::new(command).file_name().and_then(|s| s.to_str()) != Some("npx") || !bin_dir.is_dir()
    {
        return None;
    }

    let pkg = extract_npx_package(args).ok()?;
    let bin_name = npx_bin_name(&pkg);
    let candidate = bin_dir.join(&bin_name);
    let resolved = if candidate.is_file() {
        candidate
    } else {
        let mut entries = std::fs::read_dir(bin_dir)
            .ok()?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_file());
        let first = entries.next()?;
        if entries.next().is_some() {
            return None;
        }
        first
    };

    let mut remaining = Vec::new();
    let mut skip_pkg_flag_val = false;
    let mut skipped_pkg = false;
    for arg in args {
        if skip_pkg_flag_val {
            skip_pkg_flag_val = false;
            continue;
        }
        if !skipped_pkg && (arg == "-y" || arg == "--yes" || arg == "-q" || arg == "--quiet") {
            continue;
        }
        if !skipped_pkg && (arg == "-p" || arg == "--package") {
            skip_pkg_flag_val = true;
            skipped_pkg = true;
            continue;
        }
        if !skipped_pkg && arg == &pkg {
            skipped_pkg = true;
            continue;
        }
        remaining.push(arg.clone());
    }

    Some((resolved.to_string_lossy().into_owned(), remaining))
}

fn npx_bin_name(pkg: &str) -> String {
    let without_scope = pkg.rsplit('/').next().unwrap_or(pkg);
    without_scope
        .split_once('@')
        .map(|(name, _)| name)
        .unwrap_or(without_scope)
        .to_string()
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
            config: None,
            server: None,
            env: Vec::new(),
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            deny_net: false,
            two_phase: false,
            audit_log: None,
            profile: None,
            unsafe_allow_sensitive: false,
            max_memory_mb: None,
            max_processes: None,
            verbose: false,
            cmd: Some(cmd.to_string()),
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
        let Commands::Run(args) = cli.command else {
            panic!("expected Run command");
        };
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

    #[test]
    fn resolves_config_paths_relative_to_config_dir_and_applies_precedence() {
        let root = make_temp_dir("config_precedence");
        let proj_dir = root.join("project");
        let ws_dir = proj_dir.join("workspace");
        let extra_dir = root.join("extra_ro");
        let fake_home = root.join("home");
        std::fs::create_dir_all(&ws_dir).unwrap();
        std::fs::create_dir_all(&extra_dir).unwrap();
        std::fs::create_dir_all(&fake_home).unwrap();

        let config_path = proj_dir.join("mcprun.toml");
        std::fs::write(
            &config_path,
            r#"
version = "1"
[defaults]
deny_net = true
max_memory_mb = 512
max_processes = 32
redact_env_secrets = true

[servers.filesystem]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "./workspace"]
profile = "npx"
allow_read = ["./workspace"]
allow_write = ["./workspace"]

[servers.github]
command = "uvx"
args = ["mcp-server-github"]
profile = "uvx"
deny_net = false
allow_hosts = ["github.com"]
pass_env = ["GITHUB_PERSONAL_ACCESS_TOKEN", "MISSING_VAR"]
allowed_tools = ["get_issue"]
denied_tools = ["delete_repository"]
"#,
        )
        .unwrap();

        let host_env = HashMap::from([(
            "GITHUB_PERSONAL_ACCESS_TOKEN".to_string(),
            "ghp_secret_value".to_string(),
        )]);

        let fs_args = RunArgs {
            config: Some(config_path.clone()),
            server: Some("filesystem".to_string()),
            ..base_run_args("")
        };
        let mut fs_args_clean = fs_args;
        fs_args_clean.cmd = None;
        let fs_policy = SandboxPolicy::from_run_args_with_context(
            fs_args_clean,
            Some(&fake_home),
            None,
            &|k| host_env.get(k).cloned(),
        )
        .unwrap();
        let canon_ws = std::fs::canonicalize(&ws_dir).unwrap();
        assert_eq!(fs_policy.command, "npx");
        assert_eq!(fs_policy.network_mode, NetworkMode::DenyAll);
        assert_eq!(fs_policy.max_memory_bytes, Some(512 * 1024 * 1024));
        assert_eq!(fs_policy.max_processes, Some(32));
        assert!(fs_policy.read_only_paths.contains(&canon_ws));
        assert!(fs_policy.read_write_paths.contains(&canon_ws));

        let gh_args = RunArgs {
            config: None,
            server: Some("github".to_string()),
            cmd: None,
            ..base_run_args("")
        };
        let gh_policy = SandboxPolicy::from_run_args_with_context(
            gh_args,
            Some(&fake_home),
            Some(&proj_dir),
            &|k| host_env.get(k).cloned(),
        )
        .unwrap();
        assert_eq!(gh_policy.command, "uvx");
        assert_eq!(
            gh_policy.network_mode,
            NetworkMode::AllowHosts(vec!["github.com".to_string()])
        );
        assert_eq!(
            gh_policy
                .redacted_env_vars()
                .get("GITHUB_PERSONAL_ACCESS_TOKEN")
                .map(String::as_str),
            Some("ghp_secret_value")
        );
        assert!(!gh_policy.allowed_env_vars.contains_key("MISSING_VAR"));
        assert_eq!(
            gh_policy.allowed_tools,
            Some(vec!["get_issue".to_string()])
        );
        assert_eq!(
            gh_policy.denied_tools,
            vec!["delete_repository".to_string()]
        );

        let mut override_args = base_run_args("github");
        override_args.deny_net = true;
        override_args.max_memory_mb = Some(128);
        override_args.max_processes = Some(8);
        override_args.allow_read = vec![extra_dir.clone()];
        override_args.env = vec![(
            "GITHUB_PERSONAL_ACCESS_TOKEN".to_string(),
            "cli_override_token".to_string(),
        )];
        let override_policy = SandboxPolicy::from_run_args_with_context(
            override_args,
            Some(&fake_home),
            Some(&proj_dir),
            &|k| host_env.get(k).cloned(),
        )
        .unwrap();
        assert_eq!(override_policy.command, "uvx");
        assert_eq!(override_policy.network_mode, NetworkMode::DenyAll);
        assert_eq!(override_policy.max_memory_bytes, Some(128 * 1024 * 1024));
        assert_eq!(override_policy.max_processes, Some(8));
        assert!(
            override_policy
                .read_only_paths
                .contains(&std::fs::canonicalize(&extra_dir).unwrap())
        );
        assert_eq!(
            override_policy
                .redacted_env_vars()
                .get("GITHUB_PERSONAL_ACCESS_TOKEN")
                .map(String::as_str),
            Some("cli_override_token")
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn respects_redact_env_secrets_false_in_config_defaults() {
        let root = make_temp_dir("redact_false");
        let config_path = root.join("mcprun.toml");
        std::fs::write(
            &config_path,
            r#"
version = "1"
[defaults]
redact_env_secrets = false
[servers.demo]
command = "cat"
pass_env = ["SECRET_VAL"]
"#,
        )
        .unwrap();
        let host_env = HashMap::from([("SECRET_VAL".to_string(), "topsecret".to_string())]);
        let mut args = base_run_args("demo");
        args.config = Some(config_path);
        let policy = SandboxPolicy::from_run_args_with_context(
            args,
            None,
            None,
            &|k| host_env.get(k).cloned(),
        )
        .unwrap();
        assert_eq!(
            policy.allowed_env_vars.get("SECRET_VAL").map(String::as_str),
            Some("topsecret")
        );
        assert!(policy.redacted_env_vars().is_empty());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn phase_b_mounts_warmed_store_read_only_and_enforces_offline() {
        use crate::lifecycle::store::StoreManifest;

        let fake_home = make_temp_dir("phase_b_uvx");
        let uvx_args = vec!["mcp-server-git".to_string(), "--repository".to_string(), ".".to_string()];
        let mut uvx_store = ArtifactStore::for_server(
            Some("git"),
            RuntimeProfile::Uvx,
            "uvx",
            &uvx_args,
            Some(&fake_home),
        );
        uvx_store.ensure_dirs().unwrap();
        uvx_store
            .write_manifest(&StoreManifest::now(
                "uvx".to_string(),
                uvx_args.clone(),
                RuntimeProfile::Uvx,
            ))
            .unwrap();

        let mut run_uvx = base_run_args("uvx");
        run_uvx.server = Some("git".to_string());
        run_uvx.cmd = Some("uvx".to_string());
        run_uvx.args = uvx_args.clone();
        run_uvx.two_phase = true;
        run_uvx.env = vec![("GITHUB_TOKEN".to_string(), "ghp_secret".to_string())];

        let config_path = fake_home.join("mcprun.toml");
        std::fs::write(
            &config_path,
            r#"
version = "1"
[servers.git]
command = "uvx"
args = ["mcp-server-git", "--repository", "."]
profile = "uvx"
"#,
        )
        .unwrap();
        run_uvx.config = Some(config_path);

        let uvx_policy =
            SandboxPolicy::from_run_args_with_context(run_uvx, Some(&fake_home), None, &|_| None)
                .unwrap();

        assert_eq!(uvx_policy.network_mode, NetworkMode::DenyAll);
        assert!(
            uvx_policy
                .read_only_paths
                .contains(&uvx_store.root_path().to_path_buf())
        );
        assert!(
            !uvx_policy
                .read_write_paths
                .contains(&uvx_store.root_path().to_path_buf())
        );
        assert_eq!(uvx_policy.args[0], "--offline");
        assert_eq!(
            uvx_policy.allowed_env_vars.get("UV_OFFLINE").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            uvx_policy.allowed_env_vars.get("GITHUB_TOKEN").map(String::as_str),
            Some("ghp_secret")
        );

        let npx_args = vec![
            "-y".to_string(),
            "@modelcontextprotocol/server-filesystem".to_string(),
            ".".to_string(),
        ];
        let mut npx_store = ArtifactStore::for_server(
            None,
            RuntimeProfile::Npx,
            "npx",
            &npx_args,
            Some(&fake_home),
        );
        npx_store.ensure_dirs().unwrap();
        let bin_dir = npx_store.npm_prefix_dir().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("server-filesystem");
        std::fs::write(&bin_path, "#!/bin/sh\nexit 0\n").unwrap();
        npx_store
            .write_manifest(&StoreManifest::now(
                "npx".to_string(),
                npx_args.clone(),
                RuntimeProfile::Npx,
            ))
            .unwrap();

        let mut run_npx = base_run_args("npx");
        run_npx.args = npx_args;
        run_npx.two_phase = true;
        let npx_policy =
            SandboxPolicy::from_run_args_with_context(run_npx, Some(&fake_home), None, &|_| None)
                .unwrap();

        assert_eq!(npx_policy.network_mode, NetworkMode::DenyAll);
        assert_eq!(npx_policy.command, bin_path.to_string_lossy());
        assert_eq!(npx_policy.args, vec![".".to_string()]);
        assert_eq!(
            npx_policy
                .allowed_env_vars
                .get("npm_config_offline")
                .map(String::as_str),
            Some("true")
        );
        assert!(
            npx_policy
                .read_only_paths
                .contains(&npx_store.root_path().to_path_buf())
        );
        assert!(
            !npx_policy
                .read_write_paths
                .contains(&npx_store.root_path().to_path_buf())
        );

        let mut unwarmed = base_run_args("uvx");
        unwarmed.args = vec!["unwarmed-pkg".to_string()];
        unwarmed.two_phase = true;
        assert!(
            SandboxPolicy::from_run_args_with_context(unwarmed, Some(&fake_home), None, &|_| None)
                .is_err()
        );

        std::fs::remove_dir_all(&fake_home).unwrap();
    }
}
