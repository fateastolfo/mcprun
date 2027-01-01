use std::collections::HashMap;
use std::path::{Path, PathBuf};

use tokio::io::AsyncReadExt;

use crate::cli::{RunArgs, WarmArgs};
use crate::error::{McprunError, Result};
use crate::lifecycle::store::{ArtifactStore, StoreManifest};
use crate::policy::{
    NetworkMode, RuntimeProfile, SandboxPolicy, build_profile_path, config_profile_to_arg,
    discover_config, profiles,
};
use crate::supervisor::SupervisedChild;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmTarget {
    pub server_name: Option<String>,
    pub command: String,
    pub args: Vec<String>,
    pub profile: RuntimeProfile,
    pub base_policy: SandboxPolicy,
}

pub fn warm_policy_for(base_policy: &SandboxPolicy, store: &ArtifactStore) -> SandboxPolicy {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    warm_policy_for_with_home(base_policy, store, home.as_deref())
}

pub fn warm_policy_for_with_home(
    base_policy: &SandboxPolicy,
    store: &ArtifactStore,
    home: Option<&Path>,
) -> SandboxPolicy {
    let network_mode = match &base_policy.network_mode {
        NetworkMode::AllowHosts(hosts) => NetworkMode::AllowHosts(hosts.clone()),
        _ => NetworkMode::AllowAll,
    };

    let read_only_paths = profiles::profile_read_only_paths(store.profile(), home);

    let mut read_write_paths = vec![store.root_path().to_path_buf()];
    let tmp_dir = store.tmp_dir();
    if !read_write_paths.contains(&tmp_dir) {
        read_write_paths.push(tmp_dir);
    }

    SandboxPolicy {
        read_only_paths,
        read_write_paths,
        network_mode,
        profile: Some(store.profile()),
        unsafe_allow_sensitive: false,
        allowed_env_vars: HashMap::new(),
        internal_env_keys: Vec::new(),
        redact_env_secrets: true,
        allowed_tools: None,
        denied_tools: Vec::new(),
        max_memory_bytes: base_policy.max_memory_bytes,
        max_processes: base_policy.max_processes,
        audit_log: None,
        server_name: base_policy.server_name.clone(),
        command: base_policy.command.clone(),
        args: base_policy.args.clone(),
    }
}

pub fn resolve_warm_targets(args: &WarmArgs) -> Result<Vec<WarmTarget>> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let cwd = std::env::current_dir().ok();
    resolve_warm_targets_with_context(args, home.as_deref(), cwd.as_deref())
}

pub fn resolve_warm_targets_with_context(
    args: &WarmArgs,
    home: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<Vec<WarmTarget>> {
    if args.all {
        let loaded = discover_config(args.config.as_deref(), Some("__all__"), cwd)?.ok_or_else(
            || McprunError::Policy("no mcprun.toml found for --all".to_string()),
        )?;

        let mut names: Vec<String> = loaded.config.servers.keys().cloned().collect();
        names.sort();

        let mut targets = Vec::new();
        for name in names {
            let srv = &loaded.config.servers[&name];
            let profile_arg = args.profile.or_else(|| srv.profile.map(config_profile_to_arg));
            let Some(profile) = profiles::resolve_profile(profile_arg, &srv.command) else {
                continue;
            };
            let run_args = warm_to_run_args(args, Some(name.clone()), None, Vec::new());
            let base_policy =
                SandboxPolicy::from_run_args_with_context(run_args, home, cwd, &|_| None)?;
            targets.push(WarmTarget {
                server_name: Some(name),
                command: base_policy.command.clone(),
                args: base_policy.args.clone(),
                profile,
                base_policy,
            });
        }
        return Ok(targets);
    }

    let run_args = warm_to_run_args(
        args,
        args.server.clone(),
        args.cmd.clone(),
        args.args.clone(),
    );
    let base_policy = SandboxPolicy::from_run_args_with_context(run_args, home, cwd, &|_| None)?;
    let profile = base_policy.profile.ok_or_else(|| {
        McprunError::Policy(format!(
            "warm requires a uvx or npx runtime profile for command '{}'",
            base_policy.command
        ))
    })?;

    Ok(vec![WarmTarget {
        server_name: args.server.clone(),
        command: base_policy.command.clone(),
        args: base_policy.args.clone(),
        profile,
        base_policy,
    }])
}

fn warm_to_run_args(
    args: &WarmArgs,
    server: Option<String>,
    cmd: Option<String>,
    cmd_args: Vec<String>,
) -> RunArgs {
    RunArgs {
        config: args.config.clone(),
        server,
        env: Vec::new(),
        allow_read: Vec::new(),
        allow_write: Vec::new(),
        deny_net: false,
        two_phase: false,
        audit_log: None,
        profile: args.profile,
        unsafe_allow_sensitive: false,
        max_memory_mb: args.max_memory_mb,
        max_processes: args.max_processes,
        verbose: args.verbose,
        cmd,
        args: cmd_args,
    }
}

pub fn extract_npx_package(args: &[String]) -> Result<String> {
    let mut skip_next = false;
    let mut take_next_pkg = false;

    for arg in args {
        if take_next_pkg {
            return Ok(arg.clone());
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "-p" || arg == "--package" {
            take_next_pkg = true;
            continue;
        }
        if let Some(pkg) = arg.strip_prefix("--package=")
            && !pkg.is_empty()
        {
            return Ok(pkg.to_string());
        }
        if arg == "--node-options" || arg == "--cache" || arg == "--userconfig" || arg == "-c" || arg == "--call" {
            skip_next = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Ok(arg.clone());
    }

    Err(McprunError::Policy(
        "could not determine npx package specifier from arguments".to_string(),
    ))
}

pub fn extract_uvx_package(args: &[String]) -> Result<String> {
    let mut skip_next = false;
    let mut take_next_from = false;

    for arg in args {
        if take_next_from {
            return Ok(arg.clone());
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--from" {
            take_next_from = true;
            continue;
        }
        if let Some(pkg) = arg.strip_prefix("--from=")
            && !pkg.is_empty()
        {
            return Ok(pkg.to_string());
        }
        if matches!(
            arg.as_str(),
            "--python"
                | "-p"
                | "--with"
                | "--with-editable"
                | "--index-url"
                | "-i"
                | "--extra-index-url"
                | "--cache-dir"
                | "--python-preference"
                | "--requirements"
                | "-r"
        ) {
            skip_next = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Ok(arg.clone());
    }

    Err(McprunError::Policy(
        "could not determine uvx package specifier from arguments".to_string(),
    ))
}

fn resolve_sibling_binary(command: &str, sibling: &str) -> String {
    let path = Path::new(command);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let candidate = parent.join(sibling);
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    sibling.to_string()
}

pub fn build_warm_execution_policy(
    target: &WarmTarget,
    store: &ArtifactStore,
    home: Option<&Path>,
) -> Result<SandboxPolicy> {
    let mut policy = warm_policy_for_with_home(&target.base_policy, store, home);

    match target.profile {
        RuntimeProfile::Npx => {
            let pkg = extract_npx_package(&target.args)?;
            let npm_cmd = resolve_sibling_binary(&target.command, "npm");
            policy.command = npm_cmd.clone();
            policy.args = vec![
                "install".to_string(),
                "--ignore-scripts".to_string(),
                "--prefix".to_string(),
                store.npm_prefix_dir().to_string_lossy().into_owned(),
                pkg,
            ];
            policy.allowed_env_vars.insert(
                "npm_config_cache".to_string(),
                store.npm_cache_dir().to_string_lossy().into_owned(),
            );
            policy
                .internal_env_keys
                .push("npm_config_cache".to_string());
            if let Some(safe_path) = build_profile_path(&npm_cmd) {
                policy
                    .allowed_env_vars
                    .insert("PATH".to_string(), safe_path);
                policy.internal_env_keys.push("PATH".to_string());
            }
        }
        RuntimeProfile::Uvx => {
            let pkg = extract_uvx_package(&target.args)?;
            let uv_cmd = resolve_sibling_binary(&target.command, "uv");
            policy.command = uv_cmd.clone();
            policy.args = vec![
                "tool".to_string(),
                "install".to_string(),
                "--force".to_string(),
                "--cache-dir".to_string(),
                store.uv_cache_dir().to_string_lossy().into_owned(),
                pkg,
            ];
            policy.allowed_env_vars.insert(
                "UV_CACHE_DIR".to_string(),
                store.uv_cache_dir().to_string_lossy().into_owned(),
            );
            policy.internal_env_keys.push("UV_CACHE_DIR".to_string());
            policy.allowed_env_vars.insert(
                "UV_TOOL_DIR".to_string(),
                store.uv_tool_dir().to_string_lossy().into_owned(),
            );
            policy.internal_env_keys.push("UV_TOOL_DIR".to_string());
            policy.allowed_env_vars.insert(
                "UV_TOOL_BIN_DIR".to_string(),
                store.uv_tool_dir().join("bin").to_string_lossy().into_owned(),
            );
            policy.internal_env_keys.push("UV_TOOL_BIN_DIR".to_string());
            if let Some(safe_path) = build_profile_path(&uv_cmd) {
                policy
                    .allowed_env_vars
                    .insert("PATH".to_string(), safe_path);
                policy.internal_env_keys.push("PATH".to_string());
            }
        }
    }

    policy.allowed_env_vars.insert(
        "HOME".to_string(),
        store.root_path().to_string_lossy().into_owned(),
    );
    policy.internal_env_keys.push("HOME".to_string());
    policy.allowed_env_vars.insert(
        "TMPDIR".to_string(),
        store.tmp_dir().to_string_lossy().into_owned(),
    );
    policy.internal_env_keys.push("TMPDIR".to_string());

    Ok(policy)
}

pub async fn run_warm(args: WarmArgs) -> Result<()> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let targets = resolve_warm_targets(&args)?;
    if targets.is_empty() {
        return Err(McprunError::Policy(
            "no warmable uvx or npx servers found".to_string(),
        ));
    }

    for target in targets {
        let mut store = ArtifactStore::for_server(
            target.server_name.as_deref(),
            target.profile,
            &target.command,
            &target.args,
            home.as_deref(),
        );
        store.ensure_dirs()?;
        let exec_policy = build_warm_execution_policy(&target, &store, home.as_deref())?;

        let mut child = SupervisedChild::spawn(&exec_policy)?;
        drop(child.take_stdin());

        let stdout_task = child.take_stdout().map(|mut out| {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = out.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            })
        });
        let stderr_task = child.take_stderr().map(|mut err| {
            tokio::spawn(async move {
                let mut collected = Vec::new();
                let _ = err.read_to_end(&mut collected).await;
                collected
            })
        });

        let status = child.wait().await?;
        if let Some(task) = stdout_task {
            let _ = task.await;
        }
        let stderr_bytes = match stderr_task {
            Some(task) => task.await.unwrap_or_default(),
            None => Vec::new(),
        };

        if !status.success() {
            let stderr_msg = String::from_utf8_lossy(&stderr_bytes);
            return Err(McprunError::Supervisor(format!(
                "warm-up failed for '{}' (exit {:?}): {}",
                target.command,
                status.code(),
                stderr_msg.trim()
            )));
        }

        let manifest = StoreManifest::now(target.command, target.args, target.profile);
        store.write_manifest(&manifest)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn phase_a_policy_excludes_workspace_paths_and_user_secrets() {
        let workspace_ro = PathBuf::from("/tmp/mcprun-user-workspace-ro");
        let workspace_rw = PathBuf::from("/tmp/mcprun-user-workspace-rw");
        let mut secrets = HashMap::new();
        secrets.insert("OPENAI_API_KEY".to_string(), "sk-super-secret".to_string());
        secrets.insert("GITHUB_TOKEN".to_string(), "ghp_secret".to_string());

        let base_policy = SandboxPolicy {
            read_only_paths: vec![workspace_ro.clone()],
            read_write_paths: vec![workspace_rw.clone()],
            network_mode: NetworkMode::DenyAll,
            profile: Some(RuntimeProfile::Npx),
            unsafe_allow_sensitive: true,
            allowed_env_vars: secrets,
            internal_env_keys: Vec::new(),
            redact_env_secrets: true,
            allowed_tools: Some(vec!["read_file".to_string()]),
            denied_tools: vec!["write_file".to_string()],
            max_memory_bytes: Some(512 * 1024 * 1024),
            max_processes: Some(32),
            audit_log: None,
            server_name: Some("fs".to_string()),
            command: "npx".to_string(),
            args: vec![
                "-y".to_string(),
                "@modelcontextprotocol/server-filesystem".to_string(),
            ],
        };

        let store = ArtifactStore::for_server(
            Some("fs"),
            RuntimeProfile::Npx,
            &base_policy.command,
            &base_policy.args,
            Some(Path::new("/tmp/mcprun-home")),
        );

        let warm =
            warm_policy_for_with_home(&base_policy, &store, Some(Path::new("/tmp/mcprun-home")));

        assert_eq!(warm.network_mode, NetworkMode::AllowAll);
        assert!(!warm.read_only_paths.contains(&workspace_ro));
        assert!(!warm.read_only_paths.contains(&workspace_rw));
        assert!(!warm.read_write_paths.contains(&workspace_ro));
        assert!(!warm.read_write_paths.contains(&workspace_rw));
        assert!(warm.read_write_paths.contains(&store.root_path().to_path_buf()));
        assert!(warm.read_write_paths.contains(&store.tmp_dir()));
        assert!(warm.allowed_env_vars.is_empty());
        assert!(!warm.unsafe_allow_sensitive);
        assert_eq!(warm.allowed_tools, None);
        assert!(warm.denied_tools.is_empty());
    }

    #[test]
    fn phase_a_policy_preserves_allow_hosts_restriction() {
        let base_policy = SandboxPolicy {
            read_only_paths: Vec::new(),
            read_write_paths: Vec::new(),
            network_mode: NetworkMode::AllowHosts(vec!["registry.npmjs.org".to_string()]),
            profile: Some(RuntimeProfile::Npx),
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
            command: "npx".to_string(),
            args: vec!["@modelcontextprotocol/server-everything".to_string()],
        };

        let store = ArtifactStore::for_server(
            None,
            RuntimeProfile::Npx,
            &base_policy.command,
            &base_policy.args,
            Some(Path::new("/tmp/mcprun-home")),
        );

        let warm =
            warm_policy_for_with_home(&base_policy, &store, Some(Path::new("/tmp/mcprun-home")));
        assert_eq!(
            warm.network_mode,
            NetworkMode::AllowHosts(vec!["registry.npmjs.org".to_string()])
        );
    }

    #[test]
    fn extracts_npx_and_uvx_package_specifiers() {
        assert_eq!(
            extract_npx_package(&[
                "-y".into(),
                "@modelcontextprotocol/server-filesystem".into(),
                "./workspace".into()
            ])
            .unwrap(),
            "@modelcontextprotocol/server-filesystem"
        );
        assert_eq!(
            extract_npx_package(&[
                "-p".into(),
                "@scope/pkg@1.2.3".into(),
                "bin-name".into()
            ])
            .unwrap(),
            "@scope/pkg@1.2.3"
        );
        assert_eq!(
            extract_uvx_package(&["mcp-server-git".into(), "--repository".into(), ".".into()])
                .unwrap(),
            "mcp-server-git"
        );
        assert_eq!(
            extract_uvx_package(&[
                "--python".into(),
                "3.12".into(),
                "--from".into(),
                "mcp-server-fetch==0.6.2".into(),
                "mcp-server-fetch".into()
            ])
            .unwrap(),
            "mcp-server-fetch==0.6.2"
        );
    }

    #[test]
    fn builds_npx_and_uvx_warm_execution_policies() {
        let home = PathBuf::from("/tmp/mcprun-warm-exec-home");
        let npx_target = WarmTarget {
            server_name: Some("fs".into()),
            command: "npx".into(),
            args: vec!["-y".into(), "@modelcontextprotocol/server-filesystem".into()],
            profile: RuntimeProfile::Npx,
            base_policy: SandboxPolicy {
                read_only_paths: Vec::new(),
                read_write_paths: Vec::new(),
                network_mode: NetworkMode::DenyAll,
                profile: Some(RuntimeProfile::Npx),
                unsafe_allow_sensitive: false,
                allowed_env_vars: HashMap::new(),
                internal_env_keys: Vec::new(),
                redact_env_secrets: true,
                allowed_tools: None,
                denied_tools: Vec::new(),
                max_memory_bytes: None,
                max_processes: None,
                audit_log: None,
                server_name: Some("fs".into()),
                command: "npx".into(),
                args: vec!["-y".into(), "@modelcontextprotocol/server-filesystem".into()],
            },
        };
        let npx_store = ArtifactStore::for_server(
            Some("fs"),
            RuntimeProfile::Npx,
            &npx_target.command,
            &npx_target.args,
            Some(&home),
        );
        let npx_policy =
            build_warm_execution_policy(&npx_target, &npx_store, Some(&home)).unwrap();
        assert_eq!(npx_policy.command, "npm");
        assert!(npx_policy.args.contains(&"--ignore-scripts".to_string()));
        assert!(npx_policy.args.contains(&"--prefix".to_string()));
        assert_eq!(npx_policy.network_mode, NetworkMode::AllowAll);
        assert_eq!(
            npx_policy.allowed_env_vars.get("npm_config_cache"),
            Some(&npx_store.npm_cache_dir().to_string_lossy().into_owned())
        );

        let uvx_target = WarmTarget {
            server_name: Some("git".into()),
            command: "uvx".into(),
            args: vec!["mcp-server-git".into()],
            profile: RuntimeProfile::Uvx,
            base_policy: SandboxPolicy {
                read_only_paths: Vec::new(),
                read_write_paths: Vec::new(),
                network_mode: NetworkMode::DenyAll,
                profile: Some(RuntimeProfile::Uvx),
                unsafe_allow_sensitive: false,
                allowed_env_vars: HashMap::new(),
                internal_env_keys: Vec::new(),
                redact_env_secrets: true,
                allowed_tools: None,
                denied_tools: Vec::new(),
                max_memory_bytes: None,
                max_processes: None,
                audit_log: None,
                server_name: Some("git".into()),
                command: "uvx".into(),
                args: vec!["mcp-server-git".into()],
            },
        };
        let uvx_store = ArtifactStore::for_server(
            Some("git"),
            RuntimeProfile::Uvx,
            &uvx_target.command,
            &uvx_target.args,
            Some(&home),
        );
        let uvx_policy =
            build_warm_execution_policy(&uvx_target, &uvx_store, Some(&home)).unwrap();
        assert_eq!(uvx_policy.command, "uv");
        assert_eq!(&uvx_policy.args[0..3], ["tool", "install", "--force"]);
        assert_eq!(
            uvx_policy.allowed_env_vars.get("UV_CACHE_DIR"),
            Some(&uvx_store.uv_cache_dir().to_string_lossy().into_owned())
        );
        assert_eq!(
            uvx_policy.allowed_env_vars.get("UV_TOOL_DIR"),
            Some(&uvx_store.uv_tool_dir().to_string_lossy().into_owned())
        );
    }

    #[test]
    fn resolves_all_warmable_servers_from_config() {
        let temp = std::env::temp_dir().join(format!(
            "mcprun-warm-all-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let config_path = temp.join("mcprun.toml");
        std::fs::write(
            &config_path,
            r#"
version = "1"
[servers.fs]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem"]
profile = "npx"
[servers.git]
command = "uvx"
args = ["mcp-server-git"]
profile = "uvx"
[servers.native]
command = "cat"
profile = "none"
"#,
        )
        .unwrap();

        let args = WarmArgs {
            config: Some(config_path),
            server: None,
            all: true,
            profile: None,
            max_memory_mb: None,
            max_processes: None,
            verbose: false,
            cmd: None,
            args: Vec::new(),
        };
        let targets = resolve_warm_targets_with_context(&args, Some(&temp), Some(&temp)).unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].server_name.as_deref(), Some("fs"));
        assert_eq!(targets[1].server_name.as_deref(), Some("git"));

        let _ = std::fs::remove_dir_all(&temp);
    }
}
