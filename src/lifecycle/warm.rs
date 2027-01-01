use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::lifecycle::store::ArtifactStore;
use crate::policy::{NetworkMode, SandboxPolicy, profiles};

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
        command: base_policy.command.clone(),
        args: base_policy.args.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::RuntimeProfile;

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
            command: "npx".to_string(),
            args: vec!["-y".to_string(), "@modelcontextprotocol/server-filesystem".to_string()],
        };

        let store = ArtifactStore::for_server(
            Some("fs"),
            RuntimeProfile::Npx,
            &base_policy.command,
            &base_policy.args,
            Some(Path::new("/tmp/mcprun-home")),
        );

        let warm = warm_policy_for_with_home(&base_policy, &store, Some(Path::new("/tmp/mcprun-home")));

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

        let warm = warm_policy_for_with_home(&base_policy, &store, Some(Path::new("/tmp/mcprun-home")));
        assert_eq!(
            warm.network_mode,
            NetworkMode::AllowHosts(vec!["registry.npmjs.org".to_string()])
        );
    }
}
