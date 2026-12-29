use std::path::{Path, PathBuf};

use crate::cli::ProfileArg;
use crate::error::{McprunError, Result};
use crate::policy::RuntimeProfile;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

#[cfg(target_os = "macos")]
const SYSTEM_TRUST_PATHS: [&str; 6] = [
    "/System/Library/Keychains",
    "/Library/Keychains",
    "/private/etc/ssl",
    "/private/etc/resolv.conf",
    "/opt/homebrew",
    "/usr/local",
];

#[cfg(not(target_os = "macos"))]
const SYSTEM_TRUST_PATHS: [&str; 3] = ["/etc/ssl/certs", "/etc/ca-certificates", "/etc/resolv.conf"];

const UVX_HOME_PATHS: [&str; 4] = [
    ".local/share/uv",
    ".local/bin",
    ".local/share/mise",
    ".pyenv",
];

const NPX_HOME_PATHS: [&str; 6] = [
    ".nvm",
    ".fnm",
    ".local/share/fnm",
    ".volta",
    ".nodenv",
    ".npm-global",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedCache {
    pub dir: PathBuf,
    pub env_key: &'static str,
}

pub fn prepare_scoped_cache(
    profile: RuntimeProfile,
    command: &str,
    args: &[String],
    home: Option<&Path>,
) -> Result<ScopedCache> {
    let (profile_dir, env_key) = match profile {
        RuntimeProfile::Uvx => ("uv", "UV_CACHE_DIR"),
        RuntimeProfile::Npx => ("npm", "npm_config_cache"),
    };

    let server_id = compute_server_id(profile_dir, command, args);
    let base_dir = match home {
        Some(home_dir) => {
            #[cfg(target_os = "macos")]
            {
                home_dir.join("Library").join("Caches").join("mcprun")
            }
            #[cfg(not(target_os = "macos"))]
            {
                home_dir.join(".cache").join("mcprun")
            }
        }
        None => std::env::temp_dir().join("mcprun-cache"),
    };
    let cache_dir = base_dir.join(profile_dir).join(server_id);

    std::fs::create_dir_all(&cache_dir).map_err(|err| {
        McprunError::Policy(format!(
            "failed to create scoped cache directory '{}': {err}",
            cache_dir.display()
        ))
    })?;

    let canonical = std::fs::canonicalize(&cache_dir).map_err(|err| {
        McprunError::Policy(format!(
            "failed to canonicalize scoped cache directory '{}': {err}",
            cache_dir.display()
        ))
    })?;

    Ok(ScopedCache {
        dir: canonical,
        env_key,
    })
}

fn compute_server_id(profile_dir: &str, command: &str, args: &[String]) -> String {
    let mut hash = FNV1A_OFFSET_BASIS;
    hash = fnv1a_update(hash, profile_dir.as_bytes());
    hash = fnv1a_update(hash, &[0]);
    hash = fnv1a_update(hash, command.as_bytes());
    for arg in args {
        hash = fnv1a_update(hash, &[0]);
        hash = fnv1a_update(hash, arg.as_bytes());
    }
    format!("{hash:016x}")
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

pub fn resolve_profile(explicit: Option<ProfileArg>, command: &str) -> Option<RuntimeProfile> {
    match explicit {
        Some(ProfileArg::Uvx) => Some(RuntimeProfile::Uvx),
        Some(ProfileArg::Npx) => Some(RuntimeProfile::Npx),
        Some(ProfileArg::None) => None,
        None => detect_profile(command),
    }
}

pub fn detect_profile(command: &str) -> Option<RuntimeProfile> {
    let basename = Path::new(command).file_name()?.to_str()?;
    match basename {
        "uv" | "uvx" | "python" | "python3" => Some(RuntimeProfile::Uvx),
        name if name.starts_with("python3.") => Some(RuntimeProfile::Uvx),
        "npx" | "node" | "npm" | "nodejs" => Some(RuntimeProfile::Npx),
        _ => None,
    }
}

pub fn profile_read_only_paths(profile: RuntimeProfile, home: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = Vec::new();

    for raw in SYSTEM_TRUST_PATHS {
        push_if_canonical(&mut paths, Path::new(raw));
    }

    if let Some(home_dir) = home {
        let rel_dirs: &[&str] = match profile {
            RuntimeProfile::Uvx => &UVX_HOME_PATHS,
            RuntimeProfile::Npx => &NPX_HOME_PATHS,
        };
        for rel in rel_dirs {
            push_if_canonical(&mut paths, &home_dir.join(rel));
        }
    }

    paths
}

fn push_if_canonical(paths: &mut Vec<PathBuf>, candidate: &Path) {
    if let Ok(canonical) = std::fs::canonicalize(candidate)
        && !paths.contains(&canonical)
    {
        paths.push(canonical);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mcprun_profile_test_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn auto_detects_uvx_and_python_commands() {
        assert_eq!(detect_profile("uvx"), Some(RuntimeProfile::Uvx));
        assert_eq!(detect_profile("/usr/local/bin/uv"), Some(RuntimeProfile::Uvx));
        assert_eq!(detect_profile("python3"), Some(RuntimeProfile::Uvx));
        assert_eq!(detect_profile("/usr/bin/python3.13"), Some(RuntimeProfile::Uvx));
        assert_eq!(detect_profile("python"), Some(RuntimeProfile::Uvx));
    }

    #[test]
    fn auto_detects_npx_and_node_commands() {
        assert_eq!(detect_profile("npx"), Some(RuntimeProfile::Npx));
        assert_eq!(detect_profile("/usr/bin/node"), Some(RuntimeProfile::Npx));
        assert_eq!(detect_profile("npm"), Some(RuntimeProfile::Npx));
        assert_eq!(detect_profile("nodejs"), Some(RuntimeProfile::Npx));
    }

    #[test]
    fn returns_none_for_generic_commands() {
        assert_eq!(detect_profile("cat"), None);
        assert_eq!(detect_profile("/bin/sh"), None);
    }

    #[test]
    fn explicit_profile_overrides_auto_detection() {
        assert_eq!(
            resolve_profile(Some(ProfileArg::None), "uvx"),
            None
        );
        assert_eq!(
            resolve_profile(Some(ProfileArg::Npx), "python3"),
            Some(RuntimeProfile::Npx)
        );
        assert_eq!(
            resolve_profile(Some(ProfileArg::Uvx), "node"),
            Some(RuntimeProfile::Uvx)
        );
        assert_eq!(
            resolve_profile(None, "uvx"),
            Some(RuntimeProfile::Uvx)
        );
    }

    #[test]
    fn expands_existing_toolchain_and_trust_paths() {
        let fake_home = make_temp_dir("expand");
        let uv_share = fake_home.join(".local/share/uv");
        let nvm_dir = fake_home.join(".nvm");
        std::fs::create_dir_all(&uv_share).unwrap();
        std::fs::create_dir_all(&nvm_dir).unwrap();

        let uvx_paths = profile_read_only_paths(RuntimeProfile::Uvx, Some(&fake_home));
        assert!(uvx_paths.contains(&std::fs::canonicalize(&uv_share).unwrap()));
        assert!(!uvx_paths.contains(&std::fs::canonicalize(&nvm_dir).unwrap()));

        let npx_paths = profile_read_only_paths(RuntimeProfile::Npx, Some(&fake_home));
        assert!(npx_paths.contains(&std::fs::canonicalize(&nvm_dir).unwrap()));
        assert!(!npx_paths.contains(&std::fs::canonicalize(&uv_share).unwrap()));

        if Path::new("/etc/resolv.conf").exists() {
            let canon_resolv = std::fs::canonicalize("/etc/resolv.conf").unwrap();
            assert!(uvx_paths.contains(&canon_resolv));
            assert!(npx_paths.contains(&canon_resolv));
        }

        std::fs::remove_dir_all(&fake_home).unwrap();
    }

    #[test]
    fn creates_distinct_scoped_caches_per_server_and_profile() {
        let fake_home = make_temp_dir("scoped_cache");
        let host_cache = fake_home.join(".cache").join("uv");
        std::fs::create_dir_all(&host_cache).unwrap();

        let args_a = vec!["mcp-server-git".to_string()];
        let args_b = vec!["mcp-server-fetch".to_string()];

        let cache_a =
            prepare_scoped_cache(RuntimeProfile::Uvx, "uvx", &args_a, Some(&fake_home)).unwrap();
        let cache_a_repeat =
            prepare_scoped_cache(RuntimeProfile::Uvx, "uvx", &args_a, Some(&fake_home)).unwrap();
        let cache_b =
            prepare_scoped_cache(RuntimeProfile::Uvx, "uvx", &args_b, Some(&fake_home)).unwrap();
        let cache_npm =
            prepare_scoped_cache(RuntimeProfile::Npx, "npx", &args_a, Some(&fake_home)).unwrap();

        assert_eq!(cache_a, cache_a_repeat);
        assert_ne!(cache_a.dir, cache_b.dir);
        assert_ne!(cache_a.dir, cache_npm.dir);
        assert_eq!(cache_a.env_key, "UV_CACHE_DIR");
        assert_eq!(cache_npm.env_key, "npm_config_cache");
        assert!(cache_a.dir.exists());
        assert!(cache_b.dir.exists());
        assert!(cache_npm.dir.exists());
        assert_ne!(cache_a.dir, std::fs::canonicalize(&host_cache).unwrap());

        std::fs::remove_dir_all(&fake_home).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn includes_macos_trust_stores_and_library_scoped_cache() {
        let fake_home = make_temp_dir("macos_profile");
        let uv_share = fake_home.join(".local/share/uv");
        let nvm_dir = fake_home.join(".nvm");
        std::fs::create_dir_all(&uv_share).unwrap();
        std::fs::create_dir_all(&nvm_dir).unwrap();

        let uvx_paths = profile_read_only_paths(RuntimeProfile::Uvx, Some(&fake_home));
        assert!(uvx_paths.contains(&std::fs::canonicalize("/System/Library/Keychains").unwrap()));
        assert!(uvx_paths.contains(&std::fs::canonicalize("/Library/Keychains").unwrap()));
        assert!(uvx_paths.contains(&std::fs::canonicalize("/private/etc/ssl").unwrap()));
        assert!(uvx_paths.contains(&std::fs::canonicalize(&uv_share).unwrap()));
        assert!(!uvx_paths.contains(&std::fs::canonicalize(&fake_home).unwrap()));

        let npx_paths = profile_read_only_paths(RuntimeProfile::Npx, Some(&fake_home));
        assert!(npx_paths.contains(&std::fs::canonicalize(&nvm_dir).unwrap()));
        assert!(!npx_paths.contains(&std::fs::canonicalize(&fake_home).unwrap()));

        let cache =
            prepare_scoped_cache(RuntimeProfile::Uvx, "uvx", &["mcp-server-time".to_string()], Some(&fake_home))
                .unwrap();
        let expected_prefix = std::fs::canonicalize(fake_home.join("Library/Caches/mcprun")).unwrap();
        assert!(cache.dir.starts_with(&expected_prefix));

        std::fs::remove_dir_all(&fake_home).unwrap();
    }
}
