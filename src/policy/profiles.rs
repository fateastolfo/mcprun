use std::path::{Path, PathBuf};

use crate::cli::ProfileArg;
use crate::policy::RuntimeProfile;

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
}
