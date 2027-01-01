use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{McprunError, Result};
use crate::policy::RuntimeProfile;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;
const MANIFEST_FILENAME: &str = "manifest.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreManifest {
    pub command: String,
    pub args: Vec<String>,
    pub profile: RuntimeProfile,
    pub warmed_at_epoch_secs: u64,
}

impl StoreManifest {
    pub fn now(command: String, args: Vec<String>, profile: RuntimeProfile) -> Self {
        let warmed_at_epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            command,
            args,
            profile,
            warmed_at_epoch_secs,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactStore {
    root_path: PathBuf,
    profile: RuntimeProfile,
    server_id: String,
}

impl ArtifactStore {
    pub fn for_server(
        server_name: Option<&str>,
        profile: RuntimeProfile,
        command: &str,
        args: &[String],
        home: Option<&Path>,
    ) -> Self {
        let server_id = compute_store_id(server_name, profile, command, args);
        let base_dir = match home {
            Some(home_dir) => home_dir.join(".cache").join("mcprun").join("stores"),
            None => std::env::temp_dir().join("mcprun-stores"),
        };
        let root_path = base_dir.join(&server_id);
        Self {
            root_path,
            profile,
            server_id,
        }
    }

    pub fn for_server_default(
        server_name: Option<&str>,
        profile: RuntimeProfile,
        command: &str,
        args: &[String],
    ) -> Self {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self::for_server(server_name, profile, command, args, home.as_deref())
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub fn profile(&self) -> RuntimeProfile {
        self.profile
    }

    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.root_path.join(MANIFEST_FILENAME)
    }

    pub fn uv_cache_dir(&self) -> PathBuf {
        self.root_path.join("uv-cache")
    }

    pub fn uv_tool_dir(&self) -> PathBuf {
        self.root_path.join("uv-tools")
    }

    pub fn npm_prefix_dir(&self) -> PathBuf {
        self.root_path.join("npm-prefix")
    }

    pub fn npm_cache_dir(&self) -> PathBuf {
        self.root_path.join("npm-cache")
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.root_path.join("tmp")
    }

    pub fn ensure_dirs(&mut self) -> Result<()> {
        std::fs::create_dir_all(&self.root_path).map_err(|err| {
            McprunError::Policy(format!(
                "failed to create artifact store '{}': {err}",
                self.root_path.display()
            ))
        })?;
        self.root_path = std::fs::canonicalize(&self.root_path).map_err(|err| {
            McprunError::Policy(format!(
                "failed to canonicalize artifact store '{}': {err}",
                self.root_path.display()
            ))
        })?;

        let subdirs = match self.profile {
            RuntimeProfile::Uvx => vec![self.uv_cache_dir(), self.uv_tool_dir(), self.tmp_dir()],
            RuntimeProfile::Npx => vec![self.npm_prefix_dir(), self.npm_cache_dir(), self.tmp_dir()],
        };
        for dir in subdirs {
            std::fs::create_dir_all(&dir).map_err(|err| {
                McprunError::Policy(format!(
                    "failed to create store directory '{}': {err}",
                    dir.display()
                ))
            })?;
        }
        Ok(())
    }

    pub fn write_manifest(&self, manifest: &StoreManifest) -> Result<()> {
        let json = serde_json::to_string_pretty(manifest).map_err(|err| {
            McprunError::Policy(format!("failed to serialize store manifest: {err}"))
        })?;
        std::fs::write(self.manifest_path(), json).map_err(|err| {
            McprunError::Policy(format!(
                "failed to write store manifest '{}': {err}",
                self.manifest_path().display()
            ))
        })
    }

    pub fn read_manifest(&self) -> Result<StoreManifest> {
        let path = self.manifest_path();
        let raw = std::fs::read_to_string(&path).map_err(|err| {
            McprunError::Policy(format!(
                "failed to read store manifest '{}': {err}",
                path.display()
            ))
        })?;
        serde_json::from_str(&raw).map_err(|err| {
            McprunError::Policy(format!(
                "failed to parse store manifest '{}': {err}",
                path.display()
            ))
        })
    }

    pub fn verify_manifest(
        &self,
        command: &str,
        args: &[String],
        profile: RuntimeProfile,
    ) -> Result<StoreManifest> {
        let manifest = self.read_manifest()?;
        if manifest.command != command || manifest.args != args || manifest.profile != profile {
            return Err(McprunError::Policy(format!(
                "artifact store '{}' was warmed for a different server configuration",
                self.root_path.display()
            )));
        }
        Ok(manifest)
    }
}

fn compute_store_id(
    server_name: Option<&str>,
    profile: RuntimeProfile,
    command: &str,
    args: &[String],
) -> String {
    let profile_tag = match profile {
        RuntimeProfile::Uvx => "uvx",
        RuntimeProfile::Npx => "npx",
    };
    let mut hash = FNV1A_OFFSET_BASIS;
    hash = fnv1a_update(hash, profile_tag.as_bytes());
    hash = fnv1a_update(hash, &[0]);
    hash = fnv1a_update(hash, command.as_bytes());
    for arg in args {
        hash = fnv1a_update(hash, &[0]);
        hash = fnv1a_update(hash, arg.as_bytes());
    }

    match server_name.map(sanitize_name).filter(|s| !s.is_empty()) {
        Some(name) => format!("{name}-{hash:016x}"),
        None => format!("{profile_tag}-{hash:016x}"),
    }
}

fn sanitize_name(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_deterministic_store_paths_for_distinct_configs() {
        let home = Path::new("/tmp/mcprun-test-home");
        let a1 = ArtifactStore::for_server(
            Some("fs"),
            RuntimeProfile::Npx,
            "npx",
            &["-y".into(), "@modelcontextprotocol/server-filesystem".into()],
            Some(home),
        );
        let a2 = ArtifactStore::for_server(
            Some("fs"),
            RuntimeProfile::Npx,
            "npx",
            &["-y".into(), "@modelcontextprotocol/server-filesystem".into()],
            Some(home),
        );
        let b = ArtifactStore::for_server(
            Some("git"),
            RuntimeProfile::Uvx,
            "uvx",
            &["mcp-server-git".into()],
            Some(home),
        );
        let c = ArtifactStore::for_server(
            None,
            RuntimeProfile::Uvx,
            "uvx",
            &["mcp-server-git".into()],
            Some(home),
        );

        assert_eq!(a1.root_path(), a2.root_path());
        assert_ne!(a1.root_path(), b.root_path());
        assert_ne!(b.root_path(), c.root_path());
        assert!(
            a1.root_path()
                .starts_with(home.join(".cache").join("mcprun").join("stores"))
        );
        assert!(a1.server_id().starts_with("fs-"));
        assert!(c.server_id().starts_with("uvx-"));
    }

    #[test]
    fn manifest_round_trip_and_verification() {
        let temp = std::env::temp_dir().join(format!(
            "mcprun-store-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let args = vec!["mcp-server-time".to_string()];
        let mut store = ArtifactStore::for_server(
            Some("time"),
            RuntimeProfile::Uvx,
            "uvx",
            &args,
            Some(&temp),
        );
        store.ensure_dirs().unwrap();
        assert!(store.uv_cache_dir().is_dir());
        assert!(store.uv_tool_dir().is_dir());

        let manifest = StoreManifest::now("uvx".to_string(), args.clone(), RuntimeProfile::Uvx);
        store.write_manifest(&manifest).unwrap();

        let loaded = store.read_manifest().unwrap();
        assert_eq!(loaded, manifest);
        assert!(
            store
                .verify_manifest("uvx", &args, RuntimeProfile::Uvx)
                .is_ok()
        );
        assert!(
            store
                .verify_manifest("npx", &args, RuntimeProfile::Npx)
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&temp);
    }
}
