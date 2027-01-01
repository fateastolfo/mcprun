use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{McprunError, Result};

const SUPPORTED_CONFIG_VERSION: &str = "1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigProfile {
    Uvx,
    Npx,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McprunConfig {
    pub version: String,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub servers: HashMap<String, ServerConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    pub deny_net: Option<bool>,
    pub two_phase: Option<bool>,
    pub audit_log: Option<PathBuf>,
    pub max_memory_mb: Option<u64>,
    pub max_processes: Option<u32>,
    pub redact_env_secrets: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub profile: Option<ConfigProfile>,
    #[serde(default)]
    pub allow_read: Vec<PathBuf>,
    #[serde(default)]
    pub allow_write: Vec<PathBuf>,
    pub deny_net: Option<bool>,
    pub two_phase: Option<bool>,
    pub audit_log: Option<PathBuf>,
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub pass_env: Vec<String>,
    pub allowed_tools: Option<Vec<String>>,
    #[serde(default)]
    pub denied_tools: Vec<String>,
}

impl McprunConfig {
    pub fn parse(raw: &str) -> Result<Self> {
        let config: Self = toml::from_str(raw)
            .map_err(|err| McprunError::Policy(format!("failed to parse mcprun.toml: {err}")))?;
        config.validate()?;
        Ok(config)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            McprunError::Policy(format!(
                "failed to read config file '{}': {err}",
                path.display()
            ))
        })?;
        Self::parse(&raw)
    }

    fn validate(&self) -> Result<()> {
        if self.version != SUPPORTED_CONFIG_VERSION {
            return Err(McprunError::Policy(format!(
                "unsupported mcprun.toml version '{}': expected \"{SUPPORTED_CONFIG_VERSION}\"",
                self.version
            )));
        }

        for (name, server) in &self.servers {
            if server.command.trim().is_empty() {
                return Err(McprunError::Policy(format!(
                    "server '{name}' command cannot be empty"
                )));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spec_section_10_example() {
        let raw = r#"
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
deny_net = true
[servers.github]
command = "uvx"
args = ["mcp-server-github"]
profile = "uvx"
deny_net = false
allow_hosts = ["github.com"]
pass_env = ["GITHUB_PERSONAL_ACCESS_TOKEN"]
denied_tools = ["delete_repository", "merge_pull_request"]
"#;

        let config = McprunConfig::parse(raw).unwrap();
        assert_eq!(config.version, "1");
        assert_eq!(config.defaults.deny_net, Some(true));
        assert_eq!(config.defaults.max_memory_mb, Some(512));
        assert_eq!(config.defaults.max_processes, Some(32));
        assert_eq!(config.defaults.redact_env_secrets, Some(true));

        let fs_srv = config.servers.get("filesystem").unwrap();
        assert_eq!(fs_srv.command, "npx");
        assert_eq!(
            fs_srv.args,
            vec!["-y", "@modelcontextprotocol/server-filesystem", "./workspace"]
        );
        assert_eq!(fs_srv.profile, Some(ConfigProfile::Npx));
        assert_eq!(fs_srv.allow_read, vec![PathBuf::from("./workspace")]);
        assert_eq!(fs_srv.allow_write, vec![PathBuf::from("./workspace")]);
        assert_eq!(fs_srv.deny_net, Some(true));

        let gh_srv = config.servers.get("github").unwrap();
        assert_eq!(gh_srv.command, "uvx");
        assert_eq!(gh_srv.args, vec!["mcp-server-github"]);
        assert_eq!(gh_srv.profile, Some(ConfigProfile::Uvx));
        assert_eq!(gh_srv.deny_net, Some(false));
        assert_eq!(gh_srv.allow_hosts, vec!["github.com"]);
        assert_eq!(gh_srv.pass_env, vec!["GITHUB_PERSONAL_ACCESS_TOKEN"]);
        assert_eq!(
            gh_srv.denied_tools,
            vec!["delete_repository", "merge_pull_request"]
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        let raw = r#"
version = "2"
[defaults]
deny_net = true
"#;
        let err = McprunConfig::parse(raw).unwrap_err();
        assert!(matches!(err, McprunError::Policy(ref msg) if msg.contains("unsupported mcprun.toml version")));
    }

    #[test]
    fn rejects_unknown_fields_in_defaults_and_servers() {
        let unknown_top = r#"
version = "1"
extra_key = true
"#;
        assert!(matches!(
            McprunConfig::parse(unknown_top),
            Err(McprunError::Policy(_))
        ));

        let unknown_defaults = r#"
version = "1"
[defaults]
unknown_limit = 10
"#;
        assert!(matches!(
            McprunConfig::parse(unknown_defaults),
            Err(McprunError::Policy(_))
        ));

        let unknown_server = r#"
version = "1"
[servers.demo]
command = "true"
bogus = "x"
"#;
        assert!(matches!(
            McprunConfig::parse(unknown_server),
            Err(McprunError::Policy(_))
        ));
    }

    #[test]
    fn rejects_empty_server_command_and_invalid_profile() {
        let empty_cmd = r#"
version = "1"
[servers.demo]
command = ""
"#;
        assert!(matches!(
            McprunConfig::parse(empty_cmd),
            Err(McprunError::Policy(_))
        ));

        let bad_profile = r#"
version = "1"
[servers.demo]
command = "true"
profile = "docker"
"#;
        assert!(matches!(
            McprunConfig::parse(bad_profile),
            Err(McprunError::Policy(_))
        ));
    }
}
