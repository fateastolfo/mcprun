use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::cli::RunArgs;
use crate::error::{McprunError, Result};

const BYTES_PER_MIB: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunPolicy {
    pub allowed_env_vars: HashMap<String, String>,
    pub max_memory_bytes: Option<u64>,
    pub max_processes: Option<u32>,
    pub command: String,
    pub args: Vec<String>,
}

impl TryFrom<RunArgs> for RunPolicy {
    type Error = McprunError;

    fn try_from(args: RunArgs) -> Result<Self> {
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

        let mut allowed_env_vars = HashMap::with_capacity(args.env.len());
        for (key, value) in args.env {
            allowed_env_vars.insert(key, value);
        }

        Ok(Self {
            allowed_env_vars,
            max_memory_bytes,
            max_processes: args.max_processes,
            command: args.cmd,
            args: args.args,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Commands};
    use clap::Parser;

    #[test]
    fn converts_cli_run_args_to_policy() {
        let cli = Cli::try_parse_from([
            "mcprun",
            "run",
            "--env",
            "API_KEY=secret",
            "--env",
            "FOO=bar",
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

        let Commands::Run(args) = cli.command;
        let policy = RunPolicy::try_from(args).unwrap();

        assert_eq!(policy.allowed_env_vars.len(), 2);
        assert_eq!(
            policy.allowed_env_vars.get("API_KEY").map(String::as_str),
            Some("secret")
        );
        assert_eq!(
            policy.allowed_env_vars.get("FOO").map(String::as_str),
            Some("bar")
        );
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
        let args = RunArgs {
            env: vec![
                ("KEY".to_string(), "first".to_string()),
                ("KEY".to_string(), "second".to_string()),
            ],
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            deny_net: false,
            profile: None,
            unsafe_allow_sensitive: false,
            max_memory_mb: None,
            max_processes: None,
            verbose: false,
            cmd: "env".to_string(),
            args: Vec::new(),
        };

        let policy = RunPolicy::try_from(args).unwrap();
        assert_eq!(
            policy.allowed_env_vars.get("KEY").map(String::as_str),
            Some("second")
        );
    }

    #[test]
    fn rejects_empty_command() {
        let args = RunArgs {
            env: Vec::new(),
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            deny_net: false,
            profile: None,
            unsafe_allow_sensitive: false,
            max_memory_mb: None,
            max_processes: None,
            verbose: false,
            cmd: String::new(),
            args: Vec::new(),
        };

        let err = RunPolicy::try_from(args).unwrap_err();
        assert!(matches!(err, McprunError::Policy(_)));
    }

    #[test]
    fn rejects_memory_limit_overflow() {
        let args = RunArgs {
            env: Vec::new(),
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            deny_net: false,
            profile: None,
            unsafe_allow_sensitive: false,
            max_memory_mb: Some(u64::MAX),
            max_processes: None,
            verbose: false,
            cmd: "cat".to_string(),
            args: Vec::new(),
        };

        let err = RunPolicy::try_from(args).unwrap_err();
        assert!(matches!(err, McprunError::Policy(_)));
    }
}
