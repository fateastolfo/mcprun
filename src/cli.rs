use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "mcprun", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    Run(RunArgs),
    Warm(WarmArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProfileArg {
    Uvx,
    Npx,
    None,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(long = "config", value_name = "PATH")]
    pub config: Option<PathBuf>,

    #[arg(long = "server", value_name = "NAME")]
    pub server: Option<String>,

    #[arg(
        long = "env",
        value_name = "KEY=VAL",
        value_parser = parse_env_var,
        action = ArgAction::Append
    )]
    pub env: Vec<(String, String)>,

    #[arg(long = "allow-read", value_name = "PATH", action = ArgAction::Append)]
    pub allow_read: Vec<PathBuf>,

    #[arg(long = "allow-write", value_name = "PATH", action = ArgAction::Append)]
    pub allow_write: Vec<PathBuf>,

    #[arg(long = "deny-net")]
    pub deny_net: bool,

    #[arg(long = "two-phase", alias = "offline")]
    pub two_phase: bool,

    #[arg(long = "audit-log", value_name = "PATH")]
    pub audit_log: Option<PathBuf>,

    #[arg(long = "profile", value_enum, value_name = "PROFILE")]
    pub profile: Option<ProfileArg>,

    #[arg(long = "unsafe-allow-sensitive")]
    pub unsafe_allow_sensitive: bool,

    #[arg(long, value_name = "MB")]
    pub max_memory_mb: Option<u64>,

    #[arg(long, value_name = "COUNT")]
    pub max_processes: Option<u32>,

    #[arg(short, long)]
    pub verbose: bool,

    #[arg(value_name = "CMD", required_unless_present = "server")]
    pub cmd: Option<String>,

    #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "ARGS")]
    pub args: Vec<String>,
}

#[derive(Debug, Args)]
pub struct WarmArgs {
    #[arg(long = "config", value_name = "PATH")]
    pub config: Option<PathBuf>,

    #[arg(long = "server", value_name = "NAME")]
    pub server: Option<String>,

    #[arg(long = "all")]
    pub all: bool,

    #[arg(long = "profile", value_enum, value_name = "PROFILE")]
    pub profile: Option<ProfileArg>,

    #[arg(long, value_name = "MB")]
    pub max_memory_mb: Option<u64>,

    #[arg(long, value_name = "COUNT")]
    pub max_processes: Option<u32>,

    #[arg(short, long)]
    pub verbose: bool,

    #[arg(value_name = "CMD", required_unless_present_any = ["server", "all"])]
    pub cmd: Option<String>,

    #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "ARGS")]
    pub args: Vec<String>,
}

fn parse_env_var(raw: &str) -> Result<(String, String), String> {
    let Some((key, val)) = raw.split_once('=') else {
        return Err(format!(
            "invalid environment entry '{raw}': expected KEY=VAL"
        ));
    };

    if key.is_empty() {
        return Err(format!(
            "invalid environment entry '{raw}': key cannot be empty"
        ));
    }

    if key.contains('\0') || val.contains('\0') {
        return Err(format!(
            "invalid environment entry '{raw}': null bytes are not allowed"
        ));
    }

    Ok((key.to_string(), val.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unwrap_run(command: Commands) -> RunArgs {
        match command {
            Commands::Run(args) => args,
            Commands::Warm(_) => panic!("expected Run command"),
        }
    }

    #[test]
    fn parses_run_command_with_envs_and_trailing_args() {
        let cli = Cli::try_parse_from([
            "mcprun",
            "run",
            "--env",
            "API_KEY=secret",
            "--env",
            "FOO=bar",
            "--",
            "npx",
            "-y",
            "@modelcontextprotocol/server-everything",
        ])
        .unwrap();

        let args = unwrap_run(cli.command);
        assert_eq!(
            args.env,
            vec![
                ("API_KEY".to_string(), "secret".to_string()),
                ("FOO".to_string(), "bar".to_string()),
            ]
        );
        assert_eq!(args.cmd.as_deref(), Some("npx"));
        assert_eq!(
            args.args,
            vec![
                "-y".to_string(),
                "@modelcontextprotocol/server-everything".to_string(),
            ]
        );
        assert_eq!(args.config, None);
        assert_eq!(args.server, None);
        assert!(!args.verbose);
        assert_eq!(args.max_memory_mb, None);
        assert_eq!(args.max_processes, None);
        assert!(args.allow_read.is_empty());
        assert!(args.allow_write.is_empty());
        assert!(!args.deny_net);
        assert!(!args.two_phase);
        assert_eq!(args.audit_log, None);
        assert_eq!(args.profile, None);
        assert!(!args.unsafe_allow_sensitive);
    }

    #[test]
    fn parses_sandbox_flags_with_env_and_command() {
        let cli = Cli::try_parse_from([
            "mcprun",
            "run",
            "--allow-read",
            "./docs",
            "--allow-read",
            "/opt/models",
            "--allow-write",
            "./workspace",
            "--allow-write",
            "./cache",
            "--deny-net",
            "--profile",
            "uvx",
            "--unsafe-allow-sensitive",
            "--env",
            "OPENAI_API_KEY=sk-test",
            "--",
            "uvx",
            "mcp-server-git",
            "--repository",
            "./workspace",
        ])
        .unwrap();

        let args = unwrap_run(cli.command);
        assert_eq!(
            args.allow_read,
            vec![PathBuf::from("./docs"), PathBuf::from("/opt/models")]
        );
        assert_eq!(
            args.allow_write,
            vec![PathBuf::from("./workspace"), PathBuf::from("./cache")]
        );
        assert!(args.deny_net);
        assert_eq!(args.profile, Some(ProfileArg::Uvx));
        assert!(args.unsafe_allow_sensitive);
        assert_eq!(
            args.env,
            vec![("OPENAI_API_KEY".to_string(), "sk-test".to_string())]
        );
        assert_eq!(args.cmd.as_deref(), Some("uvx"));
        assert_eq!(
            args.args,
            vec![
                "mcp-server-git".to_string(),
                "--repository".to_string(),
                "./workspace".to_string(),
            ]
        );
    }

    #[test]
    fn parses_npx_and_none_profiles() {
        let npx_cli =
            Cli::try_parse_from(["mcprun", "run", "--profile", "npx", "--", "node", "app.js"])
                .unwrap();
        let npx_args = unwrap_run(npx_cli.command);
        assert_eq!(npx_args.profile, Some(ProfileArg::Npx));

        let none_cli =
            Cli::try_parse_from(["mcprun", "run", "--profile", "none", "--", "cat"]).unwrap();
        let none_args = unwrap_run(none_cli.command);
        assert_eq!(none_args.profile, Some(ProfileArg::None));
    }

    #[test]
    fn rejects_unknown_profile() {
        let err =
            Cli::try_parse_from(["mcprun", "run", "--profile", "docker", "--", "cat"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    fn parses_resource_limits_and_verbose_flag() {
        let cli = Cli::try_parse_from([
            "mcprun",
            "run",
            "-v",
            "--max-memory-mb",
            "512",
            "--max-processes",
            "32",
            "--env",
            "TOKEN=a=b==",
            "--",
            "python3",
            "-m",
            "server",
        ])
        .unwrap();

        let args = unwrap_run(cli.command);
        assert!(args.verbose);
        assert_eq!(args.max_memory_mb, Some(512));
        assert_eq!(args.max_processes, Some(32));
        assert_eq!(
            args.env,
            vec![("TOKEN".to_string(), "a=b==".to_string())]
        );
        assert_eq!(args.cmd.as_deref(), Some("python3"));
        assert_eq!(args.args, vec!["-m".to_string(), "server".to_string()]);
    }

    #[test]
    fn rejects_env_without_equals() {
        let err = Cli::try_parse_from(["mcprun", "run", "--env", "MISSING_EQUALS", "--", "env"])
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("expected KEY=VAL"));
    }

    #[test]
    fn rejects_env_with_empty_key() {
        let err =
            Cli::try_parse_from(["mcprun", "run", "--env", "=value", "--", "env"]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("key cannot be empty"));
    }

    #[test]
    fn rejects_missing_command() {
        let err = Cli::try_parse_from(["mcprun", "run", "--env", "FOO=bar"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn parses_config_and_server_flags_without_command() {
        let cli = Cli::try_parse_from([
            "mcprun",
            "run",
            "--config",
            "/etc/mcprun.toml",
            "--server",
            "filesystem",
        ])
        .unwrap();
        let args = unwrap_run(cli.command);
        assert_eq!(args.config, Some(PathBuf::from("/etc/mcprun.toml")));
        assert_eq!(args.server.as_deref(), Some("filesystem"));
        assert_eq!(args.cmd, None);
        assert!(args.args.is_empty());

        let shorthand = Cli::try_parse_from(["mcprun", "run", "github"]).unwrap();
        let short_args = unwrap_run(shorthand.command);
        assert_eq!(short_args.server, None);
        assert_eq!(short_args.cmd.as_deref(), Some("github"));
        assert!(short_args.args.is_empty());
    }

    #[test]
    fn parses_warm_subcommand_variants() {
        let server_cli = Cli::try_parse_from([
            "mcprun",
            "warm",
            "--config",
            "mcprun.toml",
            "--server",
            "filesystem",
        ])
        .unwrap();
        let Commands::Warm(server_args) = server_cli.command else {
            panic!("expected Warm command");
        };
        assert_eq!(server_args.config, Some(PathBuf::from("mcprun.toml")));
        assert_eq!(server_args.server.as_deref(), Some("filesystem"));
        assert!(!server_args.all);

        let all_cli = Cli::try_parse_from(["mcprun", "warm", "--all"]).unwrap();
        let Commands::Warm(all_args) = all_cli.command else {
            panic!("expected Warm command");
        };
        assert!(all_args.all);
        assert_eq!(all_args.cmd, None);

        let adhoc_cli = Cli::try_parse_from([
            "mcprun",
            "warm",
            "--",
            "npx",
            "-y",
            "@modelcontextprotocol/server-filesystem",
        ])
        .unwrap();
        let Commands::Warm(adhoc_args) = adhoc_cli.command else {
            panic!("expected Warm command");
        };
        assert_eq!(adhoc_args.cmd.as_deref(), Some("npx"));
        assert_eq!(
            adhoc_args.args,
            vec![
                "-y".to_string(),
                "@modelcontextprotocol/server-filesystem".to_string(),
            ]
        );
    }
}
