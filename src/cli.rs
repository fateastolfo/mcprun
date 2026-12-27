use clap::{ArgAction, Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "mcprun", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    Run(RunArgs),
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(
        long = "env",
        value_name = "KEY=VAL",
        value_parser = parse_env_var,
        action = ArgAction::Append
    )]
    pub env: Vec<(String, String)>,

    #[arg(long, value_name = "MB")]
    pub max_memory_mb: Option<u64>,

    #[arg(long, value_name = "COUNT")]
    pub max_processes: Option<u32>,

    #[arg(short, long)]
    pub verbose: bool,

    #[arg(value_name = "CMD")]
    pub cmd: String,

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

        let Commands::Run(args) = cli.command;
        assert_eq!(
            args.env,
            vec![
                ("API_KEY".to_string(), "secret".to_string()),
                ("FOO".to_string(), "bar".to_string()),
            ]
        );
        assert_eq!(args.cmd, "npx");
        assert_eq!(
            args.args,
            vec![
                "-y".to_string(),
                "@modelcontextprotocol/server-everything".to_string(),
            ]
        );
        assert!(!args.verbose);
        assert_eq!(args.max_memory_mb, None);
        assert_eq!(args.max_processes, None);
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

        let Commands::Run(args) = cli.command;
        assert!(args.verbose);
        assert_eq!(args.max_memory_mb, Some(512));
        assert_eq!(args.max_processes, Some(32));
        assert_eq!(
            args.env,
            vec![("TOKEN".to_string(), "a=b==".to_string())]
        );
        assert_eq!(args.cmd, "python3");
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
}
