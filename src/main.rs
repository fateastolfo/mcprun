mod cli;
mod error;
mod logging;
mod policy;
mod proxy;
mod supervisor;

use std::process::ExitCode;

use clap::Parser;
use cli::{Cli, Commands};
use policy::RunPolicy;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let Commands::Run(args) = cli.command;
    logging::init(args.verbose);

    let policy = match RunPolicy::try_from(args) {
        Ok(policy) => policy,
        Err(err) => {
            tracing::error!(error = %err, "failed to build execution policy");
            return ExitCode::FAILURE;
        }
    };

    tracing::debug!(
        command = %policy.command,
        env_count = policy.allowed_env_vars.len(),
        "policy initialized"
    );

    ExitCode::SUCCESS
}
