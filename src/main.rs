mod audit;
mod cli;
mod error;
mod lifecycle;
mod logging;
mod policy;
mod proxy;
mod sandbox;
mod supervisor;

use std::os::unix::process::ExitStatusExt;
use std::process::ExitCode;
use std::time::Instant;

use clap::Parser;
use cli::{Cli, Commands};
use policy::SandboxPolicy;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let entry_time = Instant::now();
    let cli = Cli::parse();
    match cli.command {
        Commands::Run(args) => {
            logging::init(args.verbose);

            let policy = match SandboxPolicy::try_from(args) {
                Ok(policy) => policy,
                Err(err) => {
                    tracing::error!(error = %err, "failed to build execution policy");
                    return ExitCode::FAILURE;
                }
            };

            match proxy::run_with_start_time(&policy, entry_time).await {
                Ok(status) => {
                    if let Some(code) = status.code() {
                        ExitCode::from(code as u8)
                    } else if let Some(sig) = status.signal() {
                        ExitCode::from((128 + sig) as u8)
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(err) => {
                    tracing::error!(error = %err, "execution failed");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Warm(args) => {
            logging::init(args.verbose);

            match lifecycle::warm::run_warm(args).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    tracing::error!(error = %err, "warm-up failed");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
