mod cli;
mod logging;

use clap::Parser;
use cli::{Cli, Commands};

fn main() {
    let cli = Cli::parse();
    let Commands::Run(args) = cli.command;
    logging::init(args.verbose);
    tracing::debug!(cmd = %args.cmd, "mcprun initialized");
}
