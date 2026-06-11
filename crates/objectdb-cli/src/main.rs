//! Standalone CLI harness for `meru-objectdb`.
//!
//! All logic lives in the `objectdb_cli` library so the unified
//! `meru` binary can expose the same `objectdb` subcommands.

use anyhow::Result;
use clap::Parser;
use objectdb_cli::{init_tracing, run, Cmd};

#[derive(Parser, Debug)]
#[command(version, about, propagate_version = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Increase log verbosity (-v info, -vv debug, -vvv trace).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.verbose);
    run(cli.cmd)
}
