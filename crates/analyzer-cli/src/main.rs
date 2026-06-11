//! Standalone CLI driver for `meru-analyzer`.
//!
//! All logic lives in the `analyzer_cli` library so the unified
//! `meru` binary can expose the same `listen` / `replay` commands.

use analyzer_cli::{run_listen, run_replay, ListenArgs, ReplayArgs};
use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Increase log verbosity (-v info, -vv debug).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Listen on a transport and stream a Log-Report.
    Listen(ListenArgs),
    /// Replay a captured wire stream / `.cmcap` bundle and render reports.
    Replay(ReplayArgs),
}

fn install_tracing(level: u8) {
    let directive = match level {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(format!(
            "meru_analyzer={directive},analyzer_cli={directive}"
        ))
    });
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    install_tracing(cli.verbose);
    match cli.cmd {
        Cmd::Listen(args) => run_listen(args).await,
        Cmd::Replay(args) => run_replay(args).await,
    }
}
