//! `meru-odx` — PDX/ODX diagnostic-pack parser (standalone binary).
//!
//! Parses a Daimler/Xentry PDX pack (or a single ODX file) and reports the
//! diagnostic services, data identifiers (DIDs), routines and trouble-code
//! texts it defines, so captured traffic can be named.
//!
//! All logic lives in [`meru_odx::cli`] so the unified `meru` binary can
//! expose the same `odx` command.
//!
//! ```text
//! meru-odx inspect pack.pdx
//! meru-odx dids pack.pdx --json
//! meru-odx export pack.pdx --out catalog.json
//! ```

use clap::Parser;
use meru_odx::cli::{run, OdxArgs};

#[derive(Debug, Parser)]
#[command(name = "meru-odx", version, about)]
struct Cli {
    #[command(flatten)]
    args: OdxArgs,
    /// Increase log verbosity (repeatable).
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn install_tracing(verbose: u8) {
    let default = match verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    install_tracing(cli.verbose);
    run(cli.args.cmd)
}
