//! `meru-dpdu` — D-PDU API (ISO 22900-2) log parser (standalone binary).
//!
//! Parses a Xentry FuSoKo / InDia engine log (`InDia_debug.log`) and reports
//! the logical links, ComParameters, CAN-id topology and identification
//! requests of a D-PDU session — including offline Softing *Simulation* runs
//! that never reach the J2534 shim.
//!
//! All logic lives in [`meru_dpdu::cli`] so the unified `meru` binary
//! can expose the same `dpdu` command.
//!
//! ```text
//! meru-dpdu inspect  InDia_debug.log
//! meru-dpdu requests InDia_debug.log --json
//! meru-dpdu events   InDia_debug.log > dpdu.events.jsonl
//! ```

use clap::Parser;
use meru_dpdu::cli::{run, DpduArgs};

#[derive(Debug, Parser)]
#[command(name = "meru-dpdu", version, about)]
struct Cli {
    #[command(flatten)]
    args: DpduArgs,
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
