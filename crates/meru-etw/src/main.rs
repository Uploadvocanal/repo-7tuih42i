//! `meru-etw` — system-wide ETW kernel consumer (standalone binary).
//!
//! Captures file / image-load / process / registry activity across the whole
//! machine (closing the gaps the in-process IAT-hook tracer can't see) and
//! streams it to a running analyzer instance, or to a capture file for later
//! `meru replay`.
//!
//! All logic lives in [`meru_etw::cli`] so the unified `meru` binary can
//! expose the same `etw` command.
//!
//! ```text
//! # Terminal 1 — analyzer listening for frames
//! meru listen --transport tcp --bind 127.0.0.1:13401 \
//!     --jsonl xentry_capture.jsonl
//!
//! # Terminal 2 — ETW capture, scoped to the Xentry process tree (run as Admin)
//! meru-etw --connect 127.0.0.1:13401 --target Xentry --target Vediamo
//! ```

use clap::Parser;
use meru_etw::cli::{run, EtwArgs};

#[derive(Debug, Parser)]
#[command(name = "meru-etw", version, about)]
struct Cli {
    #[command(flatten)]
    args: EtwArgs,
    /// Increase log verbosity (repeatable).
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn install_tracing(verbose: u8) {
    let default = match verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    install_tracing(cli.verbose);
    run(cli.args)
}
