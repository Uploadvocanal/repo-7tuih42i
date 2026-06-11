//! `meru-uia` — UI observer (standalone binary).
//!
//! Watches Xentry windows via UI Automation and forwards the windows it opens
//! and the status / message / error text it presents to a running analyzer
//! instance, or to a capture file for later `meru replay`.
//!
//! All logic lives in [`meru_uia::cli`] so the unified `meru` binary can
//! expose the same `ui` command.
//!
//! ```text
//! # Terminal 1 — analyzer listening for frames
//! meru listen --transport tcp --bind 127.0.0.1:13401 \
//!     --jsonl xentry_capture.jsonl
//!
//! # Terminal 2 — UI observer, scoped to Xentry windows
//! meru-uia --connect 127.0.0.1:13401 --target XENTRY
//! ```

use clap::Parser;
use meru_uia::cli::{run, UiArgs};

#[derive(Debug, Parser)]
#[command(name = "meru-uia", version, about)]
struct Cli {
    #[command(flatten)]
    args: UiArgs,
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
