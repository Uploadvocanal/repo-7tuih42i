//! Standalone CLI driver for the DoIP MitM proxy.
//!
//! Sits between Xentry-host and a VXDIAG VCI (operating in C6 / DoIP-emulated
//! mode), relays TCP/13400 byte-for-byte, and forwards every observed
//! DiagnosticMessage to a `meru-analyzer` instance via the analyzer wire format.
//!
//! All logic lives in the `doip_mitm_cli` library so the unified
//! `meru` binary can expose the same `doip-mitm` command.

use anyhow::Result;
use clap::Parser;
use doip_mitm_cli::{run, MitmArgs};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    #[command(flatten)]
    args: MitmArgs,
    /// Verbosity.
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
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
            "meru_doip_mitm={directive},doip_mitm_cli={directive}"
        ))
    });
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    install_tracing(cli.verbose);
    run(cli.args).await
}
