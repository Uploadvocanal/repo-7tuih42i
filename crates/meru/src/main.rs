//! `meru` — the unified host executable.
//!
//! One binary exposing every host-side tool as a subcommand, so an operator
//! ships and runs a single `meru.exe` instead of four separate
//! executables:
//!
//! | Subcommand            | Replaces            | Purpose                                            |
//! |-----------------------|---------------------|----------------------------------------------------|
//! | `listen`              | `analyzer-cli`      | Bind a transport, render a Log-Report / `.cmcap`.  |
//! | `replay`              | `analyzer-cli`      | Re-ingest a `.cmcap` bundle / raw capture.         |
//! | `etw`                 | `meru-etw`            | System-wide ETW capture (run as Administrator).    |
//! | `doip-mitm`           | `doip-mitm-cli`     | Transparent DoIP proxy → analyzer.                 |
//! | `ui`                  | `meru-uia`            | Observe Xentry windows / text via UI Automation.   |
//! | `objectdb`            | `objectdb-cli`      | Inspect / extract / batch SMR-D/SMR-F files.       |
//! | `odx`                 | `meru-odx`            | Parse PDX/ODX packs (services / DIDs / DTC text).  |
//! | `pg`                  | `meru-pgwire`         | Tap / parse the local XUS PostgreSQL (XDOS) DB.    |
//! | `vedoc`               | `meru-vedoc`          | Parse VeDoc `.exf` / SW-request `.log` / LogBook.  |
//! | `support`             | `meru-support`        | Parse XENTRY Support Tool / XUS self-diagnosis log.|
//!
//! The in-process J2534 shim (`vxdiag.dll` / `j2534_proxy.dll`) is necessarily
//! a DLL — Xentry loads it as a PassThru driver — so it stays separate. Final
//! deliverable: one `meru.exe` plus one shim `.dll`.

use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "meru",
    version,
    about = "meru's project unified host toolkit",
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    tool: Tool,
    /// Increase log verbosity (-v info, -vv debug, -vvv trace).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,
}

#[derive(Debug, Subcommand)]
enum Tool {
    /// Bind a transport and stream a Log-Report (+ optional `.cmcap` bundle).
    Listen(analyzer_cli::ListenArgs),
    /// Replay a `.cmcap` bundle / raw capture and render reports.
    Replay(analyzer_cli::ReplayArgs),
    /// System-wide ETW capture (file/image/process/registry). Run as Admin.
    Etw(meru_etw::cli::EtwArgs),
    /// Transparent DoIP MitM proxy forwarding traces to the analyzer.
    DoipMitm(doip_mitm_cli::MitmArgs),
    /// Observe Xentry UI windows / text via UI Automation (Windows only).
    Ui(meru_uia::cli::UiArgs),
    /// Offline ODB / SMR-D / SMR-F tooling (inspect / extract / batch).
    #[command(subcommand)]
    Objectdb(objectdb_cli::Cmd),
    /// Offline PDX / ODX pack parsing (services / DIDs / routines / DTC text).
    #[command(subcommand)]
    Odx(meru_odx::cli::OdxCmd),
    /// Offline D-PDU API (ISO 22900-2) engine-log parsing (links / ECUs / requests).
    #[command(subcommand)]
    Dpdu(meru_dpdu::cli::DpduCmd),
    /// PostgreSQL observability for the local XUS/XDOS DB (live tap / log parse).
    #[command(subcommand)]
    Pg(meru_pgwire::cli::PgCmd),
    /// Offline Xentry VeDoc / online-programming artifacts (.exf / .log / LogBook).
    #[command(subcommand)]
    Vedoc(meru_vedoc::cli::VedocCmd),
    /// Offline XENTRY Support Tool / XentryUpdateService (XUS) self-diagnosis log.
    #[command(subcommand)]
    Support(meru_support::cli::SupportCmd),
}

fn install_tracing(level: u8) {
    let directive = match level {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("meru_analyzer={directive},meru_etw={directive},meru_uia={directive},meru_doip_mitm={directive},meru_pgwire={directive},meru={directive}")));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

/// Build a multi-threaded Tokio runtime for the async subcommands.
fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    install_tracing(cli.verbose);
    match cli.tool {
        Tool::Listen(args) => runtime()?.block_on(analyzer_cli::run_listen(args)),
        Tool::Replay(args) => runtime()?.block_on(analyzer_cli::run_replay(args)),
        Tool::DoipMitm(args) => runtime()?.block_on(doip_mitm_cli::run(args)),
        Tool::Etw(args) => meru_etw::cli::run(args),
        Tool::Ui(args) => meru_uia::cli::run(args),
        Tool::Objectdb(cmd) => objectdb_cli::run(cmd),
        Tool::Odx(cmd) => meru_odx::cli::run(cmd),
        Tool::Dpdu(cmd) => meru_dpdu::cli::run(cmd),
        Tool::Pg(cmd) => runtime()?.block_on(meru_pgwire::cli::run(cmd)),
        Tool::Vedoc(cmd) => meru_vedoc::cli::run(cmd),
        Tool::Support(cmd) => meru_support::cli::run(cmd),
    }
}
