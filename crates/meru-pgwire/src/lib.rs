//! `meru-pgwire` — passive observability for the local **PostgreSQL** instance
//! that the XENTRY Update Service (XUS / XDOS) keeps on the workstation.
//!
//! XUS stores device / catalogue / commissioning state in a loopback PostgreSQL
//! database (the documented local default is db/user `xfernow`). The bus-level
//! taps in this project (J2534, DoIP) never see that traffic, so this crate adds
//! two read-only ways to observe it:
//!
//! * a **live wire tap** ([`proxy`]) — a loopback proxy that relays the
//!   PostgreSQL v3 protocol byte-for-byte while decoding each message into a
//!   [`proxy::PgEvent`] (queries, binds, row descriptions, command tags, errors);
//! * an **offline server-log parser** ([`logparse`]) — summarises a
//!   `log_statement = 'all'` server log (statements, command mix, tables, errors,
//!   slowest queries).
//!
//! Both are pure observers: nothing is injected or rewritten, the tap stops
//! decoding if the session upgrades to TLS, and password / SASL contents are
//! never recorded.
//!
//! ```text
//! meru pg tap --bind 127.0.0.1:55432 --upstream 127.0.0.1:5432 --out pg.jsonl
//! meru pg log postgresql.log
//! meru pg log postgresql.log --json
//! ```

#![forbid(unsafe_code)]

pub mod gui;
pub mod logparse;
pub mod proto;
pub mod proxy;
pub mod session;
pub mod sink;

pub use logparse::{parse_bytes, parse_log, PgLevel, PgLogEntry, PgLogReport};
pub use proto::{decode_startup, decode_typed, AuthKind, PgMessage, Side};
pub use proxy::{
    run_proxy, serve, PgConfig, PgDirection, PgEvent, PgEventKind, PgSink, PrintlnSink,
};
pub use session::{
    SessionStore, StructuredSession, StructuredSnapshot, StructuredStatement, TableAccess,
};
pub use sink::{FanoutSink, JsonlSink};

use thiserror::Error;

/// Errors raised by the tap.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PgError {
    /// I/O failure on a socket.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, PgError>;

/// CLI front-end, shared by the standalone `meru-pgwire` binary and `meru`.
pub mod cli {
    use std::fs;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use anyhow::{Context, Result};
    use clap::{Args, Subcommand};
    use serde::Serialize;

    use crate::logparse::{parse_bytes, PgLogReport};
    use crate::proxy::{run_proxy, PgConfig, PgSink, PrintlnSink};
    use crate::sink::{FanoutSink, JsonlSink};

    /// `pg` subcommands (PostgreSQL observability).
    #[derive(Subcommand, Debug)]
    pub enum PgCmd {
        /// Live loopback tap in front of a local PostgreSQL server.
        Tap(TapArgs),
        /// Offline PostgreSQL server-log analysis.
        Log(LogArgs),
        /// Local web GUI: auto-discover, drive the tap, browse structured data.
        Gui(GuiArgs),
    }

    /// Arguments for the live tap.
    #[derive(Args, Debug)]
    pub struct TapArgs {
        /// Loopback address to listen on (point the client here).
        #[arg(long)]
        pub bind: SocketAddr,
        /// Real upstream PostgreSQL address (the local server).
        #[arg(long)]
        pub upstream: SocketAddr,
        /// Append decoded events as JSON Lines to this file.
        #[arg(long, value_name = "FILE")]
        pub out: Option<PathBuf>,
        /// Do not also print events to stdout.
        #[arg(long, default_value_t = false)]
        pub quiet: bool,
        /// Capture and record `DataRow` cell values (actual returned content).
        #[arg(long, default_value_t = false)]
        pub rows: bool,
    }

    /// Arguments for the web GUI.
    #[derive(Args, Debug)]
    pub struct GuiArgs {
        /// Address for the local web server (open this in a browser).
        #[arg(long, default_value = "127.0.0.1:8787")]
        pub addr: SocketAddr,
        /// Default upstream PostgreSQL address pre-filled in the UI.
        #[arg(long, default_value = "127.0.0.1:5432")]
        pub upstream: SocketAddr,
        /// Default state of the "capture row values" toggle.
        #[arg(long, default_value_t = false)]
        pub rows: bool,
    }

    /// Arguments for the offline log parser.
    #[derive(Args, Debug)]
    pub struct LogArgs {
        /// Path to a PostgreSQL server log.
        pub file: PathBuf,
        /// Emit the full report as JSON instead of a text summary.
        #[arg(long)]
        pub json: bool,
    }

    /// Arguments for the standalone `meru-pgwire` binary.
    #[derive(clap::Parser, Debug)]
    #[command(
        name = "meru-pgwire",
        version,
        about = "PostgreSQL wire-protocol tap + server-log parser (read-only)"
    )]
    pub struct PgArgs {
        #[command(subcommand)]
        pub cmd: PgCmd,
    }

    fn source_name(file: &Path) -> String {
        file.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| file.display().to_string())
    }

    fn print_json<T: Serialize>(value: &T) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(value)?);
        Ok(())
    }

    /// Dispatch a `pg` subcommand.
    pub async fn run(cmd: PgCmd) -> Result<()> {
        match cmd {
            PgCmd::Tap(args) => run_tap(args).await,
            PgCmd::Gui(args) => crate::gui::run_gui(args.addr, args.upstream, args.rows).await,
            PgCmd::Log(args) => {
                let bytes = fs::read(&args.file)
                    .with_context(|| format!("read {}", args.file.display()))?;
                let report = parse_bytes(&bytes, &source_name(&args.file));
                if args.json {
                    print_json(&report)
                } else {
                    print_log_report(&report);
                    Ok(())
                }
            }
        }
    }

    async fn run_tap(args: TapArgs) -> Result<()> {
        let mut sinks: Vec<Arc<dyn PgSink>> = Vec::new();
        if !args.quiet {
            sinks.push(Arc::new(PrintlnSink));
        }
        if let Some(path) = &args.out {
            let sink =
                JsonlSink::create(path).with_context(|| format!("create {}", path.display()))?;
            sinks.push(Arc::new(sink));
        }
        if sinks.is_empty() {
            sinks.push(Arc::new(PrintlnSink));
        }
        let sink = Arc::new(FanoutSink::new(sinks));
        let cfg = PgConfig::new(args.bind, args.upstream).with_capture_rows(args.rows);
        run_proxy(cfg, sink).await?;
        Ok(())
    }

    fn print_log_report(r: &PgLogReport) {
        println!("source:       {}", r.source);
        println!("lines:        {}", r.total_lines);
        println!("entries:      {}", r.entries.len());
        if let (Some(a), Some(b)) = (&r.first_timestamp, &r.last_timestamp) {
            println!("time span:    {a} .. {b}");
        }
        println!("\nlevels:");
        for (k, v) in &r.level_counts {
            println!("  {k:<10} {v}");
        }
        if !r.command_counts.is_empty() {
            println!("\ncommands:");
            for (k, v) in &r.command_counts {
                println!("  {k:<10} {v}");
            }
        }
        if !r.table_counts.is_empty() {
            println!("\ntables (top 20):");
            for (k, v) in r.table_counts.iter().take(20) {
                println!("  {k:<28} {v}");
            }
        }
        if !r.errors.is_empty() {
            println!("\nerrors ({}):", r.errors.len());
            for e in r.errors.iter().take(20) {
                println!("  L{} [{:?}] {}", e.line, e.level, e.message);
            }
        }
        if !r.slowest.is_empty() {
            println!("\nslowest statements:");
            for e in &r.slowest {
                let d = e.duration_ms.unwrap_or(0.0);
                let stmt = e.statement.as_deref().unwrap_or(&e.message);
                println!("  {d:>10.3} ms  {stmt}");
            }
        }
    }
}
