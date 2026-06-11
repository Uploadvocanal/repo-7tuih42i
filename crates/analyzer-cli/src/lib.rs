//! Library entrypoints for the analyzer CLI.
//!
//! The argument structs and `run_*` helpers here are shared by the standalone
//! `analyzer-cli` binary and the unified `meru` binary, so the two
//! front-ends never drift apart. Tracing is initialised by the binary, not by
//! these functions.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::{Args, ValueEnum};
use meru_analyzer::bundle::{encode_header, CaptureManifest};
use meru_analyzer::listener::{listen_named_pipe, listen_tcp, listen_unix};
use meru_analyzer::report::{FanoutSink, JsonlSink, MarkdownSink, NullSink, ReportSink};
use tokio::fs::OpenOptions;
use tracing::info;

/// Transport the analyzer listens on.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Transport {
    /// TCP socket (development, and the `meru-etw` / DoIP-MitM bridges).
    Tcp,
    /// Unix domain socket (non-Windows).
    Unix,
    /// Windows named pipe (the in-process J2534 shim).
    NamedPipe,
}

/// Arguments for `listen`: bind a transport and stream a Log-Report.
#[derive(Debug, Args)]
pub struct ListenArgs {
    /// Transport to listen on.
    #[arg(value_enum, long, default_value_t = Transport::Tcp)]
    pub transport: Transport,
    /// Bind address for TCP / pipe name for Windows / socket path for Unix.
    #[arg(long, default_value = "127.0.0.1:13401")]
    pub bind: String,
    /// Markdown report destination ("-" for stdout, empty for none).
    #[arg(long)]
    pub markdown: Option<String>,
    /// JSON Lines report destination.
    #[arg(long)]
    pub jsonl: Option<String>,
    /// Raw wire-stream capture destination. Stores the exact bytes received
    /// (create + append) so the session can later be re-analyzed offline
    /// with `replay`.
    #[arg(long)]
    pub raw: Option<PathBuf>,
    /// Single self-contained capture bundle (`.cmcap`) destination. This is
    /// the ONE file to hand off for offline analysis: a self-describing
    /// header (tool version, start time, source) followed by the exact raw
    /// wire stream. `replay` reads it directly. Truncates any existing
    /// file so one session == one bundle. Conflicts with `--raw`.
    #[arg(long, conflicts_with = "raw")]
    pub capture: Option<PathBuf>,
    /// Optional free-form note stored in the `--capture` bundle manifest.
    #[arg(long, requires = "capture")]
    pub note: Option<String>,
}

/// Arguments for `replay`: re-ingest a captured wire stream / bundle.
#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// Path to a `.cmcap` bundle or a raw J2534 wire-format file.
    pub input: PathBuf,
    /// Markdown report destination.
    #[arg(long)]
    pub markdown: Option<String>,
    /// JSON Lines report destination.
    #[arg(long)]
    pub jsonl: Option<String>,
}

async fn build_fanout(markdown: Option<&str>, jsonl: Option<&str>) -> Result<Arc<dyn ReportSink>> {
    let mut sinks: Vec<Arc<dyn ReportSink>> = Vec::new();

    if let Some(dest) = markdown {
        if dest == "-" {
            sinks.push(MarkdownSink::new(tokio::io::stdout()));
        } else {
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(dest)
                .await?;
            sinks.push(MarkdownSink::new(f));
        }
    }
    if let Some(dest) = jsonl {
        if dest == "-" {
            sinks.push(JsonlSink::new(tokio::io::stdout()));
        } else {
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(dest)
                .await?;
            sinks.push(JsonlSink::new(f));
        }
    }
    if sinks.is_empty() {
        sinks.push(Arc::new(NullSink));
    }
    Ok(FanoutSink::new(sinks))
}

/// Run the `listen` command.
pub async fn run_listen(args: ListenArgs) -> Result<()> {
    let ListenArgs {
        transport,
        bind,
        markdown,
        jsonl,
        raw,
        capture,
        note,
    } = args;
    let sink = build_fanout(markdown.as_deref(), jsonl.as_deref()).await?;
    // A `--capture` bundle is a self-describing header written once, followed
    // by the exact raw wire stream. We write the header here (truncating any
    // prior file) and then reuse the same path as the raw tee so frames are
    // appended verbatim after the header.
    let raw = if let Some(path) = capture {
        let manifest = CaptureManifest::now(format!("{transport:?} {bind}").to_lowercase(), note);
        tokio::fs::write(&path, encode_header(&manifest)).await?;
        info!(?path, "writing single-file capture bundle (.cmcap)");
        Some(path)
    } else {
        raw
    };
    info!(?transport, bind = %bind, raw = ?raw, "starting analyzer listener");
    match transport {
        Transport::Tcp => listen_tcp(&bind, sink, raw).await?,
        Transport::Unix => listen_unix(&bind, sink, raw).await?,
        Transport::NamedPipe => listen_named_pipe(&bind, sink, raw).await?,
    }
    Ok(())
}

/// Run the `replay` command.
pub async fn run_replay(args: ReplayArgs) -> Result<()> {
    let ReplayArgs {
        input,
        markdown,
        jsonl,
    } = args;
    let bytes = tokio::fs::read(&input).await?;
    let sink = build_fanout(markdown.as_deref(), jsonl.as_deref()).await?;
    meru_analyzer::ingest::replay_auto(&bytes, sink).await?;
    Ok(())
}
