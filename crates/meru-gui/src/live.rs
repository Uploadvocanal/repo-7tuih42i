//! Live capture orchestration.
//!
//! [`start`] runs a [`meru_analyzer`] listener on a background thread (its own
//! Tokio runtime), streaming decoded [`EventRow`]s back to the GUI through an
//! unbounded channel and, optionally, writing the exact wire stream to a
//! single-file `.cmcap` bundle. The GUI polls [`LiveHandle::drain`] each frame
//! and calls [`LiveHandle::stop`] to shut the listener down.
//!
//! All decoding reuses the analyzer's [`JsonlSink`]: every frame is rendered to
//! one self-describing JSON line which is parsed back into an [`EventRow`] via
//! [`crate::parse_jsonl`], so the live view is byte-for-byte what
//! `meru listen --jsonl` would produce.

use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;

use anyhow::{Context as _, Result};
use meru_analyzer::bundle::{encode_header, CaptureManifest};
use meru_analyzer::report::{JsonlSink, ReportSink};
use meru_analyzer::session::SessionEvent;
use meru_analyzer::wire::TraceFrame;
use tokio::sync::{mpsc, oneshot};

use crate::{parse_jsonl, EventRow, SharedBuf};

/// Transport the live listener binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// TCP socket — used by the `meru-etw` / DoIP bridges and for development.
    Tcp,
    /// Windows named pipe — used by the in-process `j2534_proxy.dll` shim.
    NamedPipe,
}

impl Transport {
    /// Human label for the UI.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Transport::Tcp => "TCP",
            Transport::NamedPipe => "Named pipe",
        }
    }

    /// Default bind string for this transport.
    #[must_use]
    pub fn default_bind(self) -> &'static str {
        match self {
            Transport::Tcp => "127.0.0.1:13401",
            Transport::NamedPipe => r"\\.\pipe\meru",
        }
    }
}

/// A [`ReportSink`] that renders each frame to a JSON line (via an inner
/// [`JsonlSink`]) and forwards the parsed [`EventRow`]s onto a channel.
struct ChannelSink {
    inner: Arc<JsonlSink<SharedBuf>>,
    buf: SharedBuf,
    tx: mpsc::UnboundedSender<EventRow>,
}

impl ChannelSink {
    fn new(tx: mpsc::UnboundedSender<EventRow>) -> Arc<Self> {
        let buf = SharedBuf::default();
        Arc::new(Self {
            inner: JsonlSink::new(buf.clone()),
            buf,
            tx,
        })
    }

    /// Parse whatever the inner sink just wrote and forward the rows.
    fn drain(&self) {
        let text = {
            let mut guard = self.buf.0.lock().expect("shared buffer mutex poisoned");
            if guard.is_empty() {
                return;
            }
            let text = String::from_utf8_lossy(&guard).into_owned();
            guard.clear();
            text
        };
        for row in parse_jsonl(&text) {
            // A closed receiver just means the GUI went away; ignore.
            let _ = self.tx.send(row);
        }
    }
}

#[async_trait::async_trait]
impl ReportSink for ChannelSink {
    async fn record(
        &self,
        frame: &TraceFrame,
        event: Option<&SessionEvent>,
    ) -> meru_analyzer::Result<()> {
        self.inner.record(frame, event).await?;
        self.drain();
        Ok(())
    }

    async fn record_manifest(&self, manifest: &CaptureManifest) -> meru_analyzer::Result<()> {
        self.inner.record_manifest(manifest).await?;
        self.drain();
        Ok(())
    }
}

/// Handle to a running live listener.
#[derive(Debug)]
pub struct LiveHandle {
    rx: mpsc::UnboundedReceiver<EventRow>,
    err_rx: mpsc::UnboundedReceiver<String>,
    stop: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
    /// The `.cmcap` being written, if any (for display).
    pub capture_path: Option<PathBuf>,
    /// Bind string the listener is using (for display).
    pub bind: String,
}

impl LiveHandle {
    /// Pull all events received since the last call (non-blocking).
    pub fn drain(&mut self) -> Vec<EventRow> {
        let mut rows = Vec::new();
        while let Ok(row) = self.rx.try_recv() {
            rows.push(row);
        }
        rows
    }

    /// Pull any listener errors raised since the last call (non-blocking),
    /// e.g. a bind failure because the TCP port is already in use.
    pub fn drain_errors(&mut self) -> Vec<String> {
        let mut errs = Vec::new();
        while let Ok(e) = self.err_rx.try_recv() {
            errs.push(e);
        }
        errs
    }

    /// Current size in bytes of the `.cmcap` being written, if any.
    #[must_use]
    pub fn capture_size(&self) -> Option<u64> {
        let path = self.capture_path.as_ref()?;
        std::fs::metadata(path).ok().map(|m| m.len())
    }

    /// Signal the listener to stop and wait briefly for the thread to exit.
    pub fn stop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for LiveHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// One listener endpoint of a live session.
#[derive(Debug, Clone)]
pub struct ListenerSpec {
    /// Transport to bind.
    pub transport: Transport,
    /// Bind string for the transport.
    pub bind: String,
    /// When true, this endpoint's raw frames are appended to the shared
    /// `.cmcap`. Exactly one spec should set this, so the single capture file
    /// has one writer (concurrent appenders would interleave frames).
    pub write_capture: bool,
}

impl ListenerSpec {
    /// A capture-writing spec for `transport` on its default bind.
    #[must_use]
    pub fn primary(transport: Transport) -> Self {
        Self {
            transport,
            bind: transport.default_bind().to_owned(),
            write_capture: true,
        }
    }

    /// A live-only (non-writing) spec for `transport` on its default bind.
    #[must_use]
    pub fn secondary(transport: Transport) -> Self {
        Self {
            transport,
            bind: transport.default_bind().to_owned(),
            write_capture: false,
        }
    }
}

/// Start a single live listener on a background thread.
///
/// When `capture_path` is set, a self-describing `.cmcap` header is written
/// (truncating any existing file) and the raw wire stream is appended after it,
/// so the file is immediately replayable with `meru replay`.
///
/// # Errors
/// Returns an error if the capture header cannot be written or the runtime
/// cannot be built.
pub fn start(
    transport: Transport,
    bind: &str,
    capture_path: Option<PathBuf>,
    note: Option<String>,
) -> Result<LiveHandle> {
    start_many(
        vec![ListenerSpec {
            transport,
            bind: bind.to_owned(),
            write_capture: true,
        }],
        capture_path,
        note,
    )
}

/// Start one or more live listeners that share a single event stream (and,
/// optionally, a single `.cmcap`) on one background runtime.
///
/// This powers one-click "auto" capture: e.g. a TCP endpoint that writes the
/// capture and accepts the ETW/UI observers, plus a Windows named-pipe endpoint
/// for the in-process Xentry shim — all feeding the same live table.
///
/// # Errors
/// Returns an error if `specs` is empty, the capture header cannot be written,
/// or the runtime cannot be built.
pub fn start_many(
    specs: Vec<ListenerSpec>,
    capture_path: Option<PathBuf>,
    note: Option<String>,
) -> Result<LiveHandle> {
    let writer = specs
        .iter()
        .find(|s| s.write_capture)
        .or_else(|| specs.first())
        .context("start_many requires at least one listener spec")?;
    let display_bind = writer.bind.clone();
    let writer_bind = writer.bind.clone();
    let writer_transport = writer.transport;

    // Write the bundle header up front (mirrors `analyzer-cli::run_listen`).
    if let Some(path) = &capture_path {
        let manifest = CaptureManifest::now(
            format!("{} {writer_bind}", writer_transport.label()).to_lowercase(),
            note,
        );
        std::fs::write(path, encode_header(&manifest))
            .with_context(|| format!("writing capture header to {}", path.display()))?;
    }

    let (row_tx, row_rx) = mpsc::unbounded_channel();
    let (err_tx, err_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel();

    let raw = capture_path.clone();

    let join =
        std::thread::Builder::new()
            .name("meru-gui-listener".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        tracing::error!(error = %e, "failed to build listener runtime");
                        return;
                    }
                };
                runtime.block_on(async move {
                let sink = ChannelSink::new(row_tx);
                for spec in specs {
                    let sink = sink.clone();
                    let spec_raw = if spec.write_capture { raw.clone() } else { None };
                    let bind = spec.bind.clone();
                    let transport = spec.transport;
                    let err_tx = err_tx.clone();
                    tokio::spawn(async move {
                        if let Err(e) = run_listener(transport, &bind, sink, spec_raw).await {
                            tracing::error!(error = %e, %bind, "live listener stopped with error");
                            let _ = err_tx.send(format!("{} {bind}: {e}", transport.label()));
                        }
                    });
                }
                let _ = stop_rx.await;
                tracing::info!("live listener stop requested");
            });
            })
            .context("spawning listener thread")?;

    Ok(LiveHandle {
        rx: row_rx,
        err_rx,
        stop: Some(stop_tx),
        join: Some(join),
        capture_path,
        bind: display_bind,
    })
}

/// Dispatch to the transport-specific analyzer listener.
async fn run_listener(
    transport: Transport,
    bind: &str,
    sink: Arc<ChannelSink>,
    raw: Option<PathBuf>,
) -> meru_analyzer::Result<()> {
    match transport {
        Transport::Tcp => meru_analyzer::listener::listen_tcp(bind, sink, raw).await,
        #[cfg(windows)]
        Transport::NamedPipe => meru_analyzer::listener::listen_named_pipe(bind, sink, raw).await,
        #[cfg(not(windows))]
        Transport::NamedPipe => Err(meru_analyzer::AnalyzerError::Wire(
            "named-pipe transport is only available on Windows",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meru_analyzer::wire::encode_frame;
    use meru_analyzer::wire::TraceFrame;
    use std::io::Write as _;
    use std::time::Duration;

    #[test]
    fn tcp_listener_streams_a_frame_then_stops() {
        // Bind an ephemeral port via the listener on a fixed localhost address.
        let bind = "127.0.0.1:13599";
        let mut handle = start(Transport::Tcp, bind, None, None).expect("start listener");

        // Give the listener a moment to bind, then connect and send one frame.
        std::thread::sleep(Duration::from_millis(200));
        let frame = TraceFrame::file_open(1234, "C:/xentry/test.smr");
        let bytes = encode_frame(&frame);
        let mut stream = std::net::TcpStream::connect(bind).expect("connect");
        stream.write_all(&bytes).expect("write frame");
        stream.flush().expect("flush");

        // Poll for the decoded row to arrive.
        let mut rows = Vec::new();
        for _ in 0..50 {
            rows.extend(handle.drain());
            if !rows.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        handle.stop();

        assert!(!rows.is_empty(), "expected at least one decoded row");
        assert!(
            rows.iter().any(|r| r.summary.contains("test.smr")),
            "expected file-open row, got: {:?}",
            rows.iter().map(|r| &r.summary).collect::<Vec<_>>()
        );
    }
}
