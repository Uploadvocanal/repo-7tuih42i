//! Transport-specific listeners.
//!
//! These wrap an OS-native IPC primitive (Windows named pipe, Unix domain
//! socket) and a portable TCP fallback. Each listener accepts one or more
//! connections, then drives [`run_ingest`](crate::ingest::run_ingest) on the
//! resulting byte stream.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::ingest::{run_ingest, RawCapture};
use crate::report::ReportSink;
use crate::Result;

/// Open the raw-capture file for one connection (create + append, so reconnects
/// concatenate into a single replayable stream). Returns `None` when capture is
/// disabled, and logs (without failing the connection) if the file can't open.
async fn open_capture(raw_path: Option<&Path>) -> Option<RawCapture> {
    let path = raw_path?;
    match tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await
    {
        Ok(f) => Some(Box::new(f) as RawCapture),
        Err(e) => {
            warn!(error = %e, path = ?path, "could not open raw-capture file; continuing without capture");
            None
        }
    }
}

/// Listen for TCP connections on `bind_addr` and drive the analyzer for each
/// connection. Useful for development; the C++ shim normally talks via a
/// Windows named pipe.
pub async fn listen_tcp<S: ReportSink + ?Sized + 'static>(
    bind_addr: &str,
    sink: Arc<S>,
    raw_path: Option<PathBuf>,
) -> Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    info!(bind = %bind_addr, "meru-analyzer TCP listener up");
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(p) => p,
            Err(e) => {
                warn!(error = %e, "accept failed");
                continue;
            }
        };
        info!(peer = %peer, "connection accepted");
        let sink = sink.clone();
        let raw_path = raw_path.clone();
        tokio::spawn(async move {
            let capture = open_capture(raw_path.as_deref()).await;
            if let Err(e) = run_ingest(stream, sink, capture).await {
                warn!(error = %e, "ingest finished with error");
            }
        });
    }
}

/// Listen on a Unix domain socket. On Windows this returns a stub error.
#[cfg(unix)]
pub async fn listen_unix<S: ReportSink + ?Sized + 'static, P: AsRef<Path>>(
    path: P,
    sink: Arc<S>,
    raw_path: Option<PathBuf>,
) -> Result<()> {
    use tokio::net::UnixListener;
    let path = path.as_ref();
    let _ = tokio::fs::remove_file(path).await;
    let listener = UnixListener::bind(path)?;
    info!(path = ?path, "meru-analyzer UDS listener up");
    loop {
        let (stream, _peer) = listener.accept().await?;
        let sink = sink.clone();
        let raw_path = raw_path.clone();
        tokio::spawn(async move {
            let capture = open_capture(raw_path.as_deref()).await;
            if let Err(e) = run_ingest(stream, sink, capture).await {
                warn!(error = %e, "ingest finished with error");
            }
        });
    }
}

/// Stub for non-Unix targets.
#[cfg(not(unix))]
pub async fn listen_unix<S: ReportSink + ?Sized + 'static, P: AsRef<Path>>(
    _path: P,
    _sink: Arc<S>,
    _raw_path: Option<PathBuf>,
) -> Result<()> {
    Err(crate::AnalyzerError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Unix domain sockets are not available on this platform",
    )))
}

/// Listen on a Windows named pipe. On non-Windows targets this returns a
/// stub error.
#[cfg(windows)]
pub async fn listen_named_pipe<S: ReportSink + ?Sized + 'static>(
    pipe_name: &str,
    sink: Arc<S>,
    raw_path: Option<PathBuf>,
) -> Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;
    loop {
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(pipe_name)?;
        server.connect().await?;
        let sink = sink.clone();
        let raw_path = raw_path.clone();
        tokio::spawn(async move {
            let capture = open_capture(raw_path.as_deref()).await;
            if let Err(e) = run_ingest(server, sink, capture).await {
                warn!(error = %e, "ingest finished with error");
            }
        });
    }
}

/// Stub for non-Windows targets.
#[cfg(not(windows))]
pub async fn listen_named_pipe<S: ReportSink + ?Sized + 'static>(
    _pipe_name: &str,
    _sink: Arc<S>,
    _raw_path: Option<PathBuf>,
) -> Result<()> {
    Err(crate::AnalyzerError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows named pipes are not available on this platform",
    )))
}
