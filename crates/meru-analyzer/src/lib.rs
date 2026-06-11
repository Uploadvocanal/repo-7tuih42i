//! On-the-fly diagnostic traffic analyzer.
//!
//! The analyzer is the Rust-side counterpart of the C++ J2534 MitM shim
//! (`cpp/j2534_proxy`) and the [`meru_doip_mitm`](../meru_doip_mitm/index.html)
//! transparent DoIP proxy. It receives a stream of trace frames over a local
//! IPC channel (Windows named pipe / Unix domain socket), decodes them, and
//! incrementally builds a structured Log-Report describing every UDS
//! interaction Xentry has with the vehicle.
//!
//! The analyzer never sits on the bus; it is strictly a downstream consumer
//! of frames already mirrored to it by a transport-specific MitM module.
//!
//! Modules:
//!
//! * [`wire`] — binary wire-format produced by the C++ shim (J2534).
//! * [`uds`] — UDS / KWP service-byte → name mapping and ad-hoc dissector.
//! * [`session`] — per-ECU session state machine (10/27/3E/22/2E/31 flow).
//! * [`report`] — Log-Report writers (Markdown, JSON, SQLite-via-`meru-trace`).
//! * [`ingest`] — tokio listeners that drive the analyzer from a wire stream.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bundle;
pub mod ingest;
pub mod listener;
pub mod report;
pub mod session;
pub mod uds;
pub mod wire;

pub use ingest::run_ingest;
pub use report::ReportSink;
pub use session::{SessionId, SessionState, SessionTracker};
pub use wire::{FrameDirection, FrameKind, TraceFrame, MAGIC, VERSION};

use thiserror::Error;

/// Errors raised by the analyzer.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AnalyzerError {
    /// Underlying I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// Wire-format violation (bad magic, version, etc.).
    #[error("wire format: {0}")]
    Wire(&'static str),

    /// Sink failed to persist a record.
    #[error("sink error: {0}")]
    Sink(#[source] anyhow::Error),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, AnalyzerError>;
