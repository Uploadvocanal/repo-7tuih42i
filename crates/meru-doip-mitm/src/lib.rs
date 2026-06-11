//! Transparent DoIP proxy ("man-in-the-middle") between Xentry-host and a
//! VXDIAG VCI emulating a C4/C6 head.
//!
//! The proxy:
//!
//! 1. Listens on TCP port 13400 on a local interface.
//! 2. Accepts incoming Xentry connections, opens a parallel TCP connection
//!    to the configured VCI upstream.
//! 3. Streams bytes in both directions **without modification** — this is a
//!    pure tap, not an active middlebox.
//! 4. Reassembles complete DoIP frames in each direction and emits a
//!    [`MitmEvent`] for every frame, so the consumer can persist them in
//!    `meru-trace` storage or render them as a Log-Report later.
//!
//! The MitM is intentionally read-only: the goal is to passively learn the
//! Xentry↔VCI protocol, not to inject or rewrite traffic.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod proxy;
mod wire_sink;

pub use proxy::{
    default_sink, run_proxy, MitmConfig, MitmDirection, MitmEvent, MitmEventKind, MitmSink,
    PrintlnSink,
};
pub use wire_sink::{WireFormatSink, DOIP_PID};

use thiserror::Error;

/// Errors raised by the proxy.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MitmError {
    /// I/O failure on a socket.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// DoIP framing error.
    #[error("doip error: {0}")]
    Doip(#[from] meru_doip::DoipError),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, MitmError>;
