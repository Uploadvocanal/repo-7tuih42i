//! DoIP (Diagnostic over IP, ISO 13400-2) transport.
//!
//! This crate provides a small, allocation-light DoIP stack split into three
//! layers:
//!
//! 1. [`header`] — generic DoIP message header codec (ISO 13400-2 §7.1) and a
//!    [`PayloadType`] enum covering all 2019-edition payload types we care
//!    about (vehicle discovery / announcement, routing activation, alive
//!    check, diagnostic message and the negative acknowledgements).
//! 2. [`udp`] — vehicle identification / vehicle announcement on UDP port
//!    13400, plus the well-known IPv4 limited-broadcast helper.
//! 3. [`tcp`] — a `tokio`-based asynchronous client that performs the standard
//!    handshake (TCP connect → routing activation → diagnostic message
//!    request/response) and exposes a request/response API.
//!
//! No global state, no panics; transient I/O errors map to [`DoipError`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod header;
pub mod tcp;
pub mod udp;

pub use header::{
    DoipHeader, NegativeAck, PayloadType, ProtocolVersion, INV_PROTOCOL_VERSION, PORT_DOIP,
    PROTOCOL_VERSION_2019,
};
pub use tcp::DoipClient;
pub use udp::{VehicleAnnouncement, VehicleIdRequest};

use thiserror::Error;

/// Errors raised by the DoIP transport.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DoipError {
    /// Underlying I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// Header version byte does not match its inverse.
    #[error("invalid header: protocol version {pv:#04x} / inverse {inv:#04x} do not match")]
    InvalidHeaderVersion {
        /// Declared protocol version.
        pv: u8,
        /// Declared inverse byte.
        inv: u8,
    },

    /// Payload type is unknown / out of range.
    #[error("unknown payload type {0:#06x}")]
    UnknownPayloadType(u16),

    /// Payload length exceeds the negotiated maximum.
    #[error("payload too large: {len} > {max}")]
    PayloadTooLarge {
        /// Length received.
        len: u32,
        /// Maximum allowed.
        max: u32,
    },

    /// Server returned a `Generic DoIP header NACK` ([`NegativeAck`]).
    #[error("DoIP NACK: {0:?}")]
    Nack(NegativeAck),

    /// Routing activation response is negative (response code != 0x10).
    #[error("routing activation refused: response code {0:#04x}")]
    RoutingActivationRefused(u8),

    /// Operation deadline expired.
    #[error("operation timed out")]
    Timeout,

    /// Protocol invariant was violated (e.g. truncated payload).
    #[error("protocol error: {0}")]
    Protocol(&'static str),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, DoipError>;
