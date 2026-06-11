//! Shared domain types for the meru's project workspace.
//!
//! This crate intentionally has no I/O dependencies and is `no_std`-friendly
//! where practical. It hosts the vocabulary used across transport, protocol,
//! file-format, and UI layers.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dtc;
pub mod error;
pub mod ids;

pub use dtc::{DtcRecord, DtcStatusByte};
pub use error::{CoreError, Result};
pub use ids::{EcuAddress, EcuId, VariantId};
