//! Softing ObjectDB (`.odb`, `.smr-d`, `.smr-f`) reader.
//!
//! This is a clean-room Rust port of the MIT-licensed reference implementation
//! at `jglim/ODB`. The container format wraps three encrypted/optionally-compressed
//! sections plus an optional flash payload, with a fixed-size header and a
//! length-prefixed ASCII metadata blob. Header integrity is protected by an
//! embedded MD5 hash of the prefix; body integrity by an MD5 hash of the
//! XOR-unmasked (but still Blowfish-encrypted) body bytes.
//!
//! Pipeline (read direction):
//!
//! ```text
//!   raw_bytes
//!     │
//!     │  XOR PRNG (LCG seeded by mask size = file size)
//!     ▼
//!   xor-unmasked bytes
//!     │
//!     │  Blowfish-256 ECB (key from BlowfishKeyTable[client_id-3])
//!     ▼
//!   blowfish-plaintext
//!     │
//!     │  (optional) attribute bit 0x100 ⇒ proprietary 6-byte zlib prefix + DEFLATE
//!     ▼
//!   final section data
//! ```
//!
//! See `docs/OBJECTDB-format.md` (TODO) for a byte-by-byte layout.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod blowfish_engine;
mod header;
mod key_lut;
mod xor;

pub mod extract;
pub mod reader;

pub use header::{ObjectDbHeader, MAGIC, MAGIC_LEN};
pub use reader::ObjectDbFile;

use thiserror::Error;

/// Errors raised by the ObjectDB reader.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ObjectDbError {
    /// I/O failure (file too short, truncated section, etc.).
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// File does not begin with the expected 16-byte magic.
    #[error("invalid magic: expected {expected} found {actual}")]
    InvalidMagic {
        /// Hex of expected magic.
        expected: String,
        /// Hex of actual leading bytes.
        actual: String,
    },

    /// Header declares a size that is impossible for this file.
    #[error("invalid header: {0}")]
    InvalidHeader(&'static str),

    /// Section size does not match block boundary for Blowfish ECB (must be a multiple of 8).
    #[error("section {section} size {size} is not a multiple of Blowfish block size 8")]
    UnalignedSection {
        /// Section name for diagnostics.
        section: &'static str,
        /// Section byte length.
        size: usize,
    },

    /// Client ID is below the minimum (4 = Daimler).
    #[error("client ID {0} is not addressable in the key LUT (minimum is 4)")]
    ClientIdTooLow(u32),

    /// Client ID is out of the LUT bounds.
    #[error("client ID {0} is out of LUT bounds (max LUT index 256)")]
    ClientIdOutOfRange(u32),

    /// Inflate failed.
    #[error("zlib inflate failed: {0}")]
    Inflate(String),

    /// Header MD5 mismatch (signals corruption or wrong file family).
    #[error("header MD5 mismatch: expected {expected} found {actual}")]
    HeaderMd5Mismatch {
        /// Hex of expected MD5 (from file).
        expected: String,
        /// Hex of computed MD5.
        actual: String,
    },

    /// Body MD5 mismatch (signals corruption or wrong key).
    #[error("body MD5 mismatch: expected {expected} found {actual}")]
    BodyMd5Mismatch {
        /// Hex of expected MD5 (from file).
        expected: String,
        /// Hex of computed MD5.
        actual: String,
    },
}

/// Result alias for ObjectDB operations.
pub type Result<T> = core::result::Result<T, ObjectDbError>;
