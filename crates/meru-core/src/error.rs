//! Core error type used by transport- and protocol-agnostic code.

use thiserror::Error;

/// Result alias for the workspace.
pub type Result<T> = core::result::Result<T, CoreError>;

/// Core, non-I/O domain errors. Lower layers (transport, file format) wrap
/// these in their own error enums and may also bubble them up.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CoreError {
    /// A value did not satisfy an invariant.
    #[error("invariant violated: {0}")]
    Invariant(&'static str),

    /// A value was out of the acceptable range.
    #[error("value out of range: {0}")]
    OutOfRange(&'static str),

    /// A feature is not yet implemented in this build.
    #[error("not implemented yet: {0}")]
    NotImplemented(&'static str),
}
