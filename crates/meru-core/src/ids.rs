//! Identity types: addresses and stable identifiers.

use serde::{Deserialize, Serialize};

/// Stable identifier for an ECU variant within a project catalog.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VariantId(pub String);

/// Stable identifier for an ECU (logical, not transport-bound).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EcuId(pub String);

/// A transport-level ECU address. Concrete meaning depends on the carrier:
///
/// * For ISO 15765-2 / CAN it is the 11- or 29-bit identifier.
/// * For `DoIP` (ISO 13400) it is the 16-bit logical address.
/// * For K-Line / KWP it is the physical address byte.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EcuAddress(pub u32);

impl EcuAddress {
    /// Construct a `DoIP` logical address.
    #[inline]
    pub const fn doip(addr: u16) -> Self {
        Self(addr as u32)
    }

    /// Construct an 11-bit CAN ID.
    #[inline]
    pub const fn can11(id: u16) -> Self {
        Self(id as u32)
    }

    /// Construct a 29-bit extended CAN ID.
    #[inline]
    pub const fn can29(id: u32) -> Self {
        Self(id & 0x1FFF_FFFF)
    }
}
