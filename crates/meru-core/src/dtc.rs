//! Diagnostic Trouble Codes (UDS / ISO 14229).

use serde::{Deserialize, Serialize};

/// A single 4-byte UDS DTC record (3-byte code + 1 status byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DtcRecord {
    /// 24-bit DTC code (manufacturer-specific format).
    pub code: u32,
    /// Status byte as defined by ISO 14229-1 §11.3.5.2.
    pub status: DtcStatusByte,
}

/// UDS DTC status byte (ISO 14229-1 §11.3.5.2 table 268).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DtcStatusByte(pub u8);

impl DtcStatusByte {
    /// Bit 0: testFailed — most recent test failed.
    pub const TEST_FAILED: u8 = 0x01;
    /// Bit 1: testFailedThisOperationCycle.
    pub const TEST_FAILED_THIS_OP_CYCLE: u8 = 0x02;
    /// Bit 2: pendingDTC.
    pub const PENDING: u8 = 0x04;
    /// Bit 3: confirmedDTC (DTC has been latched).
    pub const CONFIRMED: u8 = 0x08;
    /// Bit 4: testNotCompletedSinceLastClear.
    pub const TEST_NOT_COMPLETED_SINCE_LAST_CLEAR: u8 = 0x10;
    /// Bit 5: testFailedSinceLastClear.
    pub const TEST_FAILED_SINCE_LAST_CLEAR: u8 = 0x20;
    /// Bit 6: testNotCompletedThisOperationCycle.
    pub const TEST_NOT_COMPLETED_THIS_OP_CYCLE: u8 = 0x40;
    /// Bit 7: warningIndicatorRequested (MIL-on, EOBD).
    pub const WARNING_INDICATOR_REQUESTED: u8 = 0x80;

    /// Returns true if the [`Self::CONFIRMED`] bit is set.
    #[inline]
    pub fn is_confirmed(self) -> bool {
        self.0 & Self::CONFIRMED != 0
    }

    /// Returns true if the [`Self::PENDING`] bit is set.
    #[inline]
    pub fn is_pending(self) -> bool {
        self.0 & Self::PENDING != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_bits() {
        let s = DtcStatusByte(DtcStatusByte::CONFIRMED | DtcStatusByte::PENDING);
        assert!(s.is_confirmed());
        assert!(s.is_pending());
    }
}
