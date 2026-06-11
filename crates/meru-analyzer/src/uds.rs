//! Ad-hoc UDS / KWP-2000 dissector.
//!
//! Goal: turn raw service-id bytes into human-readable names with enough
//! sub-function decoding to populate a Log-Report. We deliberately do NOT
//! try to emulate a full ODX/CDD; that requires per-ECU schema (meru-objectdb
//! takes care of that downstream). This dissector is purely byte-level.

use serde::Serialize;

/// Negative response code byte (0x7F response, NRC at byte offset 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Nrc(pub u8);

impl Nrc {
    /// Mnemonic for the most common UDS NRCs (ISO 14229-1 §10).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self.0 {
            0x10 => "generalReject",
            0x11 => "serviceNotSupported",
            0x12 => "subFunctionNotSupported",
            0x13 => "incorrectMessageLengthOrInvalidFormat",
            0x14 => "responseTooLong",
            0x21 => "busyRepeatRequest",
            0x22 => "conditionsNotCorrect",
            0x24 => "requestSequenceError",
            0x31 => "requestOutOfRange",
            0x33 => "securityAccessDenied",
            0x35 => "invalidKey",
            0x36 => "exceededNumberOfAttempts",
            0x37 => "requiredTimeDelayNotExpired",
            0x70 => "uploadDownloadNotAccepted",
            0x71 => "transferDataSuspended",
            0x72 => "generalProgrammingFailure",
            0x73 => "wrongBlockSequenceCounter",
            0x78 => "requestCorrectlyReceivedResponsePending",
            0x7E => "subFunctionNotSupportedInActiveSession",
            0x7F => "serviceNotSupportedInActiveSession",
            _ => "vendor/reserved",
        }
    }
}

/// A single decoded UDS PDU.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UdsDecoded {
    /// Service id (request SID, or `response - 0x40`).
    pub sid: u8,
    /// Service name.
    pub service: &'static str,
    /// True if the PDU is a positive response.
    pub is_response: bool,
    /// True if the PDU is the 0x7F negative response.
    pub is_negative: bool,
    /// Sub-function byte (where applicable).
    pub subfunction: Option<u8>,
    /// Negative response code (only when `is_negative`).
    pub nrc: Option<Nrc>,
    /// Free-form human readable summary.
    pub summary: String,
}

/// Service id ↔ name table (ISO 14229-1:2020 Table 4).
fn service_name(sid: u8) -> &'static str {
    match sid {
        0x10 => "DiagnosticSessionControl",
        0x11 => "ECUReset",
        0x14 => "ClearDiagnosticInformation",
        0x19 => "ReadDTCInformation",
        0x22 => "ReadDataByIdentifier",
        0x23 => "ReadMemoryByAddress",
        0x24 => "ReadScalingDataByIdentifier",
        0x27 => "SecurityAccess",
        0x28 => "CommunicationControl",
        0x29 => "Authentication",
        0x2A => "ReadDataByPeriodicIdentifier",
        0x2C => "DynamicallyDefineDataIdentifier",
        0x2E => "WriteDataByIdentifier",
        0x2F => "InputOutputControlByIdentifier",
        0x31 => "RoutineControl",
        0x34 => "RequestDownload",
        0x35 => "RequestUpload",
        0x36 => "TransferData",
        0x37 => "RequestTransferExit",
        0x38 => "RequestFileTransfer",
        0x3D => "WriteMemoryByAddress",
        0x3E => "TesterPresent",
        0x83 => "AccessTimingParameter",
        0x84 => "SecuredDataTransmission",
        0x85 => "ControlDTCSetting",
        0x86 => "ResponseOnEvent",
        0x87 => "LinkControl",
        _ => "vendor/unknown",
    }
}

/// Decode a UDS PDU. Returns `None` if the buffer is empty.
#[must_use]
pub fn decode(pdu: &[u8]) -> Option<UdsDecoded> {
    let &first = pdu.first()?;
    if first == 0x7F {
        // Negative response: 7F <SID> <NRC>
        let sid = *pdu.get(1)?;
        let nrc = pdu.get(2).copied().map(Nrc);
        let summary = format!(
            "negative response to {} (NRC {:#04X} {})",
            service_name(sid),
            nrc.map(|n| n.0).unwrap_or(0),
            nrc.map(|n| n.name()).unwrap_or("?"),
        );
        return Some(UdsDecoded {
            sid,
            service: service_name(sid),
            is_response: false,
            is_negative: true,
            subfunction: None,
            nrc,
            summary,
        });
    }
    let is_response = first >= 0x40 && service_name(first.wrapping_sub(0x40)) != "vendor/unknown";
    let sid = if is_response { first - 0x40 } else { first };
    let subfunction = pdu.get(1).copied();
    let summary = match sid {
        0x10 => format!(
            "DiagnosticSessionControl session={:#04X}",
            subfunction.unwrap_or(0)
        ),
        0x27 => format!(
            "SecurityAccess level={:#04X} ({} bytes)",
            subfunction.unwrap_or(0),
            pdu.len().saturating_sub(2)
        ),
        0x22 => {
            // 22 DID-hi DID-lo [DID-hi DID-lo ...]
            let dids: Vec<String> = pdu[1..]
                .chunks_exact(2)
                .map(|c| format!("{:02X}{:02X}", c[0], c[1]))
                .collect();
            format!("ReadDataByIdentifier DIDs=[{}]", dids.join(", "))
        }
        0x2E => {
            if pdu.len() >= 3 {
                format!(
                    "WriteDataByIdentifier DID={:02X}{:02X} ({} payload bytes)",
                    pdu[1],
                    pdu[2],
                    pdu.len() - 3
                )
            } else {
                "WriteDataByIdentifier malformed".to_string()
            }
        }
        0x31 => format!(
            "RoutineControl sub={:#04X} routine={}",
            subfunction.unwrap_or(0),
            pdu.get(2..4)
                .map(|b| format!("{:02X}{:02X}", b[0], b[1]))
                .unwrap_or_else(|| "??".to_string())
        ),
        0x34 => "RequestDownload".to_string(),
        0x36 => format!("TransferData block={:#04X}", subfunction.unwrap_or(0)),
        0x37 => "RequestTransferExit".to_string(),
        0x3E => "TesterPresent".to_string(),
        s if service_name(s) != "vendor/unknown" => {
            format!("{} ({} bytes)", service_name(s), pdu.len())
        }
        _ => format!("vendor/unknown SID {first:#04X}"),
    };
    Some(UdsDecoded {
        sid,
        service: service_name(sid),
        is_response,
        is_negative: false,
        subfunction,
        nrc: None,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_session_control() {
        let d = decode(&[0x10, 0x03]).unwrap();
        assert_eq!(d.sid, 0x10);
        assert!(!d.is_response);
        assert!(d.summary.contains("session=0x03"));
    }

    #[test]
    fn decodes_positive_response() {
        // 0x62 = positive response to 0x22 ReadDataByIdentifier
        let d = decode(&[0x62, 0xF1, 0x90, b'1', b'2', b'3']).unwrap();
        assert_eq!(d.sid, 0x22);
        assert!(d.is_response);
        assert_eq!(d.service, "ReadDataByIdentifier");
    }

    #[test]
    fn decodes_negative_response() {
        let d = decode(&[0x7F, 0x27, 0x35]).unwrap();
        assert_eq!(d.sid, 0x27);
        assert!(d.is_negative);
        assert_eq!(d.nrc, Some(Nrc(0x35)));
        assert!(d.summary.contains("invalidKey"));
    }

    #[test]
    fn read_did_extracts_did_list() {
        let d = decode(&[0x22, 0xF1, 0x90, 0xF1, 0x87]).unwrap();
        assert!(d.summary.contains("F190"));
        assert!(d.summary.contains("F187"));
    }
}
