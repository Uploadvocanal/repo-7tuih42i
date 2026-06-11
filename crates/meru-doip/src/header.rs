//! DoIP generic header (ISO 13400-2:2019 §7.1) and payload-type enumeration.

use std::io::Cursor;

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};

use crate::{DoipError, Result};

/// Well-known DoIP UDP and TCP port (IANA-assigned).
pub const PORT_DOIP: u16 = 13_400;

/// Protocol version byte for ISO 13400-2:2019.
pub const PROTOCOL_VERSION_2019: u8 = 0x03;

/// Inverse of [`PROTOCOL_VERSION_2019`] (always `!version`).
pub const INV_PROTOCOL_VERSION: u8 = !PROTOCOL_VERSION_2019;

/// Size of the fixed-format DoIP header in bytes.
pub const HEADER_SIZE: usize = 8;

/// DoIP protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolVersion {
    /// ISO 13400-2:2010.
    V2010,
    /// ISO 13400-2:2012.
    V2012,
    /// ISO 13400-2:2019.
    V2019,
    /// Reserved or unknown.
    Other(u8),
}

impl ProtocolVersion {
    /// Encode as a byte.
    #[must_use]
    pub fn as_u8(self) -> u8 {
        match self {
            Self::V2010 => 0x01,
            Self::V2012 => 0x02,
            Self::V2019 => 0x03,
            Self::Other(b) => b,
        }
    }

    /// Decode from a byte.
    #[must_use]
    pub fn from_u8(b: u8) -> Self {
        match b {
            0x01 => Self::V2010,
            0x02 => Self::V2012,
            0x03 => Self::V2019,
            other => Self::Other(other),
        }
    }
}

/// DoIP payload type (ISO 13400-2:2019 table 16). Hex values are network-byte-order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum PayloadType {
    /// Generic header negative acknowledge.
    HeaderNack = 0x0000,
    /// Vehicle identification request (UDP).
    VehicleIdRequest = 0x0001,
    /// Vehicle identification request with EID (UDP).
    VehicleIdRequestEid = 0x0002,
    /// Vehicle identification request with VIN (UDP).
    VehicleIdRequestVin = 0x0003,
    /// Vehicle announcement / identification response.
    VehicleAnnouncement = 0x0004,
    /// Routing activation request.
    RoutingActivationRequest = 0x0005,
    /// Routing activation response.
    RoutingActivationResponse = 0x0006,
    /// Alive check request.
    AliveCheckRequest = 0x0007,
    /// Alive check response.
    AliveCheckResponse = 0x0008,
    /// DoIP entity status request.
    EntityStatusRequest = 0x4001,
    /// DoIP entity status response.
    EntityStatusResponse = 0x4002,
    /// Diagnostic power-mode information request.
    DiagPowerModeRequest = 0x4003,
    /// Diagnostic power-mode information response.
    DiagPowerModeResponse = 0x4004,
    /// Diagnostic message.
    DiagnosticMessage = 0x8001,
    /// Diagnostic message positive ack.
    DiagnosticAck = 0x8002,
    /// Diagnostic message negative ack.
    DiagnosticNack = 0x8003,
}

impl PayloadType {
    /// Wire-format value.
    #[must_use]
    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// Try to interpret a wire value.
    pub fn try_from_u16(v: u16) -> Result<Self> {
        Ok(match v {
            0x0000 => Self::HeaderNack,
            0x0001 => Self::VehicleIdRequest,
            0x0002 => Self::VehicleIdRequestEid,
            0x0003 => Self::VehicleIdRequestVin,
            0x0004 => Self::VehicleAnnouncement,
            0x0005 => Self::RoutingActivationRequest,
            0x0006 => Self::RoutingActivationResponse,
            0x0007 => Self::AliveCheckRequest,
            0x0008 => Self::AliveCheckResponse,
            0x4001 => Self::EntityStatusRequest,
            0x4002 => Self::EntityStatusResponse,
            0x4003 => Self::DiagPowerModeRequest,
            0x4004 => Self::DiagPowerModeResponse,
            0x8001 => Self::DiagnosticMessage,
            0x8002 => Self::DiagnosticAck,
            0x8003 => Self::DiagnosticNack,
            other => return Err(DoipError::UnknownPayloadType(other)),
        })
    }
}

/// Generic DoIP header negative ACK codes (ISO 13400-2:2019 table 17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NegativeAck {
    /// Incorrect pattern format.
    IncorrectPatternFormat = 0x00,
    /// Unknown payload type.
    UnknownPayloadType = 0x01,
    /// Message too large.
    MessageTooLarge = 0x02,
    /// Out of memory.
    OutOfMemory = 0x03,
    /// Invalid payload length.
    InvalidPayloadLength = 0x04,
}

impl NegativeAck {
    /// Decode.
    #[must_use]
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0x00 => Self::IncorrectPatternFormat,
            0x01 => Self::UnknownPayloadType,
            0x02 => Self::MessageTooLarge,
            0x03 => Self::OutOfMemory,
            0x04 => Self::InvalidPayloadLength,
            _ => return None,
        })
    }
}

/// Fully decoded DoIP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoipHeader {
    /// Protocol version byte (typically [`PROTOCOL_VERSION_2019`]).
    pub version: ProtocolVersion,
    /// Payload type.
    pub payload_type: PayloadType,
    /// Length of the payload that follows this header (excluding the header itself).
    pub payload_length: u32,
}

impl DoipHeader {
    /// Construct a 2019 header.
    #[must_use]
    pub const fn v2019(payload_type: PayloadType, payload_length: u32) -> Self {
        Self {
            version: ProtocolVersion::V2019,
            payload_type,
            payload_length,
        }
    }

    /// Encode the header into the given fixed-size buffer.
    pub fn encode(&self, buf: &mut [u8; HEADER_SIZE]) {
        let v = self.version.as_u8();
        buf[0] = v;
        buf[1] = !v;
        buf[2..4].copy_from_slice(&self.payload_type.as_u16().to_be_bytes());
        buf[4..8].copy_from_slice(&self.payload_length.to_be_bytes());
    }

    /// Allocate-and-encode helper.
    #[must_use]
    pub fn encode_vec(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        self.encode(&mut buf);
        buf
    }

    /// Decode a header from a byte buffer (must contain at least [`HEADER_SIZE`] bytes).
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < HEADER_SIZE {
            return Err(DoipError::Protocol("truncated header"));
        }
        let pv = buf[0];
        let inv = buf[1];
        if pv != !inv {
            return Err(DoipError::InvalidHeaderVersion { pv, inv });
        }
        let mut cur = Cursor::new(&buf[2..HEADER_SIZE]);
        let pt = cur.read_u16::<BigEndian>()?;
        let payload_length = cur.read_u32::<BigEndian>()?;
        Ok(Self {
            version: ProtocolVersion::from_u8(pv),
            payload_type: PayloadType::try_from_u16(pt)?,
            payload_length,
        })
    }
}

/// Helper: encode a full DoIP frame (header + payload) into a `Vec<u8>`.
#[must_use]
pub fn encode_frame(header: &DoipHeader, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_SIZE + payload.len());
    let mut hdr = [0u8; HEADER_SIZE];
    header.encode(&mut hdr);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    out
}

/// Helper: write a routing activation request payload into `out`.
///
/// Layout (ISO 13400-2:2019 §7.3 routing activation request, 11 bytes):
/// - 2 bytes: source address (tester logical address)
/// - 1 byte:  activation type (0x00 = default, 0x01 = WWHOBD, 0xE0 = central security)
/// - 4 bytes: reserved by ISO 13400 (`0x00000000`)
/// - 4 bytes: reserved by OEM (`0x00000000` unless overridden)
pub fn write_routing_activation_request(
    out: &mut Vec<u8>,
    source_address: u16,
    activation_type: u8,
    reserved_oem: u32,
) {
    out.write_u16::<BigEndian>(source_address).unwrap();
    out.push(activation_type);
    out.write_u32::<BigEndian>(0).unwrap();
    out.write_u32::<BigEndian>(reserved_oem).unwrap();
}

/// Helper: encode a diagnostic message payload.
///
/// Layout: 2 bytes source address (tester), 2 bytes target address (ECU),
/// followed by the application-layer UDS bytes.
#[must_use]
pub fn encode_diagnostic_message(source: u16, target: u16, uds: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + uds.len());
    payload.write_u16::<BigEndian>(source).unwrap();
    payload.write_u16::<BigEndian>(target).unwrap();
    payload.extend_from_slice(uds);
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_2019() {
        let h = DoipHeader::v2019(PayloadType::DiagnosticMessage, 42);
        let buf = h.encode_vec();
        let parsed = DoipHeader::decode(&buf).unwrap();
        assert_eq!(parsed, h);
    }

    #[test]
    fn version_inverse_check() {
        // Build with deliberately broken inverse byte
        let mut buf = [0u8; HEADER_SIZE];
        buf[0] = 0x03;
        buf[1] = 0x42; // not !0x03
        buf[2..4].copy_from_slice(&0x0001u16.to_be_bytes());
        let err = DoipHeader::decode(&buf).unwrap_err();
        assert!(matches!(err, DoipError::InvalidHeaderVersion { .. }));
    }

    #[test]
    fn unknown_payload_type_is_rejected() {
        let err = PayloadType::try_from_u16(0xCAFE).unwrap_err();
        assert!(matches!(err, DoipError::UnknownPayloadType(0xCAFE)));
    }

    #[test]
    fn diagnostic_message_layout() {
        let p = encode_diagnostic_message(0x0E80, 0x1234, &[0x10, 0x03]);
        assert_eq!(&p[..], &[0x0E, 0x80, 0x12, 0x34, 0x10, 0x03]);
    }
}
