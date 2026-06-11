//! Normalised, transport-agnostic trace event model.

use serde::{Deserialize, Serialize};

/// Direction of a single message in a UDS / DoIP dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    /// Tester → ECU (request).
    Request,
    /// ECU → Tester (response, positive or negative).
    Response,
}

/// Lowest-level carrier that produced this event. Useful for filtering and for
/// future round-tripping into pcap / replay scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportLayer {
    /// Diagnostic over IP (ISO 13400-2) on TCP/13400.
    DoIpTcp,
    /// DoIP UDP discovery / announcement (UDP/13400).
    DoIpUdp,
    /// SAE J2534 PassThru message (ISO 11898 / 15765 / 14230).
    J2534,
    /// D-PDU API (ISO 22900-2) on top of CAN/K-line/DoIP.
    DPdu,
    /// Generic CAN frame (SocketCAN, J2534 raw).
    Can,
    /// ISO 15765-2 segmented message reassembly.
    IsoTp,
    /// Unknown / synthetic event.
    Unknown,
}

/// Logical ECU peer identification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EcuPeer {
    /// 16-bit DoIP logical address if known.
    pub doip_logical_addr: Option<u16>,
    /// CAN identifier (request side) if known.
    pub can_request_id: Option<u32>,
    /// CAN identifier (response side) if known.
    pub can_response_id: Option<u32>,
    /// Display name (e.g. "TCU 725.0", "MED40", "EZS"), if resolved against catalog.
    pub display_name: Option<String>,
}

/// One trace event. The payload bytes are the application-layer UDS / KWP /
/// OBD2 message (without transport framing — that information is captured at
/// the [`TransportLayer`] tag and the [`EcuPeer`] addresses).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEvent {
    /// Monotonically increasing index assigned at ingest time.
    pub sequence: u64,
    /// Microseconds since the capture epoch (the capture's first packet is t=0).
    pub timestamp_us: u64,
    /// Direction.
    pub direction: Direction,
    /// Transport carrier.
    pub transport: TransportLayer,
    /// Tester logical address (DoIP) if applicable.
    pub tester_addr: Option<u16>,
    /// Target ECU.
    pub ecu: EcuPeer,
    /// Raw application-layer payload (e.g. `[0x22, 0xF1, 0x90]` for ReadDID).
    pub payload: Vec<u8>,
    /// Optional pre-decoded annotation produced by the parser (e.g. "UDS ReadDID F190").
    pub annotation: Option<String>,
    /// Source filename or capture handle this event came from.
    pub source: String,
}

/// Capture-level metadata recorded once per ingest.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TraceMeta {
    /// Human-friendly capture name.
    pub name: String,
    /// Capture format that the ingester used.
    pub format: String,
    /// Total events ingested.
    pub event_count: u64,
    /// Capture wall-clock start (RFC 3339), if known.
    pub start_iso: Option<String>,
    /// VIN if discovered in the capture.
    pub vin: Option<String>,
    /// Hardware that generated the capture (e.g. "VXDIAG VCX-SE Benz C6 emulation").
    pub source_hw: Option<String>,
    /// Notes from the operator.
    pub notes: Option<String>,
}
