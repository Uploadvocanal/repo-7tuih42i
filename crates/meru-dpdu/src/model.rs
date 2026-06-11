//! Data model for the D-PDU API (ISO 22900-2) log parser.
//!
//! Xentry drives the VCI through the Softing **D-PDU API** (a.k.a. MVCI /
//! ISO 22900-2). During the *FuSoKo* ("Funktions- und Software-Konfiguration")
//! ECU-discovery phase it opens one **logical link** per CAN/K-line protocol,
//! programs a set of **ComParameters** (ISO 22900 `CP_*` knobs), pings each
//! ECU address and issues identification requests (`22 F1 xx`).
//!
//! Nothing of this passes through the J2534 PassThru shim, so it is invisible
//! to `j2534_proxy.dll`. This crate recovers it from the engine log
//! (`InDia_debug.log`) instead, and normalises it into the same
//! [`meru_trace::TraceEvent`] vocabulary the analyzer already understands, tagged
//! [`meru_trace::TransportLayer::DPdu`].

use serde::{Deserialize, Serialize};

/// Protocol family a logical link speaks, inferred from its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkProtocol {
    /// Unified Diagnostic Services (ISO 14229) over CAN / DoIP.
    Uds,
    /// Keyword Protocol 2000 (ISO 14230).
    Kwp,
    /// Could not be determined from the link name.
    Unknown,
}

impl LinkProtocol {
    /// Infer the protocol family from a logical-link name such as
    /// `UDS_CAN_D_PING02` or `KWP_CAN_D_PING_KWP08`.
    #[must_use]
    pub fn from_link_name(name: &str) -> Self {
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("UDS") || upper.contains("_UDS") {
            Self::Uds
        } else if upper.starts_with("KWP") || upper.contains("_KWP") {
            Self::Kwp
        } else {
            Self::Unknown
        }
    }
}

/// One parsed log line of the FuSoKo/InDia engine log.
///
/// The on-disk format is log4j-style:
/// `[<ts>] <LEVEL> [<link>] [<logger>:<line>:<method>] <message>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    /// Raw timestamp text, e.g. `2026-06-08 19:34:02,874`.
    pub timestamp: String,
    /// Microseconds-of-day parsed from the timestamp, if it was well formed.
    pub tod_us: Option<u64>,
    /// Log level token (`INFO`, `DEBUG`, ...).
    pub level: String,
    /// Logical-link / thread tag in the first bracket group, if present.
    pub link: Option<String>,
    /// Logger class, e.g. `com.daimler.fusoko.ping.Protocol`.
    pub logger: Option<String>,
    /// Source line number embedded in the logger bracket, if present.
    pub line: Option<u32>,
    /// Method name embedded in the logger bracket, if present.
    pub method: Option<String>,
    /// Free-text message (everything after the logger bracket).
    pub message: String,
}

/// Result of pinging a single CAN identifier during ECU discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanPing {
    /// Logical link the ping was issued on.
    pub link: Option<String>,
    /// Request (physical/functional) CAN identifier.
    pub request_id: u32,
    /// Expected response CAN identifier.
    pub response_id: u32,
    /// LIN extended address, when this is a LIN sub-bus ping.
    pub ext_address: Option<u32>,
    /// Whether serial (K-line) ECUs are expected behind this address.
    pub has_serial_ecus: Option<bool>,
    /// Whether LIN sub-bus ECUs are expected behind this address.
    pub has_lins: Option<bool>,
    /// Round-trip time reported by the engine, in milliseconds.
    pub took_ms: Option<u64>,
    /// `true` when the line described a LIN sub-bus ping (`ExtAdresse`).
    pub is_lin: bool,
}

/// A diagnostic (UDS / KWP) request observed on a logical link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagRequest {
    /// Logical link the request was sent on.
    pub link: Option<String>,
    /// Microseconds-of-day the request was logged at, if known.
    pub tod_us: Option<u64>,
    /// Application-layer payload bytes (e.g. `[0x22, 0xF1, 0x00]`).
    pub payload: Vec<u8>,
    /// First payload byte (the service identifier).
    pub service_id: u8,
    /// Human name for the service id, when recognised (ISO 14229 table).
    pub service: Option<String>,
}

/// An ECU discovered / identified during the ping phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcuFound {
    /// Logical link the ECU answered on.
    pub link: Option<String>,
    /// ECU short name (e.g. `COM222`, `EZS213`).
    pub ecu: String,
    /// Resolved variant, when the engine matched one (e.g. `COM222_Variante_000100`).
    pub variant: Option<String>,
}

/// A single ISO 22900 ComParameter assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComParam {
    /// Logical link the parameter was set on.
    pub link: Option<String>,
    /// Parameter name (e.g. `CP_P2Max`, `CP_CanPhysReqFormat`).
    pub name: String,
    /// Parameter value as logged (free text / number).
    pub value: String,
}

/// Comm lifecycle transition for a logical link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommState {
    /// Logical link affected.
    pub link: Option<String>,
    /// `true` for "Starting Comm", `false` for "Stopping Comm".
    pub started: bool,
    /// `true` when the engine logged a *Simulation* link (offline / no VCI).
    pub simulation: bool,
}

/// Everything recovered from one engine log.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingReport {
    /// Total number of log lines successfully parsed.
    pub total_lines: usize,
    /// Distinct logical links seen, in first-appearance order.
    pub links: Vec<String>,
    /// ComParameter assignments.
    pub com_params: Vec<ComParam>,
    /// CAN identifier pings.
    pub can_pings: Vec<CanPing>,
    /// Diagnostic requests issued.
    pub requests: Vec<DiagRequest>,
    /// ECUs discovered / identified.
    pub ecus: Vec<EcuFound>,
    /// Comm start/stop transitions.
    pub comm_states: Vec<CommState>,
    /// `true` if any logical link was a Softing *Simulation* link.
    pub simulation: bool,
    /// Smallest microseconds-of-day seen (used as the relative time origin).
    pub first_tod_us: Option<u64>,
}

impl PingReport {
    /// Number of distinct ECU short names discovered.
    #[must_use]
    pub fn unique_ecu_count(&self) -> usize {
        let mut names: Vec<&str> = self.ecus.iter().map(|e| e.ecu.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        names.len()
    }

    /// Convert the recovered diagnostic requests into normalised trace events.
    ///
    /// Each [`DiagRequest`] becomes a [`meru_trace::TraceEvent`] tagged
    /// [`meru_trace::TransportLayer::DPdu`], with the timestamp expressed relative
    /// to the first log line (so `t = 0` at capture start, matching the rest of
    /// the pipeline). The logical-link name is carried in
    /// [`meru_trace::EcuPeer::display_name`].
    #[must_use]
    pub fn to_trace_events(&self, source: &str) -> Vec<meru_trace::TraceEvent> {
        use meru_trace::{Direction, EcuPeer, TraceEvent, TransportLayer};

        let origin = self.first_tod_us.unwrap_or(0);
        let mut out = Vec::with_capacity(self.requests.len());
        for (idx, req) in self.requests.iter().enumerate() {
            let timestamp_us = req.tod_us.map(|t| t.saturating_sub(origin)).unwrap_or(0);
            let annotation = match (&req.service, &req.link) {
                (Some(svc), Some(link)) => Some(format!("{svc} on {link}")),
                (Some(svc), None) => Some(svc.clone()),
                (None, Some(link)) => Some(format!("service {:#04x} on {link}", req.service_id)),
                (None, None) => None,
            };
            out.push(TraceEvent {
                sequence: idx as u64,
                timestamp_us,
                direction: Direction::Request,
                transport: TransportLayer::DPdu,
                tester_addr: None,
                ecu: EcuPeer {
                    doip_logical_addr: None,
                    can_request_id: None,
                    can_response_id: None,
                    display_name: req.link.clone(),
                },
                payload: req.payload.clone(),
                annotation,
                source: source.to_string(),
            });
        }
        out
    }
}
