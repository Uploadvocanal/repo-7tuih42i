//! Bridge between the DoIP MitM proxy and the `meru-analyzer` wire format.
//!
//! Every [`MitmEvent`] is translated into one or more
//! [`meru_analyzer::wire::TraceFrame`]s, encoded with
//! [`meru_analyzer::wire::encode_frame`], and pushed into any
//! `AsyncWrite + Send + Unpin`. The analyzer then sees the same frame layout
//! that the C++ J2534 shim produces, so a single Log-Report covers both
//! transports.
//!
//! ## DoIP → wire mapping
//!
//! | DoIP                                  | wire `FrameKind`              | `protocol_id` |
//! |---------------------------------------|-------------------------------|--------------:|
//! | `RoutingActivationRequest`/`Response` | `Connect`                     | `DOIP_PID`    |
//! | `DiagnosticMessage` ClientToVci       | `WriteMsg` (ClientToEcu)      | `DOIP_PID`    |
//! | `DiagnosticMessage` VciToClient       | `ReadMsg`  (EcuToClient)      | `DOIP_PID`    |
//! | `DiagnosticMessageAck` / `Nack`       | not forwarded (logged only)   |               |
//! | `AliveCheckRequest`/`Response`        | not forwarded (logged only)   |               |
//! | Connect / Disconnect (TCP)            | `Hello` / `Disconnect`        | `DOIP_PID`    |
//!
//! The 16-bit DoIP source/target addresses are packed into the `channel_id`
//! field (`source_address << 16 | target_address`) so the analyzer can
//! distinguish ECUs without inventing its own model.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use meru_analyzer::wire::{encode_frame, FrameDirection, FrameKind, TraceFrame};
use meru_doip::header::PayloadType;
use tokio::io::AsyncWrite;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tracing::warn;

use crate::proxy::{MitmDirection, MitmEvent, MitmEventKind, MitmSink};

/// Sentinel protocol id for "DoIP" — chosen so it cannot collide with any
/// real J2534 protocol id (which are 1..=10 for the documented ones).
pub const DOIP_PID: u32 = 0x0001_3400;

/// Sink that translates [`MitmEvent`]s into the analyzer wire format and
/// writes them to an `AsyncWrite`.
pub struct WireFormatSink<W: AsyncWrite + Unpin + Send + 'static> {
    writer: Arc<Mutex<W>>,
    rt: tokio::runtime::Handle,
}

impl<W: AsyncWrite + Unpin + Send + 'static> std::fmt::Debug for WireFormatSink<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireFormatSink").finish()
    }
}

impl<W: AsyncWrite + Unpin + Send + 'static> WireFormatSink<W> {
    /// Wrap a writer. The current Tokio runtime handle is captured so the
    /// (synchronous) [`MitmSink::record`] callback can dispatch async writes.
    ///
    /// # Panics
    /// Panics if called outside of a Tokio runtime.
    pub fn new(writer: W) -> Arc<Self> {
        Arc::new(Self {
            writer: Arc::new(Mutex::new(writer)),
            rt: tokio::runtime::Handle::current(),
        })
    }
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn pack_channel(source_addr: u16, target_addr: u16) -> u32 {
    (u32::from(source_addr) << 16) | u32::from(target_addr)
}

fn translate(ev: &MitmEvent) -> Vec<TraceFrame> {
    let timestamp_us = ev
        .when
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or_else(|_| now_us());
    let direction = match ev.direction {
        MitmDirection::ClientToVci => FrameDirection::ClientToEcu,
        MitmDirection::VciToClient => FrameDirection::EcuToClient,
    };

    match &ev.kind {
        MitmEventKind::Connected { .. } => vec![TraceFrame {
            kind: FrameKind::Hello,
            direction: FrameDirection::ClientToEcu,
            timestamp_us,
            device_id: 0,
            channel_id: 0,
            protocol_id: DOIP_PID,
            rx_status: 0,
            tx_flags: 0,
            data: Vec::new(),
        }],
        MitmEventKind::Disconnected { .. } => vec![TraceFrame {
            kind: FrameKind::Disconnect,
            direction,
            timestamp_us,
            device_id: 0,
            channel_id: 0,
            protocol_id: DOIP_PID,
            rx_status: 0,
            tx_flags: 0,
            data: Vec::new(),
        }],
        MitmEventKind::BadFrame { .. } => vec![TraceFrame {
            kind: FrameKind::Error,
            direction,
            timestamp_us,
            device_id: 0,
            channel_id: 0,
            protocol_id: DOIP_PID,
            rx_status: 0,
            tx_flags: 0,
            data: Vec::new(),
        }],
        MitmEventKind::Frame { header, payload } => match header.payload_type {
            PayloadType::DiagnosticMessage => {
                if payload.len() < 4 {
                    return Vec::new();
                }
                let source = u16::from_be_bytes([payload[0], payload[1]]);
                let target = u16::from_be_bytes([payload[2], payload[3]]);
                let uds = payload[4..].to_vec();
                let kind = match ev.direction {
                    MitmDirection::ClientToVci => FrameKind::WriteMsg,
                    MitmDirection::VciToClient => FrameKind::ReadMsg,
                };
                vec![TraceFrame {
                    kind,
                    direction,
                    timestamp_us,
                    device_id: 0,
                    channel_id: pack_channel(source, target),
                    protocol_id: DOIP_PID,
                    rx_status: 0,
                    tx_flags: 0,
                    data: uds,
                }]
            }
            PayloadType::RoutingActivationRequest | PayloadType::RoutingActivationResponse => {
                vec![TraceFrame {
                    kind: FrameKind::Connect,
                    direction,
                    timestamp_us,
                    device_id: 0,
                    channel_id: 0,
                    protocol_id: DOIP_PID,
                    rx_status: 0,
                    tx_flags: 0,
                    data: payload.clone(),
                }]
            }
            // Other payload types (AliveCheck, NACK, VID announce, …)
            // are logged in the MitM event but not forwarded as analyzer
            // frames — they don't carry UDS payload.
            _ => Vec::new(),
        },
    }
}

impl<W: AsyncWrite + Unpin + Send + 'static> MitmSink for WireFormatSink<W> {
    fn record(&self, ev: &MitmEvent) {
        let frames = translate(ev);
        if frames.is_empty() {
            return;
        }
        let writer = Arc::clone(&self.writer);
        self.rt.spawn(async move {
            let mut w = writer.lock().await;
            for f in &frames {
                let bytes = encode_frame(f);
                if let Err(e) = w.write_all(&bytes).await {
                    warn!(error = %e, "wire-format sink write failed");
                    return;
                }
            }
            if let Err(e) = w.flush().await {
                warn!(error = %e, "wire-format sink flush failed");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meru_analyzer::wire::decode_frame;
    use meru_doip::header::DoipHeader;
    use std::time::Duration;

    fn mk_frame_event(dir: MitmDirection, source: u16, target: u16, uds: &[u8]) -> MitmEvent {
        let mut payload = Vec::new();
        payload.extend_from_slice(&source.to_be_bytes());
        payload.extend_from_slice(&target.to_be_bytes());
        payload.extend_from_slice(uds);
        let header = DoipHeader::v2019(
            PayloadType::DiagnosticMessage,
            u32::try_from(payload.len()).unwrap(),
        );
        MitmEvent {
            sequence: 1,
            direction: dir,
            when: SystemTime::now(),
            kind: MitmEventKind::Frame { header, payload },
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn translates_diagnostic_message_to_wire_frame() {
        let (tx, mut rx) = tokio::io::duplex(1024);
        let sink = WireFormatSink::new(tx);
        let ev = mk_frame_event(MitmDirection::ClientToVci, 0x0E80, 0x1234, &[0x10, 0x03]);
        sink.record(&ev);

        // Drain a single encoded frame back out and decode it.
        let mut buf = vec![0u8; 256];
        // Allow the spawned task to run.
        tokio::time::sleep(Duration::from_millis(20)).await;
        use tokio::io::AsyncReadExt;
        let n = rx.read(&mut buf).await.unwrap();
        let decoded = decode_frame(&buf[..n]).unwrap();
        assert_eq!(decoded.kind, FrameKind::WriteMsg);
        assert_eq!(decoded.direction, FrameDirection::ClientToEcu);
        assert_eq!(decoded.protocol_id, DOIP_PID);
        assert_eq!(decoded.channel_id, pack_channel(0x0E80, 0x1234));
        assert_eq!(decoded.data, vec![0x10, 0x03]);
    }
}
