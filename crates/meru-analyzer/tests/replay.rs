//! End-to-end replay test: build a wire stream byte-by-byte using the
//! documented C++ wire format and drive the analyzer through `replay()`.

use std::sync::Arc;

use meru_analyzer::ingest::replay;
use meru_analyzer::report::ReportSink;
use meru_analyzer::session::SessionEvent;
use meru_analyzer::wire::{FrameDirection, FrameKind, TraceFrame, MAGIC, VERSION};

fn encode_frame(
    kind: FrameKind,
    dir: FrameDirection,
    channel: u32,
    data: &[u8],
    timestamp_us: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + data.len());
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(VERSION);
    out.push(kind as u8);
    out.push(dir as u8);
    out.push(0);
    out.extend_from_slice(&timestamp_us.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // device id
    out.extend_from_slice(&channel.to_le_bytes()); // channel id
    out.extend_from_slice(&6u32.to_le_bytes()); // ISO15765
    out.extend_from_slice(&0u32.to_le_bytes()); // rx_status
    out.extend_from_slice(&0u32.to_le_bytes()); // tx_flags
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out
}

#[derive(Default)]
struct VecBufSink {
    inner: tokio::sync::Mutex<Vec<u8>>,
}

#[async_trait::async_trait]
impl ReportSink for VecBufSink {
    async fn record(
        &self,
        frame: &TraceFrame,
        event: Option<&SessionEvent>,
    ) -> meru_analyzer::Result<()> {
        use std::io::Write;
        let mut lock = self.inner.lock().await;
        let direction = match frame.direction {
            FrameDirection::ClientToEcu => "client_to_ecu",
            FrameDirection::EcuToClient => "ecu_to_client",
        };
        let rec = serde_json::json!({
            "ts": frame.timestamp_us,
            "ch": frame.channel_id,
            "dir": direction,
            "hex": hex::encode(&frame.data),
            "tag": event.and_then(|e| e.tag.map(|t| t.to_string())),
            "service": event.map(|e| e.uds.service.to_string()),
        });
        writeln!(&mut *lock, "{rec}").unwrap();
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn full_security_unlock_replay() {
    // Build a synthetic Xentry session: enter session 03, request seed,
    // get seed, send key, get unlocked, then read DID F190 and write DID F187.
    let mut stream = Vec::<u8>::new();
    let mut t = 1_700_000_000_000_000u64;
    for (kind, dir, data) in [
        (
            FrameKind::WriteMsg,
            FrameDirection::ClientToEcu,
            vec![0x10, 0x03],
        ),
        (
            FrameKind::ReadMsg,
            FrameDirection::EcuToClient,
            vec![0x50, 0x03],
        ),
        (
            FrameKind::WriteMsg,
            FrameDirection::ClientToEcu,
            vec![0x27, 0x01],
        ),
        (
            FrameKind::ReadMsg,
            FrameDirection::EcuToClient,
            vec![0x67, 0x01, 0xDE, 0xAD, 0xBE, 0xEF],
        ),
        (
            FrameKind::WriteMsg,
            FrameDirection::ClientToEcu,
            vec![0x27, 0x02, 0xAA, 0xBB, 0xCC, 0xDD],
        ),
        (
            FrameKind::ReadMsg,
            FrameDirection::EcuToClient,
            vec![0x67, 0x02],
        ),
        (
            FrameKind::WriteMsg,
            FrameDirection::ClientToEcu,
            vec![0x22, 0xF1, 0x90],
        ),
        (
            FrameKind::ReadMsg,
            FrameDirection::EcuToClient,
            vec![0x62, 0xF1, 0x90, b'W', b'D', b'B'],
        ),
        (
            FrameKind::WriteMsg,
            FrameDirection::ClientToEcu,
            vec![0x2E, 0xF1, 0x87, 0x99],
        ),
        (
            FrameKind::ReadMsg,
            FrameDirection::EcuToClient,
            vec![0x6E, 0xF1, 0x87],
        ),
    ] {
        stream.extend_from_slice(&encode_frame(kind, dir, 7, &data, t));
        t += 1_000;
    }

    let sink = Arc::new(VecBufSink::default());
    replay(&stream, sink.clone()).await.unwrap();

    let buf = sink.inner.lock().await;
    let text = String::from_utf8(buf.clone()).unwrap();
    // Ten frames in, ten JSONL lines out.
    assert_eq!(text.lines().count(), 10, "expected 10 lines, got: {text}");
    assert!(text.contains("security:request_seed"), "{text}");
    assert!(text.contains("security:seed"), "{text}");
    assert!(text.contains("security:send_key"), "{text}");
    assert!(text.contains("security:unlocked"), "{text}");
    assert!(text.contains("coding:write"), "{text}");
    assert!(text.contains("DiagnosticSessionControl"), "{text}");
}
