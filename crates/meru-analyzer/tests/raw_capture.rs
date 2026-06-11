//! Verify the raw-capture tee: bytes read off the transport are mirrored
//! verbatim to the capture sink, producing a file that `replay` can re-ingest
//! and reproduce the exact same records. This is the durable-analysis contract
//! the user relies on (capture on hardware -> hand one file back -> re-analyze).

use std::sync::Arc;

use meru_analyzer::bundle::{encode_header, CaptureManifest};
use meru_analyzer::ingest::{replay, replay_auto, run_ingest};
use meru_analyzer::report::ReportSink;
use meru_analyzer::session::SessionEvent;
use meru_analyzer::wire::{FrameDirection, FrameKind, TraceFrame, MAGIC, VERSION};

fn encode_frame(
    kind: FrameKind,
    dir: FrameDirection,
    channel: u32,
    data: &[u8],
    ts: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + data.len());
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(VERSION);
    out.push(kind as u8);
    out.push(dir as u8);
    out.push(0);
    out.extend_from_slice(&ts.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // device id
    out.extend_from_slice(&channel.to_le_bytes()); // channel id
    out.extend_from_slice(&6u32.to_le_bytes()); // protocol id
    out.extend_from_slice(&0u32.to_le_bytes()); // rx_status
    out.extend_from_slice(&0u32.to_le_bytes()); // tx_flags
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out
}

#[derive(Default)]
struct CountSink {
    count: tokio::sync::Mutex<usize>,
    manifest_source: tokio::sync::Mutex<Option<String>>,
}

#[async_trait::async_trait]
impl ReportSink for CountSink {
    async fn record(
        &self,
        _frame: &TraceFrame,
        _event: Option<&SessionEvent>,
    ) -> meru_analyzer::Result<()> {
        *self.count.lock().await += 1;
        Ok(())
    }

    async fn record_manifest(&self, manifest: &CaptureManifest) -> meru_analyzer::Result<()> {
        *self.manifest_source.lock().await = Some(manifest.source.clone());
        Ok(())
    }
}

fn sample_stream() -> Vec<u8> {
    let mut stream = Vec::<u8>::new();
    stream.extend(encode_frame(
        FrameKind::FileOpen,
        FrameDirection::ClientToEcu,
        0,
        br"D:\Xentry\smr\W223\IC_223.smr-d",
        1,
    ));
    stream.extend(encode_frame(
        FrameKind::WriteMsg,
        FrameDirection::ClientToEcu,
        1,
        &[0x10, 0x03],
        2,
    ));
    stream.extend(encode_frame(
        FrameKind::ReadMsg,
        FrameDirection::EcuToClient,
        1,
        &[0x50, 0x03],
        3,
    ));
    stream
}

#[tokio::test]
async fn raw_capture_is_byte_identical_and_replayable() {
    // A mixed stream: a host FileOpen frame plus a UDS request/response.
    let stream = sample_stream();

    let dir = std::env::temp_dir().join(format!("meru_raw_capture_{}", std::process::id()));
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let cap_path = dir.join("capture.bin");

    // Ingest the stream while teeing raw bytes to the capture file.
    {
        let cap = tokio::fs::File::create(&cap_path).await.unwrap();
        let sink = Arc::new(CountSink::default());
        run_ingest(&stream[..], Arc::clone(&sink), Some(Box::new(cap)))
            .await
            .unwrap();
        assert_eq!(
            *sink.count.lock().await,
            3,
            "expected 3 records on first pass"
        );
    }

    // The capture must be a verbatim copy of what arrived on the transport.
    let captured = tokio::fs::read(&cap_path).await.unwrap();
    assert_eq!(captured, stream, "raw capture must be byte-identical");

    // Replaying the capture must reproduce the same number of records.
    let sink2 = Arc::new(CountSink::default());
    replay(&captured, Arc::clone(&sink2)).await.unwrap();
    assert_eq!(
        *sink2.count.lock().await,
        3,
        "replay must reproduce all records"
    );

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn cmcap_bundle_round_trips_through_replay_auto() {
    // A `.cmcap` bundle == self-describing header + the exact raw frame stream.
    // `replay_auto` must surface the manifest and reproduce every frame.
    let frames = sample_stream();
    let manifest = CaptureManifest::now("tcp 127.0.0.1:13401", Some("xentry session".into()));

    let mut bundle = encode_header(&manifest);
    bundle.extend_from_slice(&frames);

    let sink = Arc::new(CountSink::default());
    replay_auto(&bundle, Arc::clone(&sink)).await.unwrap();

    assert_eq!(
        *sink.count.lock().await,
        3,
        "bundle replay must reproduce all frames"
    );
    assert_eq!(
        sink.manifest_source.lock().await.as_deref(),
        Some("tcp 127.0.0.1:13401"),
        "bundle manifest must be surfaced before frames"
    );

    // A legacy plain-raw capture (no header) still replays via the same entry.
    let sink2 = Arc::new(CountSink::default());
    replay_auto(&frames, Arc::clone(&sink2)).await.unwrap();
    assert_eq!(*sink2.count.lock().await, 3, "plain raw still replays");
    assert!(
        sink2.manifest_source.lock().await.is_none(),
        "no manifest for a header-less capture"
    );
}
