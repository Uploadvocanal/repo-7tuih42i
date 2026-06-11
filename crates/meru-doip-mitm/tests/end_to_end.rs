//! End-to-end integration test: DoIP MitM proxy → WireFormatSink → meru-analyzer.
//!
//! Drives the entire data path that production would run:
//!
//! 1. A mock VCI ("VXDIAG in C6 emulation mode") listens on an OS-assigned
//!    TCP port and responds to a single DoIP `DiagnosticMessage` with a
//!    positive UDS response.
//! 2. The `meru-doip-mitm` proxy listens on a second port and forwards traffic
//!    to the mock VCI byte-for-byte. Every event is delivered to a
//!    [`WireFormatSink`] that streams analyzer wire frames into a Tokio
//!    duplex.
//! 3. A `meru-analyzer::ingest::run_ingest` task reads the other end of the
//!    duplex and pushes decoded events into a `VecBufSink`.
//! 4. A test client speaks raw DoIP towards the proxy and the test asserts
//!    that the analyzer has logged both the request and the response.

use std::sync::Arc;
use std::time::Duration;

use meru_analyzer::ingest::run_ingest;
use meru_analyzer::report::ReportSink;
use meru_analyzer::session::SessionEvent;
use meru_analyzer::wire::TraceFrame;
use meru_doip::header::{
    encode_diagnostic_message, encode_frame, DoipHeader, PayloadType, HEADER_SIZE,
};
use meru_doip_mitm::{run_proxy, MitmConfig, WireFormatSink};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

#[derive(Default)]
struct CollectSink {
    lines: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl ReportSink for CollectSink {
    async fn record(
        &self,
        frame: &TraceFrame,
        event: Option<&SessionEvent>,
    ) -> meru_analyzer::Result<()> {
        let mut lines = self.lines.lock().await;
        let tag = event.and_then(|e| e.tag).unwrap_or("");
        let svc = event.map(|e| e.uds.service).unwrap_or("");
        lines.push(format!(
            "ch={:08X} dir={:?} svc={} tag={} hex={}",
            frame.channel_id,
            frame.direction,
            svc,
            tag,
            hex::encode(&frame.data)
        ));
        Ok(())
    }
}

async fn run_mock_vci(listener: TcpListener) {
    let (mut sock, _) = listener.accept().await.unwrap();
    // Read one DoIP frame (HEADER_SIZE + payload_length).
    let mut hdr_buf = [0u8; HEADER_SIZE];
    sock.read_exact(&mut hdr_buf).await.unwrap();
    let hdr = DoipHeader::decode(&hdr_buf).unwrap();
    let mut payload = vec![0u8; hdr.payload_length as usize];
    sock.read_exact(&mut payload).await.unwrap();
    assert_eq!(hdr.payload_type, PayloadType::DiagnosticMessage);
    assert_eq!(&payload[..4], &[0x0E, 0x80, 0x12, 0x34]); // source/target
    assert_eq!(&payload[4..], &[0x10, 0x03]);
    // Respond with positive UDS response (DSC subsession bytes are not
    // important for this test).
    let resp_payload =
        encode_diagnostic_message(0x1234, 0x0E80, &[0x50, 0x03, 0x00, 0x32, 0x01, 0xF4]);
    let resp_hdr = DoipHeader::v2019(
        PayloadType::DiagnosticMessage,
        u32::try_from(resp_payload.len()).unwrap(),
    );
    let resp = encode_frame(&resp_hdr, &resp_payload);
    sock.write_all(&resp).await.unwrap();
    let _ = sock.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doip_mitm_to_analyzer_full_loop() {
    // Pre-bind both listeners so we have stable, non-conflicting ports.
    let vci_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vci_addr = vci_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    drop(proxy_listener); // run_proxy needs the address, not the listener

    // Start mock VCI.
    let vci_task = tokio::spawn(run_mock_vci(vci_listener));

    // Wire up the analyzer side via a duplex.
    let (writer, reader) = tokio::io::duplex(16 * 1024);
    let sink = Arc::new(CollectSink::default());
    let ingest_task = {
        let sink = Arc::clone(&sink);
        tokio::spawn(async move {
            let _ = run_ingest(reader, sink, None).await;
        })
    };

    // Spin up the proxy with our WireFormatSink wrapping the duplex writer.
    let proxy_sink = WireFormatSink::new(writer);
    let cfg = MitmConfig::new(proxy_addr, vci_addr);
    let proxy_task = tokio::spawn(async move {
        let _ = run_proxy(cfg, proxy_sink).await;
    });

    // Retry connect until the proxy is ready (avoids racing the bind).
    let mut client = None;
    for _ in 0..50 {
        match TcpStream::connect(proxy_addr).await {
            Ok(s) => {
                client = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let mut client = client.expect("proxy never became reachable");
    let req_payload = encode_diagnostic_message(0x0E80, 0x1234, &[0x10, 0x03]);
    let req_hdr = DoipHeader::v2019(
        PayloadType::DiagnosticMessage,
        u32::try_from(req_payload.len()).unwrap(),
    );
    let req_frame = encode_frame(&req_hdr, &req_payload);
    client.write_all(&req_frame).await.unwrap();

    // Drain the proxy response.
    let mut resp_hdr = [0u8; HEADER_SIZE];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut resp_hdr))
        .await
        .expect("response header timed out")
        .unwrap();
    let resp_h = DoipHeader::decode(&resp_hdr).unwrap();
    let mut resp_body = vec![0u8; resp_h.payload_length as usize];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut resp_body))
        .await
        .expect("response body timed out")
        .unwrap();
    assert_eq!(&resp_body[4..6], &[0x50, 0x03]); // positive DSC response
    drop(client);

    // Wait for the analyzer to drain everything.
    tokio::time::sleep(Duration::from_millis(150)).await;
    proxy_task.abort();
    ingest_task.abort();
    let _ = vci_task.await;

    let lines = sink.lines.lock().await;
    let dump = lines.join("\n");
    assert!(
        dump.contains("svc=DiagnosticSessionControl"),
        "missing DSC in: {dump}"
    );
    assert!(
        dump.contains("tag=session:enter"),
        "missing session:enter tag in: {dump}"
    );
    // Two diagnostic-message frames: one ClientToEcu (request) and one
    // EcuToClient (response).
    let dm_count = lines
        .iter()
        .filter(|l| l.contains("svc=DiagnosticSessionControl"))
        .count();
    assert!(dm_count >= 2, "expected ≥2 DSC events, got: {dump}");
}
