//! Integration test: spin up a minimal in-process DoIP "server" on localhost
//! that performs the standard routing-activation handshake and echoes UDS
//! requests as positive responses, then drive it with [`meru_doip::DoipClient`].

use std::time::Duration;

use meru_doip::header::{encode_frame, DoipHeader, PayloadType, HEADER_SIZE};
use meru_doip::DoipClient;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

const TESTER: u16 = 0x0E80;
const GATEWAY: u16 = 0x1234;
const ECU: u16 = 0x1A00;

async fn run_server(listener: TcpListener) {
    let (mut sock, _addr) = listener.accept().await.unwrap();

    // ---- Read routing activation request ------------------------------------
    let mut header_buf = [0u8; HEADER_SIZE];
    sock.read_exact(&mut header_buf).await.unwrap();
    let header = DoipHeader::decode(&header_buf).unwrap();
    assert_eq!(header.payload_type, PayloadType::RoutingActivationRequest);
    let mut payload = vec![0u8; header.payload_length as usize];
    sock.read_exact(&mut payload).await.unwrap();
    // tester source = first 2 bytes
    let tester_addr = u16::from_be_bytes([payload[0], payload[1]]);
    assert_eq!(tester_addr, TESTER);

    // ---- Send routing activation response -----------------------------------
    let mut resp_payload = Vec::<u8>::new();
    resp_payload.extend_from_slice(&tester_addr.to_be_bytes());
    resp_payload.extend_from_slice(&GATEWAY.to_be_bytes());
    resp_payload.push(0x10); // routing successfully activated
    resp_payload.extend_from_slice(&[0u8; 4]); // reserved
    let resp_header = DoipHeader::v2019(
        PayloadType::RoutingActivationResponse,
        resp_payload.len() as u32,
    );
    let frame = encode_frame(&resp_header, &resp_payload);
    sock.write_all(&frame).await.unwrap();

    // ---- Loop: read diagnostic messages, echo positive response -------------
    loop {
        if sock.read_exact(&mut header_buf).await.is_err() {
            break;
        }
        let Ok(h) = DoipHeader::decode(&header_buf) else {
            break;
        };
        let mut p = vec![0u8; h.payload_length as usize];
        if sock.read_exact(&mut p).await.is_err() {
            break;
        }
        if h.payload_type != PayloadType::DiagnosticMessage {
            continue;
        }
        let req_uds = &p[4..];
        // Build response: target_addr, source_addr (swapped), UDS+0x40
        let mut out = Vec::<u8>::new();
        out.extend_from_slice(&ECU.to_be_bytes());
        out.extend_from_slice(&TESTER.to_be_bytes());
        let mut uds = req_uds.to_vec();
        uds[0] = uds[0].wrapping_add(0x40);
        out.extend_from_slice(&uds);
        // First send an ACK
        let ack_hdr = DoipHeader::v2019(PayloadType::DiagnosticAck, 5);
        let ack_payload = [
            0,
            0, // tester
            (ECU >> 8) as u8,
            (ECU & 0xFF) as u8, // target
            0x00,               // ack code
        ];
        let _ = sock.write_all(&encode_frame(&ack_hdr, &ack_payload)).await;
        // Then the response itself
        let r_hdr = DoipHeader::v2019(PayloadType::DiagnosticMessage, out.len() as u32);
        sock.write_all(&encode_frame(&r_hdr, &out)).await.unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn doip_handshake_and_uds_round_trip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(run_server(listener));

    let mut client = timeout(
        Duration::from_secs(2),
        DoipClient::connect(addr, TESTER, 0x00),
    )
    .await
    .expect("timeout")
    .expect("connect");
    assert_eq!(client.source_address, TESTER);
    assert_eq!(client.gateway_address, GATEWAY);

    // Read DID 0xF190 — request is 0x22 0xF1 0x90; positive response is 0x62 0xF1 0x90 ...
    let resp = timeout(
        Duration::from_secs(2),
        client.uds_request(ECU, &[0x22, 0xF1, 0x90]),
    )
    .await
    .expect("timeout")
    .expect("uds");
    assert_eq!(resp, vec![0x62, 0xF1, 0x90]);

    // 10 03 -> 50 03
    let resp = timeout(
        Duration::from_secs(2),
        client.uds_request(ECU, &[0x10, 0x03]),
    )
    .await
    .expect("timeout")
    .expect("uds");
    assert_eq!(resp, vec![0x50, 0x03]);
}
