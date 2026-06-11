//! End-to-end test: drive a real client through the tap to a fake PostgreSQL
//! backend and assert the relayed bytes are decoded into events.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use meru_pgwire::proxy::{serve, PgConfig, PgEvent, PgEventKind, PgSink};
use meru_pgwire::PgMessage;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Default)]
struct CollectSink {
    events: Mutex<Vec<PgEvent>>,
}

impl std::fmt::Debug for CollectSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CollectSink").finish_non_exhaustive()
    }
}

impl PgSink for CollectSink {
    fn record(&self, ev: &PgEvent) {
        self.events.lock().unwrap().push(ev.clone());
    }
}

fn typed(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let len = (body.len() + 4) as i32;
    v.extend_from_slice(&len.to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn startup(params: &[(&str, &str)]) -> Vec<u8> {
    let mut body = 196_608u32.to_be_bytes().to_vec();
    for (k, v) in params {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let len = (body.len() + 4) as i32;
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

#[tokio::test]
async fn tap_decodes_a_full_query_round_trip() {
    // Fake upstream PostgreSQL backend.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        let mut buf = [0u8; 4096];

        // Read the startup message, reply auth-ok + ready-for-query.
        let _ = sock.read(&mut buf).await.unwrap();
        sock.write_all(&typed(b'R', &0u32.to_be_bytes()))
            .await
            .unwrap();
        sock.write_all(&typed(b'Z', b"I")).await.unwrap();

        // Read the query, reply RowDescription + DataRow + CommandComplete + RFQ.
        let _ = sock.read(&mut buf).await.unwrap();
        let mut rd = 1i16.to_be_bytes().to_vec();
        rd.extend_from_slice(b"id");
        rd.push(0);
        rd.extend_from_slice(&0i32.to_be_bytes());
        rd.extend_from_slice(&0i16.to_be_bytes());
        rd.extend_from_slice(&23u32.to_be_bytes());
        rd.extend_from_slice(&4i16.to_be_bytes());
        rd.extend_from_slice(&(-1i32).to_be_bytes());
        rd.extend_from_slice(&0i16.to_be_bytes());
        sock.write_all(&typed(b'T', &rd)).await.unwrap();

        let mut dr = 1i16.to_be_bytes().to_vec();
        dr.extend_from_slice(&1i32.to_be_bytes());
        dr.extend_from_slice(b"7");
        sock.write_all(&typed(b'D', &dr)).await.unwrap();

        sock.write_all(&typed(b'C', b"SELECT 1\0")).await.unwrap();
        sock.write_all(&typed(b'Z', b"I")).await.unwrap();

        // Drain until the client goes away.
        let _ = sock.read(&mut buf).await;
    });

    // Tap, on its own bound listener so we know its address.
    let tap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap.local_addr().unwrap();
    let sink = Arc::new(CollectSink::default());
    let sink2 = Arc::clone(&sink);
    tokio::spawn(async move {
        let cfg = PgConfig::new(tap_addr, upstream_addr);
        let _ = serve(tap, cfg, sink2).await;
    });

    // Client speaks to the tap.
    let mut client = TcpStream::connect(tap_addr).await.unwrap();
    client
        .write_all(&startup(&[("user", "xfernow"), ("database", "xfernow")]))
        .await
        .unwrap();
    let mut buf = [0u8; 4096];
    let _ = client.read(&mut buf).await.unwrap(); // auth-ok + rfq

    let mut q = b"SELECT id FROM deviceinfov2".to_vec();
    q.push(0);
    client.write_all(&typed(b'Q', &q)).await.unwrap();
    // Read the response so the tap observes the backend bytes.
    let _ = client.read(&mut buf).await.unwrap();

    tokio::time::sleep(Duration::from_millis(150)).await;
    drop(client);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let events = sink.events.lock().unwrap();
    let msgs: Vec<&PgMessage> = events
        .iter()
        .filter_map(|e| match &e.kind {
            PgEventKind::Message { msg } => Some(msg),
            _ => None,
        })
        .collect();

    assert!(
        events
            .iter()
            .any(|e| matches!(e.kind, PgEventKind::Connected { .. })),
        "expected a Connected event"
    );
    assert!(
        msgs.iter().any(|m| matches!(m, PgMessage::Startup { .. })),
        "expected Startup, got {msgs:?}"
    );
    assert!(
        msgs.iter()
            .any(|m| m.sql_text() == Some("SELECT id FROM deviceinfov2")),
        "expected the simple Query, got {msgs:?}"
    );
    assert!(
        msgs.iter()
            .any(|m| matches!(m, PgMessage::RowDescription { .. })),
        "expected RowDescription, got {msgs:?}"
    );
    assert!(
        msgs.iter()
            .any(|m| matches!(m, PgMessage::CommandComplete { tag } if tag == "SELECT 1")),
        "expected CommandComplete, got {msgs:?}"
    );
}
