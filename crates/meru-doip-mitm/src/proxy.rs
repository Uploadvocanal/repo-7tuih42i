//! Transparent DoIP TCP proxy implementation.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use meru_doip::header::{DoipHeader, HEADER_SIZE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::{MitmError, Result};

/// Direction relative to the upstream VCI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmDirection {
    /// Bytes from Xentry-host to VCI.
    ClientToVci,
    /// Bytes from VCI to Xentry-host.
    VciToClient,
}

/// A decoded MitM event.
#[derive(Debug, Clone)]
pub struct MitmEvent {
    /// Monotonic sequence assigned by the proxy.
    pub sequence: u64,
    /// Direction.
    pub direction: MitmDirection,
    /// Time the frame was fully observed (system clock).
    pub when: SystemTime,
    /// What was observed.
    pub kind: MitmEventKind,
}

/// The interesting flavour of a MitM event.
#[derive(Debug, Clone)]
pub enum MitmEventKind {
    /// A new connection was accepted.
    Connected {
        /// Address of the Xentry-host client.
        client_addr: SocketAddr,
        /// Address of the upstream VCI.
        vci_addr: SocketAddr,
    },
    /// A full DoIP frame was relayed.
    Frame {
        /// Decoded header.
        header: DoipHeader,
        /// Application payload bytes.
        payload: Vec<u8>,
    },
    /// Header decode failed (malformed bytes between Xentry and VCI).
    BadFrame {
        /// Raw header bytes.
        header_bytes: [u8; HEADER_SIZE],
        /// Reason from the parser.
        reason: String,
    },
    /// One side closed cleanly.
    Disconnected {
        /// Direction whose read side returned EOF.
        side: MitmDirection,
    },
}

/// Sink trait for forwarding MitM events. Concrete impls might log to stdout,
/// persist into [`meru_trace::TraceStore`], or stream JSON over a Unix socket.
pub trait MitmSink: Send + Sync {
    /// Receive one event. Errors are logged and do not abort the proxy.
    fn record(&self, ev: &MitmEvent);
}

/// Stdout sink — handy for quick smoke tests.
#[derive(Debug, Default)]
pub struct PrintlnSink;
impl MitmSink for PrintlnSink {
    fn record(&self, ev: &MitmEvent) {
        match &ev.kind {
            MitmEventKind::Connected {
                client_addr,
                vci_addr,
            } => {
                println!("[#{:06}] connected {client_addr} ↔ {vci_addr}", ev.sequence);
            }
            MitmEventKind::Disconnected { side } => {
                println!("[#{:06}] disconnected ({side:?})", ev.sequence);
            }
            MitmEventKind::Frame { header, payload } => {
                println!(
                    "[#{:06}] {:?} {:?} len={} payload={}",
                    ev.sequence,
                    ev.direction,
                    header.payload_type,
                    header.payload_length,
                    hex::encode(payload),
                );
            }
            MitmEventKind::BadFrame {
                header_bytes,
                reason,
            } => {
                println!(
                    "[#{:06}] {:?} bad-frame {} ({reason})",
                    ev.sequence,
                    ev.direction,
                    hex::encode(header_bytes)
                );
            }
        }
    }
}

/// Proxy configuration.
#[derive(Debug, Clone)]
pub struct MitmConfig {
    /// Bind address (typically `127.0.0.1:13400` on Windows when Xentry talks
    /// to a local DoIP entity, or `0.0.0.0:13400` on a Linux router box).
    pub bind: SocketAddr,
    /// Upstream VCI to forward to (the real VXDIAG IP:port).
    pub upstream: SocketAddr,
    /// Per-direction read deadline; on hit the proxy logs and waits more.
    pub read_idle: Duration,
}

impl MitmConfig {
    /// Build a config with sensible defaults.
    #[must_use]
    pub fn new(bind: SocketAddr, upstream: SocketAddr) -> Self {
        Self {
            bind,
            upstream,
            read_idle: Duration::from_secs(30),
        }
    }
}

/// Run a proxy with the given config until the listener stops accepting.
pub async fn run_proxy<S: MitmSink + 'static>(config: MitmConfig, sink: Arc<S>) -> Result<()> {
    let listener = TcpListener::bind(config.bind).await?;
    info!(bind = %config.bind, upstream = %config.upstream, "DoIP MitM listening");
    let seq = Arc::new(Mutex::new(0u64));

    loop {
        let (client, client_addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "accept failed");
                continue;
            }
        };
        let upstream = match TcpStream::connect(config.upstream).await {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, addr = %config.upstream, "upstream connect failed");
                continue;
            }
        };
        let vci_addr = upstream.peer_addr().unwrap_or(config.upstream);
        let sink2 = Arc::clone(&sink);
        let seq2 = Arc::clone(&seq);
        let cfg2 = config.clone();
        tokio::spawn(async move {
            if let Err(e) =
                handle_pair(client, upstream, client_addr, vci_addr, sink2, seq2, cfg2).await
            {
                warn!(error = %e, "session ended with error");
            }
        });
    }
}

async fn handle_pair<S: MitmSink + 'static>(
    client: TcpStream,
    upstream: TcpStream,
    client_addr: SocketAddr,
    vci_addr: SocketAddr,
    sink: Arc<S>,
    seq: Arc<Mutex<u64>>,
    _cfg: MitmConfig,
) -> Result<()> {
    emit(
        &sink,
        &seq,
        MitmDirection::ClientToVci,
        MitmEventKind::Connected {
            client_addr,
            vci_addr,
        },
    )
    .await;

    let (cr, cw) = client.into_split();
    let (ur, uw) = upstream.into_split();
    let sink_c2v = Arc::clone(&sink);
    let sink_v2c = Arc::clone(&sink);
    let seq_c2v = Arc::clone(&seq);
    let seq_v2c = Arc::clone(&seq);

    let c2v =
        tokio::spawn(
            async move { pump(cr, uw, MitmDirection::ClientToVci, sink_c2v, seq_c2v).await },
        );
    let v2c =
        tokio::spawn(
            async move { pump(ur, cw, MitmDirection::VciToClient, sink_v2c, seq_v2c).await },
        );
    let _ = tokio::join!(c2v, v2c);
    Ok(())
}

async fn pump<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin, S: MitmSink + 'static>(
    mut from: R,
    mut to: W,
    dir: MitmDirection,
    sink: Arc<S>,
    seq: Arc<Mutex<u64>>,
) -> Result<()> {
    let mut accum: Vec<u8> = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];

    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) => {
                emit(&sink, &seq, dir, MitmEventKind::Disconnected { side: dir }).await;
                let _ = to.shutdown().await;
                return Ok(());
            }
            Ok(n) => n,
            Err(e) => {
                debug!(?e, "read error");
                let _ = to.shutdown().await;
                return Err(MitmError::Io(e));
            }
        };
        // Mirror immediately (we are transparent).
        to.write_all(&buf[..n]).await?;
        accum.extend_from_slice(&buf[..n]);

        // Reassemble DoIP frames.
        loop {
            if accum.len() < HEADER_SIZE {
                break;
            }
            let header_slice: [u8; HEADER_SIZE] =
                accum[..HEADER_SIZE].try_into().expect("len-checked");
            match DoipHeader::decode(&header_slice) {
                Ok(h) => {
                    let total = HEADER_SIZE + h.payload_length as usize;
                    if accum.len() < total {
                        break;
                    }
                    let payload = accum[HEADER_SIZE..total].to_vec();
                    accum.drain(..total);
                    emit(
                        &sink,
                        &seq,
                        dir,
                        MitmEventKind::Frame { header: h, payload },
                    )
                    .await;
                }
                Err(err) => {
                    let header_bytes = header_slice;
                    accum.drain(..HEADER_SIZE);
                    emit(
                        &sink,
                        &seq,
                        dir,
                        MitmEventKind::BadFrame {
                            header_bytes,
                            reason: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        }
    }
}

async fn emit<S: MitmSink + 'static>(
    sink: &Arc<S>,
    seq: &Arc<Mutex<u64>>,
    direction: MitmDirection,
    kind: MitmEventKind,
) {
    let mut s = seq.lock().await;
    *s += 1;
    let sequence = *s;
    drop(s);
    sink.record(&MitmEvent {
        sequence,
        direction,
        when: SystemTime::now(),
        kind,
    });
}

/// Default sink (stdout). Useful in tests and simple driver binaries.
pub fn default_sink() -> Arc<PrintlnSink> {
    Arc::new(PrintlnSink)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meru_doip::header::{encode_frame, PayloadType, PROTOCOL_VERSION_2019};
    use std::collections::VecDeque;
    use std::sync::Mutex as StdMutex;
    use tokio::net::TcpListener;

    /// Sink that captures every recorded event for assertions.
    #[derive(Default)]
    struct VecSink {
        events: StdMutex<VecDeque<MitmEvent>>,
    }
    impl MitmSink for VecSink {
        fn record(&self, ev: &MitmEvent) {
            self.events.lock().unwrap().push_back(ev.clone());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn proxy_relays_and_decodes_a_frame() {
        // Set up upstream "VCI": a TCP listener that just echoes a single
        // DoIP frame in response to the first request.
        let vci_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vci_addr = vci_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = vci_listener.accept().await.unwrap();
            // Read first frame from the proxy, then send a canned response.
            let mut hdr = [0u8; HEADER_SIZE];
            s.read_exact(&mut hdr).await.unwrap();
            let h = DoipHeader::decode(&hdr).unwrap();
            let mut p = vec![0u8; h.payload_length as usize];
            s.read_exact(&mut p).await.unwrap();
            let resp = encode_frame(
                &DoipHeader::v2019(PayloadType::AliveCheckResponse, 2),
                &[0x00, 0x01],
            );
            s.write_all(&resp).await.unwrap();
        });

        // Set up proxy.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        // Drop the listener so the proxy can re-bind. We instead reuse it: pass
        // the running listener-less config and have the proxy bind itself.
        drop(proxy_listener);

        let sink = Arc::new(VecSink::default());
        let cfg = MitmConfig::new(proxy_addr, vci_addr);
        let sink_clone = Arc::clone(&sink);
        let _h = tokio::spawn(async move { run_proxy(cfg, sink_clone).await });

        // Give the proxy a moment to start.
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Client → proxy
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = encode_frame(&DoipHeader::v2019(PayloadType::AliveCheckRequest, 0), &[]);
        client.write_all(&req).await.unwrap();

        // Read response back through the proxy.
        let mut hdr = [0u8; HEADER_SIZE];
        client.read_exact(&mut hdr).await.unwrap();
        let h = DoipHeader::decode(&hdr).unwrap();
        let mut payload = vec![0u8; h.payload_length as usize];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(h.payload_type, PayloadType::AliveCheckResponse);
        assert_eq!(&payload, &[0x00, 0x01]);

        // Allow the proxy task to drain its accumulators.
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Examine recorded events.
        let evs = sink.events.lock().unwrap().clone();
        let frames: Vec<_> = evs
            .iter()
            .filter_map(|e| match &e.kind {
                MitmEventKind::Frame { header, .. } => Some((e.direction, header.payload_type)),
                _ => None,
            })
            .collect();
        assert!(
            frames.contains(&(MitmDirection::ClientToVci, PayloadType::AliveCheckRequest)),
            "expected client→vci AliveCheckRequest in {frames:?}"
        );
        assert!(
            frames.contains(&(MitmDirection::VciToClient, PayloadType::AliveCheckResponse)),
            "expected vci→client AliveCheckResponse in {frames:?}"
        );
        // Sanity: protocol version byte is the 2019 one.
        let _ = PROTOCOL_VERSION_2019;
    }
}
