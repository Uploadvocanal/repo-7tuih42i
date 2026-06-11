//! Transparent PostgreSQL TCP tap.
//!
//! The tap listens on a loopback port, accepts the PostgreSQL client (the
//! Xentry / XentryUpdateService process pointed at us instead of the real local
//! server), opens a parallel connection to the upstream PostgreSQL backend, and
//! **relays bytes byte-for-byte in both directions**. While relaying it
//! reassembles complete protocol messages and emits a [`PgEvent`] for each, so a
//! consumer can persist or render them.
//!
//! Like the DoIP MitM it is intentionally read-only — a pure observer. It never
//! rewrites, injects, or blocks traffic, and it never records password / SASL
//! contents (see [`crate::proto`]). If the session upgrades to TLS the tap stops
//! decoding and simply forwards the encrypted stream.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::proto::{decode_startup, decode_typed, PgMessage, Side};
use crate::Result;

/// Upper bound on a single message length; beyond this we assume a desync and
/// stop decoding (still relaying) rather than buffering unboundedly.
const MAX_MESSAGE: usize = 64 << 20;

/// Direction of a relayed chunk, relative to the upstream server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum PgDirection {
    /// Bytes from the client (Xentry / XUS) to the PostgreSQL server.
    ClientToServer,
    /// Bytes from the PostgreSQL server to the client.
    ServerToClient,
}

impl PgDirection {
    fn side(self) -> Side {
        match self {
            PgDirection::ClientToServer => Side::Frontend,
            PgDirection::ServerToClient => Side::Backend,
        }
    }
}

/// A decoded tap event.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PgEvent {
    /// Monotonic sequence assigned by the tap (global across connections).
    pub sequence: u64,
    /// Connection id this event belongs to (one per accepted client pair).
    pub connection: u64,
    /// Direction the bytes travelled.
    pub direction: PgDirection,
    /// Microseconds since the Unix epoch when the event was observed.
    pub timestamp_us: u128,
    /// What was observed.
    pub kind: PgEventKind,
}

/// The interesting flavour of a tap event.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PgEventKind {
    /// A new connection pair was established.
    Connected {
        /// Client (Xentry / XUS) address.
        client_addr: String,
        /// Upstream PostgreSQL address.
        server_addr: String,
    },
    /// A complete protocol message was relayed and decoded.
    Message {
        /// The decoded message.
        msg: PgMessage,
    },
    /// The session upgraded to TLS; decoding stopped, relaying continues.
    Encrypted {
        /// Why decoding stopped.
        reason: String,
    },
    /// Framing desynchronised; decoding stopped, relaying continues.
    Desync {
        /// Why decoding stopped.
        reason: String,
    },
    /// One side closed its read half.
    Disconnected {
        /// The direction whose read side hit EOF.
        side: PgDirection,
    },
}

/// Sink trait for forwarding tap events.
pub trait PgSink: Send + Sync {
    /// Receive one event. Implementations must not panic; errors are swallowed
    /// so a slow/broken sink cannot abort the relay.
    fn record(&self, ev: &PgEvent);
}

/// Stdout sink — handy for quick smoke tests.
#[derive(Debug, Default)]
pub struct PrintlnSink;

impl PgSink for PrintlnSink {
    fn record(&self, ev: &PgEvent) {
        match &ev.kind {
            PgEventKind::Connected {
                client_addr,
                server_addr,
            } => println!(
                "[#{:06}] connected {client_addr} ↔ {server_addr}",
                ev.sequence
            ),
            PgEventKind::Disconnected { side } => {
                println!("[#{:06}] disconnected ({side:?})", ev.sequence);
            }
            PgEventKind::Encrypted { reason } => {
                println!("[#{:06}] encrypted: {reason}", ev.sequence);
            }
            PgEventKind::Desync { reason } => {
                println!("[#{:06}] desync: {reason}", ev.sequence);
            }
            PgEventKind::Message { msg } => {
                println!(
                    "[#{:06}] {:?} {}",
                    ev.sequence,
                    ev.direction,
                    summarise(msg)
                );
            }
        }
    }
}

/// One-line human summary of a message for the stdout sink.
fn summarise(msg: &PgMessage) -> String {
    match msg {
        PgMessage::Startup { parameters, .. } => {
            let kv: Vec<String> = parameters.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("Startup {{ {} }}", kv.join(", "))
        }
        PgMessage::Query { sql } => format!("Query {sql:?}"),
        PgMessage::Parse { statement, sql, .. } => format!("Parse {statement:?} {sql:?}"),
        PgMessage::Bind { param_count, .. } => format!("Bind ({param_count} params)"),
        PgMessage::Execute { portal, max_rows } => format!("Execute {portal:?} max={max_rows}"),
        PgMessage::RowDescription { fields } => format!("RowDescription {fields:?}"),
        PgMessage::DataRow { columns, values } => {
            if values.is_empty() {
                format!("DataRow ({columns} cols)")
            } else {
                let cells: Vec<String> = values
                    .iter()
                    .map(|v| {
                        v.as_deref()
                            .map_or_else(|| "NULL".to_string(), |s| format!("{s:?}"))
                    })
                    .collect();
                format!("DataRow [{}]", cells.join(", "))
            }
        }
        PgMessage::CommandComplete { tag } => format!("CommandComplete {tag:?}"),
        PgMessage::ErrorResponse { fields } => format!("ErrorResponse {fields:?}"),
        PgMessage::Authentication(kind) => format!("Authentication {}", kind.label()),
        PgMessage::ReadyForQuery { status } => format!("ReadyForQuery {status}"),
        other => format!("{other:?}"),
    }
}

/// Tap configuration.
#[derive(Debug, Clone)]
pub struct PgConfig {
    /// Loopback address to listen on (the client is pointed here).
    pub bind: SocketAddr,
    /// Upstream PostgreSQL server to forward to.
    pub upstream: SocketAddr,
    /// Per-direction read buffer size.
    pub read_buf: usize,
    /// Retain `DataRow` cell values (the actual returned table content). When
    /// `false` (default) only the column count is kept.
    pub capture_rows: bool,
}

impl PgConfig {
    /// Build a config with sensible defaults (row capture off).
    #[must_use]
    pub fn new(bind: SocketAddr, upstream: SocketAddr) -> Self {
        Self {
            bind,
            upstream,
            read_buf: 16 << 10,
            capture_rows: false,
        }
    }

    /// Enable / disable capture of `DataRow` cell values.
    #[must_use]
    pub fn with_capture_rows(mut self, capture: bool) -> Self {
        self.capture_rows = capture;
        self
    }
}

fn now_us() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros())
        .unwrap_or(0)
}

/// Per-connection emit context: knows the sink, the shared sequence counter,
/// this connection's id, and whether row capture is enabled.
struct Ctx<'a, S: PgSink> {
    sink: &'a S,
    seq: &'a AtomicU64,
    conn: u64,
    capture_rows: bool,
}

impl<S: PgSink> Ctx<'_, S> {
    fn emit(&self, direction: PgDirection, kind: PgEventKind) {
        let ev = PgEvent {
            sequence: self.seq.fetch_add(1, Ordering::Relaxed),
            connection: self.conn,
            direction,
            timestamp_us: now_us(),
            kind,
        };
        self.sink.record(&ev);
    }
}

/// Run the tap until the listener stops accepting.
pub async fn run_proxy<S: PgSink + 'static>(config: PgConfig, sink: Arc<S>) -> Result<()> {
    let listener = TcpListener::bind(config.bind).await?;
    info!(bind = %config.bind, upstream = %config.upstream, "PostgreSQL tap listening");
    serve(listener, config, sink).await
}

/// Serve a tap on an already-bound listener. Exposed so callers (and tests) can
/// bind their own listener and learn its address before serving.
pub async fn serve<S: PgSink + 'static>(
    listener: TcpListener,
    config: PgConfig,
    sink: Arc<S>,
) -> Result<()> {
    let seq = Arc::new(AtomicU64::new(0));
    let conns = Arc::new(AtomicU64::new(0));

    loop {
        let (client, client_addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "accept failed");
                continue;
            }
        };
        let server = match TcpStream::connect(config.upstream).await {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, addr = %config.upstream, "upstream connect failed");
                continue;
            }
        };
        let server_addr = server.peer_addr().unwrap_or(config.upstream);
        let conn = conns.fetch_add(1, Ordering::Relaxed);
        let sink2 = Arc::clone(&sink);
        let seq2 = Arc::clone(&seq);
        let cfg2 = config.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_pair(
                client,
                server,
                client_addr,
                server_addr,
                sink2,
                seq2,
                conn,
                cfg2,
            )
            .await
            {
                warn!(error = %e, "session ended with error");
            }
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Startup,
    AwaitNegotiate,
    Steady,
    Encrypted,
}

#[allow(clippy::too_many_arguments)]
async fn handle_pair<S: PgSink + 'static>(
    client: TcpStream,
    server: TcpStream,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    sink: Arc<S>,
    seq: Arc<AtomicU64>,
    conn: u64,
    cfg: PgConfig,
) -> Result<()> {
    let ctx = Ctx {
        sink: &*sink,
        seq: &seq,
        conn,
        capture_rows: cfg.capture_rows,
    };
    ctx.emit(
        PgDirection::ClientToServer,
        PgEventKind::Connected {
            client_addr: client_addr.to_string(),
            server_addr: server_addr.to_string(),
        },
    );

    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();
    let mut cbuf = vec![0u8; cfg.read_buf];
    let mut sbuf = vec![0u8; cfg.read_buf];
    let mut c2s: Vec<u8> = Vec::with_capacity(cfg.read_buf);
    let mut s2c: Vec<u8> = Vec::with_capacity(cfg.read_buf);
    let mut phase = Phase::Startup;

    loop {
        tokio::select! {
            r = cr.read(&mut cbuf) => match r {
                Ok(0) => {
                    ctx.emit(PgDirection::ClientToServer,
                        PgEventKind::Disconnected { side: PgDirection::ClientToServer });
                    let _ = sw.shutdown().await;
                    return Ok(());
                }
                Ok(n) => {
                    sw.write_all(&cbuf[..n]).await?;
                    if phase != Phase::Encrypted {
                        c2s.extend_from_slice(&cbuf[..n]);
                        drive(&ctx, &mut phase, &mut c2s, &mut s2c);
                    }
                }
                Err(e) => {
                    debug!(?e, "client read error");
                    let _ = sw.shutdown().await;
                    return Err(e.into());
                }
            },
            r = sr.read(&mut sbuf) => match r {
                Ok(0) => {
                    ctx.emit(PgDirection::ServerToClient,
                        PgEventKind::Disconnected { side: PgDirection::ServerToClient });
                    let _ = cw.shutdown().await;
                    return Ok(());
                }
                Ok(n) => {
                    cw.write_all(&sbuf[..n]).await?;
                    if phase != Phase::Encrypted {
                        s2c.extend_from_slice(&sbuf[..n]);
                        drive(&ctx, &mut phase, &mut c2s, &mut s2c);
                    }
                }
                Err(e) => {
                    debug!(?e, "server read error");
                    let _ = cw.shutdown().await;
                    return Err(e.into());
                }
            },
        }
    }
}

/// Pull as many complete messages as possible out of the buffers, advancing the
/// shared phase. Emits a [`PgEvent`] per message and on phase transitions.
fn drive<S: PgSink>(ctx: &Ctx<'_, S>, phase: &mut Phase, c2s: &mut Vec<u8>, s2c: &mut Vec<u8>) {
    loop {
        let progressed = match *phase {
            Phase::Startup => step_startup(ctx, phase, c2s),
            Phase::AwaitNegotiate => step_negotiate(ctx, phase, c2s, s2c),
            Phase::Steady => {
                let a = step_steady(ctx, PgDirection::ClientToServer, c2s, phase);
                // re-check phase: a desync flips us to Encrypted.
                let b = if *phase == Phase::Steady {
                    step_steady(ctx, PgDirection::ServerToClient, s2c, phase)
                } else {
                    false
                };
                a || b
            }
            Phase::Encrypted => {
                c2s.clear();
                s2c.clear();
                false
            }
        };
        if !progressed {
            break;
        }
    }
}

fn step_startup<S: PgSink>(ctx: &Ctx<'_, S>, phase: &mut Phase, c2s: &mut Vec<u8>) -> bool {
    if c2s.len() < 4 {
        return false;
    }
    let len = u32::from_be_bytes([c2s[0], c2s[1], c2s[2], c2s[3]]) as usize;
    if !(8..=MAX_MESSAGE).contains(&len) {
        ctx.emit(
            PgDirection::ClientToServer,
            PgEventKind::Desync {
                reason: format!("implausible startup length {len}"),
            },
        );
        *phase = Phase::Encrypted;
        return true;
    }
    if c2s.len() < len {
        return false;
    }
    let body = c2s[4..len].to_vec();
    c2s.drain(..len);
    if let Some(msg) = decode_startup(&body) {
        let next = match &msg {
            PgMessage::SslRequest | PgMessage::GssEncRequest => Some(Phase::AwaitNegotiate),
            PgMessage::Startup { .. } => Some(Phase::Steady),
            _ => None,
        };
        ctx.emit(PgDirection::ClientToServer, PgEventKind::Message { msg });
        if let Some(p) = next {
            *phase = p;
        }
    }
    true
}

fn step_negotiate<S: PgSink>(
    ctx: &Ctx<'_, S>,
    phase: &mut Phase,
    c2s: &mut Vec<u8>,
    s2c: &mut Vec<u8>,
) -> bool {
    if s2c.is_empty() {
        return false;
    }
    let b = s2c[0];
    s2c.drain(..1);
    let accepted = b == b'S' || b == b'G';
    ctx.emit(
        PgDirection::ServerToClient,
        PgEventKind::Message {
            msg: PgMessage::NegotiateResponse { accepted },
        },
    );
    if accepted {
        ctx.emit(
            PgDirection::ServerToClient,
            PgEventKind::Encrypted {
                reason: "TLS/GSS negotiation accepted".to_string(),
            },
        );
        c2s.clear();
        s2c.clear();
        *phase = Phase::Encrypted;
    } else {
        // Rejected: the client falls back to a plaintext StartupMessage.
        *phase = Phase::Startup;
    }
    true
}

fn step_steady<S: PgSink>(
    ctx: &Ctx<'_, S>,
    direction: PgDirection,
    buf: &mut Vec<u8>,
    phase: &mut Phase,
) -> bool {
    if buf.len() < 5 {
        return false;
    }
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if !(4..=MAX_MESSAGE).contains(&len) {
        ctx.emit(
            direction,
            PgEventKind::Desync {
                reason: format!("implausible message length {len}"),
            },
        );
        *phase = Phase::Encrypted;
        return true;
    }
    let total = 1 + len;
    if buf.len() < total {
        return false;
    }
    let tag = buf[0];
    let body = buf[5..total].to_vec();
    buf.drain(..total);
    let mut msg = decode_typed(direction.side(), tag, &body);
    if !ctx.capture_rows {
        if let PgMessage::DataRow { values, .. } = &mut msg {
            values.clear();
        }
    }
    ctx.emit(direction, PgEventKind::Message { msg });
    true
}
