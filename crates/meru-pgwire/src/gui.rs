//! Local web GUI that automates the PostgreSQL tap and renders the structured
//! read model in a browser.
//!
//! It is a tiny, dependency-light HTTP/1.1 + Server-Sent-Events server built
//! directly on `tokio` (no web framework), exposing:
//!
//! * `GET  /`              — the single-page UI (embedded);
//! * `GET  /api/state`     — tap status + defaults;
//! * `GET  /api/discover`  — auto-discover local PostgreSQL listeners;
//! * `POST /api/tap/start` — start the loopback tap (`{bind, upstream, rows}`);
//! * `POST /api/tap/stop`  — stop the tap;
//! * `POST /api/clear`     — reset the structured read model;
//! * `GET  /api/snapshot`  — the structured sessions / statements / tables;
//! * `GET  /api/events`    — live SSE stream of decoded events;
//! * `POST /api/log`       — parse a server log file (`{path}`).
//!
//! Everything stays read-only: the GUI only ever starts the same passive tap
//! and offline parsers exposed on the CLI.

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::logparse::parse_bytes;
use crate::proxy::{serve, PgConfig, PgEvent, PgSink};
use crate::session::SessionStore;

const INDEX_HTML: &str = include_str!("gui_index.html");

/// A discovered local TCP listener (candidate PostgreSQL endpoint).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Candidate {
    /// Local listening address (`host:port`).
    pub addr: String,
    /// Owning process id.
    pub pid: u32,
    /// Process image name, if resolved.
    pub process: Option<String>,
    /// `true` when the owning process looks like PostgreSQL.
    pub likely_postgres: bool,
    /// `true` when bound to a loopback address.
    pub loopback: bool,
}

/// Running-tap bookkeeping.
#[derive(Debug)]
struct TapTask {
    handle: JoinHandle<()>,
    bind: SocketAddr,
    upstream: SocketAddr,
    capture_rows: bool,
}

/// Shared GUI state.
#[derive(Debug)]
pub struct GuiState {
    store: Arc<SessionStore>,
    tx: broadcast::Sender<String>,
    tap: Mutex<Option<TapTask>>,
    default_upstream: SocketAddr,
    default_bind: SocketAddr,
}

/// A [`PgSink`] that feeds both the structured store and the live SSE channel.
#[derive(Debug)]
struct GuiSink {
    store: Arc<SessionStore>,
    tx: broadcast::Sender<String>,
}

impl PgSink for GuiSink {
    fn record(&self, ev: &PgEvent) {
        self.store.record(ev);
        if let Ok(line) = serde_json::to_string(ev) {
            let _ = self.tx.send(line);
        }
    }
}

/// Run the GUI HTTP server until the listener stops.
pub async fn run_gui(
    addr: SocketAddr,
    default_upstream: SocketAddr,
    default_rows: bool,
) -> Result<()> {
    let (tx, _rx) = broadcast::channel::<String>(2048);
    let default_bind: SocketAddr = "127.0.0.1:55432".parse().expect("static addr");
    let state = Arc::new(GuiState {
        store: Arc::new(SessionStore::new()),
        tx,
        tap: Mutex::new(None),
        default_upstream,
        default_bind,
    });
    let _ = default_rows; // surfaced to the UI as a default toggle value below.

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind GUI server on {addr}"))?;
    let actual = listener.local_addr().unwrap_or(addr);
    info!(%actual, "meru pg gui listening");
    println!("meru pg gui — open http://{actual}/ in a browser");

    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "gui accept failed");
                continue;
            }
        };
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, state, default_rows).await {
                warn!(error = %e, "gui connection error");
            }
        });
    }
}

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
}

async fn read_request(stream: &mut TcpStream) -> Result<Option<Request>> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(None);
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let raw_path = parts.next().unwrap_or_default().to_string();
    let path = raw_path.split('?').next().unwrap_or(&raw_path).to_string();

    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some(v) = trimmed
            .split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map(|(_, v)| v.trim())
        {
            content_length = v.parse().unwrap_or(0);
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).await?;
    }
    Ok(Some(Request { method, path, body }))
}

async fn handle_conn(
    mut stream: TcpStream,
    state: Arc<GuiState>,
    default_rows: bool,
) -> Result<()> {
    let Some(req) = read_request(&mut stream).await? else {
        return Ok(());
    };

    // The live event stream keeps the socket open; everything else is a single
    // buffered response.
    if req.method == "GET" && req.path == "/api/events" {
        return stream_events(stream, &state).await;
    }

    let (status, content_type, body) = route(&req, &state, default_rows).await;
    write_response(&mut stream, status, content_type, &body).await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct StartBody {
    bind: Option<String>,
    upstream: String,
    #[serde(default)]
    rows: bool,
}

#[derive(Debug, Deserialize)]
struct LogBody {
    path: String,
}

async fn route(
    req: &Request,
    state: &Arc<GuiState>,
    default_rows: bool,
) -> (&'static str, &'static str, Vec<u8>) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/" | "/index.html") => (
            "200 OK",
            "text/html; charset=utf-8",
            INDEX_HTML.as_bytes().to_vec(),
        ),
        ("GET", "/api/state") => json_ok(&state_json(state, default_rows).await),
        ("GET", "/api/snapshot") => {
            json_ok(&serde_json::to_value(state.store.snapshot()).unwrap_or_default())
        }
        ("GET", "/api/discover") => {
            let candidates = tokio::task::spawn_blocking(discover_listeners)
                .await
                .unwrap_or_default();
            json_ok(&json!({ "candidates": candidates }))
        }
        ("POST", "/api/tap/start") => match serde_json::from_slice::<StartBody>(&req.body) {
            Ok(b) => start_tap_response(state, b).await,
            Err(e) => json_err(&format!("bad request: {e}")),
        },
        ("POST", "/api/tap/stop") => {
            let stopped = stop_tap(state).await;
            json_ok(&json!({ "stopped": stopped }))
        }
        ("POST", "/api/clear") => {
            state.store.clear();
            json_ok(&json!({ "ok": true }))
        }
        ("POST", "/api/log") => match serde_json::from_slice::<LogBody>(&req.body) {
            Ok(b) => match std::fs::read(&b.path) {
                Ok(bytes) => {
                    let name = std::path::Path::new(&b.path)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| b.path.clone());
                    let report = parse_bytes(&bytes, &name);
                    json_ok(&serde_json::to_value(report).unwrap_or_default())
                }
                Err(e) => json_err(&format!("read {}: {e}", b.path)),
            },
            Err(e) => json_err(&format!("bad request: {e}")),
        },
        _ => (
            "404 Not Found",
            "application/json",
            br#"{"error":"not found"}"#.to_vec(),
        ),
    }
}

async fn state_json(state: &Arc<GuiState>, default_rows: bool) -> serde_json::Value {
    let guard = state.tap.lock().await;
    let running = guard.as_ref();
    json!({
        "running": running.is_some(),
        "bind": running.map_or_else(|| state.default_bind.to_string(), |t| t.bind.to_string()),
        "upstream": running.map_or_else(|| state.default_upstream.to_string(), |t| t.upstream.to_string()),
        "capture_rows": running.map_or(default_rows, |t| t.capture_rows),
        "default_bind": state.default_bind.to_string(),
        "default_upstream": state.default_upstream.to_string(),
        "default_rows": default_rows,
    })
}

async fn start_tap_response(
    state: &Arc<GuiState>,
    b: StartBody,
) -> (&'static str, &'static str, Vec<u8>) {
    let bind: SocketAddr = match b
        .bind
        .as_deref()
        .unwrap_or("")
        .parse()
        .or_else(|_| state.default_bind.to_string().parse())
    {
        Ok(a) => a,
        Err(e) => return json_err(&format!("bad bind: {e}")),
    };
    let upstream: SocketAddr = match b.upstream.parse() {
        Ok(a) => a,
        Err(e) => return json_err(&format!("bad upstream: {e}")),
    };
    match start_tap(state, bind, upstream, b.rows).await {
        Ok(actual) => json_ok(&json!({
            "ok": true,
            "bind": actual.to_string(),
            "upstream": upstream.to_string(),
            "capture_rows": b.rows,
        })),
        Err(e) => json_err(&e),
    }
}

async fn start_tap(
    state: &Arc<GuiState>,
    bind: SocketAddr,
    upstream: SocketAddr,
    rows: bool,
) -> std::result::Result<SocketAddr, String> {
    let mut guard = state.tap.lock().await;
    if guard.is_some() {
        return Err("tap already running".to_string());
    }
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("bind {bind}: {e}"))?;
    let actual = listener.local_addr().unwrap_or(bind);
    let cfg = PgConfig::new(actual, upstream).with_capture_rows(rows);
    let sink = Arc::new(GuiSink {
        store: Arc::clone(&state.store),
        tx: state.tx.clone(),
    });
    let handle = tokio::spawn(async move {
        if let Err(e) = serve(listener, cfg, sink).await {
            warn!(error = %e, "tap stopped with error");
        }
    });
    *guard = Some(TapTask {
        handle,
        bind: actual,
        upstream,
        capture_rows: rows,
    });
    info!(%actual, %upstream, rows, "tap started from gui");
    Ok(actual)
}

async fn stop_tap(state: &Arc<GuiState>) -> bool {
    let mut guard = state.tap.lock().await;
    if let Some(task) = guard.take() {
        task.handle.abort();
        info!("tap stopped from gui");
        true
    } else {
        false
    }
}

async fn stream_events(mut stream: TcpStream, state: &Arc<GuiState>) -> Result<()> {
    let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nAccess-Control-Allow-Origin: *\r\n\r\n";
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(b": connected\n\n").await?;
    stream.flush().await?;

    let mut rx = state.tx.subscribe();
    let mut ping = tokio::time::interval(std::time::Duration::from_secs(15));
    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Ok(line) => {
                    let frame = format!("data: {line}\n\n");
                    if stream.write_all(frame.as_bytes()).await.is_err() {
                        break;
                    }
                    if stream.flush().await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = ping.tick() => {
                if stream.write_all(b": ping\n\n").await.is_err() {
                    break;
                }
                if stream.flush().await.is_err() {
                    break;
                }
            }
        }
    }
    Ok(())
}

fn json_ok(value: &serde_json::Value) -> (&'static str, &'static str, Vec<u8>) {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    ("200 OK", "application/json", body)
}

fn json_err(message: &str) -> (&'static str, &'static str, Vec<u8>) {
    let body = serde_json::to_vec(&json!({ "error": message })).unwrap_or_else(|_| b"{}".to_vec());
    ("400 Bad Request", "application/json", body)
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

/// Discover local TCP listeners and flag the ones that look like PostgreSQL.
/// Windows-only (`netstat` + `tasklist`); returns an empty list elsewhere.
#[must_use]
pub fn discover_listeners() -> Vec<Candidate> {
    let names = process_names();
    let Some(out) = run(&["netstat", "-ano", "-p", "TCP"]) else {
        return Vec::new();
    };
    let mut seen: Vec<Candidate> = Vec::new();
    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // TCP  <local>  <foreign>  LISTENING  <pid>
        if cols.len() < 5 || !cols[0].eq_ignore_ascii_case("tcp") {
            continue;
        }
        if !cols[3].eq_ignore_ascii_case("listening") {
            continue;
        }
        let addr = normalize_addr(cols[1]);
        let Ok(pid) = cols[4].parse::<u32>() else {
            continue;
        };
        if seen.iter().any(|c| c.addr == addr && c.pid == pid) {
            continue;
        }
        let process = names
            .iter()
            .find(|(p, _)| *p == pid)
            .map(|(_, n)| n.clone());
        let likely_postgres = process
            .as_deref()
            .is_some_and(|n| n.to_ascii_lowercase().contains("postgres"));
        let loopback = addr.starts_with("127.") || addr.starts_with("[::1]");
        seen.push(Candidate {
            addr,
            pid,
            process,
            likely_postgres,
            loopback,
        });
    }
    seen.sort_by(|a, b| {
        b.likely_postgres
            .cmp(&a.likely_postgres)
            .then(b.loopback.cmp(&a.loopback))
            .then(a.addr.cmp(&b.addr))
    });
    seen
}

/// Map pid -> image name via `tasklist`.
fn process_names() -> Vec<(u32, String)> {
    let Some(out) = run(&["tasklist", "/FO", "CSV", "/NH"]) else {
        return Vec::new();
    };
    let mut map = Vec::new();
    for line in out.lines() {
        // "image.exe","1234","Console","1","12,345 K"
        let fields: Vec<String> = line
            .split("\",\"")
            .map(|f| f.trim_matches('"').to_string())
            .collect();
        if fields.len() < 2 {
            continue;
        }
        if let Ok(pid) = fields[1].parse::<u32>() {
            map.push((pid, fields[0].clone()));
        }
    }
    map
}

fn normalize_addr(raw: &str) -> String {
    // netstat prints 0.0.0.0:5432 / [::]:5432 / 127.0.0.1:5432.
    raw.replace("0.0.0.0:", "127.0.0.1:")
        .replace("[::]:", "[::1]:")
}

fn run(args: &[&str]) -> Option<String> {
    let (cmd, rest) = args.split_first()?;
    let output = Command::new(cmd).args(rest).output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}
