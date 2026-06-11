//! `meru-gui` — desktop viewer for meru's project capture files.
//!
//! The crate splits into two halves:
//!
//! * This module ([`crate`]) holds the **cross-platform** capture-loading
//!   logic: it turns a `.cmcap` / `.bin` / `.jsonl` file into a flat list of
//!   [`EventRow`]s ready for display. It has no GUI dependency and is
//!   unit-tested on every platform (including headless Linux CI).
//! * [`app`] holds the **Windows-only** `eframe`/`egui` application that
//!   renders those rows. It is compiled in only on Windows so the workspace
//!   still builds on Linux, which lacks the GL/X11 libraries eframe links.
//!
//! Capture decoding is delegated entirely to [`meru_analyzer`]: a `.cmcap`/`.bin`
//! file is replayed through a [`meru_analyzer::report::JsonlSink`] into an
//! in-memory buffer, and the resulting self-describing JSONL is parsed back
//! into rows. A `.jsonl` file (already self-describing) is parsed directly.
//! This guarantees the GUI shows exactly what `meru replay --jsonl`
//! would, with zero duplicated decoding logic.

#![forbid(unsafe_code)]

use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use anyhow::{Context as _, Result};
use meru_analyzer::report::JsonlSink;
use tokio::io::AsyncWrite;

#[cfg(windows)]
pub mod app;
pub mod automation;
pub mod i18n;
pub mod live;
#[cfg(windows)]
pub mod pg;
pub mod settings;
#[cfg(windows)]
pub mod theme;
#[cfg(windows)]
pub mod xentry_services;

/// One displayable line in the viewer, derived from a single JSONL record.
#[derive(Debug, Clone)]
pub struct EventRow {
    /// Capture timestamp in microseconds (0 for the manifest pseudo-row).
    pub timestamp_us: u64,
    /// J2534 channel id, or 0 for host / manifest rows.
    pub channel: u32,
    /// Short category, e.g. `Uds`, `Ioctl`, `FileOpen`, `HttpRequest`.
    pub kind: String,
    /// Arrow describing direction: `→`, `←`, or empty.
    pub direction: &'static str,
    /// One-line human summary shown in the table.
    pub summary: String,
    /// Pretty-printed JSON of the full record, shown in the detail pane.
    pub detail: String,
}

/// Category buckets used for colouring and filtering in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// Diagnostic-bus UDS / KWP traffic.
    Diagnostic,
    /// J2534 IOCTL channel configuration.
    Ioctl,
    /// Host file / registry / DLL / process activity.
    Host,
    /// WinHTTP / WinINet plaintext.
    Http,
    /// UI Automation window / text observation.
    Ui,
    /// Capture-bundle manifest header.
    Manifest,
    /// Anything not otherwise classified.
    Other,
}

impl EventRow {
    /// Classify the row for colouring / filtering.
    #[must_use]
    pub fn category(&self) -> Category {
        match self.kind.as_str() {
            "manifest" => Category::Manifest,
            "Ioctl" | "ioctl" => Category::Ioctl,
            "HttpRequest" | "HttpResponse" | "http_request" | "http_response" => Category::Http,
            "UiWindow" | "UiText" | "ui_window" | "ui_text" => Category::Ui,
            "FileOpen" | "FileRead" | "LibraryLoad" | "RegRead" | "ProcessStart" | "DoipUdp"
            | "file_open" | "file_read" | "library_load" | "reg_read" | "process_start"
            | "doip_udp" => Category::Host,
            "Uds" | "uds" | "Raw" | "raw" | "DPdu" | "dpdu" => Category::Diagnostic,
            _ => Category::Other,
        }
    }

    /// True if the row matches a case-insensitive substring filter against the
    /// summary, kind and detail text. An empty needle matches everything.
    #[must_use]
    pub fn matches(&self, needle: &str) -> bool {
        if needle.is_empty() {
            return true;
        }
        let needle = needle.to_ascii_lowercase();
        self.summary.to_ascii_lowercase().contains(&needle)
            || self.kind.to_ascii_lowercase().contains(&needle)
            || self.detail.to_ascii_lowercase().contains(&needle)
    }
}

/// In-memory [`AsyncWrite`] sink target: appends every write into a shared
/// byte buffer. Used to capture a [`JsonlSink`]'s output without touching disk.
#[derive(Clone, Default)]
pub(crate) struct SharedBuf(pub(crate) Arc<Mutex<Vec<u8>>>);

impl AsyncWrite for SharedBuf {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.0
            .lock()
            .expect("shared buffer mutex poisoned")
            .extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Load a capture file and return its events as displayable rows.
///
/// `.jsonl` files are parsed directly. `.cmcap` bundles and legacy `.bin` raw
/// frame streams are replayed through [`meru_analyzer`] into self-describing
/// JSONL first, then parsed — so the output is identical to the CLI's.
///
/// # Errors
/// Returns an error if the file cannot be read or the bytes cannot be decoded
/// as a capture.
pub fn load_capture(path: &Path) -> Result<Vec<EventRow>> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading capture file {}", path.display()))?;

    let is_jsonl = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonl") || e.eq_ignore_ascii_case("json"));

    let jsonl = if is_jsonl {
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        render_capture_to_jsonl(&bytes)?
    };

    Ok(parse_jsonl(&jsonl))
}

/// Load a Xentry engine log (`InDia_debug.log`) and return it as display rows.
///
/// This is the offline D-PDU API / `pduSim` activity that neither the J2534
/// shim nor ETW ever observe; it is recovered by [`meru_dpdu`] and presented in
/// the same table as live captures.
///
/// # Errors
/// Returns an error if the file cannot be read.
pub fn load_engine_log(path: &Path) -> Result<Vec<EventRow>> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading engine log {}", path.display()))?;
    Ok(rows_from_engine_log(&bytes, &path.display().to_string()))
}

/// Parse engine-log bytes into displayable rows via [`meru_dpdu`]. The first row
/// is a manifest-style summary (links / ECUs / requests); each recovered
/// diagnostic request becomes a `DPdu` row.
#[must_use]
pub fn rows_from_engine_log(bytes: &[u8], source: &str) -> Vec<EventRow> {
    let report = meru_dpdu::parse_bytes(bytes);
    let mut rows = Vec::with_capacity(report.requests.len() + 1);

    let scope = if report.simulation {
        " [offline / Softing sim]"
    } else {
        ""
    };
    let summary = format!(
        "D-PDU engine log — {} links, {} ECUs, {} requests, {} CAN pings, {} ComParams{scope}",
        report.links.len(),
        report.unique_ecu_count(),
        report.requests.len(),
        report.can_pings.len(),
        report.com_params.len(),
    );
    let detail = serde_json::to_string_pretty(&report).unwrap_or_else(|_| summary.clone());
    rows.push(EventRow {
        timestamp_us: 0,
        channel: 0,
        kind: "manifest".to_owned(),
        direction: "",
        summary,
        detail,
    });

    for ev in report.to_trace_events(source) {
        let direction = match ev.direction {
            meru_trace::Direction::Request => "→",
            meru_trace::Direction::Response => "←",
        };
        let link = ev.ecu.display_name.clone().unwrap_or_default();
        let payload_hex = hex_encode(&ev.payload);
        let summary = match &ev.annotation {
            Some(a) if link.is_empty() => a.clone(),
            Some(a) => format!("{a} [{link}]"),
            None if link.is_empty() => payload_hex.clone(),
            None => format!("{link} {payload_hex}"),
        };
        let detail = serde_json::to_string_pretty(&ev).unwrap_or(payload_hex);
        rows.push(EventRow {
            timestamp_us: ev.timestamp_us,
            channel: 0,
            kind: "DPdu".to_owned(),
            direction,
            summary,
            detail,
        });
    }
    rows
}

/// Lowercase hex of a byte slice (`[0x22,0xF1]` → `"22f1"`).
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Per-category counts over a set of rows, for the capture statistics panel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaptureStats {
    /// Total rows (including the manifest pseudo-row).
    pub total: usize,
    /// Diagnostic-bus UDS / KWP / D-PDU rows.
    pub diagnostic: usize,
    /// J2534 IOCTL rows.
    pub ioctl: usize,
    /// Host file / registry / DLL / process rows.
    pub host: usize,
    /// HTTP rows.
    pub http: usize,
    /// UI-automation rows.
    pub ui: usize,
    /// Manifest + anything unclassified.
    pub other: usize,
}

/// Tally rows into per-category [`CaptureStats`].
#[must_use]
pub fn capture_stats(rows: &[EventRow]) -> CaptureStats {
    let mut s = CaptureStats {
        total: rows.len(),
        ..Default::default()
    };
    for row in rows {
        match row.category() {
            Category::Diagnostic => s.diagnostic += 1,
            Category::Ioctl => s.ioctl += 1,
            Category::Host => s.host += 1,
            Category::Http => s.http += 1,
            Category::Ui => s.ui += 1,
            Category::Manifest | Category::Other => s.other += 1,
        }
    }
    s
}

/// Serialize rows back to self-describing JSONL (the raw `detail` of each row,
/// one per line) for in-app export. The output round-trips through
/// [`parse_jsonl`].
#[must_use]
pub fn rows_to_jsonl(rows: &[EventRow]) -> String {
    let mut out = String::new();
    for row in rows {
        // `detail` is pretty-printed; compact it to one line.
        match serde_json::from_str::<serde_json::Value>(&row.detail) {
            Ok(v) => {
                if let Ok(line) = serde_json::to_string(&v) {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
            Err(_) => {
                out.push_str(&row.detail.replace('\n', " "));
                out.push('\n');
            }
        }
    }
    out
}

/// Serialize rows to CSV (timestamp, channel, direction, kind, summary) for
/// in-app export. Fields are quoted and embedded quotes are doubled.
#[must_use]
pub fn rows_to_csv(rows: &[EventRow]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("timestamp_us,channel,direction,kind,summary\n");
    for row in rows {
        let dir = match row.direction {
            "→" => "request",
            "←" => "response",
            _ => "",
        };
        let _ = writeln!(
            out,
            "{},{},{},{},{}",
            row.timestamp_us,
            row.channel,
            dir,
            csv_field(&row.kind),
            csv_field(&row.summary),
        );
    }
    out
}

/// Quote a CSV field, doubling embedded quotes.
fn csv_field(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// Replay a raw `.cmcap`/`.bin` byte buffer into self-describing JSONL text.
///
/// # Errors
/// Returns an error if the bytes cannot be decoded as a frame stream.
pub fn render_capture_to_jsonl(bytes: &[u8]) -> Result<String> {
    let buf = SharedBuf::default();
    let sink = JsonlSink::new(buf.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building tokio runtime for replay")?;
    runtime
        .block_on(meru_analyzer::ingest::replay_auto(bytes, sink))
        .context("replaying capture frames")?;
    let out = buf.0.lock().expect("shared buffer mutex poisoned").clone();
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Parse self-describing JSONL text into displayable rows. Malformed lines are
/// skipped (logged at debug level) rather than aborting the load.
#[must_use]
pub fn parse_jsonl(jsonl: &str) -> Vec<EventRow> {
    let mut rows = Vec::new();
    for line in jsonl.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(value) => rows.push(row_from_value(&value)),
            Err(e) => tracing::debug!(error = %e, "skipping unparseable JSONL line"),
        }
    }
    rows
}

/// Build an [`EventRow`] from one decoded JSON record.
fn row_from_value(value: &serde_json::Value) -> EventRow {
    let detail = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());

    // Capture-bundle manifest header line.
    if value.get("type").and_then(serde_json::Value::as_str) == Some("capture_manifest") {
        let tool = value
            .get("tool")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        let version = field(value, "capture_version");
        let source = value
            .get("source")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let note = value
            .get("note")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let mut summary = format!("capture manifest — {tool} {version} source={source}");
        if !note.is_empty() {
            use std::fmt::Write as _;
            let _ = write!(summary, " — {note}");
        }
        return EventRow {
            timestamp_us: 0,
            channel: 0,
            kind: "manifest".to_owned(),
            direction: "",
            summary,
            detail,
        };
    }

    let timestamp_us = value
        .get("timestamp_us")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let channel = u32::try_from(
        value
            .get("channel")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    )
    .unwrap_or(0);
    let direction = match value.get("direction").and_then(serde_json::Value::as_str) {
        Some("client_to_ecu") => "→",
        Some("ecu_to_client") => "←",
        _ => "",
    };
    let kind = kind_string(value);
    let summary = summarize(value, &kind);

    EventRow {
        timestamp_us,
        channel,
        kind,
        direction,
        summary,
        detail,
    }
}

/// Extract a short kind label. `kind` may serialize as a bare string or as a
/// tagged object depending on the `FrameKind` representation; handle both.
fn kind_string(value: &serde_json::Value) -> String {
    match value.get("kind") {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Object(map)) => map
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| "Unknown".to_owned()),
        Some(other) => other.to_string(),
        None => value
            .get("host")
            .and_then(|h| h.get("type"))
            .and_then(serde_json::Value::as_str)
            .map_or_else(|| "Unknown".to_owned(), str::to_owned),
    }
}

/// Compose a one-line human summary, preferring the decoded UDS event, then the
/// decoded host object, then a raw-bytes fallback.
fn summarize(value: &serde_json::Value, kind: &str) -> String {
    if let Some(uds) = value.get("event").and_then(|e| e.get("uds")) {
        let service = uds
            .get("service")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("UDS");
        let detail = uds
            .get("summary")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        return format!("{service} {detail}").trim().to_owned();
    }
    if let Some(host) = value.get("host") {
        return summarize_host(host).unwrap_or_else(|| kind.to_owned());
    }
    if let Some(hex) = value.get("hex").and_then(serde_json::Value::as_str) {
        if !hex.is_empty() {
            return format!("raw {} bytes: {}", hex.len() / 2, truncate(hex, 64));
        }
    }
    kind.to_owned()
}

/// Summarize a decoded `host` object into a single line.
fn summarize_host(host: &serde_json::Value) -> Option<String> {
    let ty = host.get("type").and_then(serde_json::Value::as_str)?;
    let s = match ty {
        "file_open" => format!("file open {}", field(host, "path")),
        "file_read" => format!(
            "file read handle={} {} bytes",
            field(host, "handle"),
            field(host, "bytes")
        ),
        "library_load" => format!("load library {}", field(host, "name")),
        "reg_read" => format!("reg {} = {}", field(host, "key"), field(host, "value")),
        "process_start" => format!("process start {}", field(host, "command")),
        "doip_udp" => format!("DoIP/UDP {}", truncate(&field(host, "payload_hex"), 48)),
        "http_request" => format!("HTTP » {}", field(host, "request_line")),
        "http_response" => format!("HTTP « {}", field(host, "status_line")),
        "ui_window" => format!("UI window \"{}\"", field(host, "title")),
        "ui_text" => format!(
            "UI text [{}] {}",
            field(host, "source"),
            field(host, "text")
        ),
        "ioctl" => format!("IOCTL {}", field(host, "name")),
        other => other.to_owned(),
    };
    Some(s)
}

/// Stringify a JSON field for inline display (numbers and strings alike).
fn field(value: &serde_json::Value, key: &str) -> String {
    match value.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => String::new(),
    }
}

/// Truncate a string to `max` chars, appending an ellipsis if cut.
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uds_event_line() {
        let line = r#"{"timestamp_us":42,"kind":"Uds","channel":1,"protocol_id":6,"tx_flags":0,"direction":"client_to_ecu","hex":"22f190","event":{"uds":{"service":"ReadDataByIdentifier","summary":"DID F190"}}}"#;
        let rows = parse_jsonl(line);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.timestamp_us, 42);
        assert_eq!(r.channel, 1);
        assert_eq!(r.direction, "→");
        assert_eq!(r.kind, "Uds");
        assert_eq!(r.summary, "ReadDataByIdentifier DID F190");
        assert_eq!(r.category(), Category::Diagnostic);
    }

    #[test]
    fn parses_host_file_open() {
        let line = r#"{"timestamp_us":1,"kind":"FileOpen","channel":0,"protocol_id":0,"tx_flags":0,"direction":"client_to_ecu","hex":"","host":{"type":"file_open","path":"C:\\smr\\foo.smr"}}"#;
        let rows = parse_jsonl(line);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].summary, "file open C:\\smr\\foo.smr");
        assert_eq!(rows[0].category(), Category::Host);
    }

    #[test]
    fn parses_manifest_line() {
        let line = r#"{"type":"capture_manifest","tool":"meru's project","capture_version":"1","source":"vxdiag","created_unix_ms":123,"note":"bench run"}"#;
        let rows = parse_jsonl(line);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].category(), Category::Manifest);
        assert!(rows[0].summary.contains("meru's project"));
        assert!(rows[0].summary.contains("bench run"));
    }

    #[test]
    fn skips_blank_and_malformed_lines() {
        let input = "\n  \nnot json\n{\"timestamp_us\":1,\"kind\":\"Raw\",\"channel\":0,\"direction\":\"ecu_to_client\",\"hex\":\"deadbeef\"}\n";
        let rows = parse_jsonl(input);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].direction, "←");
        assert!(rows[0].summary.starts_with("raw 4 bytes"));
    }

    #[test]
    fn filter_matches_case_insensitively() {
        let line = r#"{"timestamp_us":1,"kind":"HttpRequest","channel":0,"direction":"client_to_ecu","hex":"","host":{"type":"http_request","request_line":"POST /api/diag HTTP/1.1"}}"#;
        let rows = parse_jsonl(line);
        assert!(rows[0].matches("post"));
        assert!(rows[0].matches("DIAG"));
        assert!(rows[0].matches(""));
        assert!(!rows[0].matches("nonexistent"));
        assert_eq!(rows[0].category(), Category::Http);
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("abcdef", 3), "abc…");
        assert_eq!(truncate("ab", 3), "ab");
    }

    const ENGINE_LOG: &str = "\
[2026-06-08 19:34:02,874] INFO   [UDS_CAN_D_PING08] [com.daimler.fusoko.ping.PingLogicalLinkSofting:236:startComm] KWP_CAN_D_PING_KWP08 - Starting Comm for KWP Simulation link
[2026-06-08 19:34:02,875] INFO   [UDS_CAN_D_PING01-SERIAL] [com.daimler.fusoko.ping.Protocol:138:pingRealComm] Request: 22F100
[2026-06-08 19:34:02,880] INFO   [UDS_CAN_D_PING05] [com.daimler.fusoko.ping.ECU:110:findVariant] Variant found: LCU_FL222_LCU
this line is unrelated noise and must be skipped
";

    #[test]
    fn engine_log_yields_manifest_and_request_rows() {
        let rows = rows_from_engine_log(ENGINE_LOG.as_bytes(), "InDia_debug.log");
        assert!(rows.len() >= 2, "expected a manifest row plus request rows");
        assert_eq!(rows[0].category(), Category::Manifest);
        assert!(rows[0].summary.contains("requests"));
        assert!(rows[0].summary.contains("offline / Softing sim"));
        let req = rows
            .iter()
            .find(|r| r.kind == "DPdu")
            .expect("a D-PDU request row");
        assert_eq!(req.category(), Category::Diagnostic);
        assert_eq!(req.direction, "→");
        assert!(
            req.summary.contains("22") || req.summary.to_lowercase().contains("read"),
            "request summary should reference the service / payload, got {:?}",
            req.summary
        );
    }

    #[test]
    fn hex_encode_pads_each_byte() {
        assert_eq!(hex_encode(&[0x22, 0xf1, 0x00]), "22f100");
        assert_eq!(hex_encode(&[]), "");
    }

    #[test]
    fn capture_stats_tally_by_category() {
        let input = concat!(
            r#"{"timestamp_us":1,"kind":"Uds","channel":1,"direction":"client_to_ecu","hex":"22f190"}"#,
            "\n",
            r#"{"timestamp_us":2,"kind":"FileOpen","channel":0,"direction":"client_to_ecu","hex":"","host":{"type":"file_open","path":"a"}}"#,
            "\n",
            r#"{"type":"capture_manifest","tool":"cm","capture_version":"1","source":"x","created_unix_ms":1}"#,
        );
        let rows = parse_jsonl(input);
        let stats = capture_stats(&rows);
        assert_eq!(stats.total, 3);
        assert_eq!(stats.diagnostic, 1);
        assert_eq!(stats.host, 1);
        assert_eq!(stats.other, 1); // the manifest row
    }

    #[test]
    fn export_jsonl_round_trips() {
        let line = r#"{"timestamp_us":42,"kind":"Uds","channel":1,"direction":"client_to_ecu","hex":"22f190","event":{"uds":{"service":"ReadDataByIdentifier","summary":"DID F190"}}}"#;
        let rows = parse_jsonl(line);
        let jsonl = rows_to_jsonl(&rows);
        let reparsed = parse_jsonl(&jsonl);
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed[0].timestamp_us, 42);
        assert_eq!(reparsed[0].summary, rows[0].summary);
    }

    #[test]
    fn export_csv_quotes_and_maps_direction() {
        let line = r#"{"timestamp_us":7,"kind":"Uds","channel":2,"direction":"ecu_to_client","hex":"6201","event":{"uds":{"service":"Resp","summary":"with, comma"}}}"#;
        let rows = parse_jsonl(line);
        let csv = rows_to_csv(&rows);
        assert!(csv.starts_with("timestamp_us,channel,direction,kind,summary\n"));
        assert!(csv.contains(",response,"));
        // The summary field is quoted, so the embedded comma is preserved.
        assert!(csv.contains("\"Resp with, comma\""));
    }
}
