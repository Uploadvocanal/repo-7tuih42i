//! Log-Report sinks.
//!
//! Three flavours of sink are provided:
//!
//! * [`MarkdownSink`] — writes one Markdown line per event to a `tokio` writer.
//! * [`JsonlSink`] — JSON Lines for machine consumption.
//! * [`SqliteSink`] — push raw [`TraceFrame`]s into a `meru_trace::TraceStore`.
//!
//! The trait is async because writing to a Tokio file / pipe should be
//! non-blocking. Implementations must be cheap to clone or share via `Arc`.

use std::sync::Arc;

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::session::SessionEvent;
use crate::wire::{
    parse_http, parse_ioctl_payload, parse_reg_read, parse_ui_text, FrameKind, IoctlPayload,
    TraceFrame,
};
use crate::{AnalyzerError, Result};

/// Longest body excerpt rendered inline for an HTTP host-event (bytes).
const HTTP_BODY_PREVIEW: usize = 512;

/// Split an HTTP host-event payload into `(first_line, header_lines, body)`.
/// `first_line` is the request/status line; `header_lines` the remaining
/// header lines; `body` a UTF-8-lossy excerpt of the captured body sample.
fn split_http(frame: &TraceFrame) -> (String, Vec<String>, String) {
    let (head, body) = parse_http(&frame.data);
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or_default().to_owned();
    let headers: Vec<String> = lines.filter(|l| !l.is_empty()).map(str::to_owned).collect();
    let excerpt = &body[..body.len().min(HTTP_BODY_PREVIEW)];
    let body_preview = String::from_utf8_lossy(excerpt).into_owned();
    (first, headers, body_preview)
}

/// Decoded representation of a host-side observability frame, emitted as a
/// `host` object in the JSONL log so a consumer never has to re-derive the
/// meaning of the raw payload. `None` for diagnostic-bus frames.
#[derive(serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum HostEvent {
    FileOpen {
        path: String,
    },
    FileRead {
        handle: u32,
        bytes: u32,
        sample_hex: String,
    },
    LibraryLoad {
        name: String,
    },
    RegRead {
        key: String,
        value: String,
    },
    ProcessStart {
        command: String,
    },
    DoipUdp {
        payload_hex: String,
    },
    HttpRequest {
        handle: u32,
        request_line: String,
        headers: Vec<String>,
        body_bytes: u32,
        body_preview: String,
    },
    HttpResponse {
        handle: u32,
        status_line: String,
        headers: Vec<String>,
        body_bytes: u32,
        body_preview: String,
    },
    UiWindow {
        hwnd: u32,
        title: String,
    },
    UiText {
        hwnd: u32,
        source: String,
        text: String,
    },
    Ioctl {
        ioctl_id: u32,
        name: String,
        payload: IoctlPayload,
    },
}

/// Stringify a J2534 IOCTL id for log output. Numeric ids outside the
/// documented set fall through to a hex literal so vendor-specific extensions
/// still produce readable lines.
fn ioctl_name(id: u32) -> String {
    match id {
        0x01 => "GET_CONFIG".into(),
        0x02 => "SET_CONFIG".into(),
        0x03 => "READ_VBATT".into(),
        0x04 => "FIVE_BAUD_INIT".into(),
        0x05 => "FAST_INIT".into(),
        0x07 => "CLEAR_TX_BUFFER".into(),
        0x08 => "CLEAR_RX_BUFFER".into(),
        0x09 => "CLEAR_PERIODIC_MSGS".into(),
        0x0A => "CLEAR_MSG_FILTERS".into(),
        _ => format!("IOCTL_0x{id:02X}"),
    }
}

/// Render an [`IoctlPayload`] as a concise human-readable string.
fn ioctl_payload_str(payload: &IoctlPayload) -> String {
    match payload {
        IoctlPayload::None => "()".into(),
        IoctlPayload::SConfigList { entries } => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(p, v)| format!("0x{p:04X}={v}"))
                .collect();
            format!("[{}]", parts.join(" "))
        }
        IoctlPayload::SByteArray { bytes } => {
            let head_len = bytes.len().min(16);
            let ellipsis = if bytes.len() > 16 { "\u{2026}" } else { "" };
            format!(
                "bytes({}) {}{ellipsis}",
                bytes.len(),
                hex::encode(&bytes[..head_len])
            )
        }
        IoctlPayload::U32 { value } => format!("u32={value}"),
    }
}

/// Render one `Kind::Ioctl` frame as a single Markdown line. Returns `None`
/// for non-IOCTL frames.
fn ioctl_event_line(frame: &TraceFrame) -> Option<String> {
    if frame.kind != FrameKind::Ioctl {
        return None;
    }
    let arrow = match frame.direction {
        crate::wire::FrameDirection::ClientToEcu => "\u{2192}",
        crate::wire::FrameDirection::EcuToClient => "\u{2190}",
    };
    let name = ioctl_name(frame.tx_flags);
    let body = parse_ioctl_payload(&frame.data).as_ref().map_or_else(
        || format!("raw({} bytes)", frame.data.len()),
        ioctl_payload_str,
    );
    Some(format!(
        "- `{}\u{00b5}s` ch={} {arrow} **IOCTL** {name} {body}\n",
        frame.timestamp_us, frame.channel_id
    ))
}

impl HostEvent {
    /// Decode a host-event frame into its structured form. Returns `None` for
    /// diagnostic-bus frames (which carry a `SessionEvent` instead).
    fn from_frame(frame: &TraceFrame) -> Option<Self> {
        match frame.kind {
            FrameKind::FileOpen => Some(Self::FileOpen {
                path: String::from_utf8_lossy(&frame.data).into_owned(),
            }),
            FrameKind::FileRead => Some(Self::FileRead {
                handle: frame.channel_id,
                bytes: frame.tx_flags,
                sample_hex: hex::encode(&frame.data),
            }),
            FrameKind::LibraryLoad => Some(Self::LibraryLoad {
                name: String::from_utf8_lossy(&frame.data).into_owned(),
            }),
            FrameKind::RegRead => {
                let (key, value) = parse_reg_read(&frame.data)?;
                Some(Self::RegRead {
                    key: key.to_owned(),
                    value: value.to_owned(),
                })
            }
            FrameKind::ProcessStart => Some(Self::ProcessStart {
                command: String::from_utf8_lossy(&frame.data).into_owned(),
            }),
            FrameKind::DoipUdp => Some(Self::DoipUdp {
                payload_hex: hex::encode(&frame.data),
            }),
            FrameKind::HttpRequest => {
                let (request_line, headers, body_preview) = split_http(frame);
                Some(Self::HttpRequest {
                    handle: frame.channel_id,
                    request_line,
                    headers,
                    body_bytes: frame.tx_flags,
                    body_preview,
                })
            }
            FrameKind::HttpResponse => {
                let (status_line, headers, body_preview) = split_http(frame);
                Some(Self::HttpResponse {
                    handle: frame.channel_id,
                    status_line,
                    headers,
                    body_bytes: frame.tx_flags,
                    body_preview,
                })
            }
            FrameKind::UiWindow => Some(Self::UiWindow {
                hwnd: frame.channel_id,
                title: String::from_utf8_lossy(&frame.data).into_owned(),
            }),
            FrameKind::UiText => {
                let (source, text) = parse_ui_text(&frame.data)?;
                Some(Self::UiText {
                    hwnd: frame.channel_id,
                    source: source.to_owned(),
                    text: text.to_owned(),
                })
            }
            FrameKind::Ioctl => Some(Self::Ioctl {
                ioctl_id: frame.tx_flags,
                name: ioctl_name(frame.tx_flags),
                payload: parse_ioctl_payload(&frame.data)?,
            }),
            _ => None,
        }
    }
}

/// Render a host-event frame (`FileOpen`/`FileRead`/`LibraryLoad`/`RegRead`/
/// `ProcessStart`/`DoipUdp`) as a single human-readable Markdown line.
///
/// Returns `None` if the frame is not a host-event (i.e. it's a regular
/// diagnostic-bus frame that callers should render with the existing UDS
/// formatter).
fn host_event_line(frame: &TraceFrame) -> Option<String> {
    if !frame.kind.is_host_event() {
        return None;
    }
    let ts = frame.timestamp_us;
    Some(match frame.kind {
        FrameKind::FileOpen => {
            let path = String::from_utf8_lossy(&frame.data);
            format!("- `{ts}µs` **FILE** open `{path}`\n")
        }
        FrameKind::FileRead => {
            let preview = if frame.data.is_empty() {
                String::new()
            } else if frame.data.len() <= 16 {
                format!(" head=`{}`", hex::encode(&frame.data))
            } else {
                format!(" head=`{}…`", hex::encode(&frame.data[..16]))
            };
            format!(
                "- `{ts}µs` **FILE** read handle=0x{:08X} bytes={}{preview}\n",
                frame.channel_id, frame.tx_flags
            )
        }
        FrameKind::LibraryLoad => {
            let name = String::from_utf8_lossy(&frame.data);
            format!("- `{ts}µs` **DLL** load `{name}`\n")
        }
        FrameKind::RegRead => match parse_reg_read(&frame.data) {
            Some((key, value)) => format!("- `{ts}µs` **REG** `{key}` = `{value}`\n"),
            None => format!(
                "- `{ts}µs` **REG** (malformed payload, {} bytes)\n",
                frame.data.len()
            ),
        },
        FrameKind::ProcessStart => {
            let cmd = String::from_utf8_lossy(&frame.data);
            format!("- `{ts}µs` **PROC** start `{cmd}`\n")
        }
        FrameKind::DoipUdp => {
            format!(
                "- `{ts}µs` **DoIP/UDP** {} bytes: `{}`\n",
                frame.data.len(),
                hex::encode(&frame.data)
            )
        }
        FrameKind::HttpRequest => {
            let (line, headers, _) = split_http(frame);
            format!(
                "- `{ts}µs` **HTTP →** `{line}` ({} hdrs, body={} bytes)\n",
                headers.len(),
                frame.tx_flags
            )
        }
        FrameKind::HttpResponse => {
            let (line, headers, _) = split_http(frame);
            format!(
                "- `{ts}µs` **HTTP ←** `{line}` ({} hdrs, body={} bytes)\n",
                headers.len(),
                frame.tx_flags
            )
        }
        FrameKind::UiWindow => {
            let title = String::from_utf8_lossy(&frame.data);
            format!(
                "- `{ts}µs` **UI** window 0x{:08X} `{title}`\n",
                frame.channel_id
            )
        }
        FrameKind::UiText => match parse_ui_text(&frame.data) {
            Some((source, text)) => {
                format!("- `{ts}µs` **UI** text [{source}] `{text}`\n")
            }
            None => format!(
                "- `{ts}µs` **UI** text (malformed payload, {} bytes)\n",
                frame.data.len()
            ),
        },
        // Compiler exhaustiveness fallback — diagnostic kinds are excluded
        // by the early `is_host_event` check, but we still need a default.
        _ => format!(
            "- `{ts}µs` host event ({:?}) {} bytes\n",
            frame.kind,
            frame.data.len()
        ),
    })
}

/// Sink consuming the analyzer's per-event output.
///
/// The trait is object-safe: `Arc<dyn ReportSink>` works. We use
/// `async-trait` to express async methods cleanly while keeping that
/// property.
#[async_trait::async_trait]
pub trait ReportSink: Send + Sync {
    /// Persist or render one frame (post-decode).
    async fn record(&self, frame: &TraceFrame, event: Option<&SessionEvent>) -> Result<()>;

    /// Emit capture-bundle metadata once, before any frames. Called by
    /// `replay` when the input is a `.cmcap` bundle. Default: no-op.
    async fn record_manifest(&self, _manifest: &crate::bundle::CaptureManifest) -> Result<()> {
        Ok(())
    }
}

/// Markdown sink — one line per event, designed to be tailed in real-time.
#[derive(Debug)]
pub struct MarkdownSink<W: AsyncWrite + Unpin + Send + Sync> {
    writer: Mutex<W>,
}

impl<W: AsyncWrite + Unpin + Send + Sync> MarkdownSink<W> {
    /// Wrap an arbitrary writer.
    pub fn new(writer: W) -> Arc<Self> {
        Arc::new(Self {
            writer: Mutex::new(writer),
        })
    }
}

#[async_trait::async_trait]
impl<W: AsyncWrite + Unpin + Send + Sync> ReportSink for MarkdownSink<W> {
    async fn record(&self, frame: &TraceFrame, event: Option<&SessionEvent>) -> Result<()> {
        let line = if let Some(host) = host_event_line(frame) {
            host
        } else if let Some(ioctl) = ioctl_event_line(frame) {
            ioctl
        } else {
            let arrow = match frame.direction {
                crate::wire::FrameDirection::ClientToEcu => "→",
                crate::wire::FrameDirection::EcuToClient => "←",
            };
            if let Some(ev) = event {
                format!(
                    "- `{}µs` ch={} {arrow} **{}** {}{}\n",
                    frame.timestamp_us,
                    frame.channel_id,
                    ev.uds.service,
                    ev.uds.summary,
                    ev.tag.map(|t| format!(" _[tag:{t}]_")).unwrap_or_default(),
                )
            } else {
                format!(
                    "- `{}µs` ch={} {arrow} raw {} bytes: `{}`\n",
                    frame.timestamp_us,
                    frame.channel_id,
                    frame.data.len(),
                    hex::encode(&frame.data),
                )
            }
        };
        let mut w = self.writer.lock().await;
        w.write_all(line.as_bytes()).await?;
        Ok(())
    }

    async fn record_manifest(&self, manifest: &crate::bundle::CaptureManifest) -> Result<()> {
        let line = format!(
            "# capture: {} v{} — source `{}`, created_unix_ms={}{}\n",
            manifest.tool,
            manifest.capture_version,
            manifest.source,
            manifest.created_unix_ms,
            manifest
                .note
                .as_deref()
                .map(|n| format!(" — {n}"))
                .unwrap_or_default(),
        );
        let mut w = self.writer.lock().await;
        w.write_all(line.as_bytes()).await?;
        Ok(())
    }
}

/// JSON Lines sink.
#[derive(Debug)]
pub struct JsonlSink<W: AsyncWrite + Unpin + Send + Sync> {
    writer: Mutex<W>,
}

impl<W: AsyncWrite + Unpin + Send + Sync> JsonlSink<W> {
    /// Wrap a writer.
    pub fn new(writer: W) -> Arc<Self> {
        Arc::new(Self {
            writer: Mutex::new(writer),
        })
    }
}

#[derive(serde::Serialize)]
struct JsonlRecord<'a> {
    timestamp_us: u64,
    kind: FrameKind,
    channel: u32,
    protocol_id: u32,
    tx_flags: u32,
    direction: &'static str,
    hex: String,
    /// Decoded host-observability payload (file/registry/dll/process/DoIP);
    /// `null` for diagnostic-bus frames.
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<HostEvent>,
    /// Decoded UDS/J2534 diagnostic event; `null` for host-observability frames.
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<&'a SessionEvent>,
}

#[async_trait::async_trait]
impl<W: AsyncWrite + Unpin + Send + Sync> ReportSink for JsonlSink<W> {
    async fn record(&self, frame: &TraceFrame, event: Option<&SessionEvent>) -> Result<()> {
        let direction = match frame.direction {
            crate::wire::FrameDirection::ClientToEcu => "client_to_ecu",
            crate::wire::FrameDirection::EcuToClient => "ecu_to_client",
        };
        let rec = JsonlRecord {
            timestamp_us: frame.timestamp_us,
            kind: frame.kind,
            channel: frame.channel_id,
            protocol_id: frame.protocol_id,
            tx_flags: frame.tx_flags,
            direction,
            hex: hex::encode(&frame.data),
            host: HostEvent::from_frame(frame),
            event,
        };
        let line =
            serde_json::to_string(&rec).map_err(|e| AnalyzerError::Sink(anyhow::Error::new(e)))?;
        let mut w = self.writer.lock().await;
        w.write_all(line.as_bytes()).await?;
        w.write_all(b"\n").await?;
        Ok(())
    }

    async fn record_manifest(&self, manifest: &crate::bundle::CaptureManifest) -> Result<()> {
        #[derive(serde::Serialize)]
        struct ManifestLine<'a> {
            #[serde(rename = "type")]
            ty: &'static str,
            #[serde(flatten)]
            manifest: &'a crate::bundle::CaptureManifest,
        }
        let rec = ManifestLine {
            ty: "capture_manifest",
            manifest,
        };
        let line =
            serde_json::to_string(&rec).map_err(|e| AnalyzerError::Sink(anyhow::Error::new(e)))?;
        let mut w = self.writer.lock().await;
        w.write_all(line.as_bytes()).await?;
        w.write_all(b"\n").await?;
        Ok(())
    }
}

/// Sink that ignores everything. Useful in tests and dry-runs.
#[derive(Debug, Default)]
pub struct NullSink;

#[async_trait::async_trait]
impl ReportSink for NullSink {
    async fn record(&self, _frame: &TraceFrame, _event: Option<&SessionEvent>) -> Result<()> {
        Ok(())
    }
}

/// Fan-out sink that forwards every record to a list of inner sinks.
pub struct FanoutSink {
    inner: Vec<Arc<dyn ReportSink>>,
}

impl std::fmt::Debug for FanoutSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FanoutSink")
            .field("inner_count", &self.inner.len())
            .finish()
    }
}

impl FanoutSink {
    /// Construct from a vector of sinks.
    #[must_use]
    pub fn new(sinks: Vec<Arc<dyn ReportSink>>) -> Arc<Self> {
        Arc::new(Self { inner: sinks })
    }
}

#[async_trait::async_trait]
impl ReportSink for FanoutSink {
    async fn record(&self, frame: &TraceFrame, event: Option<&SessionEvent>) -> Result<()> {
        for s in &self.inner {
            s.record(frame, event).await?;
        }
        Ok(())
    }

    async fn record_manifest(&self, manifest: &crate::bundle::CaptureManifest) -> Result<()> {
        for s in &self.inner {
            s.record_manifest(manifest).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    /// Render a single frame through `JsonlSink` and return the emitted line.
    /// Dropping the sink closes the duplex writer so the reader sees EOF.
    async fn jsonl_line(frame: &TraceFrame) -> String {
        let (mut rx, tx) = tokio::io::duplex(64 * 1024);
        {
            let sink = JsonlSink::new(tx);
            sink.record(frame, None).await.unwrap();
        }
        let mut out = String::new();
        rx.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn jsonl_is_self_describing_for_file_open() {
        let frame = TraceFrame::file_open(1_234, r"D:\Xentry\smr\W223\IC_223.smr-d");
        let line = jsonl_line(&frame).await;
        // Frame metadata is present without needing an external decoder.
        assert!(line.contains("\"kind\":\"FileOpen\""), "line: {line}");
        // Host payload is decoded inline as a structured object.
        assert!(line.contains("\"type\":\"file_open\""), "line: {line}");
        assert!(line.contains("IC_223.smr-d"), "line: {line}");
    }

    #[tokio::test]
    async fn jsonl_decodes_file_read_and_reg_read() {
        let read = TraceFrame::file_read(2, 7, 4096, vec![0xde, 0xad, 0xbe, 0xef]);
        let line = jsonl_line(&read).await;
        assert!(line.contains("\"kind\":\"FileRead\""), "line: {line}");
        assert!(line.contains("\"type\":\"file_read\""), "line: {line}");
        assert!(line.contains("\"bytes\":4096"), "line: {line}");
        assert!(line.contains("deadbeef"), "line: {line}");

        let reg = TraceFrame::reg_read(3, r"HKLM\SOFTWARE\Mercedes", "C:\\path");
        let line = jsonl_line(&reg).await;
        assert!(line.contains("\"kind\":\"RegRead\""), "line: {line}");
        assert!(line.contains("\"type\":\"reg_read\""), "line: {line}");
        assert!(line.contains("Mercedes"), "line: {line}");
    }

    #[tokio::test]
    async fn jsonl_decodes_http_request_and_response() {
        let body = br#"{"vin":"WDD2230461A123456"}"#;
        let req = TraceFrame::http_request(
            10,
            0x1234,
            "POST https://onlineservices.daimler.com/api/session\r\n\
             Authorization: Bearer secret.token\r\nContent-Type: application/json",
            body.len() as u32,
            body,
        );
        let line = jsonl_line(&req).await;
        assert!(line.contains("\"kind\":\"HttpRequest\""), "line: {line}");
        assert!(line.contains("\"type\":\"http_request\""), "line: {line}");
        assert!(
            line.contains("POST https://onlineservices.daimler.com/api/session"),
            "line: {line}"
        );
        assert!(
            line.contains("Authorization: Bearer secret.token"),
            "line: {line}"
        );
        assert!(line.contains("WDD2230461A123456"), "line: {line}");

        let resp = TraceFrame::http_response(
            11,
            0x1234,
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer",
            0,
            &[],
        );
        let line = jsonl_line(&resp).await;
        assert!(line.contains("\"kind\":\"HttpResponse\""), "line: {line}");
        assert!(line.contains("\"type\":\"http_response\""), "line: {line}");
        assert!(line.contains("401 Unauthorized"), "line: {line}");
    }
}
