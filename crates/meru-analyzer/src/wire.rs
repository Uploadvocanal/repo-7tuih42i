//! Wire format produced by the C++ J2534 shim (`cpp/j2534_proxy/src/wire.cpp`).
//!
//! The format is intentionally trivial: a fixed-size header followed by an
//! 8-byte trailer (tx_flags + data_len) and then `data_len` bytes of payload.
//! All integers are little-endian to match Windows native ordering.

use std::io::Cursor;

use byteorder::{LittleEndian as LE, ReadBytesExt};

use crate::{AnalyzerError, Result};

/// "J2PD" — magic constant chosen so a hex-dump prefix is recognisable.
pub const MAGIC: u32 = 0x4432_504A;

/// Wire-format version this build understands.
pub const VERSION: u8 = 1;

/// Fixed prefix size in bytes (header + tx_flags + data_len).
pub const FRAME_PREFIX_SIZE: usize = 32 + 8;

/// Source / direction of a trace frame relative to the ECU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[repr(u8)]
pub enum FrameDirection {
    /// Bytes from the Xentry-host (or any J2534 client) towards the ECU.
    ClientToEcu = 0,
    /// Bytes from the ECU back to the client.
    EcuToClient = 1,
}

impl FrameDirection {
    fn from_u8(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Self::ClientToEcu),
            1 => Ok(Self::EcuToClient),
            _ => Err(AnalyzerError::Wire("invalid direction byte")),
        }
    }
}

/// Trace-frame kind. Mirrors `meru::j2534::wire::Kind` in C++.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[repr(u8)]
pub enum FrameKind {
    // ---- diagnostic-bus events (kinds 1..11) ----
    /// `PassThruReadMsgs` returned a message.
    ReadMsg = 1,
    /// `PassThruWriteMsgs` was called.
    WriteMsg = 2,
    /// Periodic message scheduled by `PassThruStartPeriodicMsg`.
    PeriodicMsg = 3,
    /// `PassThruIoctl` invocation.
    Ioctl = 4,
    /// Filter message argument (`PassThruStartMsgFilter`).
    StartFilter = 5,
    /// `PassThruOpen`.
    Open = 6,
    /// `PassThruClose`.
    Close = 7,
    /// `PassThruConnect`.
    Connect = 8,
    /// `PassThruDisconnect`.
    Disconnect = 9,
    /// Shim emitted an error event.
    Error = 10,
    /// Initial handshake on connection.
    Hello = 11,
    // ---- host-side observability events (kinds 12..) ----
    /// `CreateFileW`/`CreateFileA`/`NtCreateFile` invocation. `data` = UTF-8
    /// absolute path.
    FileOpen = 12,
    /// `ReadFile`/`NtReadFile` invocation summary. `channel_id` carries the
    /// lower 32 bits of the file handle; `tx_flags` carries the full byte
    /// count of the read (since `data` may be truncated for very large reads).
    FileRead = 13,
    /// `LoadLibraryW`/`LoadLibraryExW` invocation. `data` = UTF-8 DLL name.
    LibraryLoad = 14,
    /// `RegOpenKeyEx` + `RegQueryValueEx` invocation. `data` = UTF-8
    /// `<key>\0<value>` (NUL-separated).
    RegRead = 15,
    /// `CreateProcessW` invocation. `data` = UTF-8 command line.
    ProcessStart = 16,
    /// DoIP UDP/13400 datagram (Vehicle Identification Request / Announcement).
    /// `data` = full UDP payload (DoIP header + body).
    DoipUdp = 17,
    /// WinHTTP / WinINet request observed at the API boundary (plaintext,
    /// pre-encryption). `channel_id` = lower 32 bits of the request handle;
    /// `tx_flags` = total request-body length. `data` = UTF-8
    /// `"<VERB> <URL>\r\n<headers>"`, an empty line (`\r\n\r\n`), then a body
    /// sample.
    HttpRequest = 18,
    /// WinHTTP / WinINet response observed at the API boundary (plaintext,
    /// post-decryption). `channel_id` = request handle; `tx_flags` = total
    /// body length. `data` = UTF-8 `"<status-line>\r\n<headers>"`, an empty
    /// line (`\r\n\r\n`), then a body sample.
    HttpResponse = 19,
    /// A top-level UI window became visible or changed its title (observed via
    /// UI Automation). `channel_id` = lower 32 bits of the window handle;
    /// `data` = UTF-8 window title.
    UiWindow = 20,
    /// Notable UI text shown to the operator — status line, message-box body,
    /// or error text (observed via UI Automation). `channel_id` = lower 32 bits
    /// of the owning window handle; `data` = UTF-8 `<source>\0<text>`
    /// (NUL-separated: the window/control name, then the text).
    UiText = 21,
}

impl FrameKind {
    fn from_u8(b: u8) -> Result<Self> {
        Ok(match b {
            1 => Self::ReadMsg,
            2 => Self::WriteMsg,
            3 => Self::PeriodicMsg,
            4 => Self::Ioctl,
            5 => Self::StartFilter,
            6 => Self::Open,
            7 => Self::Close,
            8 => Self::Connect,
            9 => Self::Disconnect,
            10 => Self::Error,
            11 => Self::Hello,
            12 => Self::FileOpen,
            13 => Self::FileRead,
            14 => Self::LibraryLoad,
            15 => Self::RegRead,
            16 => Self::ProcessStart,
            17 => Self::DoipUdp,
            18 => Self::HttpRequest,
            19 => Self::HttpResponse,
            20 => Self::UiWindow,
            21 => Self::UiText,
            _ => return Err(AnalyzerError::Wire("invalid frame kind")),
        })
    }

    /// True for the diagnostic-bus event kinds (1..=11) that always carry
    /// a UDS/J2534-style payload in `data`.
    #[must_use]
    pub fn is_diagnostic(self) -> bool {
        matches!(
            self,
            Self::ReadMsg
                | Self::WriteMsg
                | Self::PeriodicMsg
                | Self::Ioctl
                | Self::StartFilter
                | Self::Open
                | Self::Close
                | Self::Connect
                | Self::Disconnect
                | Self::Error
                | Self::Hello
        )
    }

    /// True for the host-side observability event kinds (12..) that do not
    /// carry diagnostic-bus traffic and do not need UDS decoding.
    #[must_use]
    pub fn is_host_event(self) -> bool {
        !self.is_diagnostic()
    }
}

/// Marker `protocol_id` value used by host-event frames (file/registry/dll).
/// Chosen so it cannot collide with any documented J2534 protocol id.
pub const HOST_EVENT_PID: u32 = 0xCA59_A8E0;

/// One fully-decoded trace frame.
#[derive(Debug, Clone)]
pub struct TraceFrame {
    /// Frame kind.
    pub kind: FrameKind,
    /// Direction relative to the ECU.
    pub direction: FrameDirection,
    /// Microseconds since the UNIX epoch.
    pub timestamp_us: u64,
    /// J2534 device id (0 if not applicable).
    pub device_id: u32,
    /// J2534 channel id (0 if not applicable).
    pub channel_id: u32,
    /// J2534 protocol id.
    pub protocol_id: u32,
    /// J2534 `RxStatus`.
    pub rx_status: u32,
    /// J2534 `TxFlags`.
    pub tx_flags: u32,
    /// Bus / application payload bytes (no protocol header included).
    pub data: Vec<u8>,
}

impl TraceFrame {
    /// Construct a `FileOpen` host-event frame.
    ///
    /// The path is stored verbatim as UTF-8 in `data`. `protocol_id` is set
    /// to the [`HOST_EVENT_PID`] marker so downstream filters can distinguish
    /// host-side events from real bus traffic.
    #[must_use]
    pub fn file_open(timestamp_us: u64, path: impl Into<String>) -> Self {
        let path = path.into();
        Self {
            kind: FrameKind::FileOpen,
            direction: FrameDirection::ClientToEcu,
            timestamp_us,
            device_id: 0,
            channel_id: 0,
            protocol_id: HOST_EVENT_PID,
            rx_status: 0,
            tx_flags: 0,
            data: path.into_bytes(),
        }
    }

    /// Construct a `FileRead` host-event frame.
    ///
    /// `handle` is the file handle (lower 32 bits stored in `channel_id`),
    /// `total_bytes` is the full byte count of the read stored in `tx_flags`,
    /// and `sample` is the first ≤ N bytes of the read (truncation is allowed
    /// to bound trace size).
    #[must_use]
    pub fn file_read(timestamp_us: u64, handle: u32, total_bytes: u32, sample: Vec<u8>) -> Self {
        Self {
            kind: FrameKind::FileRead,
            direction: FrameDirection::ClientToEcu,
            timestamp_us,
            device_id: 0,
            channel_id: handle,
            protocol_id: HOST_EVENT_PID,
            rx_status: 0,
            tx_flags: total_bytes,
            data: sample,
        }
    }

    /// Construct a `LibraryLoad` host-event frame.
    #[must_use]
    pub fn library_load(timestamp_us: u64, dll: impl Into<String>) -> Self {
        let dll = dll.into();
        Self {
            kind: FrameKind::LibraryLoad,
            direction: FrameDirection::ClientToEcu,
            timestamp_us,
            device_id: 0,
            channel_id: 0,
            protocol_id: HOST_EVENT_PID,
            rx_status: 0,
            tx_flags: 0,
            data: dll.into_bytes(),
        }
    }

    /// Construct a `RegRead` host-event frame.
    ///
    /// The `key` and `value` strings are joined by a single NUL byte inside
    /// the `data` payload so the reader can split them back without ambiguity.
    #[must_use]
    pub fn reg_read(timestamp_us: u64, key: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        let mut data = Vec::with_capacity(key.as_ref().len() + 1 + value.as_ref().len());
        data.extend_from_slice(key.as_ref().as_bytes());
        data.push(0);
        data.extend_from_slice(value.as_ref().as_bytes());
        Self {
            kind: FrameKind::RegRead,
            direction: FrameDirection::ClientToEcu,
            timestamp_us,
            device_id: 0,
            channel_id: 0,
            protocol_id: HOST_EVENT_PID,
            rx_status: 0,
            tx_flags: 0,
            data,
        }
    }

    /// Construct a `ProcessStart` host-event frame.
    #[must_use]
    pub fn process_start(timestamp_us: u64, cmdline: impl Into<String>) -> Self {
        let cmdline = cmdline.into();
        Self {
            kind: FrameKind::ProcessStart,
            direction: FrameDirection::ClientToEcu,
            timestamp_us,
            device_id: 0,
            channel_id: 0,
            protocol_id: HOST_EVENT_PID,
            rx_status: 0,
            tx_flags: 0,
            data: cmdline.into_bytes(),
        }
    }

    /// Construct an `HttpRequest` host-event frame.
    ///
    /// `head` is the request line plus headers (`"<VERB> <URL>\r\n<headers>"`,
    /// no trailing blank line); `body_total` is the full body length (which may
    /// exceed `body_sample` for large uploads); `body_sample` is the captured
    /// prefix of the body. Head and body are joined by a blank line
    /// (`\r\n\r\n`) so [`parse_http`] can split them back apart.
    #[must_use]
    pub fn http_request(
        timestamp_us: u64,
        handle: u32,
        head: impl AsRef<str>,
        body_total: u32,
        body_sample: &[u8],
    ) -> Self {
        Self::http(
            FrameKind::HttpRequest,
            timestamp_us,
            handle,
            head.as_ref(),
            body_total,
            body_sample,
        )
    }

    /// Construct an `HttpResponse` host-event frame. See [`Self::http_request`]
    /// for the payload layout; `head` here is the status line plus headers.
    #[must_use]
    pub fn http_response(
        timestamp_us: u64,
        handle: u32,
        head: impl AsRef<str>,
        body_total: u32,
        body_sample: &[u8],
    ) -> Self {
        Self::http(
            FrameKind::HttpResponse,
            timestamp_us,
            handle,
            head.as_ref(),
            body_total,
            body_sample,
        )
    }

    /// Construct a `UiWindow` host-event frame. `hwnd` is the lower 32 bits of
    /// the window handle; `title` is the window title stored verbatim in
    /// `data`.
    #[must_use]
    pub fn ui_window(timestamp_us: u64, hwnd: u32, title: impl Into<String>) -> Self {
        Self {
            kind: FrameKind::UiWindow,
            direction: FrameDirection::EcuToClient,
            timestamp_us,
            device_id: 0,
            channel_id: hwnd,
            protocol_id: HOST_EVENT_PID,
            rx_status: 0,
            tx_flags: 0,
            data: title.into().into_bytes(),
        }
    }

    /// Construct a `UiText` host-event frame. `source` and `text` are joined by
    /// a single NUL byte inside `data` (same layout as [`Self::reg_read`]) so
    /// the reader can split them back without ambiguity.
    #[must_use]
    pub fn ui_text(
        timestamp_us: u64,
        hwnd: u32,
        source: impl AsRef<str>,
        text: impl AsRef<str>,
    ) -> Self {
        let mut data = Vec::with_capacity(source.as_ref().len() + 1 + text.as_ref().len());
        data.extend_from_slice(source.as_ref().as_bytes());
        data.push(0);
        data.extend_from_slice(text.as_ref().as_bytes());
        Self {
            kind: FrameKind::UiText,
            direction: FrameDirection::EcuToClient,
            timestamp_us,
            device_id: 0,
            channel_id: hwnd,
            protocol_id: HOST_EVENT_PID,
            rx_status: 0,
            tx_flags: 0,
            data,
        }
    }

    fn http(
        kind: FrameKind,
        timestamp_us: u64,
        handle: u32,
        head: &str,
        body_total: u32,
        body_sample: &[u8],
    ) -> Self {
        let mut data = Vec::with_capacity(head.len() + 4 + body_sample.len());
        data.extend_from_slice(head.as_bytes());
        data.extend_from_slice(b"\r\n\r\n");
        data.extend_from_slice(body_sample);
        Self {
            kind,
            direction: match kind {
                FrameKind::HttpResponse => FrameDirection::EcuToClient,
                _ => FrameDirection::ClientToEcu,
            },
            timestamp_us,
            device_id: 0,
            channel_id: handle,
            protocol_id: HOST_EVENT_PID,
            rx_status: 0,
            tx_flags: body_total,
            data,
        }
    }
}

/// Split an `HttpRequest`/`HttpResponse` payload into its head (request/status
/// line + headers, lossy UTF-8) and the raw body sample, separated by the
/// first blank line (`\r\n\r\n`). If no separator is present the whole payload
/// is treated as the head with an empty body.
#[must_use]
pub fn parse_http(data: &[u8]) -> (std::borrow::Cow<'_, str>, &[u8]) {
    let sep = data.windows(4).position(|w| w == b"\r\n\r\n");
    match sep {
        Some(i) => (String::from_utf8_lossy(&data[..i]), &data[i + 4..]),
        None => (String::from_utf8_lossy(data), &[]),
    }
}

/// Pair of `(key, value)` strings parsed from a `RegRead` frame's payload.
///
/// Returns `None` if the payload is not in the expected `<key>\0<value>`
/// format (no NUL byte, or non-UTF-8).
#[must_use]
pub fn parse_reg_read(data: &[u8]) -> Option<(&str, &str)> {
    let nul = data.iter().position(|&b| b == 0)?;
    let key = std::str::from_utf8(&data[..nul]).ok()?;
    let value = std::str::from_utf8(&data[nul + 1..]).ok()?;
    Some((key, value))
}

/// Pair of `(source, text)` strings parsed from a `UiText` frame's payload.
///
/// Uses the same `<source>\0<text>` layout as [`parse_reg_read`]; returns
/// `None` if there is no NUL separator or the halves are not valid UTF-8.
#[must_use]
pub fn parse_ui_text(data: &[u8]) -> Option<(&str, &str)> {
    parse_reg_read(data)
}

/// Structured payload recovered from a `Kind::Ioctl` frame's `data`.
///
/// Mirrors the tag prefix written by `cpp/j2534_proxy/src/ioctl_dissect.cpp`.
/// The variants line up 1:1 with the `IOCTL_PAYLOAD_*` tags emitted by the C++
/// dissector. Serde uses an internally-tagged representation with a `kind`
/// discriminator so JSONL records carry both the variant name and the payload
/// in a single flat object.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IoctlPayload {
    /// `IOCTL_PAYLOAD_NONE` — IOCTL takes no parameters (e.g. `CLEAR_TX_BUFFER`).
    None,
    /// `IOCTL_PAYLOAD_SCONFIG_LIST` — array of (parameter, value) u32 pairs.
    /// Emitted for `GET_CONFIG` / `SET_CONFIG` / `SetProgrammingVoltage` (the
    /// last synthesised as a 2-entry list with `0x0001 = pin`, `0x0002 = voltage`).
    SConfigList {
        /// (parameter id, value) tuples as written by the C++ dissector.
        entries: Vec<(u32, u32)>,
    },
    /// `IOCTL_PAYLOAD_SBYTE_ARRAY` — raw byte array (e.g. `FIVE_BAUD_INIT`,
    /// `FAST_INIT`).
    SByteArray {
        /// Raw byte buffer carried by the IOCTL (e.g. K-line init payload).
        bytes: Vec<u8>,
    },
    /// `IOCTL_PAYLOAD_U32` — single u32 scalar (e.g. `READ_VBATT` returns mV).
    U32 {
        /// Scalar value reported by the IOCTL (semantics depend on `ioctl_id`).
        value: u32,
    },
}

/// Parse a `Kind::Ioctl` frame's `data` into an [`IoctlPayload`].
///
/// Returns `None` if the payload is empty, the tag byte is unknown, or the
/// declared length runs past the buffer end. We accept short reads
/// (`SByteArray` shorter than declared) silently because the C++ dissector
/// truncates over-size buffers to keep the wire frame ≤ 4 KiB.
#[must_use]
pub fn parse_ioctl_payload(data: &[u8]) -> Option<IoctlPayload> {
    let (&tag, rest) = data.split_first()?;
    match tag {
        // IOCTL_PAYLOAD_NONE
        0 => Some(IoctlPayload::None),
        // IOCTL_PAYLOAD_SCONFIG_LIST
        1 => {
            if rest.len() < 4 {
                return None;
            }
            let n = u32::from_le_bytes(rest[..4].try_into().ok()?) as usize;
            let body = &rest[4..];
            // 8 bytes per (param, value) entry.
            if body.len() < n.checked_mul(8)? {
                return None;
            }
            let mut entries = Vec::with_capacity(n);
            for chunk in body.chunks_exact(8).take(n) {
                let param = u32::from_le_bytes(chunk[..4].try_into().ok()?);
                let value = u32::from_le_bytes(chunk[4..8].try_into().ok()?);
                entries.push((param, value));
            }
            Some(IoctlPayload::SConfigList { entries })
        }
        // IOCTL_PAYLOAD_SBYTE_ARRAY
        2 => {
            if rest.len() < 4 {
                return None;
            }
            let n = u32::from_le_bytes(rest[..4].try_into().ok()?) as usize;
            let body = &rest[4..];
            // Accept short reads — see doc comment.
            let take = n.min(body.len());
            Some(IoctlPayload::SByteArray {
                bytes: body[..take].to_vec(),
            })
        }
        // IOCTL_PAYLOAD_U32
        3 => {
            if rest.len() < 4 {
                return None;
            }
            Some(IoctlPayload::U32 {
                value: u32::from_le_bytes(rest[..4].try_into().ok()?),
            })
        }
        _ => None,
    }
}

/// Encode one trace frame using the C++ shim's wire format.
///
/// Used by other producers (e.g. `meru-doip-mitm`) to feed the same analyzer
/// from a different transport — DoIP frames are translated into J2534-style
/// trace frames so the analyzer only needs to know one format.
#[must_use]
pub fn encode_frame(frame: &TraceFrame) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_PREFIX_SIZE + frame.data.len());
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(VERSION);
    out.push(frame.kind as u8);
    out.push(frame.direction as u8);
    out.push(0); // reserved
    out.extend_from_slice(&frame.timestamp_us.to_le_bytes());
    out.extend_from_slice(&frame.device_id.to_le_bytes());
    out.extend_from_slice(&frame.channel_id.to_le_bytes());
    out.extend_from_slice(&frame.protocol_id.to_le_bytes());
    out.extend_from_slice(&frame.rx_status.to_le_bytes());
    out.extend_from_slice(&frame.tx_flags.to_le_bytes());
    let data_len = u32::try_from(frame.data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&frame.data[..data_len as usize]);
    out
}

/// Decode one frame from a byte slice containing the prefix and `data_len`
/// trailing bytes.
pub fn decode_frame(buf: &[u8]) -> Result<TraceFrame> {
    if buf.len() < FRAME_PREFIX_SIZE {
        return Err(AnalyzerError::Wire("frame prefix truncated"));
    }
    let mut cur = Cursor::new(&buf[..FRAME_PREFIX_SIZE]);
    let magic = cur.read_u32::<LE>()?;
    if magic != MAGIC {
        return Err(AnalyzerError::Wire("bad magic"));
    }
    let version = cur.read_u8()?;
    if version != VERSION {
        return Err(AnalyzerError::Wire("unsupported version"));
    }
    let kind = FrameKind::from_u8(cur.read_u8()?)?;
    let direction = FrameDirection::from_u8(cur.read_u8()?)?;
    let _reserved = cur.read_u8()?;
    let timestamp_us = cur.read_u64::<LE>()?;
    let device_id = cur.read_u32::<LE>()?;
    let channel_id = cur.read_u32::<LE>()?;
    let protocol_id = cur.read_u32::<LE>()?;
    let rx_status = cur.read_u32::<LE>()?;
    let tx_flags = cur.read_u32::<LE>()?;
    let data_len = cur.read_u32::<LE>()? as usize;
    if buf.len() < FRAME_PREFIX_SIZE + data_len {
        return Err(AnalyzerError::Wire("frame payload truncated"));
    }
    let data = buf[FRAME_PREFIX_SIZE..FRAME_PREFIX_SIZE + data_len].to_vec();
    Ok(TraceFrame {
        kind,
        direction,
        timestamp_us,
        device_id,
        channel_id,
        protocol_id,
        rx_status,
        tx_flags,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_payload_none() {
        assert_eq!(parse_ioctl_payload(&[0u8]), Some(IoctlPayload::None));
    }

    #[test]
    fn ioctl_payload_sconfig_list() {
        // tag=1, n=2, (0x05, 9600), (0x06, 0)
        let mut buf = vec![1u8];
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&0x05u32.to_le_bytes());
        buf.extend_from_slice(&9600u32.to_le_bytes());
        buf.extend_from_slice(&0x06u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        match parse_ioctl_payload(&buf).unwrap() {
            IoctlPayload::SConfigList { entries } => {
                assert_eq!(entries, vec![(0x05, 9600), (0x06, 0)]);
            }
            other => panic!("expected SConfigList, got {other:?}"),
        }
    }

    #[test]
    fn ioctl_payload_sbyte_array_accepts_short_read() {
        // tag=2, declared n=8 but only 3 bytes present (truncated by shim).
        let mut buf = vec![2u8];
        buf.extend_from_slice(&8u32.to_le_bytes());
        buf.extend_from_slice(&[0xDE, 0xAD, 0xBE]);
        match parse_ioctl_payload(&buf).unwrap() {
            IoctlPayload::SByteArray { bytes } => assert_eq!(bytes, vec![0xDE, 0xAD, 0xBE]),
            other => panic!("expected SByteArray, got {other:?}"),
        }
    }

    #[test]
    fn ioctl_payload_u32() {
        let mut buf = vec![3u8];
        buf.extend_from_slice(&12345u32.to_le_bytes());
        assert_eq!(
            parse_ioctl_payload(&buf),
            Some(IoctlPayload::U32 { value: 12345 })
        );
    }

    #[test]
    fn ioctl_payload_rejects_empty_and_unknown_tag() {
        assert!(parse_ioctl_payload(&[]).is_none());
        assert!(parse_ioctl_payload(&[0xFF]).is_none());
    }

    #[test]
    fn round_trip_decode() {
        let mut buf = Vec::<u8>::new();
        // header
        buf.extend_from_slice(&MAGIC.to_le_bytes());
        buf.push(VERSION);
        buf.push(FrameKind::WriteMsg as u8);
        buf.push(FrameDirection::ClientToEcu as u8);
        buf.push(0);
        buf.extend_from_slice(&1_700_000_000_000_000u64.to_le_bytes()); // ts
        buf.extend_from_slice(&7u32.to_le_bytes()); // device id
        buf.extend_from_slice(&42u32.to_le_bytes()); // channel id
        buf.extend_from_slice(&6u32.to_le_bytes()); // ISO15765
        buf.extend_from_slice(&0u32.to_le_bytes()); // rx
                                                    // trailer
        buf.extend_from_slice(&0x40u32.to_le_bytes()); // tx_flags
        buf.extend_from_slice(&3u32.to_le_bytes()); // data len
        buf.extend_from_slice(&[0x22, 0xF1, 0x90]);
        let f = decode_frame(&buf).unwrap();
        assert_eq!(f.kind, FrameKind::WriteMsg);
        assert_eq!(f.direction, FrameDirection::ClientToEcu);
        assert_eq!(f.device_id, 7);
        assert_eq!(f.channel_id, 42);
        assert_eq!(f.protocol_id, 6);
        assert_eq!(f.tx_flags, 0x40);
        assert_eq!(f.data, vec![0x22, 0xF1, 0x90]);
    }

    #[test]
    fn bad_magic_rejected() {
        let buf = vec![0u8; FRAME_PREFIX_SIZE];
        assert!(matches!(decode_frame(&buf), Err(AnalyzerError::Wire(_))));
    }

    #[test]
    fn file_open_round_trips() {
        let f = TraceFrame::file_open(
            1_700_000_001_234_567,
            r"C:\Program Files (x86)\Mercedes-Benz\Xentry\smr\W223\IC_223.smr-d",
        );
        let bytes = encode_frame(&f);
        let g = decode_frame(&bytes).unwrap();
        assert_eq!(g.kind, FrameKind::FileOpen);
        assert!(g.kind.is_host_event());
        assert_eq!(g.protocol_id, HOST_EVENT_PID);
        let path = std::str::from_utf8(&g.data).unwrap();
        assert!(path.ends_with("IC_223.smr-d"));
    }

    #[test]
    fn file_read_carries_handle_and_size() {
        let f = TraceFrame::file_read(
            1_700_000_001_234_568,
            0x0BAD_F00D,
            12345,
            vec![0xDE, 0xAD, 0xBE, 0xEF],
        );
        let g = decode_frame(&encode_frame(&f)).unwrap();
        assert_eq!(g.kind, FrameKind::FileRead);
        assert_eq!(g.channel_id, 0x0BAD_F00D);
        assert_eq!(g.tx_flags, 12345);
        assert_eq!(g.data, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn library_load_round_trips() {
        let f = TraceFrame::library_load(1_700_000_001_234_569, r"C:\Windows\System32\WININET.dll");
        let g = decode_frame(&encode_frame(&f)).unwrap();
        assert_eq!(g.kind, FrameKind::LibraryLoad);
        let dll = std::str::from_utf8(&g.data).unwrap();
        assert!(dll.to_ascii_lowercase().contains("wininet.dll"));
    }

    #[test]
    fn reg_read_splits_back_to_key_value() {
        let f = TraceFrame::reg_read(
            1_700_000_001_234_570,
            r"HKLM\SOFTWARE\PassThruSupport.04.04\VXDIAG\Mercedes\FunctionLibrary",
            r"C:\Program Files (x86)\VXDIAG\VXDIAG_J2534.dll",
        );
        let g = decode_frame(&encode_frame(&f)).unwrap();
        assert_eq!(g.kind, FrameKind::RegRead);
        let (key, value) = parse_reg_read(&g.data).expect("reg payload parses");
        assert!(key.starts_with(r"HKLM\SOFTWARE\PassThruSupport"));
        assert!(value.ends_with("VXDIAG_J2534.dll"));
    }

    #[test]
    fn reg_read_parser_rejects_missing_nul() {
        assert!(parse_reg_read(b"no separator here").is_none());
    }

    #[test]
    fn ui_window_round_trips() {
        let f = TraceFrame::ui_window(
            1_700_000_003_000_000,
            0x0001_2345,
            "XENTRY Diagnosis - Mercedes-Benz - W223",
        );
        let g = decode_frame(&encode_frame(&f)).unwrap();
        assert_eq!(g.kind, FrameKind::UiWindow);
        assert!(g.kind.is_host_event());
        assert_eq!(g.channel_id, 0x0001_2345);
        assert_eq!(g.protocol_id, HOST_EVENT_PID);
        assert_eq!(
            std::str::from_utf8(&g.data).unwrap(),
            "XENTRY Diagnosis - Mercedes-Benz - W223"
        );
    }

    #[test]
    fn ui_text_splits_back_to_source_text() {
        let f = TraceFrame::ui_text(
            1_700_000_003_100_000,
            0x0001_2345,
            "Message",
            "Control unit not responding (B10500)",
        );
        let g = decode_frame(&encode_frame(&f)).unwrap();
        assert_eq!(g.kind, FrameKind::UiText);
        let (source, text) = parse_ui_text(&g.data).expect("ui text payload parses");
        assert_eq!(source, "Message");
        assert!(text.contains("B10500"));
    }

    #[test]
    fn host_and_diagnostic_kind_predicates() {
        assert!(FrameKind::WriteMsg.is_diagnostic());
        assert!(!FrameKind::WriteMsg.is_host_event());
        assert!(FrameKind::FileOpen.is_host_event());
        assert!(!FrameKind::FileOpen.is_diagnostic());
        assert!(FrameKind::DoipUdp.is_host_event());
        assert!(FrameKind::HttpRequest.is_host_event());
        assert!(FrameKind::HttpResponse.is_host_event());
    }

    #[test]
    fn http_request_round_trips_and_splits_head_body() {
        let body = br#"{"vin":"WDD2230461A123456"}"#;
        let f = TraceFrame::http_request(
            1_700_000_002_000_000,
            0xDEAD_BEEF,
            "POST https://onlineservices.daimler.com/api/v1/session\r\n\
             Authorization: Bearer abc.def\r\nContent-Type: application/json",
            body.len() as u32,
            body,
        );
        let g = decode_frame(&encode_frame(&f)).unwrap();
        assert_eq!(g.kind, FrameKind::HttpRequest);
        assert_eq!(g.channel_id, 0xDEAD_BEEF);
        assert_eq!(g.tx_flags, body.len() as u32);
        let (head, parsed_body) = parse_http(&g.data);
        assert!(head.starts_with("POST https://onlineservices.daimler.com"));
        assert!(head.contains("Authorization: Bearer abc.def"));
        assert_eq!(parsed_body, body);
    }

    #[test]
    fn http_response_handles_empty_body() {
        let f = TraceFrame::http_response(
            1_700_000_002_000_001,
            0xDEAD_BEEF,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json",
            0,
            &[],
        );
        let g = decode_frame(&encode_frame(&f)).unwrap();
        assert_eq!(g.kind, FrameKind::HttpResponse);
        assert_eq!(g.direction, FrameDirection::EcuToClient);
        let (head, body) = parse_http(&g.data);
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert!(body.is_empty());
    }

    #[test]
    fn parse_http_without_separator_is_all_head() {
        let (head, body) = parse_http(b"GET / no-separator");
        assert_eq!(head, "GET / no-separator");
        assert!(body.is_empty());
    }

    #[test]
    fn unknown_kind_byte_rejected() {
        let mut buf = encode_frame(&TraceFrame {
            kind: FrameKind::WriteMsg,
            direction: FrameDirection::ClientToEcu,
            timestamp_us: 0,
            device_id: 0,
            channel_id: 0,
            protocol_id: 0,
            rx_status: 0,
            tx_flags: 0,
            data: vec![],
        });
        // kind byte sits at offset 5 (after magic[4] + version[1]).
        buf[5] = 99;
        assert!(matches!(decode_frame(&buf), Err(AnalyzerError::Wire(_))));
    }

    #[test]
    fn encode_then_decode_round_trips() {
        let f = TraceFrame {
            kind: FrameKind::ReadMsg,
            direction: FrameDirection::EcuToClient,
            timestamp_us: 1_700_000_000_999_999,
            device_id: 9,
            channel_id: 0x1234_5678,
            protocol_id: 6,
            rx_status: 0xAB,
            tx_flags: 0xCDEF,
            data: vec![0x62, 0xF1, 0x90, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        };
        let bytes = encode_frame(&f);
        let g = decode_frame(&bytes).unwrap();
        assert_eq!(g.kind, f.kind);
        assert_eq!(g.direction, f.direction);
        assert_eq!(g.timestamp_us, f.timestamp_us);
        assert_eq!(g.channel_id, f.channel_id);
        assert_eq!(g.protocol_id, f.protocol_id);
        assert_eq!(g.rx_status, f.rx_status);
        assert_eq!(g.tx_flags, f.tx_flags);
        assert_eq!(g.data, f.data);
    }
}
