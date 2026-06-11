//! PostgreSQL v3 frontend/backend wire-protocol decoding (read-only).
//!
//! This module turns a single, already-reassembled protocol message into a
//! structured [`PgMessage`]. Framing (length-prefix reassembly and the SSL
//! handshake) is handled by the [`crate::proxy`] tap; here we only *interpret*
//! complete message bodies.
//!
//! Decoding is **direction-aware**: several type bytes are overloaded between
//! the two sides (`D` is frontend *Describe* but backend *DataRow*, `C` is
//! *Close* vs *CommandComplete*, `E` is *Execute* vs *ErrorResponse`, `S` is
//! *Sync* vs *ParameterStatus*), so the caller must pass the [`Side`] the
//! bytes came from.
//!
//! Security note: authentication and password traffic is deliberately reduced
//! to its *kind* only. [`PgMessage::PasswordMessage`] never carries the secret,
//! and [`AuthKind`] records the method but not any salt/challenge that could
//! aid credential recovery. This is an observability tap, not a harvester.

/// Which side of the connection a message originated from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Client → server (the Xentry / XUS process).
    Frontend,
    /// Server → client (the local PostgreSQL backend).
    Backend,
}

/// The PostgreSQL "special" request codes that appear in the startup phase in
/// place of a protocol version.
const CODE_SSL: u32 = 80_877_103;
const CODE_CANCEL: u32 = 80_877_102;
const CODE_GSSENC: u32 = 80_877_104;

/// Authentication request kind (method only — no salts/challenges retained).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    /// Authentication succeeded (`AuthenticationOk`).
    Ok,
    /// Kerberos V5 (legacy).
    KerberosV5,
    /// Cleartext password requested.
    CleartextPassword,
    /// MD5 password requested.
    Md5Password,
    /// SCM credential (legacy).
    ScmCredential,
    /// GSSAPI requested.
    Gss,
    /// SSPI requested.
    Sspi,
    /// SASL mechanism negotiation (e.g. `SCRAM-SHA-256`).
    Sasl,
    /// A SASL continue/final exchange (contents not retained).
    SaslContinueOrFinal,
    /// Any other / unknown authentication sub-type code.
    Other(u32),
}

impl AuthKind {
    fn from_code(code: u32) -> Self {
        match code {
            0 => AuthKind::Ok,
            2 => AuthKind::KerberosV5,
            3 => AuthKind::CleartextPassword,
            5 => AuthKind::Md5Password,
            6 => AuthKind::ScmCredential,
            7 => AuthKind::Gss,
            9 => AuthKind::Sspi,
            10 => AuthKind::Sasl,
            11 | 12 => AuthKind::SaslContinueOrFinal,
            other => AuthKind::Other(other),
        }
    }

    /// Short human label.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            AuthKind::Ok => "ok".to_string(),
            AuthKind::KerberosV5 => "kerberos-v5".to_string(),
            AuthKind::CleartextPassword => "cleartext-password".to_string(),
            AuthKind::Md5Password => "md5-password".to_string(),
            AuthKind::ScmCredential => "scm-credential".to_string(),
            AuthKind::Gss => "gssapi".to_string(),
            AuthKind::Sspi => "sspi".to_string(),
            AuthKind::Sasl => "sasl".to_string(),
            AuthKind::SaslContinueOrFinal => "sasl-continue/final".to_string(),
            AuthKind::Other(c) => format!("other({c})"),
        }
    }
}

/// A decoded protocol message. Only observability-relevant fields are kept;
/// bulk row data and credential material are summarised rather than stored.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum PgMessage {
    // ---- startup phase (frontend, untyped) ----
    /// `StartupMessage`: protocol `(major, minor)` plus the connection
    /// parameters (`user`, `database`, `application_name`, …).
    Startup {
        /// Protocol version as `(major, minor)` — normally `(3, 0)`.
        protocol: (u16, u16),
        /// Connection parameters in file order.
        parameters: Vec<(String, String)>,
    },
    /// `SSLRequest` — the client asks to upgrade to TLS.
    SslRequest,
    /// `GSSENCRequest` — the client asks for GSSAPI encryption.
    GssEncRequest,
    /// `CancelRequest` for the backend identified by `pid` (secret omitted).
    CancelRequest {
        /// Backend process id whose running query should be cancelled.
        pid: i32,
    },
    /// Single-byte server reply to an `SSLRequest` / `GSSENCRequest`.
    NegotiateResponse {
        /// `true` when the server accepted (`S`/`G`), `false` on `N`.
        accepted: bool,
    },

    // ---- frontend, typed ----
    /// Simple `Query` with its SQL text.
    Query {
        /// The SQL statement text.
        sql: String,
    },
    /// Extended-protocol `Parse`.
    Parse {
        /// Prepared-statement name (empty = unnamed).
        statement: String,
        /// The SQL statement text.
        sql: String,
        /// Parameter type OIDs declared by the client.
        param_type_oids: Vec<u32>,
    },
    /// Extended-protocol `Bind` (parameter values are summarised by count).
    Bind {
        /// Destination portal name (empty = unnamed).
        portal: String,
        /// Source prepared-statement name (empty = unnamed).
        statement: String,
        /// Number of bound parameters.
        param_count: usize,
    },
    /// `Describe` of a `S`tatement or `P`ortal.
    Describe {
        /// `'S'` for statement, `'P'` for portal.
        kind: char,
        /// Object name.
        name: String,
    },
    /// `Execute` a portal, up to `max_rows` (0 = unlimited).
    Execute {
        /// Portal name.
        portal: String,
        /// Maximum rows to return (0 = no limit).
        max_rows: i32,
    },
    /// `Close` of a `S`tatement or `P`ortal.
    Close {
        /// `'S'` for statement, `'P'` for portal.
        kind: char,
        /// Object name.
        name: String,
    },
    /// `Sync`.
    Sync,
    /// `Flush`.
    Flush,
    /// `Terminate`.
    Terminate,
    /// A password / SASL response from the client — contents intentionally
    /// **not** retained.
    PasswordMessage,
    /// `CopyData` chunk of `len` bytes (frontend or backend).
    CopyData {
        /// Number of payload bytes.
        len: usize,
    },
    /// `CopyDone`.
    CopyDone,
    /// `CopyFail` with the client-supplied reason.
    CopyFail {
        /// Failure message.
        message: String,
    },

    // ---- backend, typed ----
    /// `Authentication*` request/result (method only).
    Authentication(AuthKind),
    /// `ParameterStatus` runtime parameter report.
    ParameterStatus {
        /// Parameter name (e.g. `server_version`).
        name: String,
        /// Parameter value.
        value: String,
    },
    /// `BackendKeyData` (only the pid is kept; the cancel secret is dropped).
    BackendKeyData {
        /// Backend process id.
        pid: i32,
    },
    /// `RowDescription` carrying the result column names.
    RowDescription {
        /// Column names in result order.
        fields: Vec<String>,
    },
    /// `DataRow`. Always carries the column count; cell values are only filled
    /// when row capture is enabled on the tap (`meru pg tap --rows`).
    DataRow {
        /// Number of columns in the row.
        columns: usize,
        /// Cell values (`None` = SQL NULL), lossy-decoded as UTF-8. Empty unless
        /// row capture is enabled.
        values: Vec<Option<String>>,
    },
    /// `CommandComplete` with its command tag (e.g. `SELECT 5`).
    CommandComplete {
        /// The command tag.
        tag: String,
    },
    /// `EmptyQueryResponse`.
    EmptyQueryResponse,
    /// `ErrorResponse` — decoded `(field-code, value)` pairs.
    ErrorResponse {
        /// Error fields keyed by their single-character code.
        fields: Vec<(char, String)>,
    },
    /// `NoticeResponse` — decoded `(field-code, value)` pairs.
    NoticeResponse {
        /// Notice fields keyed by their single-character code.
        fields: Vec<(char, String)>,
    },
    /// `ReadyForQuery` with transaction status (`I`dle / `T`ransaction / `E`rror).
    ReadyForQuery {
        /// Transaction status indicator.
        status: char,
    },
    /// `ParseComplete`.
    ParseComplete,
    /// `BindComplete`.
    BindComplete,
    /// `CloseComplete`.
    CloseComplete,
    /// `NoData`.
    NoData,
    /// `PortalSuspended`.
    PortalSuspended,
    /// `ParameterDescription` carrying parameter type OIDs.
    ParameterDescription {
        /// Parameter type OIDs.
        type_oids: Vec<u32>,
    },
    /// `NotificationResponse` from `LISTEN`/`NOTIFY`.
    NotificationResponse {
        /// Notifying backend pid.
        pid: i32,
        /// Channel name.
        channel: String,
        /// Notification payload.
        payload: String,
    },

    /// A recognised type byte we do not decode further.
    Unknown {
        /// The message type byte.
        tag: u8,
        /// Length of the message body in bytes.
        len: usize,
    },
}

impl PgMessage {
    /// True for the simple/extended statement-carrying messages worth surfacing
    /// as "a query happened".
    #[must_use]
    pub fn sql_text(&self) -> Option<&str> {
        match self {
            PgMessage::Query { sql } | PgMessage::Parse { sql, .. } => Some(sql),
            _ => None,
        }
    }
}

/// A little-endian-free cursor over a message body (PostgreSQL is big-endian).
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn i16(&mut self) -> Option<i16> {
        let end = self.pos.checked_add(2)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(i16::from_be_bytes([slice[0], slice[1]]))
    }

    fn i32(&mut self) -> Option<i32> {
        let end = self.pos.checked_add(4)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.i32().map(|v| v as u32)
    }

    /// Read a NUL-terminated string (lossy UTF-8).
    fn cstr(&mut self) -> Option<String> {
        let start = self.pos;
        let rel = self.buf.get(start..)?.iter().position(|&b| b == 0)?;
        let s = String::from_utf8_lossy(&self.buf[start..start + rel]).into_owned();
        self.pos = start + rel + 1;
        Some(s)
    }

    /// Borrow the next `n` bytes, advancing the cursor.
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }
}

/// Decode a startup-phase message body (the 4-byte length prefix already
/// stripped). Returns [`PgMessage::Unknown`] semantics via `None` only when the
/// body is too short to classify.
#[must_use]
pub fn decode_startup(body: &[u8]) -> Option<PgMessage> {
    let mut c = Cursor::new(body);
    let code = c.u32()?;
    match code {
        CODE_SSL => Some(PgMessage::SslRequest),
        CODE_GSSENC => Some(PgMessage::GssEncRequest),
        CODE_CANCEL => {
            let pid = c.i32()?;
            let _secret = c.i32(); // intentionally dropped
            Some(PgMessage::CancelRequest { pid })
        }
        version => {
            let major = (version >> 16) as u16;
            let minor = (version & 0xffff) as u16;
            let mut parameters = Vec::new();
            while c.remaining() > 1 {
                let key = c.cstr()?;
                if key.is_empty() {
                    break;
                }
                let value = c.cstr().unwrap_or_default();
                parameters.push((key, value));
            }
            Some(PgMessage::Startup {
                protocol: (major, minor),
                parameters,
            })
        }
    }
}

/// Decode a typed message body (type byte + 4-byte length already stripped),
/// interpreting it according to `side`.
#[must_use]
pub fn decode_typed(side: Side, tag: u8, body: &[u8]) -> PgMessage {
    let unknown = || PgMessage::Unknown {
        tag,
        len: body.len(),
    };
    match (side, tag) {
        // ---- frontend ----
        (Side::Frontend, b'Q') => Cursor::new(body)
            .cstr()
            .map_or_else(unknown, |sql| PgMessage::Query { sql }),
        (Side::Frontend, b'P') => decode_parse(body).unwrap_or_else(unknown),
        (Side::Frontend, b'B') => decode_bind(body).unwrap_or_else(unknown),
        (Side::Frontend, b'D') => decode_describe_or_close(body, true).unwrap_or_else(unknown),
        (Side::Frontend, b'E') => decode_execute(body).unwrap_or_else(unknown),
        (Side::Frontend, b'C') => decode_describe_or_close(body, false).unwrap_or_else(unknown),
        (Side::Frontend, b'S') => PgMessage::Sync,
        (Side::Frontend, b'H') => PgMessage::Flush,
        (Side::Frontend, b'X') => PgMessage::Terminate,
        (Side::Frontend, b'p') => PgMessage::PasswordMessage,
        (Side::Frontend, b'f') => Cursor::new(body)
            .cstr()
            .map_or_else(unknown, |message| PgMessage::CopyFail { message }),

        // ---- backend ----
        (Side::Backend, b'R') => Cursor::new(body).u32().map_or_else(unknown, |code| {
            PgMessage::Authentication(AuthKind::from_code(code))
        }),
        (Side::Backend, b'S') => decode_parameter_status(body).unwrap_or_else(unknown),
        (Side::Backend, b'K') => Cursor::new(body)
            .i32()
            .map_or_else(unknown, |pid| PgMessage::BackendKeyData { pid }),
        (Side::Backend, b'T') => decode_row_description(body).unwrap_or_else(unknown),
        (Side::Backend, b'D') => decode_data_row(body).unwrap_or_else(unknown),
        (Side::Backend, b'C') => Cursor::new(body)
            .cstr()
            .map_or_else(unknown, |tag| PgMessage::CommandComplete { tag }),
        (Side::Backend, b'I') => PgMessage::EmptyQueryResponse,
        (Side::Backend, b'E') => PgMessage::ErrorResponse {
            fields: decode_error_fields(body),
        },
        (Side::Backend, b'N') => PgMessage::NoticeResponse {
            fields: decode_error_fields(body),
        },
        (Side::Backend, b'Z') => Cursor::new(body)
            .u8()
            .map_or_else(unknown, |s| PgMessage::ReadyForQuery { status: s as char }),
        (Side::Backend, b'1') => PgMessage::ParseComplete,
        (Side::Backend, b'2') => PgMessage::BindComplete,
        (Side::Backend, b'3') => PgMessage::CloseComplete,
        (Side::Backend, b'n') => PgMessage::NoData,
        (Side::Backend, b's') => PgMessage::PortalSuspended,
        (Side::Backend, b't') => decode_parameter_description(body).unwrap_or_else(unknown),
        (Side::Backend, b'A') => decode_notification(body).unwrap_or_else(unknown),

        // ---- shared ----
        (_, b'd') => PgMessage::CopyData { len: body.len() },
        (_, b'c') => PgMessage::CopyDone,

        _ => unknown(),
    }
}

fn decode_parse(body: &[u8]) -> Option<PgMessage> {
    let mut c = Cursor::new(body);
    let statement = c.cstr()?;
    let sql = c.cstr()?;
    let n = c.i16()?.max(0) as usize;
    let mut param_type_oids = Vec::with_capacity(n);
    for _ in 0..n {
        param_type_oids.push(c.u32()?);
    }
    Some(PgMessage::Parse {
        statement,
        sql,
        param_type_oids,
    })
}

fn decode_bind(body: &[u8]) -> Option<PgMessage> {
    let mut c = Cursor::new(body);
    let portal = c.cstr()?;
    let statement = c.cstr()?;
    let n_formats = c.i16()?.max(0) as usize;
    for _ in 0..n_formats {
        c.i16()?;
    }
    let param_count = c.i16()?.max(0) as usize;
    Some(PgMessage::Bind {
        portal,
        statement,
        param_count,
    })
}

fn decode_describe_or_close(body: &[u8], describe: bool) -> Option<PgMessage> {
    let mut c = Cursor::new(body);
    let kind = c.u8()? as char;
    let name = c.cstr()?;
    Some(if describe {
        PgMessage::Describe { kind, name }
    } else {
        PgMessage::Close { kind, name }
    })
}

fn decode_execute(body: &[u8]) -> Option<PgMessage> {
    let mut c = Cursor::new(body);
    let portal = c.cstr()?;
    let max_rows = c.i32()?;
    Some(PgMessage::Execute { portal, max_rows })
}

fn decode_parameter_status(body: &[u8]) -> Option<PgMessage> {
    let mut c = Cursor::new(body);
    let name = c.cstr()?;
    let value = c.cstr()?;
    Some(PgMessage::ParameterStatus { name, value })
}

fn decode_row_description(body: &[u8]) -> Option<PgMessage> {
    let mut c = Cursor::new(body);
    let n = c.i16()?.max(0) as usize;
    let mut fields = Vec::with_capacity(n);
    for _ in 0..n {
        let name = c.cstr()?;
        c.i32()?; // table oid
        c.i16()?; // column attnum
        c.u32()?; // type oid
        c.i16()?; // type len
        c.i32()?; // type modifier
        c.i16()?; // format code
        fields.push(name);
    }
    Some(PgMessage::RowDescription { fields })
}

fn decode_data_row(body: &[u8]) -> Option<PgMessage> {
    let mut c = Cursor::new(body);
    let n = c.i16()?.max(0) as usize;
    let mut values = Vec::with_capacity(n);
    for _ in 0..n {
        let len = c.i32()?;
        if len < 0 {
            values.push(None);
        } else {
            let bytes = c.take(len as usize)?;
            values.push(Some(String::from_utf8_lossy(bytes).into_owned()));
        }
    }
    Some(PgMessage::DataRow { columns: n, values })
}

fn decode_parameter_description(body: &[u8]) -> Option<PgMessage> {
    let mut c = Cursor::new(body);
    let n = c.i16()?.max(0) as usize;
    let mut type_oids = Vec::with_capacity(n);
    for _ in 0..n {
        type_oids.push(c.u32()?);
    }
    Some(PgMessage::ParameterDescription { type_oids })
}

fn decode_notification(body: &[u8]) -> Option<PgMessage> {
    let mut c = Cursor::new(body);
    let pid = c.i32()?;
    let channel = c.cstr()?;
    let payload = c.cstr()?;
    Some(PgMessage::NotificationResponse {
        pid,
        channel,
        payload,
    })
}

/// Decode the `(code, value)` field list shared by Error/Notice responses. The
/// list is terminated by a single zero byte.
fn decode_error_fields(body: &[u8]) -> Vec<(char, String)> {
    let mut c = Cursor::new(body);
    let mut out = Vec::new();
    loop {
        match c.u8() {
            None | Some(0) => break,
            Some(code) => {
                let value = c.cstr().unwrap_or_default();
                out.push((code as char, value));
            }
        }
    }
    out
}
