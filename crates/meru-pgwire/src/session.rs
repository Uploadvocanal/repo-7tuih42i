//! Structuring layer: folds the flat [`PgEvent`] stream into normalised
//! per-connection sessions, individual statements (query text + result rows +
//! command tag + error), and a cross-session table-access summary.
//!
//! This is what the GUI and the `pg inspect`-style snapshots render. The raw
//! event stream stays untouched; this is a read model built on top of it.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::Serialize;

use crate::proto::PgMessage;
use crate::proxy::{PgEvent, PgEventKind, PgSink};

/// Maximum number of result rows retained per statement (defensive cap so a
/// huge result set cannot grow the read model without bound).
const MAX_ROWS_PER_STATEMENT: usize = 1000;

/// One executed statement and everything observed about its execution.
#[derive(Debug, Clone, Serialize)]
pub struct StructuredStatement {
    /// Global event sequence at which the statement started.
    pub seq: u64,
    /// When the statement was first observed (microseconds since epoch).
    pub started_us: u128,
    /// When the statement finished (`CommandComplete`/error), if observed.
    pub ended_us: Option<u128>,
    /// The SQL text.
    pub sql: String,
    /// Extended-protocol portal name, if this came via `Bind`/`Execute`.
    pub portal: Option<String>,
    /// Prepared-statement name, if this came via `Parse`.
    pub prepared: Option<String>,
    /// Result column names (from `RowDescription`).
    pub fields: Vec<String>,
    /// Captured result rows (only when row capture is enabled).
    pub rows: Vec<Vec<Option<String>>>,
    /// Number of result rows observed (counted even when not captured).
    pub row_count: usize,
    /// `true` when [`Self::row_count`] exceeded the retention cap.
    pub rows_truncated: bool,
    /// The command tag (e.g. `SELECT 5`), if completed.
    pub command_tag: Option<String>,
    /// Error message, if the statement failed.
    pub error: Option<String>,
    /// Tables referenced by the statement (best-effort).
    pub tables: Vec<String>,
}

impl StructuredStatement {
    fn new(seq: u64, started_us: u128, sql: String) -> Self {
        let tables = tables_in(&sql);
        Self {
            seq,
            started_us,
            ended_us: None,
            sql,
            portal: None,
            prepared: None,
            fields: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            rows_truncated: false,
            command_tag: None,
            error: None,
            tables,
        }
    }
}

/// One client↔server connection and the statements seen on it.
#[derive(Debug, Clone, Serialize)]
pub struct StructuredSession {
    /// Connection id (assigned by the tap).
    pub connection: u64,
    /// Observed client address.
    pub client_addr: String,
    /// Observed upstream PostgreSQL address.
    pub server_addr: String,
    /// `user` startup parameter, if seen.
    pub user: Option<String>,
    /// `database` startup parameter, if seen.
    pub database: Option<String>,
    /// `application_name` startup parameter, if seen.
    pub application: Option<String>,
    /// Authentication *method* only (never any secret material).
    pub auth: Option<String>,
    /// First event timestamp (microseconds since epoch).
    pub started_us: u128,
    /// Most recent event timestamp.
    pub last_us: u128,
    /// `true` once the session upgraded to TLS/GSS (decoding stopped).
    pub encrypted: bool,
    /// `true` once either side closed.
    pub closed: bool,
    /// Completed statements, in execution order.
    pub statements: Vec<StructuredStatement>,
    /// Number of completed statements.
    pub statement_count: usize,
    /// Number of errors observed.
    pub error_count: usize,

    #[serde(skip)]
    current: Option<StructuredStatement>,
    #[serde(skip)]
    prepared: BTreeMap<String, String>,
    #[serde(skip)]
    portals: BTreeMap<String, String>,
}

impl StructuredSession {
    fn new(connection: u64, client_addr: String, server_addr: String, now: u128) -> Self {
        Self {
            connection,
            client_addr,
            server_addr,
            user: None,
            database: None,
            application: None,
            auth: None,
            started_us: now,
            last_us: now,
            encrypted: false,
            closed: false,
            statements: Vec::new(),
            statement_count: 0,
            error_count: 0,
            current: None,
            prepared: BTreeMap::new(),
            portals: BTreeMap::new(),
        }
    }

    fn finalize_current(&mut self, ended_us: u128) {
        if let Some(mut stmt) = self.current.take() {
            if stmt.ended_us.is_none() {
                stmt.ended_us = Some(ended_us);
            }
            self.statement_count += 1;
            self.statements.push(stmt);
        }
    }
}

/// Cross-session count of how often a table was referenced.
#[derive(Debug, Clone, Serialize)]
pub struct TableAccess {
    /// Table name (best-effort, lower-cased).
    pub table: String,
    /// Number of statements that referenced it.
    pub statements: usize,
}

/// A consistent snapshot of the structured read model.
#[derive(Debug, Clone, Serialize)]
pub struct StructuredSnapshot {
    /// Sessions in connection order.
    pub sessions: Vec<StructuredSession>,
    /// Table-access summary, most-referenced first.
    pub tables: Vec<TableAccess>,
    /// Total sessions observed.
    pub total_sessions: usize,
    /// Total completed statements.
    pub total_statements: usize,
    /// Total errors observed.
    pub total_errors: usize,
}

/// A [`PgSink`] that folds events into the structured read model. Cheap to
/// clone the snapshot out at any time for serving to a GUI.
#[derive(Debug, Default)]
pub struct SessionStore {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    sessions: BTreeMap<u64, StructuredSession>,
    tables: BTreeMap<String, usize>,
}

impl SessionStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reset the read model, discarding all accumulated sessions and tables.
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.sessions.clear();
        inner.tables.clear();
    }

    /// Take a consistent snapshot of the current structured state.
    #[must_use]
    pub fn snapshot(&self) -> StructuredSnapshot {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sessions: Vec<StructuredSession> = inner.sessions.values().cloned().collect();
        let mut tables: Vec<TableAccess> = inner
            .tables
            .iter()
            .map(|(t, n)| TableAccess {
                table: t.clone(),
                statements: *n,
            })
            .collect();
        tables.sort_by(|a, b| b.statements.cmp(&a.statements).then(a.table.cmp(&b.table)));
        let total_statements = sessions.iter().map(|s| s.statement_count).sum();
        let total_errors = sessions.iter().map(|s| s.error_count).sum();
        StructuredSnapshot {
            total_sessions: sessions.len(),
            total_statements,
            total_errors,
            sessions,
            tables,
        }
    }

    fn apply(&self, ev: &PgEvent) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let conn = ev.connection;
        let ts = ev.timestamp_us;

        match &ev.kind {
            PgEventKind::Connected {
                client_addr,
                server_addr,
            } => {
                inner.sessions.entry(conn).or_insert_with(|| {
                    StructuredSession::new(conn, client_addr.clone(), server_addr.clone(), ts)
                });
            }
            PgEventKind::Encrypted { .. } => {
                if let Some(s) = inner.sessions.get_mut(&conn) {
                    s.encrypted = true;
                    s.last_us = ts;
                }
            }
            PgEventKind::Disconnected { .. } => {
                if let Some(s) = inner.sessions.get_mut(&conn) {
                    s.finalize_current(ts);
                    s.closed = true;
                    s.last_us = ts;
                }
            }
            PgEventKind::Desync { .. } => {}
            PgEventKind::Message { msg } => {
                let seq = ev.sequence;
                let mut new_tables: Vec<String> = Vec::new();
                let session = inner.sessions.entry(conn).or_insert_with(|| {
                    StructuredSession::new(conn, String::new(), String::new(), ts)
                });
                session.last_us = ts;
                apply_message(session, msg, seq, ts, &mut new_tables);
                for t in new_tables {
                    *inner.tables.entry(t).or_insert(0) += 1;
                }
            }
        }
    }
}

/// Update a session with one decoded message. Any tables newly attributed to a
/// statement are pushed into `new_tables` so the caller can fold them into the
/// cross-session summary.
fn apply_message(
    session: &mut StructuredSession,
    msg: &PgMessage,
    seq: u64,
    ts: u128,
    new_tables: &mut Vec<String>,
) {
    match msg {
        PgMessage::Startup { parameters, .. } => {
            for (k, v) in parameters {
                match k.as_str() {
                    "user" => session.user = Some(v.clone()),
                    "database" => session.database = Some(v.clone()),
                    "application_name" => session.application = Some(v.clone()),
                    _ => {}
                }
            }
        }
        PgMessage::Authentication(kind) => {
            let label = kind.label();
            if label != "ok" {
                session.auth = Some(label);
            }
        }
        PgMessage::Query { sql } => {
            session.finalize_current(ts);
            let stmt = StructuredStatement::new(seq, ts, sql.clone());
            new_tables.extend(stmt.tables.iter().cloned());
            session.current = Some(stmt);
        }
        PgMessage::Parse { statement, sql, .. } => {
            session.prepared.insert(statement.clone(), sql.clone());
        }
        PgMessage::Bind {
            portal, statement, ..
        } => {
            if let Some(sql) = session.prepared.get(statement).cloned() {
                session.portals.insert(portal.clone(), sql);
            }
        }
        PgMessage::Execute { portal, .. } => {
            session.finalize_current(ts);
            let sql = session.portals.get(portal).cloned().unwrap_or_default();
            let mut stmt = StructuredStatement::new(seq, ts, sql);
            stmt.portal = Some(portal.clone());
            new_tables.extend(stmt.tables.iter().cloned());
            session.current = Some(stmt);
        }
        PgMessage::RowDescription { fields } => {
            if let Some(stmt) = session.current.as_mut() {
                stmt.fields.clone_from(fields);
            }
        }
        PgMessage::DataRow { values, .. } => {
            if let Some(stmt) = session.current.as_mut() {
                stmt.row_count += 1;
                if !values.is_empty() {
                    if stmt.rows.len() < MAX_ROWS_PER_STATEMENT {
                        stmt.rows.push(values.clone());
                    } else {
                        stmt.rows_truncated = true;
                    }
                }
            }
        }
        PgMessage::CommandComplete { tag } => {
            if let Some(stmt) = session.current.as_mut() {
                stmt.command_tag = Some(tag.clone());
                stmt.ended_us = Some(ts);
            }
            session.finalize_current(ts);
        }
        PgMessage::EmptyQueryResponse => session.finalize_current(ts),
        PgMessage::ErrorResponse { fields } => {
            session.error_count += 1;
            let message = fields
                .iter()
                .find(|(c, _)| *c == 'M')
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| "error".to_string());
            if let Some(stmt) = session.current.as_mut() {
                stmt.error = Some(message);
                stmt.ended_us = Some(ts);
            } else {
                let mut stmt = StructuredStatement::new(seq, ts, String::new());
                stmt.error = Some(message);
                stmt.ended_us = Some(ts);
                session.current = Some(stmt);
            }
            session.finalize_current(ts);
        }
        _ => {}
    }
}

/// Best-effort extraction of table names from a SQL statement. Looks for the
/// identifier following `FROM`, `JOIN`, `UPDATE`, and `INTO`.
fn tables_in(sql: &str) -> Vec<String> {
    let lowered = sql.to_ascii_lowercase();
    let tokens: Vec<&str> = lowered.split(|c: char| !is_ident_char(c)).collect();
    let mut out: Vec<String> = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        let is_keyword = matches!(*tok, "from" | "join" | "update" | "into");
        if !is_keyword {
            continue;
        }
        if let Some(name) = tokens.get(i + 1) {
            if name.is_empty() || is_sql_keyword(name) {
                continue;
            }
            let name = (*name).to_string();
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$'
}

fn is_sql_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "select" | "where" | "set" | "values" | "on" | "as" | "only" | "lateral"
    )
}

impl PgSink for SessionStore {
    fn record(&self, ev: &PgEvent) {
        self.apply(ev);
    }
}
