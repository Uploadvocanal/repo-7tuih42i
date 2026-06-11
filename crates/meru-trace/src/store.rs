//! SQLite-backed storage for trace events.

use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};

#[cfg(test)]
use crate::model::EcuPeer;
use crate::model::{Direction, TraceEvent, TraceMeta, TransportLayer};

/// Schema version. Bumped any time the table layout changes.
const SCHEMA_VERSION: i32 = 1;

const SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS captures (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    format TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    start_iso TEXT,
    vin TEXT,
    source_hw TEXT,
    notes TEXT
);
CREATE TABLE IF NOT EXISTS events (
    sequence INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL REFERENCES captures(id),
    timestamp_us INTEGER NOT NULL,
    direction TEXT NOT NULL,
    transport TEXT NOT NULL,
    tester_addr INTEGER,
    ecu_doip INTEGER,
    ecu_can_req INTEGER,
    ecu_can_resp INTEGER,
    ecu_name TEXT,
    payload BLOB NOT NULL,
    annotation TEXT,
    source TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_capture_ts
    ON events(capture_id, timestamp_us);
";

/// Owning handle to the SQLite-backed trace store.
#[derive(Debug)]
pub struct TraceStore {
    conn: Connection,
}

impl TraceStore {
    /// Open or create a trace store at `path`. The parent directory must exist.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path.as_ref())
            .with_context(|| format!("open sqlite at {}", path.as_ref().display()))?;
        conn.execute_batch(SCHEMA_SQL)?;
        Self::set_meta(&conn, "schema_version", &SCHEMA_VERSION.to_string())?;
        Ok(Self { conn })
    }

    /// Open an in-memory store (useful for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        Self::set_meta(&conn, "schema_version", &SCHEMA_VERSION.to_string())?;
        Ok(Self { conn })
    }

    /// Begin a new capture. Returns the capture's row id.
    pub fn create_capture(&self, meta: &TraceMeta) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO captures (name, format, event_count, start_iso, vin, source_hw, notes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                meta.name,
                meta.format,
                meta.event_count as i64,
                meta.start_iso,
                meta.vin,
                meta.source_hw,
                meta.notes,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Insert a single trace event into the given capture.
    pub fn insert_event(&self, capture_id: i64, ev: &TraceEvent) -> Result<()> {
        self.conn.execute(
            "INSERT INTO events
                (sequence, capture_id, timestamp_us, direction, transport,
                 tester_addr, ecu_doip, ecu_can_req, ecu_can_resp, ecu_name,
                 payload, annotation, source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                ev.sequence as i64,
                capture_id,
                ev.timestamp_us as i64,
                direction_str(ev.direction),
                transport_str(ev.transport),
                ev.tester_addr.map(i64::from),
                ev.ecu.doip_logical_addr.map(i64::from),
                ev.ecu.can_request_id.map(i64::from),
                ev.ecu.can_response_id.map(i64::from),
                ev.ecu.display_name,
                ev.payload,
                ev.annotation,
                ev.source,
            ],
        )?;
        Ok(())
    }

    /// Count rows in `events` (debug aid).
    pub fn event_count(&self) -> Result<u64> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        Ok(n.max(0) as u64)
    }

    /// Read the schema version metadata field.
    pub fn schema_version(&self) -> Result<Option<i32>> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| {
                    let s: String = r.get(0)?;
                    Ok(s.parse::<i32>().unwrap_or(-1))
                },
            )
            .optional()?)
    }

    fn set_meta(conn: &Connection, key: &str, value: &str) -> Result<()> {
        conn.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }
}

fn direction_str(d: Direction) -> &'static str {
    match d {
        Direction::Request => "req",
        Direction::Response => "rsp",
    }
}

fn transport_str(t: TransportLayer) -> &'static str {
    match t {
        TransportLayer::DoIpTcp => "doip-tcp",
        TransportLayer::DoIpUdp => "doip-udp",
        TransportLayer::J2534 => "j2534",
        TransportLayer::DPdu => "dpdu",
        TransportLayer::Can => "can",
        TransportLayer::IsoTp => "isotp",
        TransportLayer::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_round_trip() {
        let store = TraceStore::open_in_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), Some(SCHEMA_VERSION));
        let meta = TraceMeta {
            name: "test".into(),
            format: "json".into(),
            event_count: 0,
            start_iso: None,
            vin: None,
            source_hw: None,
            notes: None,
        };
        let cid = store.create_capture(&meta).unwrap();
        let ev = TraceEvent {
            sequence: 1,
            timestamp_us: 1000,
            direction: Direction::Request,
            transport: TransportLayer::DoIpTcp,
            tester_addr: Some(0x0E80),
            ecu: EcuPeer {
                doip_logical_addr: Some(0x1234),
                can_request_id: None,
                can_response_id: None,
                display_name: Some("test-ECU".into()),
            },
            payload: vec![0x10, 0x03],
            annotation: Some("UDS DiagnosticSessionControl extendedSession".into()),
            source: "test".into(),
        };
        store.insert_event(cid, &ev).unwrap();
        assert_eq!(store.event_count().unwrap(), 1);
    }
}
