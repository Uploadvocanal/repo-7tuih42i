//! Tests for the structuring layer (`SessionStore`): folding a raw `PgEvent`
//! stream into normalised sessions / statements / table-access summary.

use meru_pgwire::proto::{AuthKind, PgMessage};
use meru_pgwire::proxy::{PgDirection, PgEvent, PgEventKind, PgSink};
use meru_pgwire::SessionStore;

fn ev(seq: u64, conn: u64, dir: PgDirection, kind: PgEventKind) -> PgEvent {
    PgEvent {
        sequence: seq,
        connection: conn,
        direction: dir,
        timestamp_us: u128::from(seq) * 1000,
        kind,
    }
}

fn msg(seq: u64, conn: u64, dir: PgDirection, msg: PgMessage) -> PgEvent {
    ev(seq, conn, dir, PgEventKind::Message { msg })
}

#[test]
fn folds_a_simple_query_into_a_structured_statement() {
    let store = SessionStore::new();
    let c2s = PgDirection::ClientToServer;
    let s2c = PgDirection::ServerToClient;

    let events = vec![
        ev(
            0,
            0,
            c2s,
            PgEventKind::Connected {
                client_addr: "127.0.0.1:5000".into(),
                server_addr: "127.0.0.1:5432".into(),
            },
        ),
        msg(
            1,
            0,
            c2s,
            PgMessage::Startup {
                protocol: (3, 0),
                parameters: vec![
                    ("user".into(), "xfernow".into()),
                    ("database".into(), "xfernow".into()),
                    ("application_name".into(), "xus".into()),
                ],
            },
        ),
        msg(
            2,
            0,
            s2c,
            PgMessage::Authentication(AuthKind::SaslContinueOrFinal),
        ),
        msg(
            3,
            0,
            c2s,
            PgMessage::Query {
                sql: "SELECT id, name FROM deviceinfov2 WHERE id = 7".into(),
            },
        ),
        msg(
            4,
            0,
            s2c,
            PgMessage::RowDescription {
                fields: vec!["id".into(), "name".into()],
            },
        ),
        msg(
            5,
            0,
            s2c,
            PgMessage::DataRow {
                columns: 2,
                values: vec![Some("7".into()), Some("ECU-X".into())],
            },
        ),
        msg(
            6,
            0,
            s2c,
            PgMessage::DataRow {
                columns: 2,
                values: vec![Some("8".into()), None],
            },
        ),
        msg(
            7,
            0,
            s2c,
            PgMessage::CommandComplete {
                tag: "SELECT 2".into(),
            },
        ),
        ev(8, 0, s2c, PgEventKind::Disconnected { side: s2c }),
    ];
    for e in &events {
        store.record(e);
    }

    let snap = store.snapshot();
    assert_eq!(snap.total_sessions, 1);
    assert_eq!(snap.total_statements, 1);
    assert_eq!(snap.total_errors, 0);

    let session = &snap.sessions[0];
    assert_eq!(session.user.as_deref(), Some("xfernow"));
    assert_eq!(session.database.as_deref(), Some("xfernow"));
    assert_eq!(session.application.as_deref(), Some("xus"));
    assert_eq!(session.auth.as_deref(), Some("sasl-continue/final"));
    assert!(session.closed);

    let stmt = &session.statements[0];
    assert_eq!(stmt.sql, "SELECT id, name FROM deviceinfov2 WHERE id = 7");
    assert_eq!(stmt.fields, vec!["id", "name"]);
    assert_eq!(stmt.row_count, 2);
    assert_eq!(stmt.rows.len(), 2);
    assert_eq!(stmt.rows[0], vec![Some("7".into()), Some("ECU-X".into())]);
    assert_eq!(stmt.rows[1], vec![Some("8".into()), None]);
    assert_eq!(stmt.command_tag.as_deref(), Some("SELECT 2"));
    assert!(stmt.tables.contains(&"deviceinfov2".to_string()));

    assert_eq!(snap.tables[0].table, "deviceinfov2");
    assert_eq!(snap.tables[0].statements, 1);
}

#[test]
fn records_errors_and_extended_protocol() {
    let store = SessionStore::new();
    let c2s = PgDirection::ClientToServer;
    let s2c = PgDirection::ServerToClient;

    let events = vec![
        ev(
            0,
            1,
            c2s,
            PgEventKind::Connected {
                client_addr: "127.0.0.1:5001".into(),
                server_addr: "127.0.0.1:5432".into(),
            },
        ),
        // Extended protocol: Parse a named statement, bind it, execute it.
        msg(
            1,
            1,
            c2s,
            PgMessage::Parse {
                statement: "s1".into(),
                sql: "UPDATE blobstore SET ts = now() WHERE k = $1".into(),
                param_type_oids: vec![25],
            },
        ),
        msg(
            2,
            1,
            c2s,
            PgMessage::Bind {
                portal: "p1".into(),
                statement: "s1".into(),
                param_count: 1,
            },
        ),
        msg(
            3,
            1,
            c2s,
            PgMessage::Execute {
                portal: "p1".into(),
                max_rows: 0,
            },
        ),
        msg(
            4,
            1,
            s2c,
            PgMessage::ErrorResponse {
                fields: vec![
                    ('S', "ERROR".into()),
                    ('C', "23505".into()),
                    ('M', "duplicate key value violates unique constraint".into()),
                ],
            },
        ),
    ];
    for e in &events {
        store.record(e);
    }

    let snap = store.snapshot();
    let session = &snap.sessions[0];
    assert_eq!(session.error_count, 1);
    let stmt = &session.statements[0];
    assert_eq!(stmt.portal.as_deref(), Some("p1"));
    assert_eq!(stmt.sql, "UPDATE blobstore SET ts = now() WHERE k = $1");
    assert!(stmt.tables.contains(&"blobstore".to_string()));
    assert_eq!(
        stmt.error.as_deref(),
        Some("duplicate key value violates unique constraint")
    );
}
