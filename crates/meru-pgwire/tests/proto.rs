//! Unit tests for the PostgreSQL v3 message decoders.

use meru_pgwire::proto::{decode_startup, decode_typed, AuthKind, PgMessage, Side};

/// Build a startup-message body (everything after the 4-byte length prefix).
fn startup_body(version: u32, params: &[(&str, &str)]) -> Vec<u8> {
    let mut b = version.to_be_bytes().to_vec();
    for (k, v) in params {
        b.extend_from_slice(k.as_bytes());
        b.push(0);
        b.extend_from_slice(v.as_bytes());
        b.push(0);
    }
    b.push(0);
    b
}

#[test]
fn parses_startup_message() {
    let body = startup_body(196_608, &[("user", "xfernow"), ("database", "xfernow")]);
    let msg = decode_startup(&body).expect("startup");
    match msg {
        PgMessage::Startup {
            protocol,
            parameters,
        } => {
            assert_eq!(protocol, (3, 0));
            assert_eq!(
                parameters,
                vec![
                    ("user".to_string(), "xfernow".to_string()),
                    ("database".to_string(), "xfernow".to_string()),
                ]
            );
        }
        other => panic!("expected Startup, got {other:?}"),
    }
}

#[test]
fn parses_ssl_and_cancel_requests() {
    let ssl = decode_startup(&80_877_103u32.to_be_bytes()).expect("ssl");
    assert_eq!(ssl, PgMessage::SslRequest);

    let mut cancel = 80_877_102u32.to_be_bytes().to_vec();
    cancel.extend_from_slice(&4242i32.to_be_bytes()); // pid
    cancel.extend_from_slice(&9999i32.to_be_bytes()); // secret (dropped)
    let msg = decode_startup(&cancel).expect("cancel");
    assert_eq!(msg, PgMessage::CancelRequest { pid: 4242 });
}

#[test]
fn parses_simple_query() {
    let mut body = b"SELECT * FROM deviceinfov2".to_vec();
    body.push(0);
    let msg = decode_typed(Side::Frontend, b'Q', &body);
    assert_eq!(msg.sql_text(), Some("SELECT * FROM deviceinfov2"));
}

#[test]
fn d_byte_is_direction_sensitive() {
    // Frontend 'D' = Describe; backend 'D' = DataRow.
    let mut describe = vec![b'P'];
    describe.extend_from_slice(b"my_portal");
    describe.push(0);
    let fe = decode_typed(Side::Frontend, b'D', &describe);
    assert_eq!(
        fe,
        PgMessage::Describe {
            kind: 'P',
            name: "my_portal".to_string()
        }
    );

    let mut datarow = 2i16.to_be_bytes().to_vec();
    datarow.extend_from_slice(&3i32.to_be_bytes());
    datarow.extend_from_slice(b"abc");
    datarow.extend_from_slice(&(-1i32).to_be_bytes()); // NULL column
    let be = decode_typed(Side::Backend, b'D', &datarow);
    assert_eq!(
        be,
        PgMessage::DataRow {
            columns: 2,
            values: vec![Some("abc".to_string()), None],
        }
    );
}

#[test]
fn parses_row_description_and_command_complete() {
    // RowDescription with two fields.
    let mut t = 2i16.to_be_bytes().to_vec();
    for name in ["id", "apptype"] {
        t.extend_from_slice(name.as_bytes());
        t.push(0);
        t.extend_from_slice(&0i32.to_be_bytes()); // table oid
        t.extend_from_slice(&0i16.to_be_bytes()); // col
        t.extend_from_slice(&23u32.to_be_bytes()); // type oid
        t.extend_from_slice(&4i16.to_be_bytes()); // type len
        t.extend_from_slice(&(-1i32).to_be_bytes()); // type mod
        t.extend_from_slice(&0i16.to_be_bytes()); // format
    }
    let rd = decode_typed(Side::Backend, b'T', &t);
    assert_eq!(
        rd,
        PgMessage::RowDescription {
            fields: vec!["id".to_string(), "apptype".to_string()]
        }
    );

    let mut c = b"SELECT 5".to_vec();
    c.push(0);
    let cc = decode_typed(Side::Backend, b'C', &c);
    assert_eq!(
        cc,
        PgMessage::CommandComplete {
            tag: "SELECT 5".to_string()
        }
    );
}

#[test]
fn parses_error_response_fields() {
    // 'S' severity ERROR, 'C' code 42P01, 'M' message, then terminator 0.
    let mut e = Vec::new();
    for (code, val) in [
        ('S', "ERROR"),
        ('C', "42P01"),
        ('M', "relation does not exist"),
    ] {
        e.push(code as u8);
        e.extend_from_slice(val.as_bytes());
        e.push(0);
    }
    e.push(0);
    let msg = decode_typed(Side::Backend, b'E', &e);
    match msg {
        PgMessage::ErrorResponse { fields } => {
            assert_eq!(fields[0], ('S', "ERROR".to_string()));
            assert_eq!(fields[1], ('C', "42P01".to_string()));
            assert!(fields[2].1.contains("relation"));
        }
        other => panic!("expected ErrorResponse, got {other:?}"),
    }
}

#[test]
fn authentication_kinds_and_password_redaction() {
    let ok = decode_typed(Side::Backend, b'R', &0u32.to_be_bytes());
    assert_eq!(ok, PgMessage::Authentication(AuthKind::Ok));

    let md5 = decode_typed(Side::Backend, b'R', &5u32.to_be_bytes());
    assert_eq!(md5, PgMessage::Authentication(AuthKind::Md5Password));

    // A password message must never retain its contents.
    let pw = decode_typed(Side::Frontend, b'p', b"hunter2\0");
    assert_eq!(pw, PgMessage::PasswordMessage);
}

#[test]
fn unknown_type_is_preserved_as_tag_and_len() {
    let msg = decode_typed(Side::Backend, b'Q', &[1, 2, 3]);
    assert_eq!(msg, PgMessage::Unknown { tag: b'Q', len: 3 });
}
