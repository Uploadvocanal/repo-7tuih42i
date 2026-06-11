//! Tests for the offline PostgreSQL server-log parser.

use meru_pgwire::logparse::{parse_log, PgLevel};

const SAMPLE: &str = "\
2026-06-09 15:41:18.285 CEST [12345] LOG:  statement: SELECT startkeyvalid, apptype FROM deviceinfov2
2026-06-09 15:41:18.290 CEST [12345] LOG:  duration: 1.234 ms  statement: SELECT 1
2026-06-09 15:41:18.300 CEST [12345] LOG:  duration: 42.500 ms  execute <unnamed>: UPDATE deviceinfov2 SET startkeyvalid = true
2026-06-09 15:41:18.305 CEST [12345] ERROR:  relation \"missing_table\" does not exist
2026-06-09 15:41:18.305 CEST [12345] STATEMENT:  SELECT * FROM missing_table
2026-06-09 15:41:18.310 CEST [12345] LOG:  statement: SELECT a,
\tb
\tFROM catalog_release
";

#[test]
fn parses_levels_and_statements() {
    let r = parse_log(SAMPLE, "postgresql.log");
    assert_eq!(r.total_lines, 8);
    // The two-line final statement folds into one entry.
    assert_eq!(r.entries.len(), 6);

    let errors = &r.errors;
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].level, PgLevel::Error);
    assert!(errors[0].message.contains("missing_table"));
}

#[test]
fn extracts_durations_and_commands() {
    let r = parse_log(SAMPLE, "postgresql.log");

    // Slowest first.
    assert_eq!(r.slowest.first().and_then(|e| e.duration_ms), Some(42.5));

    let select = r
        .command_counts
        .iter()
        .find(|(k, _)| k == "SELECT")
        .map(|(_, v)| *v);
    assert_eq!(select, Some(3));
    let update = r
        .command_counts
        .iter()
        .find(|(k, _)| k == "UPDATE")
        .map(|(_, v)| *v);
    assert_eq!(update, Some(1));
}

#[test]
fn extracts_tables() {
    let r = parse_log(SAMPLE, "postgresql.log");
    let names: Vec<&str> = r.table_counts.iter().map(|(k, _)| k.as_str()).collect();
    assert!(names.contains(&"deviceinfov2"), "tables: {names:?}");
    assert!(names.contains(&"catalog_release"), "tables: {names:?}");
}

#[test]
fn folds_continuation_into_statement() {
    let r = parse_log(SAMPLE, "postgresql.log");
    let folded = r
        .entries
        .iter()
        .find(|e| {
            e.statement
                .as_deref()
                .map_or(false, |s| s.starts_with("SELECT a,"))
        })
        .expect("folded statement");
    let stmt = folded.statement.as_deref().unwrap();
    assert!(stmt.contains("catalog_release"), "stmt: {stmt:?}");
}
