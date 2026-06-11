//! Offline parser for a PostgreSQL **server** log.
//!
//! When the bundled XUS/XDOS PostgreSQL is configured with
//! `log_statement = 'all'` (or `log_min_duration_statement = 0`) it writes one
//! line per statement, e.g.:
//!
//! ```text
//! 2026-06-09 15:41:18.285 CEST [12345] LOG:  statement: SELECT * FROM deviceinfov2
//! 2026-06-09 15:41:18.290 CEST [12345] LOG:  duration: 1.234 ms  statement: SELECT 1
//! 2026-06-09 15:41:18.291 CEST [12345] ERROR:  relation "foo" does not exist
//! ```
//!
//! This module folds continuation lines into the preceding entry, classifies
//! each statement by command verb, and produces a [`PgLogReport`] summary. It is
//! a zero-risk, purely offline complement to the live [`crate::proxy`] tap.

/// Severity / line-kind reported by PostgreSQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PgLevel {
    /// `DEBUG*`
    Debug,
    /// `INFO`
    Info,
    /// `NOTICE`
    Notice,
    /// `WARNING`
    Warning,
    /// `LOG`
    Log,
    /// `ERROR`
    Error,
    /// `FATAL`
    Fatal,
    /// `PANIC`
    Panic,
    /// `DETAIL` (continuation of the previous diagnostic)
    Detail,
    /// `HINT`
    Hint,
    /// `STATEMENT` (the statement that triggered a diagnostic)
    Statement,
    /// `CONTEXT`
    Context,
    /// Anything else.
    Other,
}

impl PgLevel {
    fn parse(token: &str) -> Option<Self> {
        let t = token.trim_end_matches(':');
        let level = match t {
            _ if t.starts_with("DEBUG") => PgLevel::Debug,
            "INFO" => PgLevel::Info,
            "NOTICE" => PgLevel::Notice,
            "WARNING" => PgLevel::Warning,
            "LOG" => PgLevel::Log,
            "ERROR" => PgLevel::Error,
            "FATAL" => PgLevel::Fatal,
            "PANIC" => PgLevel::Panic,
            "DETAIL" => PgLevel::Detail,
            "HINT" => PgLevel::Hint,
            "STATEMENT" => PgLevel::Statement,
            "CONTEXT" => PgLevel::Context,
            _ => return None,
        };
        Some(level)
    }
}

/// One parsed log entry (continuation lines already folded in).
#[derive(Debug, Clone, serde::Serialize)]
pub struct PgLogEntry {
    /// 1-based line number where the entry starts.
    pub line: usize,
    /// Leading timestamp text, if recognised.
    pub timestamp: Option<String>,
    /// Backend process id from the `[pid]` field, if present.
    pub pid: Option<i32>,
    /// Reported severity.
    pub level: PgLevel,
    /// The message text after the level (continuations appended).
    pub message: String,
    /// Extracted SQL statement, when the line carried one.
    pub statement: Option<String>,
    /// Extracted duration in milliseconds, when present.
    pub duration_ms: Option<f64>,
}

/// Aggregate report over a server log.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PgLogReport {
    /// Source label (file name / path).
    pub source: String,
    /// Total physical lines read.
    pub total_lines: usize,
    /// First recognised timestamp.
    pub first_timestamp: Option<String>,
    /// Last recognised timestamp.
    pub last_timestamp: Option<String>,
    /// Count of entries per level.
    pub level_counts: Vec<(String, usize)>,
    /// Count of statements per command verb (`SELECT`, `INSERT`, …).
    pub command_counts: Vec<(String, usize)>,
    /// Tables referenced and how often (best-effort heuristic).
    pub table_counts: Vec<(String, usize)>,
    /// Errors / fatals, in order.
    pub errors: Vec<PgLogEntry>,
    /// Slowest statements (descending by duration), capped.
    pub slowest: Vec<PgLogEntry>,
    /// All parsed entries.
    pub entries: Vec<PgLogEntry>,
}

/// Parse a server log from raw bytes.
#[must_use]
pub fn parse_bytes(bytes: &[u8], source: &str) -> PgLogReport {
    parse_log(&String::from_utf8_lossy(bytes), source)
}

/// Parse a server log from text.
#[must_use]
pub fn parse_log(text: &str, source: &str) -> PgLogReport {
    let mut entries: Vec<PgLogEntry> = Vec::new();
    let mut total_lines = 0usize;

    for (idx, raw) in text.lines().enumerate() {
        total_lines += 1;
        let line_no = idx + 1;
        if let Some(parsed) = parse_header(raw, line_no) {
            entries.push(parsed);
        } else if let Some(last) = entries.last_mut() {
            // Continuation line (e.g. a multi-line statement) — fold in.
            last.message.push('\n');
            last.message.push_str(raw);
            if last.statement.is_some() {
                if let Some(stmt) = last.statement.as_mut() {
                    stmt.push('\n');
                    stmt.push_str(raw.trim());
                }
            }
        }
    }

    finalise(entries, total_lines, source)
}

/// Parse a single physical line into an entry, or `None` if it is a
/// continuation of the previous one.
fn parse_header(line: &str, line_no: usize) -> Option<PgLogEntry> {
    // A new entry starts with a timestamp like `2026-06-09 ...`.
    let bytes = line.as_bytes();
    let looks_like_start =
        bytes.len() > 4 && bytes[..4].iter().all(u8::is_ascii_digit) && bytes[4] == b'-';
    if !looks_like_start {
        return None;
    }

    // pid from the first [...] group.
    let pid = line
        .find('[')
        .and_then(|s| line[s + 1..].find(']').map(|e| &line[s + 1..s + 1 + e]))
        .and_then(|inner| inner.trim().parse::<i32>().ok());

    // Find the level token: scan for ` LEVEL:` after the optional `[pid]`.
    let (level, msg_start) = find_level(line)?;

    let timestamp = pid
        .and_then(|_| line.find('['))
        .map(|b| line[..b].trim().to_string())
        .filter(|s| !s.is_empty());

    let message = line[msg_start..].trim().to_string();
    let (statement, duration_ms) = extract_statement(&message);

    Some(PgLogEntry {
        line: line_no,
        timestamp,
        pid,
        level,
        message,
        statement,
        duration_ms,
    })
}

/// Locate the severity token and return it plus the byte index where the
/// message text begins (just after `LEVEL:  `).
fn find_level(line: &str) -> Option<(PgLevel, usize)> {
    // The level is an uppercase word immediately followed by ':'.
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            // Walk back to the start of the uppercase token.
            let mut start = i;
            while start > 0 {
                let c = bytes[start - 1];
                if c.is_ascii_uppercase() {
                    start -= 1;
                } else {
                    break;
                }
            }
            if start < i {
                let token = &line[start..i];
                if let Some(level) = PgLevel::parse(token) {
                    // Skip ':' and following whitespace.
                    let mut msg = i + 1;
                    while msg < bytes.len() && bytes[msg] == b' ' {
                        msg += 1;
                    }
                    return Some((level, msg));
                }
            }
        }
        i += 1;
    }
    None
}

/// Pull a SQL statement and/or duration out of a message body.
fn extract_statement(message: &str) -> (Option<String>, Option<f64>) {
    let m = message.trim();
    // `duration: 1.234 ms  statement: SELECT ...`
    if let Some(rest) = m.strip_prefix("duration:") {
        let rest = rest.trim_start();
        let duration_ms = rest
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<f64>().ok());
        let stmt = ["statement:", "execute", "bind", "parse"]
            .iter()
            .find_map(|kw| rest.find(kw).map(|p| &rest[p..]))
            .and_then(strip_statement_keyword);
        return (stmt, duration_ms);
    }
    (strip_statement_keyword(m), None)
}

/// Strip a leading `statement:` / `execute <name>:` / `parse <name>:` /
/// `bind <name>:` keyword and return the SQL text.
fn strip_statement_keyword(s: &str) -> Option<String> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("statement:") {
        return Some(rest.trim().to_string());
    }
    for kw in ["execute", "parse", "bind"] {
        if let Some(rest) = s.strip_prefix(kw) {
            // Skip the optional `<name>` then the `:`.
            if let Some(colon) = rest.find(':') {
                return Some(rest[colon + 1..].trim().to_string());
            }
        }
    }
    None
}

fn command_verb(statement: &str) -> String {
    statement
        .trim_start()
        .split(|c: char| c.is_whitespace() || c == '(')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase()
}

/// Best-effort table extraction: identifiers following FROM/JOIN/INTO/UPDATE.
fn tables_in(statement: &str) -> Vec<String> {
    let tokens: Vec<&str> = statement.split_whitespace().collect();
    let mut out = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        let kw = tok.to_ascii_uppercase();
        if matches!(kw.as_str(), "FROM" | "JOIN" | "INTO" | "UPDATE") {
            if let Some(next) = tokens.get(i + 1) {
                let name = next
                    .trim_matches(|c: char| {
                        c == '"' || c == ',' || c == '(' || c == ')' || c == ';'
                    })
                    .to_string();
                if !name.is_empty() && !name.starts_with('(') {
                    out.push(name);
                }
            }
        }
    }
    out
}

fn bump(counts: &mut Vec<(String, usize)>, key: &str) {
    if let Some(e) = counts.iter_mut().find(|(k, _)| k == key) {
        e.1 += 1;
    } else {
        counts.push((key.to_string(), 1));
    }
}

fn finalise(entries: Vec<PgLogEntry>, total_lines: usize, source: &str) -> PgLogReport {
    let mut level_counts: Vec<(String, usize)> = Vec::new();
    let mut command_counts: Vec<(String, usize)> = Vec::new();
    let mut table_counts: Vec<(String, usize)> = Vec::new();
    let mut errors: Vec<PgLogEntry> = Vec::new();
    let mut first_timestamp = None;
    let mut last_timestamp = None;

    for e in &entries {
        bump(&mut level_counts, &format!("{:?}", e.level));
        if let Some(ts) = &e.timestamp {
            if first_timestamp.is_none() {
                first_timestamp = Some(ts.clone());
            }
            last_timestamp = Some(ts.clone());
        }
        if matches!(e.level, PgLevel::Error | PgLevel::Fatal | PgLevel::Panic) {
            errors.push(e.clone());
        }
        if let Some(stmt) = &e.statement {
            bump(&mut command_counts, &command_verb(stmt));
            for t in tables_in(stmt) {
                bump(&mut table_counts, &t);
            }
        }
    }

    level_counts.sort_by_key(|e| std::cmp::Reverse(e.1));
    command_counts.sort_by_key(|e| std::cmp::Reverse(e.1));
    table_counts.sort_by_key(|e| std::cmp::Reverse(e.1));

    let mut slowest: Vec<PgLogEntry> = entries
        .iter()
        .filter(|e| e.duration_ms.is_some())
        .cloned()
        .collect();
    slowest.sort_by(|a, b| {
        b.duration_ms
            .partial_cmp(&a.duration_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    slowest.truncate(20);

    PgLogReport {
        source: source.to_string(),
        total_lines,
        first_timestamp,
        last_timestamp,
        level_counts,
        command_counts,
        table_counts,
        errors,
        slowest,
        entries,
    }
}
