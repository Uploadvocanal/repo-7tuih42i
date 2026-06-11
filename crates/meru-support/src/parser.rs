//! Parser for the XENTRY Support Tool `DiagnosisPlatformApiSelfdiagnosis.log`.
//!
//! Each entry is a log4net line of the form:
//!
//! ```text
//! 2026-06-09 15:41:18,285 [15] [INFO ] [Http]: Http Request ('https://…') failed. … in '6,825' seconds
//! ```
//!
//! i.e. `<timestamp> [thread] [LEVEL] [component]: <message>`. Lines that do not
//! start with a timestamp are continuation lines (stack traces) and are folded
//! into the preceding entry.

use std::collections::BTreeMap;

use crate::model::{
    BackendCheck, HttpProbe, Level, LogEntry, OnlineAssessment, Problem, SupportReport,
};

/// Parse raw bytes (UTF-8, lossily decoded) into a [`SupportReport`].
#[must_use]
pub fn parse_bytes(bytes: &[u8], source: &str) -> SupportReport {
    parse_log(&String::from_utf8_lossy(bytes), source)
}

/// Parse a decoded log into a [`SupportReport`].
#[must_use]
pub fn parse_log(text: &str, source: &str) -> SupportReport {
    let mut entries: Vec<LogEntry> = Vec::new();
    let mut total_lines = 0usize;

    for (idx, raw) in text.lines().enumerate() {
        total_lines += 1;
        let line = raw.trim_end_matches('\r');
        if let Some((timestamp, thread, level, component, message)) = parse_header(line) {
            entries.push(LogEntry {
                line: idx + 1,
                timestamp,
                thread,
                level,
                component,
                message,
            });
        } else if let Some(last) = entries.last_mut() {
            // Continuation of the previous entry (multi-line exception text).
            last.message.push('\n');
            last.message.push_str(line);
        }
    }

    let http_probes = collect_http(&entries);
    let backend_checks = collect_backends(&entries);
    let problems = collect_problems(&entries);
    let assessment = assess(&entries, &http_probes, &backend_checks);

    SupportReport {
        source: source.to_string(),
        total_lines,
        entries: entries.len(),
        first_timestamp: entries.first().map(|e| e.timestamp.clone()),
        last_timestamp: entries.last().map(|e| e.timestamp.clone()),
        level_counts: level_counts(&entries),
        component_counts: component_counts(&entries),
        http_probes,
        backend_checks,
        problems,
        assessment,
    }
}

/// True when `s` opens with a `YYYY-MM-DD HH:MM:SS,mmm` timestamp.
fn timestamp_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.len() < 23 {
        return None;
    }
    let digit = |i: usize| b[i].is_ascii_digit();
    let at = |i: usize, c: u8| b[i] == c;
    let ok = digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && at(4, b'-')
        && digit(5)
        && digit(6)
        && at(7, b'-')
        && digit(8)
        && digit(9)
        && at(10, b' ')
        && digit(11)
        && digit(12)
        && at(13, b':')
        && digit(14)
        && digit(15)
        && at(16, b':')
        && digit(17)
        && digit(18)
        && at(19, b',')
        && digit(20)
        && digit(21)
        && digit(22);
    ok.then_some(23)
}

/// Read a leading `[...]` group, returning `(inner, rest_after_bracket)`.
fn read_bracket(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let rest = s.strip_prefix('[')?;
    let end = rest.find(']')?;
    Some((rest[..end].trim(), &rest[end + 1..]))
}

fn parse_header(line: &str) -> Option<(String, String, Level, String, String)> {
    let ts_len = timestamp_len(line)?;
    let timestamp = line[..ts_len].to_string();
    let rest = &line[ts_len..];

    let (thread, rest) = read_bracket(rest)?;
    let (level, rest) = read_bracket(rest)?;
    let (component, rest) = read_bracket(rest)?;
    let message = rest.trim_start().strip_prefix(':').unwrap_or(rest).trim();

    Some((
        timestamp,
        thread.to_string(),
        Level::parse(level),
        component.to_string(),
        message.to_string(),
    ))
}

fn level_counts(entries: &[LogEntry]) -> Vec<(String, usize)> {
    let order = [
        Level::Debug,
        Level::Info,
        Level::Warn,
        Level::Error,
        Level::Fatal,
        Level::Other,
    ];
    order
        .iter()
        .map(|lvl| {
            let n = entries.iter().filter(|e| e.level == *lvl).count();
            (lvl.as_str().to_string(), n)
        })
        .filter(|(_, n)| *n > 0)
        .collect()
}

fn component_counts(entries: &[LogEntry]) -> Vec<(String, usize)> {
    let mut map: BTreeMap<&str, usize> = BTreeMap::new();
    for e in entries {
        *map.entry(e.component.as_str()).or_default() += 1;
    }
    let mut v: Vec<(String, usize)> = map.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

/// Extract the substring between the first `(` and the first `)` after it.
fn between_parens(s: &str) -> Option<&str> {
    let start = s.find('(')? + 1;
    let end = s[start..].find(')')? + start;
    Some(&s[start..end])
}

/// Parse the `… in '6,825' seconds` / `… in 0,773 seconds` trailing duration.
fn parse_duration(msg: &str) -> Option<f64> {
    let idx = msg.rfind(" seconds")?;
    let head = msg[..idx].trim_end();
    let token = head.rsplit(|c: char| c.is_whitespace()).next()?;
    let token = token.trim_matches(|c| c == '\'' || c == '"');
    token.replace(',', ".").parse::<f64>().ok()
}

fn collect_http(entries: &[LogEntry]) -> Vec<HttpProbe> {
    let mut out = Vec::new();
    for e in entries {
        if e.component != "Http" || !e.message.starts_with("Http Request") {
            continue;
        }
        let url = between_parens(&e.message)
            .map(|u| u.trim_matches(|c| c == '\'' || c == '"').to_string())
            .unwrap_or_default();
        if url.is_empty() {
            continue;
        }
        let duration_s = parse_duration(&e.message);

        if let Some(pos) = e.message.find("statusCode = '") {
            let after = &e.message[pos + "statusCode = '".len()..];
            let code = after.split('\'').next().and_then(|c| c.parse::<u16>().ok());
            out.push(HttpProbe {
                timestamp: e.timestamp.clone(),
                url,
                status: code,
                ok: code.is_some_and(|c| (200..400).contains(&c)),
                duration_s,
                error: None,
            });
        } else if let Some(pos) = e.message.find("failed.") {
            let tail = &e.message[pos + "failed.".len()..];
            let reason = tail.split(" in ").next().unwrap_or(tail).trim().to_string();
            out.push(HttpProbe {
                timestamp: e.timestamp.clone(),
                url,
                status: None,
                ok: false,
                duration_s,
                error: (!reason.is_empty()).then_some(reason),
            });
        }
    }
    out
}

fn collect_backends(entries: &[LogEntry]) -> Vec<BackendCheck> {
    let mut out = Vec::new();
    for e in entries {
        let Some(pos) = e.message.find("IsAppServerAvailable(") else {
            continue;
        };
        let after = &e.message[pos + "IsAppServerAvailable(".len()..];
        let Some(end) = after.find(')') else { continue };
        let target = after[..end].trim().to_string();
        let available = e.message.contains("'True'") || e.message.trim_end().ends_with("True");
        out.push(BackendCheck {
            timestamp: e.timestamp.clone(),
            target,
            available,
        });
    }
    out
}

fn collect_problems(entries: &[LogEntry]) -> Vec<Problem> {
    entries
        .iter()
        .filter(|e| e.level.is_problem())
        .map(|e| {
            let method = e.message.find("Exception in ").map(|p| {
                e.message[p + "Exception in ".len()..]
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            });
            Problem {
                line: e.line,
                timestamp: e.timestamp.clone(),
                level: e.level,
                component: e.component.clone(),
                method,
                message: e.message.lines().next().unwrap_or("").trim().to_string(),
            }
        })
        .collect()
}

fn is_backend_url(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    ["daimler", "mercedes-benz", "aftersales", "xentry"]
        .iter()
        .any(|h| u.contains(h))
}

fn assess(entries: &[LogEntry], http: &[HttpProbe], backends: &[BackendCheck]) -> OnlineAssessment {
    let internet_reachable = http.iter().any(|p| p.ok);
    let backend_reachable =
        backends.iter().any(|b| b.available) || http.iter().any(|p| p.ok && is_backend_url(&p.url));
    let name_resolution_failures = entries
        .iter()
        .filter(|e| e.message.contains("NameResolutionFailure"))
        .count();
    let backend_checks_total = backends.len();
    let backend_checks_available = backends.iter().filter(|b| b.available).count();

    let verdict = if !internet_reachable && http.is_empty() {
        "No connectivity probes found in log".to_string()
    } else if !internet_reachable {
        "No internet connectivity detected (all probes failed)".to_string()
    } else if backend_reachable {
        "Online: internet and at least one Daimler backend reachable".to_string()
    } else {
        format!(
            "Internet OK but Daimler backends unreachable — offline/no online session \
             ({name_resolution_failures} DNS NameResolutionFailure, \
             {backend_checks_available}/{backend_checks_total} app-servers available)"
        )
    };

    OnlineAssessment {
        internet_reachable,
        backend_reachable,
        name_resolution_failures,
        backend_checks_total,
        backend_checks_available,
        verdict,
    }
}
