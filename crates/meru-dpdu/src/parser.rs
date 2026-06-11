//! Tolerant parser for the Xentry FuSoKo / InDia engine log.
//!
//! The parser is deliberately forgiving: lines it does not recognise are
//! skipped rather than failing the whole parse, because the engine log
//! interleaves dozens of unrelated subsystems. Only the D-PDU / ping-phase
//! lines are lifted into the [`PingReport`].

use crate::model::{CanPing, ComParam, CommState, DiagRequest, EcuFound, LogLine, PingReport};

/// Parse `HH:MM:SS,mmm` out of a `YYYY-MM-DD HH:MM:SS,mmm` timestamp into
/// microseconds-of-day. Returns `None` if the shape is unexpected.
fn time_of_day_us(ts: &str) -> Option<u64> {
    let time = ts.split(' ').nth(1)?;
    let (hms, millis) = time.split_once(',')?;
    let mut it = hms.split(':');
    let h: u64 = it.next()?.parse().ok()?;
    let m: u64 = it.next()?.parse().ok()?;
    let s: u64 = it.next()?.parse().ok()?;
    let ms: u64 = millis.parse().ok()?;
    if h > 23 || m > 59 || s > 59 || ms > 999 {
        return None;
    }
    Some(((h * 3600 + m * 60 + s) * 1000 + ms) * 1000)
}

/// A logger bracket group looks like a Java package path (`a.b.c[:line:method]`).
fn looks_like_logger(group: &str) -> bool {
    group.contains('.') || group.contains(':')
}

/// Parse a single log line. Returns `None` for blank or non-conforming lines.
#[must_use]
pub fn parse_line(line: &str) -> Option<LogLine> {
    let line = line.trim_end_matches(['\r', '\n']);
    let rest = line.strip_prefix('[')?;
    let (timestamp, mut rest) = rest.split_once(']')?;
    rest = rest.trim_start();

    // Level token is the next whitespace-delimited word.
    let split_at = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let level = rest[..split_at].to_string();
    rest = rest[split_at..].trim_start();

    // Collect leading bracket groups (link and/or logger).
    let mut groups: Vec<&str> = Vec::new();
    while let Some(after_open) = rest.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            break;
        };
        groups.push(&after_open[..close]);
        rest = after_open[close + 1..].trim_start();
        if groups.len() == 2 {
            break;
        }
    }

    let (link, logger_full) = match groups.as_slice() {
        [] => (None, None),
        [only] => {
            if looks_like_logger(only) {
                (None, Some(*only))
            } else {
                (Some((*only).to_string()), None)
            }
        }
        [a, b, ..] => (Some((*a).to_string()), Some(*b)),
    };

    let (logger, src_line, method) = match logger_full {
        Some(full) => {
            let mut parts = full.split(':');
            let logger = parts.next().map(str::to_string);
            let src_line = parts.next().and_then(|s| s.parse::<u32>().ok());
            let method = parts.next().map(str::to_string);
            (logger, src_line, method)
        }
        None => (None, None, None),
    };

    Some(LogLine {
        timestamp: timestamp.to_string(),
        tod_us: time_of_day_us(timestamp),
        level,
        link,
        logger,
        line: src_line,
        method,
        message: rest.to_string(),
    })
}

/// Decode a contiguous hex string (e.g. `22F100`) into bytes. Returns `None`
/// for odd-length or non-hex input.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    hex::decode(s).ok()
}

/// Parse a `key: value` style field out of a message, returning the token that
/// immediately follows `marker`.
fn field_after<'a>(msg: &'a str, marker: &str) -> Option<&'a str> {
    let idx = msg.find(marker)? + marker.len();
    let tail = msg[idx..].trim_start();
    let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
    Some(&tail[..end])
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Split an optional leading `"<link> - "` marker out of a message, returning
/// the embedded link name (a single token, no spaces) and the remainder. The
/// engine prefixes many link-scoped messages this way, and the embedded name is
/// more precise than the thread tag in the first bracket group.
fn split_embedded_link(msg: &str) -> (Option<&str>, &str) {
    if let Some((head, tail)) = msg.split_once(" - ") {
        if !head.is_empty() && !head.contains(' ') {
            return (Some(head), tail);
        }
    }
    (None, msg)
}

fn classify(line: &LogLine, report: &mut PingReport) {
    let msg = line.message.as_str();
    let method = line.method.as_deref().unwrap_or("");
    let (embedded_link, body) = split_embedded_link(msg);
    let scoped_link = || {
        embedded_link
            .map(str::to_string)
            .or_else(|| line.link.clone())
    };

    // --- ComParameters ------------------------------------------------------
    if let Some(rest) = body.strip_prefix("Setting request parameter: ") {
        if let Some((name, value)) = rest.split_once(" to: ") {
            report.com_params.push(ComParam {
                link: scoped_link(),
                name: name.trim().to_string(),
                value: value.trim().to_string(),
            });
            return;
        }
    }
    if let Some(rest) = body.strip_prefix("Param already set: ") {
        if let Some((name, value)) = rest.split_once(" value: ") {
            report.com_params.push(ComParam {
                link: scoped_link(),
                name: name.trim().to_string(),
                value: value.trim().to_string(),
            });
            return;
        }
    }

    // --- ECU discovery ------------------------------------------------------
    // `Found Ecu: ECU.VARIANT` (and the `Found Ecu(LIN):` LIN sub-bus form) is
    // the authoritative signal: it pairs the ECU short name with its resolved
    // variant in one line. The intermediate "Protocol ecus" / "Variant found"
    // traces are skipped because they cannot be paired reliably when a ping
    // round lists several candidate ECUs.
    let found_ecu = body
        .strip_prefix("Found Ecu(LIN): ")
        .or_else(|| body.strip_prefix("Found Ecu: "));
    if let Some(rest) = found_ecu {
        let rest = rest.trim();
        let (ecu, variant) = match rest.split_once('.') {
            Some((e, v)) => (e.to_string(), Some(v.to_string())),
            None => (rest.to_string(), None),
        };
        report.ecus.push(EcuFound {
            link: scoped_link(),
            ecu,
            variant,
        });
        return;
    }

    // --- CAN pings ----------------------------------------------------------
    if msg.contains("CanID Request:") {
        if let (Some(req), Some(resp)) = (
            field_after(msg, "Request:").and_then(|s| u32::from_str_radix(s, 16).ok()),
            field_after(msg, "Response:").and_then(|s| u32::from_str_radix(s, 16).ok()),
        ) {
            let ext_address = field_after(msg, "ExtAdresse:").and_then(|s| s.parse::<u32>().ok());
            report.can_pings.push(CanPing {
                link: line.link.clone(),
                request_id: req,
                response_id: resp,
                ext_address,
                has_serial_ecus: field_after(msg, "hasSerialEcus =").and_then(parse_bool),
                has_lins: field_after(msg, "hasLINs =").and_then(parse_bool),
                took_ms: field_after(msg, "took:")
                    .map(|s| s.trim_end_matches("ms"))
                    .and_then(|s| s.parse::<u64>().ok()),
                is_lin: msg.contains("LIN CanID") || ext_address.is_some(),
            });
        }
        return;
    }

    // --- Diagnostic requests (pure `Request: <hex>`, no "Response:") --------
    if method == "pingRealComm" {
        if let Some(rest) = msg.strip_prefix("Request:") {
            let token = rest.trim();
            if let Some(payload) = decode_hex(token) {
                if !payload.is_empty() {
                    let service_id = payload[0];
                    report.requests.push(DiagRequest {
                        link: line.link.clone(),
                        tod_us: line.tod_us,
                        service: meru_odx::service_name(service_id).map(str::to_string),
                        service_id,
                        payload,
                    });
                }
            }
            return;
        }
    }

    // --- Comm lifecycle -----------------------------------------------------
    if body.contains("Starting Comm") || body.contains("Stopping Comm") {
        let simulation = body.contains("Simulation");
        report.comm_states.push(CommState {
            link: scoped_link(),
            started: body.contains("Starting Comm"),
            simulation,
        });
        if simulation {
            report.simulation = true;
        }
    }
}

/// Parse an entire engine log into a [`PingReport`].
#[must_use]
pub fn parse_log(input: &str) -> PingReport {
    let mut report = PingReport::default();

    for raw in input.lines() {
        let Some(line) = parse_line(raw) else {
            continue;
        };
        report.total_lines += 1;

        if let Some(tod) = line.tod_us {
            report.first_tod_us = Some(match report.first_tod_us {
                Some(cur) => cur.min(tod),
                None => tod,
            });
        }

        classify(&line, &mut report);
    }

    report.links = collect_links(&report);
    report
}

/// Build the distinct logical-link list from the links that actually produced a
/// D-PDU record, in log order. This deliberately ignores the Java thread tags
/// (e.g. `MainRunner`, `AWT-EventQueue-0`) that share the first bracket group
/// but never carry diagnostic activity.
fn collect_links(report: &PingReport) -> Vec<String> {
    let mut links: Vec<String> = Vec::new();
    let mut push = |link: &Option<String>| {
        if let Some(link) = link {
            if !links.iter().any(|l| l == link) {
                links.push(link.clone());
            }
        }
    };
    for c in &report.comm_states {
        push(&c.link);
    }
    for c in &report.com_params {
        push(&c.link);
    }
    for r in &report.requests {
        push(&r.link);
    }
    for p in &report.can_pings {
        push(&p.link);
    }
    for e in &report.ecus {
        push(&e.link);
    }
    links
}

/// Parse raw bytes (decoded as UTF-8, lossily tolerating stray bytes) into a
/// [`PingReport`].
#[must_use]
pub fn parse_bytes(bytes: &[u8]) -> PingReport {
    let text = String::from_utf8_lossy(bytes);
    parse_log(&text)
}
