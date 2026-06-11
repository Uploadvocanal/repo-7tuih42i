//! Data model for the XENTRY Support Tool self-diagnosis log.

use serde::Serialize;

/// Log severity, as emitted by the Support Tool's log4net layout (`[INFO ]`,
/// `[DEBUG]`, `[WARN ]`, `[ERROR]`, `[FATAL]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
    /// Anything we did not recognise.
    Other,
}

impl Level {
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "DEBUG" => Level::Debug,
            "INFO" => Level::Info,
            "WARN" => Level::Warn,
            "ERROR" => Level::Error,
            "FATAL" => Level::Fatal,
            _ => Level::Other,
        }
    }

    /// True for levels that denote a problem (WARN / ERROR / FATAL).
    #[must_use]
    pub fn is_problem(self) -> bool {
        matches!(self, Level::Warn | Level::Error | Level::Fatal)
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
            Level::Fatal => "FATAL",
            Level::Other => "OTHER",
        }
    }
}

/// One parsed log entry. Continuation lines (stack traces etc.) are folded into
/// the preceding entry's [`message`](LogEntry::message).
#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    /// 1-based line number of the entry's first physical line.
    pub line: usize,
    /// Raw timestamp text (`2026-06-09 15:41:18,285`); not re-parsed to a date.
    pub timestamp: String,
    /// Worker-thread id as printed (`[1 ]`, `[15]`).
    pub thread: String,
    pub level: Level,
    /// Logging component / category (`Http`, `Network`, `ApplicationServerManger`, …).
    pub component: String,
    pub message: String,
}

/// A connectivity probe recovered from a `[Http]: Http Request (...)` line.
#[derive(Debug, Clone, Serialize)]
pub struct HttpProbe {
    pub timestamp: String,
    pub url: String,
    /// HTTP status code when the request completed.
    pub status: Option<u16>,
    pub ok: bool,
    /// Wall-clock duration in seconds, when present.
    pub duration_s: Option<f64>,
    /// Failure reason text (e.g. name-resolution message) when `!ok`.
    pub error: Option<String>,
}

/// A backend-server reachability result (`IsAppServerAvailable(451) return 'False'`).
#[derive(Debug, Clone, Serialize)]
pub struct BackendCheck {
    pub timestamp: String,
    /// The application-server id / port the tool probed.
    pub target: String,
    pub available: bool,
}

/// A surfaced problem (WARN / ERROR / FATAL), with the offending method when the
/// message follows the `Exception in <method>` convention.
#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    pub line: usize,
    pub timestamp: String,
    pub level: Level,
    pub component: String,
    /// Fully-qualified method extracted from `!!!! Exception in <method>`, if any.
    pub method: Option<String>,
    pub message: String,
}

/// Online-connectivity verdict derived from the probes in the log.
#[derive(Debug, Clone, Serialize)]
pub struct OnlineAssessment {
    /// The Microsoft NCSI captive-portal probe (`msftncsi.com`) succeeded — i.e.
    /// the host has *general* internet access.
    pub internet_reachable: bool,
    /// At least one Daimler/Mercedes backend probe succeeded.
    pub backend_reachable: bool,
    /// Number of DNS `NameResolutionFailure` outcomes observed.
    pub name_resolution_failures: usize,
    pub backend_checks_total: usize,
    pub backend_checks_available: usize,
    /// One-line human-readable verdict.
    pub verdict: String,
}

/// The full parsed Support-Tool self-diagnosis.
#[derive(Debug, Clone, Serialize)]
pub struct SupportReport {
    pub source: String,
    pub total_lines: usize,
    pub entries: usize,
    /// First / last timestamps seen (entry order).
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    /// Entry counts per level, in fixed order (DEBUG, INFO, WARN, ERROR, FATAL, OTHER).
    pub level_counts: Vec<(String, usize)>,
    /// Entry counts per component, descending.
    pub component_counts: Vec<(String, usize)>,
    pub http_probes: Vec<HttpProbe>,
    pub backend_checks: Vec<BackendCheck>,
    pub problems: Vec<Problem>,
    pub assessment: OnlineAssessment,
}
