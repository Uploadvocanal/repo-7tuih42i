//! Parser for the Xentry commissioning **LogBook** (`.xml`).
//!
//! Every initial-startup / variant-programming run drops an
//! `IBLOG_<FIN>_<ts>_<ECU>.zip` containing a `LogBook_*.xml`. It is a tree of
//! `<entry>` nodes, each carrying a `<timestamp>`, an `<id>` and a set of
//! key/value `<properties>`. The interesting keys are:
//!
//! | Key                  | Meaning                                            |
//! |----------------------|----------------------------------------------------|
//! | `FUNCTION_ID`        | the step / job that ran (`getServertime`, …)       |
//! | `MODULE_ID`          | owning module (`ModuleInit`, `ModuleVP`)           |
//! | `RESULT`             | `PASSED` / `FAILED` / `ERROR` / …                  |
//! | `STATUS`             | `FINISHED` / `ABORTED`                             |
//! | `RESULT_MESSAGE`     | short failure message                              |
//! | `RESULT_FAILDREASON` | (sic) detailed failure reason                      |
//!
//! [`LogBook::failures`] flattens the tree and surfaces every failed step
//! together with the chain of `FUNCTION_ID`s leading to it, which is exactly
//! what is needed to triage why a session aborted (e.g. an online backend
//! call failing and cascading up into the VP state machine).

use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};

/// RESULT values treated as a failure.
const FAILURE_RESULTS: &[&str] = &["FAILED", "ERROR", "CANCELLED", "NOT_EXECUTED", "ABORTED"];

/// A parsed commissioning LogBook.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogBook {
    /// Top-level entries (each typically wrapping a run of child steps).
    pub entries: Vec<Entry>,
}

/// One `<entry>` node of the LogBook tree.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// `<id>` of the entry, if present.
    pub id: Option<String>,
    /// `<timestamp><starttime>`.
    pub starttime: Option<String>,
    /// `<timestamp><endtime>`.
    pub endtime: Option<String>,
    /// Key/value pairs from `<properties>`, in file order.
    pub properties: Vec<(String, String)>,
    /// Nested child entries.
    pub children: Vec<Entry>,
}

impl Entry {
    /// Look up a property value by key (case-sensitive).
    pub fn prop(&self, key: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// A label for this entry: its `FUNCTION_ID`, else `ENTRY_NAME`, else
    /// `CLASS_ID`.
    fn label(&self) -> Option<&str> {
        self.prop("FUNCTION_ID")
            .or_else(|| self.prop("ENTRY_NAME"))
            .or_else(|| self.prop("CLASS_ID"))
    }
}

/// A failed step extracted from the LogBook tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Failure {
    /// `FUNCTION_ID`/`ENTRY_NAME` chain from the root to this entry.
    pub path: Vec<String>,
    /// The `RESULT` value (`FAILED`, `ERROR`, …).
    pub result: String,
    /// The `STATUS` value, if any (`ABORTED`, …).
    pub status: Option<String>,
    /// `FUNCTION_ID` of the failing entry.
    pub function_id: Option<String>,
    /// `MODULE_ID` of the failing entry.
    pub module_id: Option<String>,
    /// `RESULT_MESSAGE` short message.
    pub message: Option<String>,
    /// `RESULT_FAILDREASON` detailed reason.
    pub reason: Option<String>,
    /// `<timestamp><starttime>` of the failing entry.
    pub starttime: Option<String>,
    /// `<timestamp><endtime>` of the failing entry.
    pub endtime: Option<String>,
}

/// Tally of RESULT values across the whole tree.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResultSummary {
    /// Total `<entry>` nodes.
    pub total_entries: usize,
    /// Entries with `RESULT=PASSED`.
    pub passed: usize,
    /// Entries with a failure-class `RESULT`.
    pub failed: usize,
    /// Entries with `STATUS=ABORTED`.
    pub aborted: usize,
}

impl LogBook {
    /// Parse a LogBook from XML text.
    pub fn parse(xml: &str) -> Result<Self, quick_xml::Error> {
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(true);

        // Stack of in-progress entries; `elem` tracks the current element name
        // so text events can be routed to the right field.
        let mut stack: Vec<Entry> = Vec::new();
        let mut roots: Vec<Entry> = Vec::new();
        let mut elem: Vec<String> = Vec::new();
        let mut cur_key: Option<String> = None;
        let mut cur_value: Option<String> = None;

        loop {
            match reader.read_event()? {
                Event::Start(e) => {
                    let name = local_name(e.name().as_ref());
                    if name == "entry" {
                        stack.push(Entry::default());
                    } else if name == "property" {
                        cur_key = None;
                        cur_value = None;
                    }
                    elem.push(name);
                }
                Event::Text(t) => {
                    let text = t.unescape().unwrap_or_default().trim().to_string();
                    if text.is_empty() {
                        // keep going
                    } else if let Some(field) = elem.last() {
                        match field.as_str() {
                            "key" => cur_key = Some(text),
                            "value" => cur_value = Some(text),
                            "starttime" => {
                                set_top(&mut stack, |e| e.starttime = Some(text.clone()));
                            }
                            "endtime" => {
                                set_top(&mut stack, |e| e.endtime = Some(text.clone()));
                            }
                            "id" => {
                                set_top(&mut stack, |e| e.id = Some(text.clone()));
                            }
                            _ => {}
                        }
                    }
                }
                Event::End(e) => {
                    let name = local_name(e.name().as_ref());
                    elem.pop();
                    if name == "property" {
                        if let (Some(k), Some(v)) = (cur_key.take(), cur_value.take()) {
                            set_top(&mut stack, |e| e.properties.push((k.clone(), v.clone())));
                        }
                    } else if name == "entry" {
                        if let Some(done) = stack.pop() {
                            match stack.last_mut() {
                                Some(parent) => parent.children.push(done),
                                None => roots.push(done),
                            }
                        }
                    }
                }
                Event::Eof => break,
                _ => {}
            }
        }

        Ok(Self { entries: roots })
    }

    /// Parse a LogBook from raw bytes (UTF-8, lossy on invalid sequences).
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, quick_xml::Error> {
        Self::parse(&String::from_utf8_lossy(bytes))
    }

    /// Flatten the tree and return every failed step, in document order.
    pub fn failures(&self) -> Vec<Failure> {
        let mut out = Vec::new();
        for e in &self.entries {
            collect_failures(e, &mut Vec::new(), &mut out);
        }
        out
    }

    /// Summarise RESULT/STATUS values across the tree.
    pub fn summary(&self) -> ResultSummary {
        let mut s = ResultSummary::default();
        for e in &self.entries {
            tally(e, &mut s);
        }
        s
    }
}

fn collect_failures(entry: &Entry, path: &mut Vec<String>, out: &mut Vec<Failure>) {
    if let Some(label) = entry.label() {
        path.push(label.to_string());
    }
    let result = entry.prop("RESULT");
    let status = entry.prop("STATUS");
    let is_failure = result.is_some_and(|r| FAILURE_RESULTS.contains(&r))
        || status.is_some_and(|s| s.eq_ignore_ascii_case("ABORTED"));
    if is_failure {
        out.push(Failure {
            path: path.clone(),
            result: result.unwrap_or("ABORTED").to_string(),
            status: status.map(str::to_string),
            function_id: entry.prop("FUNCTION_ID").map(str::to_string),
            module_id: entry.prop("MODULE_ID").map(str::to_string),
            message: entry.prop("RESULT_MESSAGE").map(str::to_string),
            reason: entry.prop("RESULT_FAILDREASON").map(str::to_string),
            starttime: entry.starttime.clone(),
            endtime: entry.endtime.clone(),
        });
    }
    for child in &entry.children {
        collect_failures(child, path, out);
    }
    if entry.label().is_some() {
        path.pop();
    }
}

fn tally(entry: &Entry, s: &mut ResultSummary) {
    s.total_entries += 1;
    match entry.prop("RESULT") {
        Some("PASSED") => s.passed += 1,
        Some(r) if FAILURE_RESULTS.contains(&r) => s.failed += 1,
        _ => {}
    }
    if entry
        .prop("STATUS")
        .is_some_and(|v| v.eq_ignore_ascii_case("ABORTED"))
    {
        s.aborted += 1;
    }
    for child in &entry.children {
        tally(child, s);
    }
}

fn set_top(stack: &mut [Entry], f: impl FnOnce(&mut Entry)) {
    if let Some(top) = stack.last_mut() {
        f(top);
    }
}

/// Strip an optional `ns:` prefix from an XML local name.
fn local_name(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    match s.rsplit_once(':') {
        Some((_, local)) => local.to_string(),
        None => s.into_owned(),
    }
}
