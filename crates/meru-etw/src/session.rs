//! Windows ETW kernel-session driver (compiled in only on Windows).
//!
//! Starts an NT-kernel-logger real-time trace with the `Process`, `ImageLoad`,
//! `FileIo` and `Registry` providers enabled, normalises each event into an
//! [`EtwEvent`](crate::EtwEvent), filters by the configured process tree, and
//! forwards the survivors to a [`FrameSink`](crate::FrameSink).
//!
//! ETW callbacks run on a background thread owned by `ferrisetw`. They push
//! normalised events into a channel; [`run`] drains that channel on the calling
//! thread, applies the [`ProcessTracker`](crate::ProcessTracker) filter and
//! writes frames. This keeps the callbacks cheap and all the I/O on one thread.
//!
//! Property extraction is deliberately tolerant: kernel MOF property names vary
//! slightly across Windows builds, so each field is looked up against a list of
//! candidate names and an event is simply skipped if nothing parses — a missing
//! property never panics the callback.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferrisetw::parser::Parser;
use ferrisetw::provider::{kernel_providers, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, KernelTrace};
use ferrisetw::EventRecord;
use tracing::{debug, info, warn};

use crate::{now_us, EtwEvent, FrameSink, ProcessTracker};

// ---- kernel event opcodes -------------------------------------------------
// Process (Process_TypeGroup1)
const PROCESS_START: u8 = 1;
const PROCESS_END: u8 = 2;
const PROCESS_DC_START: u8 = 3;
// Image (Image_Load)
const IMAGE_LOAD: u8 = 10;
const IMAGE_DC_START: u8 = 3;
// FileIo
const FILE_CREATE: u8 = 64;
const FILE_READ: u8 = 67;
// Registry
const REG_OPEN: u8 = 11;
const REG_QUERY_KEY: u8 = 13;
const REG_QUERY_VALUE: u8 = 16;

/// Thread-safe event channel sender shared with the ETW callbacks.
type EventTx = Arc<Mutex<Sender<EtwEvent>>>;

/// Configuration for a capture session.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// ETW session name (NT-kernel-logger name on modern Windows).
    pub session_name: String,
    /// Image-name substrings to scope the capture to (empty = whole system).
    pub targets: Vec<String>,
    /// Optional capture duration; `None` runs until `stop` is set.
    pub duration: Option<Duration>,
}

/// Summary returned when a session ends.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
    /// Total normalised events drained from the kernel callbacks.
    pub events_seen: u64,
    /// Frames actually forwarded to the sink (after filtering).
    pub frames_forwarded: u64,
}

fn emit(tx: &EventTx, event: EtwEvent) {
    if let Ok(guard) = tx.lock() {
        // A send error just means the consumer side has gone away; ignore it.
        let _ = guard.send(event);
    }
}

fn parse_string(parser: &Parser, names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(value) = parser.try_parse::<String>(name) {
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn parse_u32(parser: &Parser, names: &[&str]) -> Option<u32> {
    for name in names {
        if let Ok(value) = parser.try_parse::<u32>(name) {
            return Some(value);
        }
    }
    None
}

fn parse_u64(parser: &Parser, names: &[&str]) -> Option<u64> {
    for name in names {
        if let Ok(value) = parser.try_parse::<u64>(name) {
            return Some(value);
        }
    }
    None
}

fn process_callback(
    tx: EventTx,
) -> impl FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static {
    move |record, locator| {
        let Ok(schema) = locator.event_schema(record) else {
            return;
        };
        let parser = Parser::create(record, &schema);
        let pid = parse_u32(&parser, &["ProcessId"]).unwrap_or_else(|| record.process_id());
        match record.opcode() {
            PROCESS_START | PROCESS_DC_START => {
                let parent_pid = parse_u32(&parser, &["ParentId", "ParentProcessId"]).unwrap_or(0);
                let image =
                    parse_string(&parser, &["ImageFileName", "ImageName"]).unwrap_or_default();
                let command_line = parse_string(&parser, &["CommandLine"]).unwrap_or_default();
                emit(
                    &tx,
                    EtwEvent::ProcessStart {
                        pid,
                        parent_pid,
                        image,
                        command_line,
                    },
                );
            }
            PROCESS_END => emit(&tx, EtwEvent::ProcessEnd { pid }),
            _ => {}
        }
    }
}

fn image_callback(tx: EventTx) -> impl FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static {
    move |record, locator| {
        match record.opcode() {
            IMAGE_LOAD | IMAGE_DC_START => {}
            _ => return,
        }
        let Ok(schema) = locator.event_schema(record) else {
            return;
        };
        let parser = Parser::create(record, &schema);
        let pid = parse_u32(&parser, &["ProcessId"]).unwrap_or_else(|| record.process_id());
        if let Some(path) = parse_string(&parser, &["FileName", "ImageName"]) {
            emit(&tx, EtwEvent::ImageLoad { pid, path });
        }
    }
}

fn file_callback(tx: EventTx) -> impl FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static {
    move |record, locator| {
        let opcode = record.opcode();
        if opcode != FILE_CREATE && opcode != FILE_READ {
            return;
        }
        let Ok(schema) = locator.event_schema(record) else {
            return;
        };
        let parser = Parser::create(record, &schema);
        let pid = record.process_id();
        if opcode == FILE_CREATE {
            if let Some(path) = parse_string(&parser, &["OpenPath", "FileName"]) {
                emit(&tx, EtwEvent::FileOpen { pid, path });
            }
        } else {
            let bytes = parse_u32(&parser, &["IoSize"]).unwrap_or(0);
            let file_object = parse_u64(&parser, &["FileObject", "FileKey"]).unwrap_or(0) as u32;
            emit(
                &tx,
                EtwEvent::FileRead {
                    pid,
                    file_object,
                    bytes,
                },
            );
        }
    }
}

fn registry_callback(
    tx: EventTx,
) -> impl FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static {
    move |record, locator| {
        match record.opcode() {
            REG_OPEN | REG_QUERY_KEY | REG_QUERY_VALUE => {}
            _ => return,
        }
        let Ok(schema) = locator.event_schema(record) else {
            return;
        };
        let parser = Parser::create(record, &schema);
        let pid = record.process_id();
        let key = parse_string(&parser, &["KeyName", "RelativeName"]).unwrap_or_default();
        let value = parse_string(&parser, &["ValueName"]).unwrap_or_default();
        if !key.is_empty() || !value.is_empty() {
            emit(&tx, EtwEvent::RegistryRead { pid, key, value });
        }
    }
}

/// Run a capture session until `stop` is set (or `config.duration` elapses).
///
/// Requires Administrator privileges — starting an NT-kernel-logger session
/// fails with access-denied otherwise.
pub fn run(
    config: &SessionConfig,
    sink: &mut dyn FrameSink,
    stop: &AtomicBool,
) -> anyhow::Result<Stats> {
    let (raw_tx, rx) = mpsc::channel::<EtwEvent>();
    let tx: EventTx = Arc::new(Mutex::new(raw_tx));

    let process_provider = Provider::kernel(&kernel_providers::PROCESS_PROVIDER)
        .add_callback(process_callback(Arc::clone(&tx)))
        .build();
    let image_provider = Provider::kernel(&kernel_providers::IMAGE_LOAD_PROVIDER)
        .add_callback(image_callback(Arc::clone(&tx)))
        .build();
    let file_provider = Provider::kernel(&kernel_providers::FILE_IO_PROVIDER)
        .add_callback(file_callback(Arc::clone(&tx)))
        .build();
    let registry_provider = Provider::kernel(&kernel_providers::REGISTRY_PROVIDER)
        .add_callback(registry_callback(Arc::clone(&tx)))
        .build();

    // Drop our own handle to the sender so the channel closes once ferrisetw
    // tears the callbacks down.
    drop(tx);

    // Best-effort: clear a stale session of the same name left by a previous
    // run that didn't shut down cleanly.
    let _ = stop_trace_by_name(&config.session_name);

    info!(
        session = %config.session_name,
        targets = ?config.targets,
        "starting ETW kernel session (Process/ImageLoad/FileIo/Registry)"
    );

    let trace = KernelTrace::new()
        .named(config.session_name.clone())
        .enable(process_provider)
        .enable(image_provider)
        .enable(file_provider)
        .enable(registry_provider)
        .start_and_process()
        .map_err(|e| anyhow::anyhow!("failed to start ETW kernel trace: {e:?}"))?;

    let mut tracker = ProcessTracker::new(config.targets.clone());
    let mut stats = Stats::default();
    let deadline = config.duration.map(|d| Instant::now() + d);

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break;
            }
        }
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(event) => {
                stats.events_seen += 1;
                if !tracker.admit(&event) {
                    continue;
                }
                if let Some(frame) = event.to_frame(now_us()) {
                    if let Err(e) = sink.send(&frame) {
                        warn!(error = %e, "frame sink write failed; stopping");
                        break;
                    }
                    stats.frames_forwarded += 1;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let _ = sink.flush();
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    debug!(?stats, "ETW session loop ended; stopping trace");
    let _ = sink.flush();
    trace
        .stop()
        .map_err(|e| anyhow::anyhow!("failed to stop ETW kernel trace: {e:?}"))?;
    info!(
        events = stats.events_seen,
        frames = stats.frames_forwarded,
        "ETW session stopped"
    );
    Ok(stats)
}
