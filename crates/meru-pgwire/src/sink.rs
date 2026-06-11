//! Event sinks for the PostgreSQL tap: a JSON-lines file writer and a fan-out.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::proxy::{PgEvent, PgSink};

/// Appends one JSON object per event to a file (JSON Lines).
pub struct JsonlSink {
    inner: Mutex<BufWriter<File>>,
}

impl std::fmt::Debug for JsonlSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsonlSink").finish_non_exhaustive()
    }
}

impl JsonlSink {
    /// Create / truncate the given path for writing events.
    pub fn create(path: &Path) -> std::io::Result<Self> {
        let file = File::create(path)?;
        Ok(Self {
            inner: Mutex::new(BufWriter::new(file)),
        })
    }
}

impl PgSink for JsonlSink {
    fn record(&self, ev: &PgEvent) {
        if let Ok(mut w) = self.inner.lock() {
            if serde_json::to_writer(&mut *w, ev).is_ok() {
                let _ = w.write_all(b"\n");
                let _ = w.flush();
            }
        }
    }
}

/// Forwards each event to several inner sinks.
pub struct FanoutSink {
    inner: Vec<Arc<dyn PgSink>>,
}

impl std::fmt::Debug for FanoutSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FanoutSink")
            .field("inner_count", &self.inner.len())
            .finish()
    }
}

impl FanoutSink {
    /// Build a fan-out over the given sinks.
    #[must_use]
    pub fn new(inner: Vec<Arc<dyn PgSink>>) -> Self {
        Self { inner }
    }
}

impl PgSink for FanoutSink {
    fn record(&self, ev: &PgEvent) {
        for s in &self.inner {
            s.record(ev);
        }
    }
}
