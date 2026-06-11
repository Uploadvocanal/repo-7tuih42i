//! Diagnostic trace ingest, storage and Log-Report generation.
//!
//! This crate is the entry point for the **log → report** workflow:
//!
//! 1. **Ingest**: parse a captured DoIP/UDS conversation (formats TBD —
//!    pcap/pcapng, Wireshark text export, Xentry trace files, or our own
//!    JSON-Lines layout). The ingester normalises every record into a
//!    [`TraceEvent`] regardless of source.
//! 2. **Store**: a SQLite database holds the event stream plus derived
//!    artifacts (sessions, ECUs seen, identified services). The schema is
//!    versioned and lives in `schema.sql`.
//! 3. **Report**: a renderer turns the database into a human-readable
//!    Log-Report (Markdown / HTML / JSON). The report reconstructs the UDS
//!    dialog service-by-service, identifies session control / security access
//!    flows, and tabulates negative response code statistics.
//!
//! Phase 0 deliverable in this crate is **only** the data model and storage
//! layer. Concrete ingest backends and the renderer come once the user-supplied
//! sample log format is known.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod model;
pub mod store;

pub use model::{Direction, EcuPeer, TraceEvent, TraceMeta, TransportLayer};
pub use store::TraceStore;
