//! System-wide ETW kernel consumer for meru's project.
//!
//! The IAT-hook tracer in the C++ shim (`cpp/j2534_proxy`) only sees calls made
//! *inside the Xentry process after our DLL is loaded*. It is structurally
//! blind to three things:
//!
//! 1. Activity **before** our DLL loads (early `Xentry.exe` start-up, configs
//!    read before `PassThruOpen`).
//! 2. Calls that bypass the import table (`GetProcAddress`, direct `ntdll`
//!    syscalls).
//! 3. Activity in **other processes** (child processes, Daimler/ZenZefi
//!    services).
//!
//! Event Tracing for Windows (ETW) closes those gaps: the NT kernel logger sees
//! file, image-load, process and registry activity system-wide, regardless of
//! how the call was made or when it happened. This crate runs a kernel trace
//! session, normalises each event into an [`EtwEvent`], translates it into the
//! same [`TraceFrame`] wire format the analyzer already understands, and streams
//! it to a running `analyzer-cli` instance (or to a capture file).
//!
//! This module — the part that does the *translation and filtering* — is fully
//! cross-platform and unit-tested. The actual kernel session lives in
//! [`session`] and is compiled in only on Windows (see crate features).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashSet;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use meru_analyzer::wire::{encode_frame, TraceFrame};

#[cfg(windows)]
pub mod session;

/// Microseconds since the UNIX epoch, used as the frame timestamp.
///
/// ETW carries its own high-resolution timestamps, but normalising to the same
/// epoch the rest of the pipeline uses keeps every producer comparable.
#[must_use]
pub fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// A kernel event normalised into the handful of shapes the analyzer cares
/// about. Decoupling this from the raw ETW schema keeps the Windows-specific
/// parsing in one place and lets the translation be tested on any platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtwEvent {
    /// A file was opened/created (`FileIo` Create). `path` is the full NT or
    /// DOS path as reported by the kernel.
    FileOpen {
        /// Process that issued the open (for filtering).
        pid: u32,
        /// File path.
        path: String,
    },
    /// A file read completed (`FileIo` Read). ETW reports the size and the
    /// kernel file-object pointer, not the data itself.
    FileRead {
        /// Process that issued the read.
        pid: u32,
        /// Low 32 bits of the kernel file-object pointer (read correlation id).
        file_object: u32,
        /// Number of bytes read.
        bytes: u32,
    },
    /// A module was mapped into a process (`ImageLoad`). Catches every DLL the
    /// target pulls in, including ones loaded via `GetProcAddress`/delay-load.
    ImageLoad {
        /// Process the image was loaded into.
        pid: u32,
        /// Image (DLL/EXE) path.
        path: String,
    },
    /// A process was created (`Process` Start).
    ProcessStart {
        /// PID of the new process.
        pid: u32,
        /// PID of the parent that spawned it.
        parent_pid: u32,
        /// Image file name of the new process.
        image: String,
        /// Full command line, when the kernel provides it.
        command_line: String,
    },
    /// A process exited (`Process` End). Not forwarded as a frame, but used to
    /// retire PIDs from the process-tree filter.
    ProcessEnd {
        /// PID of the process that exited.
        pid: u32,
    },
    /// A registry value/key was queried (`Registry`).
    RegistryRead {
        /// Process that issued the query.
        pid: u32,
        /// Full key path.
        key: String,
        /// Value name (empty when the event is key-level only).
        value: String,
    },
}

impl EtwEvent {
    /// The PID this event originated from (0 if unknown).
    #[must_use]
    pub fn pid(&self) -> u32 {
        match self {
            EtwEvent::FileOpen { pid, .. }
            | EtwEvent::FileRead { pid, .. }
            | EtwEvent::ImageLoad { pid, .. }
            | EtwEvent::ProcessStart { pid, .. }
            | EtwEvent::ProcessEnd { pid }
            | EtwEvent::RegistryRead { pid, .. } => *pid,
        }
    }

    /// Translate into the analyzer wire frame, reusing the same
    /// [`TraceFrame`] constructors the IAT-hook tracer feeds. Returns `None`
    /// for events that carry no frame payload (e.g. [`EtwEvent::ProcessEnd`]).
    #[must_use]
    pub fn to_frame(&self, timestamp_us: u64) -> Option<TraceFrame> {
        Some(match self {
            EtwEvent::FileOpen { path, .. } => TraceFrame::file_open(timestamp_us, path.clone()),
            EtwEvent::FileRead {
                file_object, bytes, ..
            } => TraceFrame::file_read(timestamp_us, *file_object, *bytes, Vec::new()),
            EtwEvent::ImageLoad { path, .. } => {
                TraceFrame::library_load(timestamp_us, path.clone())
            }
            EtwEvent::ProcessStart {
                pid,
                image,
                command_line,
                ..
            } => {
                // Prefer the command line; fall back to the image name. Prefix
                // with the PID so the log distinguishes concurrent processes.
                let detail = if command_line.is_empty() {
                    image.clone()
                } else {
                    command_line.clone()
                };
                TraceFrame::process_start(timestamp_us, format!("[pid {pid}] {detail}"))
            }
            EtwEvent::RegistryRead { key, value, .. } => {
                TraceFrame::reg_read(timestamp_us, key, value)
            }
            EtwEvent::ProcessEnd { .. } => return None,
        })
    }
}

/// Tracks which PIDs belong to the process tree we want to observe.
///
/// ETW is system-wide, but for a Xentry capture we usually want only Xentry and
/// the processes it spawns (Daimler/ZenZefi/Vector helpers), not every process
/// on the machine. The tracker seeds itself from a set of target image-name
/// substrings: any process whose image matches — or whose parent is already
/// tracked — is admitted, so the whole spawned subtree is captured.
///
/// If the target list is empty the tracker admits **everything** (true
/// system-wide capture).
#[derive(Debug, Clone, Default)]
pub struct ProcessTracker {
    targets: Vec<String>,
    tracked: HashSet<u32>,
}

impl ProcessTracker {
    /// Build a tracker from case-insensitive image-name substrings (e.g.
    /// `["xentry", "vediamo"]`). An empty list means "track every process".
    #[must_use]
    pub fn new(targets: impl IntoIterator<Item = String>) -> Self {
        Self {
            targets: targets
                .into_iter()
                .map(|t| t.to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect(),
            tracked: HashSet::new(),
        }
    }

    /// True when no target filter is configured (capture everything).
    #[must_use]
    pub fn captures_everything(&self) -> bool {
        self.targets.is_empty()
    }

    fn image_matches(&self, image: &str) -> bool {
        let lower = image.to_ascii_lowercase();
        self.targets.iter().any(|t| lower.contains(t))
    }

    /// Update the tracker on a process-start event and return whether the new
    /// process is in-scope. A process joins the tree if its image matches a
    /// target or its parent is already tracked.
    pub fn on_process_start(&mut self, pid: u32, parent_pid: u32, image: &str) -> bool {
        if self.captures_everything() {
            return true;
        }
        if self.image_matches(image) || self.tracked.contains(&parent_pid) {
            self.tracked.insert(pid);
            true
        } else {
            false
        }
    }

    /// Retire a PID when its process exits.
    pub fn on_process_end(&mut self, pid: u32) {
        self.tracked.remove(&pid);
    }

    /// Whether events from `pid` should be forwarded.
    #[must_use]
    pub fn is_tracked(&self, pid: u32) -> bool {
        self.captures_everything() || self.tracked.contains(&pid)
    }

    /// Decide whether a normalised event is in-scope, updating tree membership
    /// for process lifecycle events along the way.
    pub fn admit(&mut self, event: &EtwEvent) -> bool {
        match event {
            EtwEvent::ProcessStart {
                pid,
                parent_pid,
                image,
                ..
            } => self.on_process_start(*pid, *parent_pid, image),
            EtwEvent::ProcessEnd { pid } => {
                let was = self.is_tracked(*pid);
                self.on_process_end(*pid);
                was
            }
            other => self.is_tracked(other.pid()),
        }
    }
}

/// A destination for encoded trace frames. Implemented for any blocking
/// [`Write`] (TCP stream to the analyzer, or a capture file).
pub trait FrameSink: Send {
    /// Encode and write one frame.
    fn send(&mut self, frame: &TraceFrame) -> io::Result<()>;
    /// Flush any buffered bytes.
    fn flush(&mut self) -> io::Result<()>;
}

/// [`FrameSink`] over a blocking writer, using the analyzer's
/// [`encode_frame`] wire format.
#[derive(Debug)]
pub struct WriteSink<W: Write + Send> {
    writer: W,
}

impl<W: Write + Send> WriteSink<W> {
    /// Wrap a writer as a frame sink.
    pub fn new(writer: W) -> Self {
        Self { writer }
    }
}

impl<W: Write + Send> FrameSink for WriteSink<W> {
    fn send(&mut self, frame: &TraceFrame) -> io::Result<()> {
        self.writer.write_all(&encode_frame(frame))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Command-line front-end, shared by the standalone `meru-etw` binary and the
/// unified `meru` binary (`meru etw …`).
pub mod cli {
    use clap::Args;

    /// Capture system-wide host activity via ETW and forward it to the analyzer.
    #[derive(Debug, Args)]
    pub struct EtwArgs {
        /// Analyzer listener to stream frames to, e.g. `127.0.0.1:13401`.
        /// Mutually exclusive with `--out`.
        #[arg(long, value_name = "ADDR", conflicts_with = "out")]
        pub connect: Option<String>,

        /// Write encoded frames to this file instead of a live analyzer. The
        /// file can be re-analyzed later with `meru replay <file>`.
        #[arg(long, value_name = "FILE")]
        pub out: Option<std::path::PathBuf>,

        /// Restrict capture to processes whose image name contains this
        /// substring (case-insensitive), plus their child processes.
        /// Repeatable. When omitted, every process on the machine is captured.
        #[arg(long = "target", value_name = "SUBSTR")]
        pub targets: Vec<String>,

        /// ETW session name.
        #[arg(long, default_value = "meru-ETW")]
        pub session_name: String,

        /// Stop automatically after this many seconds (0 = run until stopped).
        #[arg(long, default_value_t = 0)]
        pub duration: u64,
    }

    /// Run the ETW capture. On non-Windows platforms this returns an error
    /// (the crate still builds so the workspace compiles on Linux CI).
    pub fn run(args: EtwArgs) -> anyhow::Result<()> {
        #[cfg(not(windows))]
        {
            let _ = &args;
            anyhow::bail!(
                "meru-etw uses Event Tracing for Windows and only runs on Windows. \
                 On other platforms it builds but cannot capture."
            );
        }

        #[cfg(windows)]
        {
            run_windows(args)
        }
    }

    #[cfg(windows)]
    fn run_windows(args: EtwArgs) -> anyhow::Result<()> {
        use std::io::BufWriter;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        use crate::session::{run, SessionConfig};
        use crate::{FrameSink, WriteSink};

        // Build the frame sink: either a TCP connection to the analyzer, or a file.
        let mut sink: Box<dyn FrameSink> = match (&args.connect, &args.out) {
            (Some(addr), _) => {
                let stream = std::net::TcpStream::connect(addr)
                    .map_err(|e| anyhow::anyhow!("could not connect to analyzer at {addr}: {e}"))?;
                tracing::info!(%addr, "connected to analyzer");
                Box::new(WriteSink::new(BufWriter::new(stream)))
            }
            (None, Some(path)) => {
                let file = std::fs::File::create(path).map_err(|e| {
                    anyhow::anyhow!("could not create capture file {}: {e}", path.display())
                })?;
                tracing::info!(path = %path.display(), "writing frames to capture file");
                Box::new(WriteSink::new(BufWriter::new(file)))
            }
            (None, None) => anyhow::bail!("specify either --connect <addr> or --out <file>"),
        };

        let config = SessionConfig {
            session_name: args.session_name,
            targets: args.targets,
            duration: (args.duration > 0).then(|| std::time::Duration::from_secs(args.duration)),
        };

        // Stop on Enter (or stdin EOF) in addition to the optional --duration.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_stdin = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            stop_stdin.store(true, Ordering::Relaxed);
        });

        if config.duration.is_none() {
            tracing::info!("capturing… press Enter to stop");
        }
        let stats = run(&config, sink.as_mut(), &stop)?;
        tracing::info!(
            events = stats.events_seen,
            frames = stats.frames_forwarded,
            "capture complete"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meru_analyzer::wire::{decode_frame, parse_reg_read, FrameKind, HOST_EVENT_PID};

    #[test]
    fn file_open_translates_and_round_trips() {
        let ev = EtwEvent::FileOpen {
            pid: 1234,
            path: r"D:\Xentry\smr\W223\IC_223.smr-d".to_string(),
        };
        let frame = ev.to_frame(42).unwrap();
        let bytes = encode_frame(&frame);
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded.kind, FrameKind::FileOpen);
        assert_eq!(decoded.protocol_id, HOST_EVENT_PID);
        assert_eq!(decoded.timestamp_us, 42);
        assert_eq!(
            String::from_utf8_lossy(&decoded.data),
            r"D:\Xentry\smr\W223\IC_223.smr-d"
        );
    }

    #[test]
    fn file_read_carries_handle_and_size() {
        let ev = EtwEvent::FileRead {
            pid: 1,
            file_object: 0xDEAD_BEEF,
            bytes: 4096,
        };
        let frame = ev.to_frame(7).unwrap();
        assert_eq!(frame.kind, FrameKind::FileRead);
        assert_eq!(frame.channel_id, 0xDEAD_BEEF);
        assert_eq!(frame.tx_flags, 4096);
    }

    #[test]
    fn image_load_becomes_library_load() {
        let ev = EtwEvent::ImageLoad {
            pid: 9,
            path: r"C:\Program Files\Mercedes-Benz\Xentry\zenzefi.dll".to_string(),
        };
        let frame = ev.to_frame(0).unwrap();
        assert_eq!(frame.kind, FrameKind::LibraryLoad);
        assert!(String::from_utf8_lossy(&frame.data).contains("zenzefi.dll"));
    }

    #[test]
    fn process_start_includes_pid_and_command() {
        let ev = EtwEvent::ProcessStart {
            pid: 4321,
            parent_pid: 100,
            image: "Vediamo.exe".to_string(),
            command_line: r"C:\Vediamo\Vediamo.exe --connect".to_string(),
        };
        let frame = ev.to_frame(0).unwrap();
        assert_eq!(frame.kind, FrameKind::ProcessStart);
        let s = String::from_utf8_lossy(&frame.data);
        assert!(s.contains("pid 4321"), "got: {s}");
        assert!(s.contains("--connect"), "got: {s}");
    }

    #[test]
    fn registry_read_round_trips_key_and_value() {
        let ev = EtwEvent::RegistryRead {
            pid: 2,
            key: r"HKLM\SOFTWARE\Mercedes-Benz\Xentry".to_string(),
            value: "InstallDir".to_string(),
        };
        let frame = ev.to_frame(0).unwrap();
        assert_eq!(frame.kind, FrameKind::RegRead);
        let (k, v) = parse_reg_read(&frame.data).unwrap();
        assert_eq!(k, r"HKLM\SOFTWARE\Mercedes-Benz\Xentry");
        assert_eq!(v, "InstallDir");
    }

    #[test]
    fn process_end_has_no_frame() {
        assert!(EtwEvent::ProcessEnd { pid: 1 }.to_frame(0).is_none());
    }

    #[test]
    fn tracker_without_targets_captures_everything() {
        let mut t = ProcessTracker::new(Vec::<String>::new());
        assert!(t.captures_everything());
        assert!(t.is_tracked(999));
        assert!(t.admit(&EtwEvent::FileOpen {
            pid: 999,
            path: "x".into()
        }));
    }

    #[test]
    fn tracker_follows_process_tree() {
        let mut t = ProcessTracker::new(["xentry".to_string()]);
        // An unrelated process is not tracked.
        assert!(!t.on_process_start(10, 1, "explorer.exe"));
        assert!(!t.is_tracked(10));
        // Xentry itself matches the target.
        assert!(t.on_process_start(20, 1, r"C:\Xentry\Xentry.exe"));
        assert!(t.is_tracked(20));
        // A child of Xentry is admitted via parent membership, even with a
        // non-matching image name.
        assert!(t.on_process_start(21, 20, "ZenZefi.exe"));
        assert!(t.is_tracked(21));
        // A grandchild too.
        assert!(t.on_process_start(22, 21, "helper.exe"));
        assert!(t.is_tracked(22));
        // Events from tracked pids are admitted; from others, dropped.
        assert!(t.admit(&EtwEvent::ImageLoad {
            pid: 21,
            path: "a.dll".into()
        }));
        assert!(!t.admit(&EtwEvent::ImageLoad {
            pid: 10,
            path: "b.dll".into()
        }));
        // Retiring a pid drops it from the tree.
        assert!(t.admit(&EtwEvent::ProcessEnd { pid: 22 }));
        assert!(!t.is_tracked(22));
    }

    #[test]
    fn write_sink_emits_decodable_frames() {
        let mut buf = Vec::new();
        {
            let mut sink = WriteSink::new(&mut buf);
            let frame = EtwEvent::FileOpen {
                pid: 1,
                path: "a/b/c".into(),
            }
            .to_frame(1)
            .unwrap();
            sink.send(&frame).unwrap();
            sink.flush().unwrap();
        }
        let decoded = decode_frame(&buf).unwrap();
        assert_eq!(decoded.kind, FrameKind::FileOpen);
    }
}
