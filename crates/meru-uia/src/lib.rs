//! UI observer for meru's project.
//!
//! The diagnostic-bus and host-activity layers (IAT hooks, ETW, HTTP) tell us
//! *what the software did*. This layer captures *what the operator saw*: the
//! windows Xentry opened and the status / message / error text it presented.
//! That context is invaluable when correlating a UDS exchange with the
//! human-facing outcome ("ECU not responding", "SCN coding successful", …).
//!
//! Observation is done with **UI Automation**, Windows' accessibility API, so
//! it reads text out of modern WPF controls where the classic `GetWindowText`
//! returns nothing. The capture is purely passive: we only read element names
//! and titles, never inject input or modify the tree.
//!
//! This module — the event model, the in-scope/de-duplication logic and the
//! CLI front-end — is fully cross-platform and unit-tested. The actual UI
//! Automation polling lives in [`session`] and is compiled in only on Windows.

#![warn(missing_docs)]

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use meru_analyzer::wire::{encode_frame, TraceFrame};

#[cfg(windows)]
pub mod session;

/// Microseconds since the UNIX epoch, used as the frame timestamp so UI events
/// line up on the same timeline as bus / host / ETW frames.
#[must_use]
pub fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// A UI observation normalised into the two shapes the analyzer understands.
///
/// Keeping this decoupled from the raw UI Automation element tree puts all the
/// Windows-specific traversal in [`session`] and lets the filtering /
/// de-duplication be tested on any platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiEvent {
    /// A top-level window appeared or changed its title.
    Window {
        /// Lower 32 bits of the native window handle.
        hwnd: u32,
        /// Window title.
        title: String,
    },
    /// Notable text shown inside an in-scope window (status line, message-box
    /// body, error text…).
    Text {
        /// Lower 32 bits of the owning window handle.
        hwnd: u32,
        /// Control name / role the text came from (e.g. `"Text"`, `"Window"`).
        source: String,
        /// The text itself.
        text: String,
    },
}

impl UiEvent {
    /// Translate into the analyzer wire frame, reusing the same [`TraceFrame`]
    /// constructors every other producer feeds.
    #[must_use]
    pub fn to_frame(&self, timestamp_us: u64) -> TraceFrame {
        match self {
            UiEvent::Window { hwnd, title } => TraceFrame::ui_window(timestamp_us, *hwnd, title),
            UiEvent::Text { hwnd, source, text } => {
                TraceFrame::ui_text(timestamp_us, *hwnd, source, text)
            }
        }
    }
}

/// Tracks which windows are in scope and de-duplicates repeated observations.
///
/// UI Automation is polled, so the same window title and the same static text
/// would otherwise be re-emitted on every tick. The observer only yields an
/// event when something *changes*:
///
/// * a window's title is seen for the first time or differs from last tick;
/// * a piece of text is seen for the first time in a given window.
///
/// Scope is decided by case-insensitive title substrings (e.g. `["xentry"]`).
/// A window is admitted if its title matches a target (or if the target list
/// is empty, meaning "observe every window"). Once admitted, a window stays
/// tracked so its child text is collected even if the title later changes.
#[derive(Debug, Clone, Default)]
pub struct UiObserver {
    targets: Vec<String>,
    last_title: HashMap<u32, String>,
    seen_text: HashSet<(u32, String)>,
}

impl UiObserver {
    /// Build an observer from case-insensitive title substrings. An empty list
    /// means "observe every window".
    #[must_use]
    pub fn new(targets: impl IntoIterator<Item = String>) -> Self {
        Self {
            targets: targets
                .into_iter()
                .map(|t| t.to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect(),
            last_title: HashMap::new(),
            seen_text: HashSet::new(),
        }
    }

    /// True when no title filter is configured (observe everything).
    #[must_use]
    pub fn captures_everything(&self) -> bool {
        self.targets.is_empty()
    }

    fn title_matches(&self, title: &str) -> bool {
        let lower = title.to_ascii_lowercase();
        self.targets.iter().any(|t| lower.contains(t))
    }

    /// Whether a window handle has been admitted into scope.
    #[must_use]
    pub fn is_tracked(&self, hwnd: u32) -> bool {
        self.last_title.contains_key(&hwnd)
    }

    /// Feed an observed `(hwnd, title)`. Returns a [`UiEvent::Window`] only when
    /// the window is in scope **and** its title is new or changed; otherwise
    /// `None`. Admits the window into scope as a side effect.
    pub fn observe_window(&mut self, hwnd: u32, title: &str) -> Option<UiEvent> {
        if title.is_empty() {
            return None;
        }
        let in_scope =
            self.captures_everything() || self.title_matches(title) || self.is_tracked(hwnd);
        if !in_scope {
            return None;
        }
        if self.last_title.get(&hwnd).map(String::as_str) == Some(title) {
            return None;
        }
        self.last_title.insert(hwnd, title.to_owned());
        Some(UiEvent::Window {
            hwnd,
            title: title.to_owned(),
        })
    }

    /// Feed text observed inside a window. Returns a [`UiEvent::Text`] only when
    /// the window is already tracked and the exact text has not been seen there
    /// before; otherwise `None`.
    pub fn observe_text(&mut self, hwnd: u32, source: &str, text: &str) -> Option<UiEvent> {
        let text = text.trim();
        if text.is_empty() || !self.is_tracked(hwnd) {
            return None;
        }
        if !self.seen_text.insert((hwnd, text.to_owned())) {
            return None;
        }
        Some(UiEvent::Text {
            hwnd,
            source: source.to_owned(),
            text: text.to_owned(),
        })
    }
}

/// A destination for encoded trace frames. Implemented for any blocking
/// [`Write`] (a TCP stream to the analyzer, or a capture file).
pub trait FrameSink: Send {
    /// Encode and write one frame.
    fn send(&mut self, frame: &TraceFrame) -> io::Result<()>;
    /// Flush any buffered bytes.
    fn flush(&mut self) -> io::Result<()>;
}

/// [`FrameSink`] over a blocking writer, using the analyzer's [`encode_frame`]
/// wire format.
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

/// Command-line front-end, shared by the standalone `meru-uia` binary and the
/// unified `meru` binary (`meru ui …`).
pub mod cli {
    use clap::Args;

    /// Observe Xentry UI windows / text via UI Automation and forward them to
    /// the analyzer.
    #[derive(Debug, Args)]
    pub struct UiArgs {
        /// Analyzer listener to stream frames to, e.g. `127.0.0.1:13401`.
        /// Mutually exclusive with `--out`.
        #[arg(long, value_name = "ADDR", conflicts_with = "out")]
        pub connect: Option<String>,

        /// Write encoded frames to this file instead of a live analyzer. The
        /// file can be re-analyzed later with `meru replay <file>`.
        #[arg(long, value_name = "FILE")]
        pub out: Option<std::path::PathBuf>,

        /// Restrict observation to windows whose title contains this substring
        /// (case-insensitive). Repeatable. When omitted, every window is
        /// observed.
        #[arg(long = "target", value_name = "SUBSTR")]
        pub targets: Vec<String>,

        /// Poll interval in milliseconds.
        #[arg(long, default_value_t = 750)]
        pub poll_ms: u64,

        /// Maximum depth to walk into each in-scope window's element tree when
        /// collecting text (bounds the cost of a poll on deep WPF trees).
        #[arg(long, default_value_t = 6)]
        pub max_depth: u32,

        /// Stop automatically after this many seconds (0 = run until stopped).
        #[arg(long, default_value_t = 0)]
        pub duration: u64,
    }

    /// Run the UI observer. On non-Windows platforms this returns an error (the
    /// crate still builds so the workspace compiles on Linux CI).
    pub fn run(args: UiArgs) -> anyhow::Result<()> {
        #[cfg(not(windows))]
        {
            let _ = &args;
            anyhow::bail!(
                "meru-uia uses Windows UI Automation and only runs on Windows. \
                 On other platforms it builds but cannot observe."
            );
        }

        #[cfg(windows)]
        {
            run_windows(args)
        }
    }

    #[cfg(windows)]
    fn run_windows(args: UiArgs) -> anyhow::Result<()> {
        use std::io::BufWriter;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        use crate::session::{run, SessionConfig};
        use crate::{FrameSink, WriteSink};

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
            targets: args.targets,
            poll: Duration::from_millis(args.poll_ms.max(1)),
            max_depth: args.max_depth,
            duration: (args.duration > 0).then(|| Duration::from_secs(args.duration)),
        };

        let stop = Arc::new(AtomicBool::new(false));
        let stop_stdin = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            stop_stdin.store(true, Ordering::Relaxed);
        });

        if config.duration.is_none() {
            tracing::info!("observing… press Enter to stop");
        }
        let stats = run(&config, sink.as_mut(), &stop)?;
        tracing::info!(
            windows = stats.windows_emitted,
            texts = stats.texts_emitted,
            "observation complete"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meru_analyzer::wire::{decode_frame, parse_ui_text, FrameKind, HOST_EVENT_PID};

    #[test]
    fn window_event_translates_and_round_trips() {
        let ev = UiEvent::Window {
            hwnd: 0x1234,
            title: "XENTRY Diagnosis - W223".to_string(),
        };
        let frame = ev.to_frame(99);
        let decoded = decode_frame(&encode_frame(&frame)).unwrap();
        assert_eq!(decoded.kind, FrameKind::UiWindow);
        assert_eq!(decoded.protocol_id, HOST_EVENT_PID);
        assert_eq!(decoded.channel_id, 0x1234);
        assert_eq!(decoded.timestamp_us, 99);
        assert_eq!(
            String::from_utf8_lossy(&decoded.data),
            "XENTRY Diagnosis - W223"
        );
    }

    #[test]
    fn text_event_translates_and_round_trips() {
        let ev = UiEvent::Text {
            hwnd: 0x1234,
            source: "Text".to_string(),
            text: "Control unit not responding".to_string(),
        };
        let decoded = decode_frame(&encode_frame(&ev.to_frame(7))).unwrap();
        assert_eq!(decoded.kind, FrameKind::UiText);
        let (source, text) = parse_ui_text(&decoded.data).unwrap();
        assert_eq!(source, "Text");
        assert_eq!(text, "Control unit not responding");
    }

    #[test]
    fn empty_target_list_observes_everything() {
        let mut obs = UiObserver::new(Vec::<String>::new());
        assert!(obs.captures_everything());
        assert!(obs.observe_window(1, "Some random window").is_some());
    }

    #[test]
    fn title_filter_admits_only_matching_windows() {
        let mut obs = UiObserver::new(["xentry".to_string()]);
        assert!(obs.observe_window(1, "Notepad").is_none());
        assert!(!obs.is_tracked(1));
        let ev = obs.observe_window(2, "XENTRY Diagnosis").unwrap();
        assert_eq!(
            ev,
            UiEvent::Window {
                hwnd: 2,
                title: "XENTRY Diagnosis".into()
            }
        );
        assert!(obs.is_tracked(2));
    }

    #[test]
    fn unchanged_title_is_not_re_emitted_but_change_is() {
        let mut obs = UiObserver::new(["xentry".to_string()]);
        assert!(obs.observe_window(2, "XENTRY - Start").is_some());
        assert!(obs.observe_window(2, "XENTRY - Start").is_none());
        assert!(obs.observe_window(2, "XENTRY - Diagnosis").is_some());
    }

    #[test]
    fn text_only_collected_from_tracked_windows_and_deduped() {
        let mut obs = UiObserver::new(["xentry".to_string()]);
        // untracked window: text ignored
        assert!(obs.observe_text(9, "Text", "hello").is_none());
        // admit the window, then text flows once
        obs.observe_window(2, "XENTRY Diagnosis").unwrap();
        assert!(obs.observe_text(2, "Text", "ECU not responding").is_some());
        assert!(obs.observe_text(2, "Text", "ECU not responding").is_none());
        assert!(obs
            .observe_text(2, "Text", "  ECU not responding  ")
            .is_none());
        assert!(obs.observe_text(2, "Text", "Coding successful").is_some());
    }

    #[test]
    fn blank_text_is_ignored() {
        let mut obs = UiObserver::new(Vec::<String>::new());
        obs.observe_window(2, "anything").unwrap();
        assert!(obs.observe_text(2, "Text", "   ").is_none());
    }
}
