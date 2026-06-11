//! PostgreSQL observability panel (Windows-only).
//!
//! This is the in-GUI surface for the [`meru_pgwire`] crate. It drives the
//! loopback wire tap, renders the structured read model
//! ([`meru_pgwire::SessionStore`] → sessions / statements / table access), shows
//! a live decoded-event feed, and parses an offline server log — all with native
//! `egui` widgets so PostgreSQL activity sits in the same app as the J2534 / DoIP
//! capture viewer.
//!
//! Like the rest of the project the tap is a pure observer: it relays bytes
//! byte-for-byte, never records password / SASL contents, and stops decoding if
//! the session upgrades to TLS. The tap runs on its own background thread (its
//! own Tokio runtime), mirroring [`crate::live`]; the UI polls the shared store
//! and an event channel each frame.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

use eframe::egui;
use egui::Color32;
use meru_pgwire::gui::{discover_listeners, Candidate};
use meru_pgwire::proxy::{serve, PgConfig, PgDirection, PgEvent, PgEventKind, PgSink};
use meru_pgwire::sink::FanoutSink;
use meru_pgwire::{PgLogReport, PgMessage, SessionStore, StructuredSnapshot};
use tokio::sync::{mpsc, oneshot};

use crate::theme;

/// Most recent decoded-event lines kept for the live feed.
const FEED_CAP: usize = 500;

/// A [`PgSink`] that renders each event to a compact line and forwards it to the
/// GUI over an unbounded channel (the structured fold happens in the parallel
/// [`SessionStore`]).
struct FeedSink {
    tx: mpsc::UnboundedSender<String>,
}

impl std::fmt::Debug for FeedSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeedSink").finish_non_exhaustive()
    }
}

impl PgSink for FeedSink {
    fn record(&self, ev: &PgEvent) {
        let _ = self.tx.send(summarize(ev));
    }
}

/// Handle to a running tap: the background thread plus the channels the UI
/// drains each frame. Dropping it stops the tap.
#[derive(Debug)]
struct PgTap {
    stop: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
    feed_rx: mpsc::UnboundedReceiver<String>,
    err_rx: mpsc::UnboundedReceiver<String>,
}

impl PgTap {
    fn stop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for PgTap {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The PostgreSQL observability panel state.
#[derive(Debug)]
pub struct PgPanel {
    upstream: String,
    bind: String,
    capture_rows: bool,
    log_path: String,
    discovered: Vec<Candidate>,
    store: Arc<SessionStore>,
    tap: Option<PgTap>,
    feed: VecDeque<String>,
    paused: bool,
    snapshot: StructuredSnapshot,
    log_report: Option<PgLogReport>,
    status: String,
}

impl Default for PgPanel {
    fn default() -> Self {
        let store = Arc::new(SessionStore::new());
        let snapshot = store.snapshot();
        Self {
            upstream: "127.0.0.1:5432".to_owned(),
            bind: "127.0.0.1:55432".to_owned(),
            capture_rows: true,
            log_path: String::new(),
            discovered: Vec::new(),
            store,
            tap: None,
            feed: VecDeque::new(),
            paused: false,
            snapshot,
            log_report: None,
            status: String::new(),
        }
    }
}

impl PgPanel {
    /// True while the tap is running.
    fn is_running(&self) -> bool {
        self.tap.is_some()
    }

    /// Enumerate local TCP listeners and pre-fill the upstream with the most
    /// likely PostgreSQL endpoint.
    fn discover(&mut self) {
        self.discovered = discover_listeners();
        if let Some(best) = self
            .discovered
            .iter()
            .find(|c| c.likely_postgres)
            .or_else(|| self.discovered.iter().find(|c| c.loopback))
            .or_else(|| self.discovered.first())
        {
            self.upstream = best.addr.clone();
        }
        self.status = format!("discovered {} listener(s)", self.discovered.len());
    }

    /// Start the tap on a background thread. Bind / connect errors surface in
    /// the status line via the error channel.
    fn start(&mut self) {
        let bind: SocketAddr = match self.bind.trim().parse() {
            Ok(a) => a,
            Err(e) => {
                self.status = format!("invalid bind address: {e}");
                return;
            }
        };
        let upstream: SocketAddr = match self.upstream.trim().parse() {
            Ok(a) => a,
            Err(e) => {
                self.status = format!("invalid upstream address: {e}");
                return;
            }
        };

        self.store.clear();
        self.feed.clear();

        let (feed_tx, feed_rx) = mpsc::unbounded_channel();
        let (err_tx, err_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let store = Arc::clone(&self.store);
        let capture_rows = self.capture_rows;

        let join = match std::thread::Builder::new()
            .name("meru-gui-pgtap".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = err_tx.send(format!("runtime: {e}"));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let listener = match tokio::net::TcpListener::bind(bind).await {
                        Ok(l) => l,
                        Err(e) => {
                            let _ = err_tx.send(format!("bind {bind}: {e}"));
                            return;
                        }
                    };
                    let feed = Arc::new(FeedSink { tx: feed_tx });
                    let sink = Arc::new(FanoutSink::new(vec![
                        store as Arc<dyn PgSink>,
                        feed as Arc<dyn PgSink>,
                    ]));
                    let cfg = PgConfig::new(bind, upstream).with_capture_rows(capture_rows);
                    let serve_err = err_tx.clone();
                    tokio::spawn(async move {
                        if let Err(e) = serve(listener, cfg, sink).await {
                            let _ = serve_err.send(format!("tap stopped: {e}"));
                        }
                    });
                    let _ = stop_rx.await;
                });
            }) {
            Ok(j) => j,
            Err(e) => {
                self.status = format!("failed to start tap thread: {e}");
                return;
            }
        };

        self.tap = Some(PgTap {
            stop: Some(stop_tx),
            join: Some(join),
            feed_rx,
            err_rx,
        });
        self.status = format!("tapping {bind} → {upstream}");
    }

    /// Stop a running tap.
    fn stop(&mut self) {
        if let Some(mut tap) = self.tap.take() {
            tap.stop();
            "stopped".clone_into(&mut self.status);
        }
    }

    /// Drain the live channels and refresh the structured snapshot. Called every
    /// frame so the panel updates without user input.
    fn poll(&mut self) {
        if let Some(tap) = self.tap.as_mut() {
            while let Ok(line) = tap.feed_rx.try_recv() {
                if !self.paused {
                    if self.feed.len() >= FEED_CAP {
                        self.feed.pop_front();
                    }
                    self.feed.push_back(line);
                }
            }
            let mut err = None;
            while let Ok(e) = tap.err_rx.try_recv() {
                err = Some(e);
            }
            if let Some(e) = err {
                self.status = e;
            }
        }
        self.snapshot = self.store.snapshot();
    }

    /// Parse the offline server log named by `log_path`.
    fn parse_log(&mut self) {
        let path = self.log_path.trim();
        if path.is_empty() {
            "enter a server-log path first".clone_into(&mut self.status);
            return;
        }
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let source = Path::new(path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(path);
                let report = meru_pgwire::parse_log(&text, source);
                self.status = format!(
                    "parsed {} line(s) from {}",
                    report.total_lines, report.source
                );
                self.log_report = Some(report);
            }
            Err(e) => self.status = format!("log read failed: {e}"),
        }
    }

    /// Export the current structured snapshot as pretty JSON via a save dialog.
    fn export_json(&mut self) {
        let snapshot = self.store.snapshot();
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("meru-pg-snapshot.json")
            .add_filter("json", &["json"])
            .save_file()
        else {
            return;
        };
        match serde_json::to_string_pretty(&snapshot) {
            Ok(body) => match std::fs::write(&path, body) {
                Ok(()) => self.status = format!("exported to {}", path.display()),
                Err(e) => self.status = format!("export failed: {e}"),
            },
            Err(e) => self.status = format!("serialize failed: {e}"),
        }
    }

    /// Render the whole panel into the central area.
    pub fn ui(&mut self, ui: &mut egui::Ui) {
        self.poll();
        ui.add_space(2.0);
        self.controls(ui);
        ui.separator();
        self.stats(ui);
        ui.separator();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.sessions_view(ui);
                ui.add_space(6.0);
                self.tables_view(ui);
                ui.add_space(6.0);
                self.feed_view(ui);
                ui.add_space(6.0);
                self.log_view(ui);
            });
    }

    fn controls(&mut self, ui: &mut egui::Ui) {
        let running = self.is_running();
        ui.horizontal_wrapped(|ui| {
            if running {
                if ui
                    .button(egui::RichText::new("Stop tap").strong())
                    .clicked()
                {
                    self.stop();
                }
                ui.colored_label(theme::LIVE, "● tapping");
            } else {
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("Start tap")
                                .strong()
                                .color(Color32::from_rgb(12, 16, 22)),
                        )
                        .fill(theme::ACCENT),
                    )
                    .clicked()
                {
                    self.start();
                }
                ui.colored_label(theme::MUTED, "○ stopped");
            }
            ui.separator();
            if ui.button("Discover").clicked() {
                self.discover();
            }
            if ui.button("Clear").clicked() {
                self.store.clear();
                self.feed.clear();
            }
            if ui.button("Export JSON").clicked() {
                self.export_json();
            }
        });

        ui.add_enabled_ui(!running, |ui| {
            ui.horizontal(|ui| {
                ui.label("Upstream");
                ui.add(egui::TextEdit::singleline(&mut self.upstream).desired_width(150.0));
                ui.label("Bind");
                ui.add(egui::TextEdit::singleline(&mut self.bind).desired_width(150.0));
                ui.checkbox(&mut self.capture_rows, "capture row values");
            });
        });

        if !self.discovered.is_empty() {
            egui::CollapsingHeader::new(format!(
                "Discovered listeners ({})",
                self.discovered.len()
            ))
            .id_source("pg_discovered")
            .show(ui, |ui| {
                let candidates = self.discovered.clone();
                for c in &candidates {
                    ui.horizontal(|ui| {
                        let color = if c.likely_postgres {
                            theme::LIVE
                        } else {
                            theme::MUTED
                        };
                        ui.colored_label(color, &c.addr);
                        let proc = c.process.as_deref().unwrap_or("?");
                        ui.label(format!("pid {} · {proc}", c.pid));
                        if c.likely_postgres {
                            ui.colored_label(theme::LIVE, "postgres?");
                        }
                        if !running && ui.small_button("use").clicked() {
                            self.upstream.clone_from(&c.addr);
                        }
                    });
                }
            });
        }

        if !self.status.is_empty() {
            ui.label(&self.status);
        }
    }

    fn stats(&self, ui: &mut egui::Ui) {
        let s = &self.snapshot;
        ui.horizontal_wrapped(|ui| {
            ui.strong("Sessions");
            ui.label(s.total_sessions.to_string());
            ui.separator();
            ui.strong("Statements");
            ui.label(s.total_statements.to_string());
            ui.separator();
            ui.strong("Errors");
            let err_color = if s.total_errors > 0 {
                theme::DANGER
            } else {
                theme::MUTED
            };
            ui.colored_label(err_color, s.total_errors.to_string());
            ui.separator();
            ui.strong("Tables");
            ui.label(s.tables.len().to_string());
        });
    }

    fn sessions_view(&self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Sessions & statements")
            .default_open(true)
            .show(ui, |ui| {
                if self.snapshot.sessions.is_empty() {
                    ui.weak(
                        "No sessions yet. Start the tap and drive a client through the bind port.",
                    );
                    return;
                }
                for sess in &self.snapshot.sessions {
                    let title = format!(
                        "conn #{} · {} · {}@{} · {} stmt{}{}",
                        sess.connection,
                        sess.application.as_deref().unwrap_or("?"),
                        sess.user.as_deref().unwrap_or("?"),
                        sess.database.as_deref().unwrap_or("?"),
                        sess.statement_count,
                        if sess.statement_count == 1 { "" } else { "s" },
                        if sess.error_count > 0 {
                            format!(" · {} err", sess.error_count)
                        } else {
                            String::new()
                        },
                    );
                    egui::CollapsingHeader::new(title)
                        .id_source(("pg_sess", sess.connection))
                        .default_open(true)
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(format!("client {}", sess.client_addr));
                                ui.label(format!("server {}", sess.server_addr));
                                if let Some(auth) = &sess.auth {
                                    ui.label(format!("auth {auth}"));
                                }
                                if sess.encrypted {
                                    ui.colored_label(theme::WARN, "TLS (decode stopped)");
                                }
                                if sess.closed {
                                    ui.colored_label(theme::MUTED, "closed");
                                }
                            });
                            for st in &sess.statements {
                                statement_view(ui, st);
                            }
                        });
                }
            });
    }

    fn tables_view(&self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new(format!("Table access ({})", self.snapshot.tables.len())).show(
            ui,
            |ui| {
                if self.snapshot.tables.is_empty() {
                    ui.weak("No tables observed yet.");
                    return;
                }
                for t in &self.snapshot.tables {
                    ui.horizontal(|ui| {
                        ui.monospace(format!("{:<32}", t.table));
                        ui.label(t.statements.to_string());
                    });
                }
            },
        );
    }

    fn feed_view(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new(format!("Live events ({})", self.feed.len())).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.paused, "pause feed");
                if ui.small_button("clear feed").clicked() {
                    self.feed.clear();
                }
            });
            egui::ScrollArea::vertical()
                .max_height(220.0)
                .stick_to_bottom(!self.paused)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for line in &self.feed {
                        ui.monospace(line);
                    }
                });
        });
    }

    fn log_view(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Offline server-log parser").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Log file");
                ui.add(
                    egui::TextEdit::singleline(&mut self.log_path)
                        .desired_width(360.0)
                        .hint_text("path to postgresql server log"),
                );
                if ui.button("Browse").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_file() {
                        self.log_path = p.display().to_string();
                    }
                }
                if ui.button("Parse").clicked() {
                    self.parse_log();
                }
            });
            if let Some(report) = &self.log_report {
                log_report_view(ui, report);
            }
        });
    }
}

/// Render a single statement row with its result preview.
fn statement_view(ui: &mut egui::Ui, st: &meru_pgwire::StructuredStatement) {
    egui::Frame::group(ui.style())
        .fill(ui.visuals().faint_bg_color)
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if let Some(tag) = &st.command_tag {
                    ui.colored_label(theme::ACCENT, tag);
                }
                if let Some(err) = &st.error {
                    ui.colored_label(theme::DANGER, format!("ERROR: {err}"));
                }
            });
            ui.label(egui::RichText::new(st.sql.as_str()).monospace());
            ui.horizontal_wrapped(|ui| {
                if !st.tables.is_empty() {
                    ui.label(format!("tables: {}", st.tables.join(", ")));
                }
                ui.label(format!("rows: {}", st.row_count));
                if st.rows_truncated {
                    ui.colored_label(theme::WARN, "(truncated)");
                }
            });
            if !st.rows.is_empty() {
                egui::CollapsingHeader::new(format!("result rows ({})", st.rows.len()))
                    .id_source(("pg_stmt_rows", st.seq))
                    .show(ui, |ui| {
                        if !st.fields.is_empty() {
                            ui.monospace(st.fields.join(" | "));
                        }
                        for row in &st.rows {
                            let cells: Vec<String> = row
                                .iter()
                                .map(|c| c.clone().unwrap_or_else(|| "NULL".to_owned()))
                                .collect();
                            ui.monospace(cells.join(" | "));
                        }
                    });
            }
        });
}

/// Render the offline log report summary.
fn log_report_view(ui: &mut egui::Ui, report: &PgLogReport) {
    ui.add_space(2.0);
    ui.horizontal_wrapped(|ui| {
        ui.strong("Lines");
        ui.label(report.total_lines.to_string());
        for (level, n) in &report.level_counts {
            ui.separator();
            ui.label(format!("{level}={n}"));
        }
    });
    if !report.command_counts.is_empty() {
        let mix: Vec<String> = report
            .command_counts
            .iter()
            .map(|(c, n)| format!("{c}={n}"))
            .collect();
        ui.label(format!("commands: {}", mix.join("  ")));
    }
    if !report.table_counts.is_empty() {
        let tables: Vec<String> = report
            .table_counts
            .iter()
            .map(|(t, n)| format!("{t}={n}"))
            .collect();
        ui.label(format!("tables: {}", tables.join("  ")));
    }
    if !report.slowest.is_empty() {
        egui::CollapsingHeader::new(format!("Slowest ({})", report.slowest.len()))
            .id_source("pg_log_slowest")
            .show(ui, |ui| {
                for e in &report.slowest {
                    let ms = e.duration_ms.unwrap_or(0.0);
                    let sql = e.statement.as_deref().unwrap_or(&e.message);
                    ui.monospace(format!("{ms:>9.2}ms  {sql}"));
                }
            });
    }
    if !report.errors.is_empty() {
        egui::CollapsingHeader::new(format!("Errors ({})", report.errors.len()))
            .id_source("pg_log_errors")
            .show(ui, |ui| {
                for e in &report.errors {
                    ui.colored_label(theme::DANGER, format!("[{:?}] {}", e.level, e.message));
                }
            });
    }
}

/// Compact one-line summary of a tap event for the live feed.
fn summarize(ev: &PgEvent) -> String {
    let dir = match ev.direction {
        PgDirection::ClientToServer => "→",
        PgDirection::ServerToClient => "←",
    };
    let body = match &ev.kind {
        PgEventKind::Connected {
            client_addr,
            server_addr,
        } => format!("connected {client_addr} ↔ {server_addr}"),
        PgEventKind::Disconnected { side } => format!("disconnected ({side:?})"),
        PgEventKind::Encrypted { reason } => format!("encrypted: {reason}"),
        PgEventKind::Desync { reason } => format!("desync: {reason}"),
        PgEventKind::Message { msg } => summarize_message(msg),
    };
    format!("#{:<4} c{} {dir} {body}", ev.sequence, ev.connection)
}

/// Short label for a decoded protocol message.
fn summarize_message(msg: &PgMessage) -> String {
    match msg {
        PgMessage::Startup { parameters, .. } => {
            let kv: Vec<String> = parameters.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("Startup {{ {} }}", kv.join(", "))
        }
        PgMessage::Authentication(kind) => format!("Authentication {kind:?}"),
        PgMessage::Query { sql } => format!("Query {sql}"),
        PgMessage::Parse { statement, sql, .. } => format!("Parse {statement:?} {sql}"),
        PgMessage::Bind {
            portal, statement, ..
        } => format!("Bind portal={portal:?} stmt={statement:?}"),
        PgMessage::Execute { portal, .. } => format!("Execute portal={portal:?}"),
        PgMessage::RowDescription { fields } => {
            format!("RowDescription [{}]", fields.join(", "))
        }
        PgMessage::DataRow { columns, .. } => format!("DataRow ({columns} cols)"),
        PgMessage::CommandComplete { tag } => format!("CommandComplete {tag}"),
        PgMessage::ErrorResponse { fields } => {
            let msg = fields
                .iter()
                .find(|(c, _)| *c == 'M')
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            format!("ErrorResponse {msg}")
        }
        PgMessage::Terminate => "Terminate".to_owned(),
        other => format!("{other:?}"),
    }
}
