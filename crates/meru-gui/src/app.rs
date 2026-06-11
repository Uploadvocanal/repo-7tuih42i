//! Windows-only `eframe`/`egui` application that renders loaded [`EventRow`]s.
//!
//! The widget tree is intentionally small: a top control bar (capture controls,
//! open path, filter, category toggles), a virtualized central event table, and
//! a right detail pane showing the selected record's pretty-printed JSON. All
//! decoding happens in the cross-platform [`crate`] root; this module only
//! presents it. User-visible text is localized through [`crate::i18n`].

use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use eframe::egui;
use egui::Color32;

use crate::automation::{self, Supervisor};
use crate::i18n::{self, Key, Lang};
use crate::live::{self, ListenerSpec, LiveHandle, Transport};
use crate::settings::Settings;
use crate::{capture_stats, rows_to_csv, rows_to_jsonl, Category, EventRow};

/// Which top-level view is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum View {
    /// The J2534 / DoIP capture viewer (the original view).
    #[default]
    Capture,
    /// The PostgreSQL observability panel.
    Postgres,
    /// The Xentry services monitoring panel.
    XentryServices,
}

/// How the GUI should behave on startup.
#[derive(Debug, Clone, Default)]
pub struct Startup {
    /// File to open immediately, if any.
    pub initial: Option<PathBuf>,
    /// Begin an automatic capture as soon as the window opens.
    pub auto_start: bool,
    /// Force a UI language; when `None`, it is detected from the environment.
    pub lang: Option<Lang>,
    /// Force system-wide capture on (overrides the persisted setting).
    pub system_wide: bool,
}

/// Launch the GUI with the given [`Startup`] configuration.
///
/// # Errors
/// Propagates any error from the `eframe` event loop.
pub fn run(startup: Startup) -> eframe::Result<()> {
    let settings = Settings::load();
    let lang = startup
        .lang
        .or_else(|| settings.lang())
        .unwrap_or_else(Lang::detect);
    let title = format!(
        "{}  ·  v{}",
        i18n::t(lang, Key::WindowTitle),
        env!("CARGO_PKG_VERSION")
    );
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 720.0])
            .with_min_inner_size([720.0, 420.0])
            .with_title(title),
        ..Default::default()
    };
    eframe::run_native(
        "meru's project capture viewer",
        options,
        Box::new(move |cc| {
            crate::theme::apply(&cc.egui_ctx);
            Ok(Box::new(CaesarGuiApp::new(startup, lang, settings)))
        }),
    )
}

/// Application version, surfaced in the header and window title.
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Render the branded application header: product name, version pill and a
/// short localized tagline.
fn header(ui: &mut egui::Ui, lang: Lang) {
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("●")
                .color(crate::theme::ACCENT)
                .size(16.0),
        );
        ui.label(
            egui::RichText::new("meru's project")
                .heading()
                .strong()
                .color(Color32::from_rgb(226, 232, 240)),
        );
        egui::Frame::none()
            .fill(crate::theme::ACCENT.linear_multiply(0.22))
            .rounding(egui::Rounding::same(8.0))
            .inner_margin(egui::Margin::symmetric(7.0, 1.0))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(format!("v{APP_VERSION}"))
                        .color(crate::theme::ACCENT_HOVER)
                        .small()
                        .strong(),
                );
            });
        ui.add_space(2.0);
        ui.label(
            egui::RichText::new(i18n::t(lang, Key::Tagline))
                .color(crate::theme::MUTED)
                .italics(),
        );
    });
    ui.add_space(2.0);
    ui.separator();
}

/// Application state. The per-category visibility toggles are plain bools to
/// map one-to-one onto checkboxes in the control bar.
#[allow(clippy::struct_excessive_bools)]
struct CaesarGuiApp {
    lang: Lang,
    path_input: String,
    rows: Vec<EventRow>,
    status: String,
    filter: String,
    selected: Option<usize>,
    show_diagnostic: bool,
    show_ioctl: bool,
    show_host: bool,
    show_http: bool,
    show_ui: bool,
    show_other: bool,
    // --- live capture state ---
    /// TCP bind the capture writer and the ETW/UI observers use.
    bind: String,
    capture_path: String,
    note: String,
    auto_capture: bool,
    follow: bool,
    show_help: bool,
    // --- automation ---
    /// Process / window-title substring the observers are scoped to.
    target_process: String,
    /// Optional external program (e.g. Xentry) launched on start.
    launch_path: String,
    enable_etw: bool,
    enable_ui: bool,
    enable_pipe: bool,
    /// Capture every process / window (drop the target filter) for broad
    /// coverage, and deepen the UI walk.
    system_wide: bool,
    /// Set when a capture should begin on the next frame (auto-start on launch).
    pending_auto_start: bool,
    supervisor: Supervisor,
    live: Option<LiveHandle>,
    /// Sticky banner for the most recent listener error (e.g. port in use).
    error_banner: Option<String>,
    /// When the running capture began, for the events/sec figure.
    capture_started: Option<Instant>,
    /// Last settings written to disk, used to persist only on change.
    saved_settings: Settings,
    /// Active top-level view.
    view: View,
    /// PostgreSQL observability panel state.
    pg: crate::pg::PgPanel,
    /// Xentry services monitoring panel state.
    xentry_svc: crate::xentry_services::XentryServicesPanel,
}

impl CaesarGuiApp {
    fn new(startup: Startup, lang: Lang, settings: Settings) -> Self {
        let mut app = Self {
            lang,
            path_input: String::new(),
            rows: Vec::new(),
            status: i18n::t(lang, Key::StatusInitial).to_owned(),
            filter: String::new(),
            selected: None,
            show_diagnostic: true,
            show_ioctl: true,
            show_host: true,
            show_http: true,
            show_ui: true,
            show_other: true,
            bind: settings.bind.clone(),
            capture_path: default_capture_name(),
            note: String::new(),
            auto_capture: settings.auto_capture,
            follow: settings.follow,
            show_help: settings.show_help,
            target_process: settings.target_process.clone(),
            launch_path: settings.launch_path.clone(),
            enable_etw: settings.enable_etw,
            enable_ui: settings.enable_ui,
            enable_pipe: settings.enable_pipe,
            system_wide: startup.system_wide || settings.system_wide,
            pending_auto_start: startup.auto_start,
            supervisor: Supervisor::new(),
            live: None,
            error_banner: None,
            capture_started: None,
            saved_settings: settings,
            view: View::default(),
            pg: crate::pg::PgPanel::default(),
            xentry_svc: crate::xentry_services::XentryServicesPanel::default(),
        };
        if let Some(path) = startup.initial {
            app.path_input = path.display().to_string();
            app.load();
        }
        app
    }

    /// Snapshot the persistable preferences from the current UI state.
    fn current_settings(&self) -> Settings {
        let mut s = self.saved_settings.clone();
        s.set_lang(self.lang);
        s.target_process.clone_from(&self.target_process);
        s.launch_path.clone_from(&self.launch_path);
        s.bind.clone_from(&self.bind);
        s.enable_etw = self.enable_etw;
        s.enable_ui = self.enable_ui;
        s.enable_pipe = self.enable_pipe;
        s.system_wide = self.system_wide;
        s.auto_capture = self.auto_capture;
        s.follow = self.follow;
        s.show_help = self.show_help;
        s
    }

    /// Persist settings to disk if anything the operator can change differs
    /// from what was last written.
    fn persist_settings_if_changed(&mut self) {
        let cur = self.current_settings();
        if cur != self.saved_settings {
            cur.save();
            self.saved_settings = cur;
        }
    }

    /// Whether a live capture is currently running.
    fn is_live(&self) -> bool {
        self.live.is_some()
    }

    /// Capture path to write, honoring the `write .cmcap` toggle.
    fn capture_target(&self) -> Option<PathBuf> {
        if self.auto_capture && !self.capture_path.trim().is_empty() {
            Some(PathBuf::from(self.capture_path.trim()))
        } else {
            None
        }
    }

    /// Optional capture note.
    fn capture_note(&self) -> Option<String> {
        let note = self.note.trim();
        (!note.is_empty()).then(|| note.to_owned())
    }

    /// One-click automatic capture: a TCP endpoint that writes the `.cmcap` and
    /// accepts the ETW/UI observers, plus (on Windows) a named-pipe endpoint for
    /// the in-process Xentry shim. Then launch the observers and, if configured,
    /// an external program.
    fn start_auto(&mut self) {
        let bind = self.bind.trim().to_owned();
        let mut specs = vec![ListenerSpec {
            transport: Transport::Tcp,
            bind: bind.clone(),
            write_capture: true,
        }];
        if self.enable_pipe {
            specs.push(ListenerSpec::secondary(Transport::NamedPipe));
        }

        match live::start_many(specs, self.capture_target(), self.capture_note()) {
            Ok(handle) => {
                self.rows.clear();
                self.selected = None;
                self.error_banner = None;
                self.capture_started = Some(Instant::now());
                self.live = Some(handle);
                self.spawn_helpers(&bind);
                self.refresh_live_status();
            }
            Err(e) => {
                self.status = i18n::live_failed(self.lang, &format!("{e:#}"));
            }
        }
    }

    /// Spawn the ETW / UI observers (connected to the TCP listener) and, if set,
    /// the external program. Failures are surfaced in the status line but do not
    /// abort the capture.
    fn spawn_helpers(&mut self, connect_addr: &str) {
        let program = automation::meru_path();
        let all =
            automation::default_helpers(connect_addr, self.target_process.trim(), self.system_wide);
        let selected: Vec<_> = all
            .into_iter()
            .filter(|h| match h.label.as_str() {
                "ETW" => self.enable_etw,
                "UI" => self.enable_ui,
                _ => true,
            })
            .collect();
        let errors = self.supervisor.spawn_helpers(&program, &selected);
        for (label, err) in errors {
            self.status = i18n::spawn_failed(self.lang, &label, &err);
        }

        let launch = self.launch_path.trim();
        if !launch.is_empty() {
            if let Err(err) = self
                .supervisor
                .spawn_program(&PathBuf::from(launch), "program")
            {
                self.status = i18n::spawn_failed(self.lang, launch, &err);
            }
        }
    }

    /// Recompute the running-capture status line.
    fn refresh_live_status(&mut self) {
        if let Some(handle) = self.live.as_ref() {
            let cap = handle
                .capture_path
                .as_ref()
                .map_or_else(|| "(no file)".to_owned(), |p| p.display().to_string());
            self.status = i18n::live_running(self.lang, &handle.bind, self.rows.len(), &cap);
        }
    }

    /// Stop the running live capture and tear down helper processes.
    fn stop_live(&mut self) {
        if let Some(mut handle) = self.live.take() {
            self.rows.extend(handle.drain());
            handle.stop();
        }
        self.supervisor.stop_all();
        self.capture_started = None;
        self.status = i18n::stopped(self.lang, self.rows.len());
    }

    /// Pick a Xentry engine log (`InDia_debug.log`) and append its D-PDU rows.
    fn load_engine_log_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("engine log", &["log"])
            .add_filter("all files", &["*"])
            .pick_file()
        else {
            return;
        };
        match crate::load_engine_log(&path) {
            Ok(mut rows) => {
                let n = rows.len();
                self.rows.append(&mut rows);
                self.selected = None;
                self.status = i18n::engine_log_loaded(self.lang, n, &path.display().to_string());
            }
            Err(e) => {
                self.status =
                    i18n::failed_load(self.lang, &path.display().to_string(), &format!("{e:#}"));
            }
        }
    }

    /// Export the given rows to a `.jsonl` / `.csv` chosen via a save dialog.
    /// The serialisation format follows the file extension (`csv` → CSV, else
    /// JSONL).
    fn export_dialog(&mut self, indices: &[usize]) {
        if self.rows.is_empty() {
            return;
        }
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("capture-export.jsonl")
            .add_filter("JSON Lines", &["jsonl"])
            .add_filter("CSV", &["csv"])
            .save_file()
        else {
            return;
        };
        let selected: Vec<EventRow> = indices
            .iter()
            .filter_map(|&i| self.rows.get(i).cloned())
            .collect();
        let is_csv = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("csv"));
        let body = if is_csv {
            rows_to_csv(&selected)
        } else {
            rows_to_jsonl(&selected)
        };
        match std::fs::write(&path, body) {
            Ok(()) => {
                self.status =
                    i18n::exported(self.lang, selected.len(), &path.display().to_string());
            }
            Err(e) => self.status = i18n::export_failed(self.lang, &e.to_string()),
        }
    }

    /// Open a file picker for the capture (`.cmcap`) output path.
    fn pick_capture_path(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name(&self.capture_path)
            .add_filter("capture", &["cmcap"])
            .save_file()
        {
            self.capture_path = path.display().to_string();
        }
    }

    /// Open a file picker for the external program to launch (e.g. Xentry).
    fn pick_launch_path(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("programs", &["exe", "bat", "cmd"])
            .add_filter("all files", &["*"])
            .pick_file()
        {
            self.launch_path = path.display().to_string();
        }
    }

    /// Load the capture named by `path_input`, replacing the current rows.
    fn load(&mut self) {
        let path = PathBuf::from(self.path_input.trim());
        if path.as_os_str().is_empty() {
            i18n::no_path(self.lang).clone_into(&mut self.status);
            return;
        }
        self.selected = None;
        match crate::load_capture(&path) {
            Ok(rows) => {
                self.status = i18n::loaded(self.lang, rows.len(), &path.display().to_string());
                self.rows = rows;
            }
            Err(e) => {
                self.status =
                    i18n::failed_load(self.lang, &path.display().to_string(), &format!("{e:#}"));
                self.rows.clear();
            }
        }
    }

    /// Whether a category is currently enabled in the toggle bar.
    fn category_enabled(&self, cat: Category) -> bool {
        match cat {
            Category::Diagnostic => self.show_diagnostic,
            Category::Ioctl => self.show_ioctl,
            Category::Host => self.show_host,
            Category::Http => self.show_http,
            Category::Ui => self.show_ui,
            Category::Manifest => true,
            Category::Other => self.show_other,
        }
    }

    /// Indices of rows passing the text filter and category toggles.
    fn visible_indices(&self) -> Vec<usize> {
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| self.category_enabled(r.category()) && r.matches(&self.filter))
            .map(|(i, _)| i)
            .collect()
    }
}

/// Default `.cmcap` filename, stamped with the current Unix time so repeated
/// captures never overwrite each other.
fn default_capture_name() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("xentry_capture_{secs}.cmcap")
}

/// Colour used for a category's kind label.
fn category_color(cat: Category) -> Color32 {
    match cat {
        Category::Diagnostic => Color32::from_rgb(120, 200, 255),
        Category::Ioctl => Color32::from_rgb(255, 200, 120),
        Category::Host => Color32::from_rgb(160, 220, 160),
        Category::Http => Color32::from_rgb(220, 160, 220),
        Category::Ui => Color32::from_rgb(220, 220, 140),
        Category::Manifest => Color32::from_rgb(180, 180, 180),
        Category::Other => Color32::GRAY,
    }
}

/// Render the in-app "how to run" guide. It is a self-contained walkthrough so
/// an operator never needs the CLI docs to take a capture.
fn instructions(ui: &mut egui::Ui, lang: Lang) {
    egui::Frame::group(ui.style())
        .fill(ui.visuals().faint_bg_color)
        .show(ui, |ui| {
            ui.label(egui::RichText::new(i18n::t(lang, Key::GuideTitle)).strong());
            for key in [
                Key::GuideStep1,
                Key::GuideStep2,
                Key::GuideStep3,
                Key::GuideStep4,
                Key::GuideStep5,
                Key::GuideStep6,
            ] {
                ui.label(i18n::t(lang, key));
            }
        });
}

impl eframe::App for CaesarGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Auto-start a capture on the first frame, if requested.
        if self.pending_auto_start {
            self.pending_auto_start = false;
            self.start_auto();
        }

        // Stream in any events the live listener produced since last frame.
        if let Some(handle) = self.live.as_mut() {
            let new_rows = handle.drain();
            let errs = handle.drain_errors();
            if !new_rows.is_empty() {
                self.rows.extend(new_rows);
                self.refresh_live_status();
            }
            if let Some(err) = errs.into_iter().next_back() {
                let msg = i18n::listener_error(self.lang, &err);
                self.error_banner = Some(msg.clone());
                self.status = msg;
            }
            // Keep repainting so live frames appear without user input.
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }

        // Accept files dropped onto the window (only when not live-capturing).
        if !self.is_live() {
            let dropped = ctx.input(|i| i.raw.dropped_files.clone());
            if let Some(file) = dropped.into_iter().find_map(|f| f.path) {
                self.path_input = file.display().to_string();
                self.load();
            }
        }

        egui::TopBottomPanel::top("controls").show(ctx, |ui| {
            ui.add_space(4.0);
            header(ui, self.lang);
            ui.add_space(2.0);
            // --- view selector (always visible) + language / guide ---
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.view, View::Capture, "Capture");
                ui.selectable_value(&mut self.view, View::Postgres, "PostgreSQL");
                ui.selectable_value(&mut self.view, View::XentryServices, "Xentry Services");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(if self.show_help {
                            i18n::t(self.lang, Key::HideGuide)
                        } else {
                            i18n::t(self.lang, Key::ShowGuide)
                        })
                        .clicked()
                    {
                        self.show_help = !self.show_help;
                    }
                    egui::ComboBox::from_id_source("lang")
                        .selected_text(self.lang.native_name())
                        .show_ui(ui, |ui| {
                            for lang in Lang::all() {
                                ui.selectable_value(&mut self.lang, lang, lang.native_name());
                            }
                        });
                    ui.label(i18n::t(self.lang, Key::Language));
                });
            });
            ui.separator();
            if self.view == View::Capture {
                // --- capture control row ---
                ui.horizontal(|ui| {
                    let live = self.is_live();
                    if live {
                        ui.colored_label(crate::theme::LIVE, i18n::t(self.lang, Key::Live));
                        if ui
                            .button(egui::RichText::new(i18n::t(self.lang, Key::Stop)).strong())
                            .clicked()
                        {
                            self.stop_live();
                        }
                    } else if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new(i18n::t(self.lang, Key::StartAuto))
                                    .strong()
                                    .color(Color32::from_rgb(12, 16, 22)),
                            )
                            .fill(crate::theme::ACCENT)
                            .min_size(egui::vec2(0.0, 26.0)),
                        )
                        .clicked()
                    {
                        self.start_auto();
                    }
                    ui.checkbox(
                        &mut self.auto_capture,
                        i18n::t(self.lang, Key::WriteCapture),
                    );
                    ui.add_enabled(
                        !live && self.auto_capture,
                        egui::TextEdit::singleline(&mut self.capture_path).desired_width(220.0),
                    );
                    if ui
                        .add_enabled(!live && self.auto_capture, egui::Button::new("…"))
                        .clicked()
                    {
                        self.pick_capture_path();
                    }
                    ui.checkbox(&mut self.follow, i18n::t(self.lang, Key::Follow));
                });

                // --- automation row ---
                ui.add_enabled_ui(!self.is_live(), |ui| {
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.enable_etw, i18n::t(self.lang, Key::EnableEtw));
                        ui.checkbox(&mut self.enable_ui, i18n::t(self.lang, Key::EnableUi));
                        ui.checkbox(&mut self.enable_pipe, i18n::t(self.lang, Key::EnablePipe));
                        ui.checkbox(&mut self.system_wide, i18n::t(self.lang, Key::SystemWide));
                        ui.separator();
                        ui.add_enabled_ui(!self.system_wide, |ui| {
                            ui.label(i18n::t(self.lang, Key::TargetProcess));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.target_process)
                                    .desired_width(110.0),
                            );
                        });
                        ui.add(
                            egui::TextEdit::singleline(&mut self.note)
                                .desired_width(140.0)
                                .hint_text(i18n::t(self.lang, Key::NoteHint)),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label(i18n::t(self.lang, Key::LaunchProgram));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.launch_path)
                                .desired_width(450.0)
                                .hint_text(i18n::t(self.lang, Key::LaunchHint)),
                        );
                        if ui.button(i18n::t(self.lang, Key::Browse)).clicked() {
                            self.pick_launch_path();
                        }
                    });
                });

                // Warn (and offer a one-click elevated restart) when system-wide
                // ETW is requested but we are not running as administrator.
                if !self.is_live()
                    && self.enable_etw
                    && self.system_wide
                    && !automation::is_elevated()
                {
                    ui.horizontal(|ui| {
                        ui.colored_label(crate::theme::WARN, i18n::admin_needed(self.lang));
                        if ui.button(i18n::t(self.lang, Key::RestartAsAdmin)).clicked() {
                            let mut args = vec!["--system-wide".to_owned()];
                            args.push("--lang".to_owned());
                            args.push(self.lang.code().to_owned());
                            if let Err(e) = automation::relaunch_elevated(&args) {
                                self.status = i18n::spawn_failed(self.lang, "powershell", &e);
                            } else {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }
                    });
                }

                if self.show_help {
                    ui.add_space(2.0);
                    instructions(ui, self.lang);
                }
                ui.add_space(2.0);
                ui.separator();
                ui.horizontal(|ui| {
                    ui.add_enabled_ui(!self.is_live(), |ui| {
                        ui.label(i18n::t(self.lang, Key::OpenFile));
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.path_input)
                                .desired_width(360.0)
                                .hint_text(i18n::t(self.lang, Key::OpenHint)),
                        );
                        let enter =
                            resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui.button(i18n::t(self.lang, Key::Load)).clicked() || enter {
                            self.load();
                        }
                        if ui.button(i18n::t(self.lang, Key::LoadEngineLog)).clicked() {
                            self.load_engine_log_dialog();
                        }
                    });
                    ui.separator();
                    if ui
                        .add_enabled(
                            !self.rows.is_empty(),
                            egui::Button::new(i18n::t(self.lang, Key::Export)),
                        )
                        .clicked()
                    {
                        let visible = self.visible_indices();
                        self.export_dialog(&visible);
                    }
                });
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    ui.label(i18n::t(self.lang, Key::Filter));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.filter)
                            .desired_width(360.0)
                            .hint_text(i18n::t(self.lang, Key::FilterHint)),
                    );
                    ui.separator();
                    ui.checkbox(&mut self.show_diagnostic, "UDS");
                    ui.checkbox(&mut self.show_ioctl, "IOCTL");
                    ui.checkbox(&mut self.show_host, i18n::t(self.lang, Key::CatHost));
                    ui.checkbox(&mut self.show_http, "HTTP");
                    ui.checkbox(&mut self.show_ui, "UI");
                    ui.checkbox(&mut self.show_other, i18n::t(self.lang, Key::CatOther));
                });
                ui.add_space(2.0);
                if let Some(err) = &self.error_banner {
                    ui.colored_label(crate::theme::DANGER, err);
                }
                ui.label(&self.status);
                ui.add_space(4.0);
            } // end capture-view controls
        });

        // --- bottom panel: helper-process status + capture statistics ---
        if self.view == View::Capture {
            egui::TopBottomPanel::bottom("status_panel").show(ctx, |ui| {
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    ui.strong(i18n::t(self.lang, Key::ProcessStatus));
                    ui.separator();
                    let statuses = self.supervisor.statuses();
                    if statuses.is_empty() {
                        ui.weak(i18n::t(self.lang, Key::NoProcesses));
                    } else {
                        for st in &statuses {
                            let color = if st.is_running() {
                                crate::theme::LIVE
                            } else {
                                crate::theme::DANGER
                            };
                            ui.colored_label(color, st.describe());
                        }
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.strong(i18n::t(self.lang, Key::CaptureStats));
                    ui.separator();
                    let stats = capture_stats(&self.rows);
                    ui.label(format!(
                        "{}  ·  UDS {}  ·  IOCTL {}  ·  {} {}  ·  HTTP {}  ·  UI {}  ·  {} {}",
                        stats.total,
                        stats.diagnostic,
                        stats.ioctl,
                        i18n::t(self.lang, Key::CatHost),
                        stats.host,
                        stats.http,
                        stats.ui,
                        i18n::t(self.lang, Key::CatOther),
                        stats.other,
                    ));
                    if let Some(started) = self.capture_started {
                        let secs = started.elapsed().as_secs_f64().max(0.001);
                        #[allow(clippy::cast_precision_loss)]
                        let rate = stats.total as f64 / secs;
                        ui.separator();
                        ui.label(format!("{rate:.1}/s"));
                    }
                    if let Some(size) = self.live.as_ref().and_then(LiveHandle::capture_size) {
                        ui.separator();
                        ui.label(format!(
                            "{}: {}",
                            i18n::t(self.lang, Key::FileSize),
                            i18n::human_size(size)
                        ));
                    }
                });
                ui.add_space(2.0);
            });
        } // end capture-view bottom panel

        let visible = self.visible_indices();

        if self.view == View::Capture {
            if let Some(sel) = self.selected {
                egui::SidePanel::right("detail")
                    .resizable(true)
                    .default_width(420.0)
                    .show(ctx, |ui| {
                        ui.heading(i18n::t(self.lang, Key::EventDetail));
                        ui.separator();
                        if let Some(row) = self.rows.get(sel) {
                            egui::ScrollArea::both().show(ui, |ui| {
                                let mut text = row.detail.clone();
                                ui.add(
                                    egui::TextEdit::multiline(&mut text)
                                        .font(egui::TextStyle::Monospace)
                                        .code_editor()
                                        .desired_width(f32::INFINITY)
                                        .interactive(false),
                                );
                            });
                        }
                    });
            }
        } // end capture-view detail panel

        if self.view == View::Postgres {
            egui::CentralPanel::default().show(ctx, |ui| {
                self.pg.ui(ui);
            });
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
            self.persist_settings_if_changed();
            return;
        }

        if self.view == View::XentryServices {
            egui::CentralPanel::default().show(ctx, |ui| {
                self.xentry_svc.ui(ui);
            });
            self.persist_settings_if_changed();
            return;
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.strong(format!(
                    "{} {}",
                    self.rows.len(),
                    i18n::t(self.lang, Key::Events)
                ));
                ui.separator();
                ui.label(format!(
                    "{} {}",
                    visible.len(),
                    i18n::t(self.lang, Key::Shown)
                ));
            });
            ui.separator();

            let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 4.0;
            let stick = self.follow && self.is_live();
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .stick_to_bottom(stick)
                .show_rows(ui, row_height, visible.len(), |ui, range| {
                    for vi in range {
                        let idx = visible[vi];
                        let row = &self.rows[idx];
                        let cat = row.category();
                        let selected = self.selected == Some(idx);
                        let label = format!(
                            "{:>10} ch{:<3} {} ",
                            row.timestamp_us, row.channel, row.direction
                        );
                        let resp = ui.horizontal(|ui| {
                            ui.monospace(label);
                            ui.colored_label(category_color(cat), format!("{:<13}", row.kind));
                            ui.add(
                                egui::Label::new(&row.summary)
                                    .truncate()
                                    .sense(egui::Sense::click()),
                            )
                        });
                        let rect = resp.response.rect;
                        let row_resp = resp.inner | resp.response;
                        if selected {
                            ui.painter().rect_filled(
                                rect,
                                4.0,
                                crate::theme::ACCENT.linear_multiply(0.18),
                            );
                        }
                        if row_resp.clicked() {
                            self.selected = Some(idx);
                        }
                    }
                });
        });

        // Persist any preference changes the operator made this frame.
        self.persist_settings_if_changed();
    }
}
