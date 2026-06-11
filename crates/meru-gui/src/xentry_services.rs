//! Xentry services monitoring panel (Windows-only).
//!
//! Shows the status of all known Daimler / XENTRY / XUS Windows services visible
//! on the diagnostic workstation, and integrates offline Support Tool log parsing
//! via [`meru_support`]. The panel lists every known service with its display
//! name, binary, expected state, and (on Windows) the live SC-query result; on
//! non-Windows builds only the offline log analysis is available.
//!
//! The service catalogue is derived from the standard Xentry / XUS installation:
//!
//! | Group | Services |
//! |-------|----------|
//! | Support Tool | `SupportToolService`, `SupportTool.LogLevel.Service`, `SupportToolPreConditionExecutorService` |
//! | XentryUpdateService (XUS) | `XentryUpdateServiceWebAPIService`, `…WCFService`, `…CCAPIService`, `…DeviceInfoService`, `…FilesService`, `…UpstreamWatcher` |
//! | Diagnosis / VCI | `LegacyVCIService` (`XENTRY Diagnosis VCI`), `DaimlerVCIIdentService` |
//! | Monitoring | `SysMon`, `UC1MonitorService`, `ConfigAssistService`, `DAIAdminService` |
//! | Other | `Akka.DaimlerTriggeredExecutorService`, `NovaPrinterReinstallationService` |

use std::collections::VecDeque;
use std::path::PathBuf;

use eframe::egui;
use egui::Color32;
use meru_support::{parse_bytes, SupportReport};

use crate::theme;

/// Maximum feed lines retained.
const FEED_CAP: usize = 500;

/// Known Xentry / Daimler service on the diagnostic workstation.
#[derive(Debug, Clone)]
struct ServiceDef {
    /// Windows service name (SC key).
    svc_name: &'static str,
    /// Human-readable display name.
    display: &'static str,
    /// Grouping label shown in the UI header.
    group: &'static str,
}

/// Runtime state for one monitored service.
#[derive(Debug, Clone)]
struct ServiceState {
    def: ServiceDef,
    /// Current status text (`Running`, `Stopped`, `Unknown`, …).
    status: String,
    /// True when the service is confirmed running.
    running: bool,
}

/// The full catalogue of services we look for.
fn service_catalogue() -> Vec<ServiceDef> {
    vec![
        // --- Support Tool ---
        ServiceDef {
            svc_name: "SupportToolService",
            display: "Daimler Support Tool Service",
            group: "Support Tool",
        },
        ServiceDef {
            svc_name: "SupportTool.LogLevel.Service",
            display: "Support Tool LogLevelService",
            group: "Support Tool",
        },
        ServiceDef {
            svc_name: "SupportToolPreConditionExecutorService",
            display: "Support Tool PreConditionExecutorService",
            group: "Support Tool",
        },
        // --- XentryUpdateService (XUS) ---
        ServiceDef {
            svc_name: "XentryUpdateServiceWebAPIService",
            display: "XentryUpdateService (LL) WebAPI",
            group: "XentryUpdateService",
        },
        ServiceDef {
            svc_name: "XentryUpdateServiceWCFService",
            display: "XentryUpdateService (LL) WCF",
            group: "XentryUpdateService",
        },
        ServiceDef {
            svc_name: "XentryUpdateServiceXUCCAPIService",
            display: "XentryUpdateService (LL) XUCC API",
            group: "XentryUpdateService",
        },
        ServiceDef {
            svc_name: "XentryUpdateServiceFilesService",
            display: "XentryUpdateService (LL) Files",
            group: "XentryUpdateService",
        },
        ServiceDef {
            svc_name: "XentryUpdateServiceUpstreamWatcher",
            display: "XentryUpdateService (LL) Upstream Watcher",
            group: "XentryUpdateService",
        },
        ServiceDef {
            svc_name: "XentryUpdateServiceDeviceInfoService",
            display: "XentryUpdateService DeviceInfoService",
            group: "XentryUpdateService",
        },
        // --- Diagnosis / VCI ---
        ServiceDef {
            svc_name: "LegacyVCIService",
            display: "XENTRY Diagnosis VCI",
            group: "Diagnosis / VCI",
        },
        ServiceDef {
            svc_name: "DaimlerVCIIdentService",
            display: "Daimler VCI Ident Service",
            group: "Diagnosis / VCI",
        },
        // --- Monitoring ---
        ServiceDef {
            svc_name: "SysMon",
            display: "Daimler SysMon",
            group: "Monitoring",
        },
        ServiceDef {
            svc_name: "UC1MonitorService",
            display: "Daimler Monitor Betriebsbereitschaft (UC1)",
            group: "Monitoring",
        },
        ServiceDef {
            svc_name: "ConfigAssistService",
            display: "Daimler ConfigAssist Service",
            group: "Monitoring",
        },
        ServiceDef {
            svc_name: "DAIAdminService",
            display: "DAI Admin Service",
            group: "Monitoring",
        },
        // --- Other ---
        ServiceDef {
            svc_name: "Akka.DaimlerTriggeredExecutorService",
            display: "Daimler TriggeredExecutor Service",
            group: "Other",
        },
        ServiceDef {
            svc_name: "NovaPrinterReinstallationService",
            display: "Daimler Nova Printer Reinstallation Service",
            group: "Other",
        },
    ]
}

/// Query a Windows service's status via `sc query`.
#[cfg(windows)]
fn query_service(name: &str) -> (String, bool) {
    use std::process::Command;
    let output = Command::new("sc").args(["query", name]).output();
    match output {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("RUNNING") {
                ("Running".into(), true)
            } else if text.contains("STOPPED") {
                ("Stopped".into(), false)
            } else if text.contains("START_PENDING") {
                ("Starting…".into(), false)
            } else if text.contains("STOP_PENDING") {
                ("Stopping…".into(), false)
            } else if out.status.success() {
                ("Unknown".into(), false)
            } else {
                ("Not installed".into(), false)
            }
        }
        Err(_) => ("Query failed".into(), false),
    }
}

#[cfg(not(windows))]
fn query_service(_name: &str) -> (String, bool) {
    ("N/A (not Windows)".into(), false)
}

/// The Xentry services monitoring panel.
#[derive(Debug)]
pub struct XentryServicesPanel {
    services: Vec<ServiceState>,
    /// Path to a Support Tool self-diagnosis log for offline analysis.
    log_path: String,
    /// Parsed report from the loaded log.
    report: Option<SupportReport>,
    /// Status / error line.
    status: String,
    /// Whether service status has been queried at least once.
    queried: bool,
    /// Feed of recent activity / events.
    feed: VecDeque<String>,
    /// Filter string for the service list.
    filter: String,
}

impl Default for XentryServicesPanel {
    fn default() -> Self {
        let services = service_catalogue()
            .into_iter()
            .map(|def| ServiceState {
                def,
                status: "—".into(),
                running: false,
            })
            .collect();
        Self {
            services,
            log_path: String::new(),
            report: None,
            status: String::new(),
            queried: false,
            feed: VecDeque::new(),
            filter: String::new(),
        }
    }
}

impl XentryServicesPanel {
    /// Refresh the live service status for every catalogue entry.
    fn refresh(&mut self) {
        let mut running = 0usize;
        let mut total = 0usize;
        for svc in &mut self.services {
            let (status, is_running) = query_service(svc.def.svc_name);
            svc.status = status;
            svc.running = is_running;
            total += 1;
            if is_running {
                running += 1;
            }
        }
        self.queried = true;
        let line = format!("Refreshed: {running}/{total} services running");
        self.status = line.clone();
        self.feed.push_back(line);
        if self.feed.len() > FEED_CAP {
            self.feed.pop_front();
        }
    }

    /// Load and parse a Support Tool self-diagnosis log.
    fn load_log(&mut self) {
        let path = PathBuf::from(self.log_path.trim());
        if !path.is_file() {
            self.status = format!("file not found: {}", path.display());
            return;
        }
        match std::fs::read(&path) {
            Ok(bytes) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());
                let report = parse_bytes(&bytes, &name);
                let line = format!(
                    "Loaded {}: {} entries, {} lines — {}",
                    report.source, report.entries, report.total_lines, report.assessment.verdict
                );
                self.feed.push_back(line.clone());
                if self.feed.len() > FEED_CAP {
                    self.feed.pop_front();
                }
                self.status = line;
                self.report = Some(report);
            }
            Err(e) => {
                self.status = format!("failed to read {}: {e}", path.display());
            }
        }
    }

    /// Render the panel inside an `egui::Ui`.
    pub fn ui(&mut self, ui: &mut egui::Ui) {
        // --- header ---
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("⚙").color(theme::ACCENT).size(16.0));
            ui.label(
                egui::RichText::new("Xentry Services")
                    .heading()
                    .strong()
                    .color(Color32::from_rgb(226, 232, 240)),
            );
            ui.separator();
            if ui.button("⟳ Refresh").clicked() {
                self.refresh();
            }
            ui.separator();
            let running = self.services.iter().filter(|s| s.running).count();
            let total = self.services.len();
            let pill = if self.queried {
                format!("{running}/{total} running")
            } else {
                format!("{total} monitored")
            };
            egui::Frame::none()
                .fill(theme::ACCENT.linear_multiply(0.18))
                .rounding(egui::Rounding::same(8.0))
                .inner_margin(egui::Margin::symmetric(7.0, 1.0))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(pill)
                            .small()
                            .strong()
                            .color(theme::ACCENT_HOVER),
                    );
                });
        });
        ui.separator();

        // --- filter ---
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.text_edit_singleline(&mut self.filter);
        });
        ui.add_space(2.0);

        // --- service table ---
        let filter_lower = self.filter.to_ascii_lowercase();
        let mut current_group: &str = "";
        egui::ScrollArea::vertical()
            .id_source("xentry_svc_table")
            .max_height(ui.available_height() * 0.45)
            .show(ui, |ui| {
                egui::Grid::new("xentry_svc_grid")
                    .striped(true)
                    .min_col_width(120.0)
                    .show(ui, |ui| {
                        // header row
                        ui.label(egui::RichText::new("Service").strong());
                        ui.label(egui::RichText::new("SC Name").strong());
                        ui.label(egui::RichText::new("Status").strong());
                        ui.end_row();

                        for svc in &self.services {
                            let matches = filter_lower.is_empty()
                                || svc.def.display.to_ascii_lowercase().contains(&filter_lower)
                                || svc
                                    .def
                                    .svc_name
                                    .to_ascii_lowercase()
                                    .contains(&filter_lower)
                                || svc.def.group.to_ascii_lowercase().contains(&filter_lower);
                            if !matches {
                                continue;
                            }

                            if svc.def.group != current_group {
                                current_group = svc.def.group;
                                ui.label(
                                    egui::RichText::new(current_group)
                                        .strong()
                                        .color(theme::ACCENT),
                                );
                                ui.label("");
                                ui.label("");
                                ui.end_row();
                            }

                            ui.label(svc.def.display);
                            ui.label(
                                egui::RichText::new(svc.def.svc_name)
                                    .monospace()
                                    .color(theme::MUTED),
                            );
                            let (color, icon) = if svc.running {
                                (Color32::from_rgb(34, 197, 94), "● Running")
                            } else if svc.status == "—" {
                                (theme::MUTED, "— Not queried")
                            } else if svc.status == "Stopped" {
                                (Color32::from_rgb(239, 68, 68), "○ Stopped")
                            } else if svc.status.contains("Not installed") {
                                (theme::MUTED, "✕ Not installed")
                            } else {
                                (
                                    Color32::from_rgb(234, 179, 8),
                                    &*format!("? {}", svc.status),
                                )
                            };
                            // Workaround: we need to produce an owned string in one branch,
                            // so unify via to_string.
                            let label_text = icon.to_string();
                            ui.label(egui::RichText::new(label_text).color(color));
                            ui.end_row();
                        }
                    });
            });
        ui.separator();

        // --- Support Tool log analysis ---
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("Support Tool log analysis")
                    .strong()
                    .color(Color32::from_rgb(226, 232, 240)),
            );
        });
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            ui.label("Log path:");
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.log_path)
                    .hint_text("DiagnosisPlatformApiSelfdiagnosis.log")
                    .desired_width(400.0),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.load_log();
            }
            if ui.button("Browse…").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("log files", &["log", "txt"])
                    .add_filter("all files", &["*"])
                    .pick_file()
                {
                    self.log_path = path.display().to_string();
                    self.load_log();
                }
            }
            if ui.button("Parse").clicked() {
                self.load_log();
            }
        });
        ui.add_space(4.0);

        // --- report display ---
        if let Some(report) = &self.report {
            self.render_report(ui, report);
        }

        // --- status bar ---
        ui.add_space(4.0);
        if !self.status.is_empty() {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(&self.status)
                        .color(theme::MUTED)
                        .italics(),
                );
            });
        }

        // --- feed ---
        if !self.feed.is_empty() {
            ui.separator();
            ui.label(egui::RichText::new("Activity log").small().strong());
            egui::ScrollArea::vertical()
                .id_source("xentry_svc_feed")
                .max_height(120.0)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for line in &self.feed {
                        ui.label(egui::RichText::new(line).monospace().small());
                    }
                });
        }
    }

    /// Render the parsed Support Tool report.
    fn render_report(&self, ui: &mut egui::Ui, report: &SupportReport) {
        egui::CollapsingHeader::new(
            egui::RichText::new(format!(
                "Report: {} ({} entries, {} lines)",
                report.source, report.entries, report.total_lines
            ))
            .strong(),
        )
        .default_open(true)
        .show(ui, |ui| {
            // --- verdict ---
            let verdict_color = if report.assessment.backend_reachable {
                Color32::from_rgb(34, 197, 94)
            } else if report.assessment.internet_reachable {
                Color32::from_rgb(234, 179, 8)
            } else {
                Color32::from_rgb(239, 68, 68)
            };
            ui.horizontal(|ui| {
                ui.label("Verdict:");
                ui.label(
                    egui::RichText::new(&report.assessment.verdict)
                        .strong()
                        .color(verdict_color),
                );
            });

            if let (Some(a), Some(b)) = (&report.first_timestamp, &report.last_timestamp) {
                ui.label(format!("Span: {a} → {b}"));
            }

            // --- level counts ---
            ui.horizontal(|ui| {
                ui.label("Levels:");
                for (level, count) in &report.level_counts {
                    let color = match level.as_str() {
                        "ERROR" | "FATAL" => Color32::from_rgb(239, 68, 68),
                        "WARN" => Color32::from_rgb(234, 179, 8),
                        _ => theme::MUTED,
                    };
                    ui.label(egui::RichText::new(format!("{level}={count}")).color(color));
                }
            });

            // --- HTTP probes ---
            if !report.http_probes.is_empty() {
                egui::CollapsingHeader::new(format!("HTTP probes ({})", report.http_probes.len()))
                    .show(ui, |ui| {
                        egui::Grid::new("xentry_http_probes")
                            .striped(true)
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new("Status").strong());
                                ui.label(egui::RichText::new("URL").strong());
                                ui.label(egui::RichText::new("Duration").strong());
                                ui.end_row();
                                for probe in &report.http_probes {
                                    let (color, text) = if probe.ok {
                                        (
                                            Color32::from_rgb(34, 197, 94),
                                            format!(
                                                "OK {}",
                                                probe
                                                    .status
                                                    .map_or_else(|| "—".into(), |c| c.to_string())
                                            ),
                                        )
                                    } else {
                                        (
                                            Color32::from_rgb(239, 68, 68),
                                            format!(
                                                "FAIL {}",
                                                probe.error.as_deref().unwrap_or("")
                                            ),
                                        )
                                    };
                                    ui.label(egui::RichText::new(text).color(color));
                                    ui.label(&probe.url);
                                    ui.label(
                                        probe
                                            .duration_s
                                            .map_or_else(|| "—".into(), |d| format!("{d:.3}s")),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
            }

            // --- Backend checks ---
            if !report.backend_checks.is_empty() {
                egui::CollapsingHeader::new(format!(
                    "Backend checks ({}/{})",
                    report.assessment.backend_checks_available,
                    report.assessment.backend_checks_total
                ))
                .show(ui, |ui| {
                    egui::Grid::new("xentry_backend_checks")
                        .striped(true)
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new("Status").strong());
                            ui.label(egui::RichText::new("Target").strong());
                            ui.label(egui::RichText::new("Time").strong());
                            ui.end_row();
                            for check in &report.backend_checks {
                                let (color, text) = if check.available {
                                    (Color32::from_rgb(34, 197, 94), "UP")
                                } else {
                                    (Color32::from_rgb(239, 68, 68), "DOWN")
                                };
                                ui.label(egui::RichText::new(text).color(color));
                                ui.label(&check.target);
                                ui.label(&check.timestamp);
                                ui.end_row();
                            }
                        });
                });
            }

            // --- Problems ---
            if !report.problems.is_empty() {
                egui::CollapsingHeader::new(
                    egui::RichText::new(format!("Problems ({})", report.problems.len()))
                        .color(Color32::from_rgb(239, 68, 68)),
                )
                .default_open(true)
                .show(ui, |ui| {
                    for problem in &report.problems {
                        let color = match problem.level {
                            meru_support::Level::Error | meru_support::Level::Fatal => {
                                Color32::from_rgb(239, 68, 68)
                            }
                            meru_support::Level::Warn => Color32::from_rgb(234, 179, 8),
                            _ => theme::MUTED,
                        };
                        let what = problem.method.as_deref().unwrap_or(&problem.message);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!("[{}]", problem.level.as_str()))
                                    .monospace()
                                    .color(color),
                            );
                            ui.label(
                                egui::RichText::new(&problem.timestamp)
                                    .monospace()
                                    .color(theme::MUTED),
                            );
                            ui.label(egui::RichText::new(&problem.component).color(theme::ACCENT));
                            ui.label(what);
                        });
                    }
                });
            }
        });
    }
}
