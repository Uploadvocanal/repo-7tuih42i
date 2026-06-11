//! `meru-support` — offline observability for the XENTRY **Support Tool** and the
//! **XentryUpdateService (XUS)** family.
//!
//! In XENTRY *Simulation* (XDSIM, `xentry64.exe -pduSim=yes`) the diagnostic
//! traffic goes through the Softing D-PDU API and never touches the J2534
//! PassThru shim this project hooks — so live capture sees nothing on the bus.
//! The Support Tool and the XUS services, however, behave identically online and
//! in simulation, and the Support Tool writes a structured self-diagnosis log
//! (`DiagnosisPlatformApiSelfdiagnosis.log`) that records the host's connectivity
//! probes, the per-application-server reachability checks and every exception.
//!
//! This crate parses that log so `meru` can "read" a session that ran offline /
//! in simulation: it recovers the HTTP connectivity probes, the
//! `IsAppServerAvailable` backend results, the WARN/ERROR/FATAL entries, and
//! derives an online/offline verdict.
//!
//! ```text
//! meru support inspect  DiagnosisPlatformApiSelfdiagnosis.log
//! meru support problems DiagnosisPlatformApiSelfdiagnosis.log --json
//! meru support http     DiagnosisPlatformApiSelfdiagnosis.log
//! meru support backends DiagnosisPlatformApiSelfdiagnosis.log
//! meru support export   DiagnosisPlatformApiSelfdiagnosis.log --out report.json
//! ```

pub mod model;
pub mod parser;

pub use model::{
    BackendCheck, HttpProbe, Level, LogEntry, OnlineAssessment, Problem, SupportReport,
};
pub use parser::{parse_bytes, parse_log};

/// CLI front-end, shared by the standalone `meru-support` binary and `meru`.
pub mod cli {
    use std::fs;
    use std::path::{Path, PathBuf};

    use anyhow::{Context, Result};
    use clap::Subcommand;

    use crate::model::SupportReport;
    use crate::parser::parse_bytes;

    /// `support` subcommands (offline XENTRY Support Tool / XUS log analysis).
    #[derive(Subcommand, Debug)]
    pub enum SupportCmd {
        /// Parse a self-diagnosis log and print a summary + online verdict.
        Inspect {
            /// Path to `DiagnosisPlatformApiSelfdiagnosis.log`.
            file: PathBuf,
        },
        /// List the WARN / ERROR / FATAL entries.
        Problems {
            /// Path to `DiagnosisPlatformApiSelfdiagnosis.log`.
            file: PathBuf,
            /// Emit JSON instead of a text table.
            #[arg(long)]
            json: bool,
        },
        /// List the HTTP connectivity probes (url, status, duration).
        Http {
            /// Path to `DiagnosisPlatformApiSelfdiagnosis.log`.
            file: PathBuf,
            /// Emit JSON instead of a text table.
            #[arg(long)]
            json: bool,
        },
        /// List the backend application-server reachability results.
        Backends {
            /// Path to `DiagnosisPlatformApiSelfdiagnosis.log`.
            file: PathBuf,
            /// Emit JSON instead of a text table.
            #[arg(long)]
            json: bool,
        },
        /// Export the whole parsed report as a single JSON document.
        Export {
            /// Path to `DiagnosisPlatformApiSelfdiagnosis.log`.
            file: PathBuf,
            /// Output JSON path (defaults to stdout).
            #[arg(long)]
            out: Option<PathBuf>,
        },
    }

    /// Arguments for the standalone `meru-support` binary.
    #[derive(clap::Parser, Debug)]
    #[command(
        name = "meru-support",
        version,
        about = "XENTRY Support Tool / XentryUpdateService (XUS) log parser"
    )]
    pub struct SupportArgs {
        #[command(subcommand)]
        pub cmd: SupportCmd,
    }

    fn source_name(file: &Path) -> String {
        file.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| file.display().to_string())
    }

    fn load(file: &Path) -> Result<SupportReport> {
        let bytes = fs::read(file).with_context(|| format!("read {}", file.display()))?;
        Ok(parse_bytes(&bytes, &source_name(file)))
    }

    /// Dispatch a `support` subcommand.
    pub fn run(cmd: SupportCmd) -> Result<()> {
        match cmd {
            SupportCmd::Inspect { file } => {
                inspect(&load(&file)?);
                Ok(())
            }
            SupportCmd::Problems { file, json } => {
                let r = load(&file)?;
                if json {
                    print_json(&r.problems)
                } else {
                    problems(&r);
                    Ok(())
                }
            }
            SupportCmd::Http { file, json } => {
                let r = load(&file)?;
                if json {
                    print_json(&r.http_probes)
                } else {
                    http(&r);
                    Ok(())
                }
            }
            SupportCmd::Backends { file, json } => {
                let r = load(&file)?;
                if json {
                    print_json(&r.backend_checks)
                } else {
                    backends(&r);
                    Ok(())
                }
            }
            SupportCmd::Export { file, out } => export(&load(&file)?, out.as_ref()),
        }
    }

    fn print_json<T: serde::Serialize>(value: &T) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(value)?);
        Ok(())
    }

    fn inspect(r: &SupportReport) {
        println!(
            "Support Tool self-diagnosis: {} ({} entries, {} lines)",
            r.source, r.entries, r.total_lines
        );
        if let (Some(a), Some(b)) = (&r.first_timestamp, &r.last_timestamp) {
            println!("  span: {a} → {b}");
        }
        let levels: Vec<String> = r
            .level_counts
            .iter()
            .map(|(l, n)| format!("{l}={n}"))
            .collect();
        println!("  levels: {}", levels.join("  "));
        let comps: Vec<String> = r
            .component_counts
            .iter()
            .take(8)
            .map(|(c, n)| format!("{c}({n})"))
            .collect();
        println!("  top components: {}", comps.join(", "));
        println!(
            "  probes: {} HTTP, {} backend checks ({} reachable); problems: {}",
            r.http_probes.len(),
            r.backend_checks.len(),
            r.assessment.backend_checks_available,
            r.problems.len(),
        );
        println!("  verdict: {}", r.assessment.verdict);
    }

    fn problems(r: &SupportReport) {
        if r.problems.is_empty() {
            println!("no WARN/ERROR/FATAL entries");
            return;
        }
        println!("{} problem(s):", r.problems.len());
        for p in &r.problems {
            let what = p.method.as_deref().unwrap_or(&p.message);
            println!(
                "  [{}] {} {}: {}",
                p.level.as_str(),
                p.timestamp,
                p.component,
                what
            );
        }
    }

    fn http(r: &SupportReport) {
        if r.http_probes.is_empty() {
            println!("no HTTP probes");
            return;
        }
        println!("{} HTTP probe(s):", r.http_probes.len());
        for p in &r.http_probes {
            let dur = p
                .duration_s
                .map(|d| format!("{d:.3}s"))
                .unwrap_or_else(|| "-".into());
            if p.ok {
                println!(
                    "  OK   {} {} ({})",
                    p.status.map_or_else(|| "???".into(), |c| c.to_string()),
                    p.url,
                    dur
                );
            } else {
                println!(
                    "  FAIL {} ({}) {}",
                    p.url,
                    dur,
                    p.error.as_deref().unwrap_or("")
                );
            }
        }
    }

    fn backends(r: &SupportReport) {
        if r.backend_checks.is_empty() {
            println!("no backend availability checks");
            return;
        }
        println!(
            "{} backend check(s), {} reachable:",
            r.backend_checks.len(),
            r.assessment.backend_checks_available
        );
        for b in &r.backend_checks {
            println!(
                "  {} app-server {} {}",
                if b.available { "UP  " } else { "DOWN" },
                b.target,
                b.timestamp
            );
        }
    }

    fn export(r: &SupportReport, out: Option<&PathBuf>) -> Result<()> {
        let json = serde_json::to_string_pretty(r)?;
        match out {
            Some(path) => {
                fs::write(path, json).with_context(|| format!("write {}", path.display()))?;
                println!("wrote {}", path.display());
            }
            None => println!("{json}"),
        }
        Ok(())
    }
}
