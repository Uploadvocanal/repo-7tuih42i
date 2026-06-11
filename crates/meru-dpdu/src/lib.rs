//! `meru-dpdu` — offline observability for the D-PDU API (ISO 22900-2) layer.
//!
//! Xentry talks to the VCI through the Softing **D-PDU API** (MVCI server,
//! `pdu_api_root*.xml`, optionally `-pduSim=yes` for an offline simulation).
//! That traffic never touches the J2534 PassThru shim this project hooks, so
//! `j2534_proxy.dll` cannot see it. What *is* recoverable is the engine's own
//! `InDia_debug.log`, where the FuSoKo ping phase records every logical link,
//! its ComParameters, the CAN-id topology probes and the identification
//! requests it issues.
//!
//! This crate parses that log ([`parse_log`] / [`parse_bytes`]) into a
//! [`PingReport`] and normalises the recovered requests into
//! [`meru_trace::TraceEvent`]s tagged [`meru_trace::TransportLayer::DPdu`], so the
//! existing log → report pipeline can ingest a D-PDU session the same way it
//! ingests DoIP or J2534 captures.
//!
//! ```text
//! meru-dpdu inspect  InDia_debug.log
//! meru-dpdu requests InDia_debug.log --json
//! meru-dpdu events   InDia_debug.log > dpdu.events.jsonl
//! ```

pub mod model;
pub mod parser;

pub use model::{
    CanPing, ComParam, CommState, DiagRequest, EcuFound, LinkProtocol, LogLine, PingReport,
};
pub use parser::{parse_bytes, parse_line, parse_log};

/// CLI front-end, shared by the standalone `meru-dpdu` binary and `meru`.
pub mod cli {
    use std::fs;
    use std::path::{Path, PathBuf};

    use anyhow::{Context, Result};
    use clap::Subcommand;

    use crate::model::PingReport;
    use crate::parser::parse_bytes;

    /// `dpdu` subcommands (offline D-PDU API / ISO 22900-2 log analysis).
    #[derive(Subcommand, Debug)]
    pub enum DpduCmd {
        /// Parse an engine log and print a summary (links, ECUs, requests).
        Inspect {
            /// Path to a FuSoKo / InDia engine log (e.g. `InDia_debug.log`).
            file: PathBuf,
        },
        /// List the logical links and the ComParameters set on each.
        Links {
            /// Path to a FuSoKo / InDia engine log.
            file: PathBuf,
            /// Emit JSON instead of a text table.
            #[arg(long)]
            json: bool,
        },
        /// List the ECUs discovered / identified during the ping phase.
        Ecus {
            /// Path to a FuSoKo / InDia engine log.
            file: PathBuf,
            /// Emit JSON instead of a text table.
            #[arg(long)]
            json: bool,
        },
        /// List the diagnostic requests issued (decoded service name).
        Requests {
            /// Path to a FuSoKo / InDia engine log.
            file: PathBuf,
            /// Emit JSON instead of a text table.
            #[arg(long)]
            json: bool,
        },
        /// Emit normalised trace events (JSON Lines) for the analyzer pipeline.
        Events {
            /// Path to a FuSoKo / InDia engine log.
            file: PathBuf,
        },
        /// Export the whole parsed report as a single JSON document.
        Export {
            /// Path to a FuSoKo / InDia engine log.
            file: PathBuf,
            /// Output JSON path (defaults to stdout).
            #[arg(long)]
            out: Option<PathBuf>,
        },
    }

    /// Arguments for the standalone `meru-dpdu` binary.
    #[derive(clap::Parser, Debug)]
    #[command(
        name = "meru-dpdu",
        version,
        about = "D-PDU API (ISO 22900-2) log parser"
    )]
    pub struct DpduArgs {
        #[command(subcommand)]
        pub cmd: DpduCmd,
    }

    fn load(file: &PathBuf) -> Result<PingReport> {
        let bytes = fs::read(file).with_context(|| format!("read {}", file.display()))?;
        Ok(parse_bytes(&bytes))
    }

    fn source_name(file: &Path) -> String {
        file.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| file.display().to_string())
    }

    /// Dispatch a `dpdu` subcommand.
    pub fn run(cmd: DpduCmd) -> Result<()> {
        match cmd {
            DpduCmd::Inspect { file } => {
                inspect(&load(&file)?);
                Ok(())
            }
            DpduCmd::Links { file, json } => links(&load(&file)?, json),
            DpduCmd::Ecus { file, json } => ecus(&load(&file)?, json),
            DpduCmd::Requests { file, json } => requests(&load(&file)?, json),
            DpduCmd::Events { file } => events(&load(&file)?, &source_name(&file)),
            DpduCmd::Export { file, out } => export(&load(&file)?, out.as_ref()),
        }
    }

    fn inspect(report: &PingReport) {
        println!(
            "D-PDU log: {} line(s) parsed, {} logical link(s){}",
            report.total_lines,
            report.links.len(),
            if report.simulation {
                " [Softing Simulation / offline]"
            } else {
                ""
            },
        );
        println!(
            "  ComParameters: {}, CAN pings: {}, requests: {}, ECUs: {} ({} unique)",
            report.com_params.len(),
            report.can_pings.len(),
            report.requests.len(),
            report.ecus.len(),
            report.unique_ecu_count(),
        );
        for link in &report.links {
            println!("  link: {link}");
        }
    }

    fn links(report: &PingReport, json: bool) -> Result<()> {
        if json {
            print_json(&report.com_params)
        } else {
            for link in &report.links {
                println!("{link}");
                for cp in report
                    .com_params
                    .iter()
                    .filter(|c| c.link.as_deref() == Some(link))
                {
                    println!("    {} = {}", cp.name, cp.value);
                }
            }
            Ok(())
        }
    }

    fn ecus(report: &PingReport, json: bool) -> Result<()> {
        if json {
            print_json(&report.ecus)
        } else {
            for ecu in &report.ecus {
                let variant = ecu.variant.as_deref().unwrap_or("-");
                let link = ecu.link.as_deref().unwrap_or("-");
                println!("{:<16} variant={:<28} link={link}", ecu.ecu, variant);
            }
            Ok(())
        }
    }

    fn requests(report: &PingReport, json: bool) -> Result<()> {
        if json {
            print_json(&report.requests)
        } else {
            for req in &report.requests {
                let svc = req.service.as_deref().unwrap_or("?");
                let link = req.link.as_deref().unwrap_or("-");
                println!(
                    "{:<14} {:<28} link={link}",
                    hex::encode_upper(&req.payload),
                    svc
                );
            }
            Ok(())
        }
    }

    fn events(report: &PingReport, source: &str) -> Result<()> {
        for ev in report.to_trace_events(source) {
            println!("{}", serde_json::to_string(&ev)?);
        }
        Ok(())
    }

    fn export(report: &PingReport, out: Option<&PathBuf>) -> Result<()> {
        let json = serde_json::to_string_pretty(report)?;
        match out {
            Some(path) => {
                fs::write(path, json).with_context(|| format!("write {}", path.display()))?;
                println!("wrote report to {}", path.display());
            }
            None => println!("{json}"),
        }
        Ok(())
    }

    fn print_json<T: serde::Serialize>(value: &T) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(value)?);
        Ok(())
    }
}
