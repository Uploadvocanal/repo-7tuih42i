//! `meru-vedoc` — offline observability for the Xentry **VeDoc / online
//! programming** layer.
//!
//! A Xentry initial-startup / variant-programming (VP) session that needs OEM
//! data talks to the Daimler online backend (VeDoc / ASCC). When that path is
//! unavailable, the session falls back to an *offboard* exchange: it writes a
//! `SW_<FIN>_Request.exf` (an encrypted high-level exchange envelope) plus a
//! plaintext `SW_<FIN>_Request.log` descriptor, and records the whole run in a
//! commissioning `LogBook_*.xml`. None of this touches the J2534 PassThru shim
//! or the DoIP wire, so it is invisible to the other meru layers — but it is
//! exactly where the *reason* a session aborted is recorded.
//!
//! This crate parses those three artifacts:
//!
//! * [`hlexchange::HlExchange`] — the `.exf` envelope (characterises the
//!   RSA-wrapped session key + AES payload; cannot decrypt without the OEM
//!   private key).
//! * [`request::SwRequest`] — the `.log` descriptor (VIN/BR/Baumuster + the
//!   per-ECU current software part numbers).
//! * [`logbook::LogBook`] — the commissioning LogBook, with
//!   [`logbook::LogBook::failures`] surfacing every failed step.
//!
//! ```text
//! meru vedoc exf      SW_<FIN>_Request.exf
//! meru vedoc request  SW_<FIN>_Request.log --json
//! meru vedoc logbook  LogBook_<FIN>_<ts>_HU6.xml --failures
//! ```

pub mod hlexchange;
pub mod logbook;
pub mod request;

pub use hlexchange::{CryptoAssessment, DecryptError, EncryptedBlob, ExfError, HlExchange};
pub use logbook::{Entry, Failure, LogBook, ResultSummary};
pub use request::{EcuSoftware, IniSection, RequestHeader, SwRequest};

/// CLI front-end, shared by the standalone `meru-vedoc` binary and `meru`.
pub mod cli {
    use std::fs;
    use std::path::PathBuf;

    use anyhow::{Context, Result};
    use clap::Subcommand;

    use crate::{HlExchange, LogBook, SwRequest};

    /// `vedoc` subcommands (offline Xentry VeDoc / online-programming analysis).
    #[derive(Subcommand, Debug)]
    pub enum VedocCmd {
        /// Parse and characterise a `.exf` VP-online exchange envelope.
        Exf {
            /// Path to a `SW_<FIN>_Request.exf` (or response) file.
            file: PathBuf,
            /// Emit JSON instead of a text summary.
            #[arg(long)]
            json: bool,
        },
        /// Parse a `SW_<FIN>_Request.log` descriptor (vehicle + ECU software).
        Request {
            /// Path to the descriptor `.log`.
            file: PathBuf,
            /// Emit JSON instead of a text summary.
            #[arg(long)]
            json: bool,
        },
        /// Parse a commissioning `LogBook_*.xml` and surface failed steps.
        Logbook {
            /// Path to the LogBook XML.
            file: PathBuf,
            /// Emit JSON (full tree + failures) instead of a text summary.
            #[arg(long)]
            json: bool,
            /// Print only the failed steps (text mode).
            #[arg(long)]
            failures: bool,
        },
    }

    /// Arguments for the standalone `meru-vedoc` binary.
    #[derive(clap::Parser, Debug)]
    #[command(
        name = "meru-vedoc",
        version,
        about = "Xentry VeDoc / online-programming artifact parser (.exf / .log / LogBook)"
    )]
    pub struct VedocArgs {
        #[command(subcommand)]
        pub cmd: VedocCmd,
    }

    /// Dispatch a `vedoc` subcommand.
    pub fn run(cmd: VedocCmd) -> Result<()> {
        match cmd {
            VedocCmd::Exf { file, json } => {
                let bytes = fs::read(&file).with_context(|| format!("read {}", file.display()))?;
                let x = HlExchange::parse_bytes(&bytes)
                    .with_context(|| format!("parse exf {}", file.display()))?;
                if json {
                    print_json(&x)
                } else {
                    print_exf(&x);
                    Ok(())
                }
            }
            VedocCmd::Request { file, json } => {
                let bytes = fs::read(&file).with_context(|| format!("read {}", file.display()))?;
                let req = SwRequest::parse_bytes(&bytes);
                if json {
                    print_json(&req)
                } else {
                    print_request(&req);
                    Ok(())
                }
            }
            VedocCmd::Logbook {
                file,
                json,
                failures,
            } => {
                let bytes = fs::read(&file).with_context(|| format!("read {}", file.display()))?;
                let lb = LogBook::parse_bytes(&bytes)
                    .with_context(|| format!("parse logbook {}", file.display()))?;
                if json {
                    print_json(&lb)
                } else {
                    print_logbook(&lb, failures);
                    Ok(())
                }
            }
        }
    }

    fn print_exf(x: &HlExchange) {
        let a = &x.assessment;
        println!(
            "VeDoc VP-online exchange (.exf): mapping={}",
            x.mapping_name
        );
        println!(
            "  session key : {} bytes ({} bits) — {}",
            x.session_key.byte_len, a.session_key_bits, a.session_key_scheme
        );
        println!("                head {}", x.session_key.head_hex);
        println!(
            "  payload     : {} bytes, entropy {:.3} bits/byte — {}",
            x.payload.byte_len, x.payload.entropy_bits_per_byte, a.payload_scheme
        );
        println!("                head {}", x.payload.head_hex);
        println!(
            "  block align : {} (block size {} bytes)",
            a.payload_block_aligned, a.payload_block_size
        );
        for note in &a.notes {
            println!("  note: {note}");
        }
    }

    fn print_request(req: &SwRequest) {
        let h = &req.header;
        let g = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".to_string());
        println!(
            "SW request: VIN={} BR={} Baumuster={}",
            g(&h.vin),
            g(&h.br),
            g(&h.baumuster)
        );
        println!(
            "  diagnosis release: {}   flash data: {}   ext: {}",
            g(&h.diagnosis_release),
            g(&h.flash_data),
            g(&h.flash_file_extension)
        );
        println!(
            "  session: {}   device: {}   application: {}",
            g(&h.session_id),
            g(&h.device_id),
            g(&h.application)
        );
        for ecu in &req.ecus {
            println!(
                "  [{}] {} (refnr={}, exchanged={}) — {} current SW module(s)",
                ecu.section,
                ecu.diog_name.as_deref().unwrap_or("-"),
                ecu.ref_nr.as_deref().unwrap_or("-"),
                ecu.exchanged.map_or("-", |b| if b { "yes" } else { "no" }),
                ecu.current_sw.len(),
            );
            for sw in &ecu.current_sw {
                println!("        {sw}");
            }
        }
    }

    fn print_logbook(lb: &LogBook, failures_only: bool) {
        let s = lb.summary();
        if !failures_only {
            println!(
                "LogBook: {} entries — {} passed, {} failed, {} aborted",
                s.total_entries, s.passed, s.failed, s.aborted
            );
        }
        let failures = lb.failures();
        if failures.is_empty() {
            println!("  no failed steps");
            return;
        }
        for f in &failures {
            let where_ = if f.path.is_empty() {
                "(root)".to_string()
            } else {
                f.path.join(" > ")
            };
            println!(
                "  FAILED {} [{}] @ {}",
                f.result,
                f.status.as_deref().unwrap_or("-"),
                f.starttime.as_deref().unwrap_or("-")
            );
            println!("    where : {where_}");
            if let Some(m) = &f.message {
                println!("    message: {m}");
            }
            if let Some(r) = &f.reason {
                println!("    reason : {r}");
            }
        }
    }

    fn print_json<T: serde::Serialize>(value: &T) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(value)?);
        Ok(())
    }
}
