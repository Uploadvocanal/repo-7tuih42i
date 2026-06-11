//! Library entrypoint for the `objectdb-cli` tool, shared by the standalone
//! `objectdb-cli` binary and the unified `meru` binary.
//!
//! Commands:
//! * `inspect <file>` — parse, decrypt and print header / metadata / section sizes.
//! * `extract <file> --out <dir>` — write decrypted sections + embedded DLLs/ZIPs to disk.
//! * `batch <dir> --out <dir> [--report <file>]` — recursively process every SMR-D/SMR-F file in
//!   `<dir>`, writing extracted artifacts under `<out>/<relative-input-stem>/`, and a JSON
//!   summary report at `<file>`.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Subcommand;
use meru_objectdb::extract::{extract_all, name_for_zip, EmbeddedKind};
use meru_objectdb::ObjectDbFile;
use serde::Serialize;
use tracing::{debug, info, warn};

/// `objectdb` subcommands (offline SMR-D / SMR-F analysis).
#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Parse and decrypt a single ODB/SMR-D/SMR-F file and print summary info.
    Inspect {
        /// Path to file.
        file: PathBuf,
    },
    /// Extract decrypted sections and embedded artifacts to a directory.
    Extract {
        /// Path to file.
        file: PathBuf,
        /// Output directory (created if missing).
        #[arg(long)]
        out: PathBuf,
    },
    /// Recursively scan a directory for ODB files and process each.
    Batch {
        /// Input directory to scan.
        input: PathBuf,
        /// Output directory root.
        #[arg(long)]
        out: PathBuf,
        /// Optional JSON report path.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Glob-like file extensions to consider (case-insensitive).
        #[arg(long, value_delimiter = ',', default_values_t = ["odb".to_string(), "smr-d".to_string(), "smr-f".to_string(), "smr".to_string()])]
        ext: Vec<String>,
    },
}

/// Initialise a tracing subscriber at the given verbosity. Idempotent.
pub fn init_tracing(verbosity: u8) {
    let level = match verbosity {
        0 => tracing::Level::WARN,
        1 => tracing::Level::INFO,
        2 => tracing::Level::DEBUG,
        _ => tracing::Level::TRACE,
    };
    let _ = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .try_init();
}

/// Dispatch an `objectdb` subcommand.
pub fn run(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Inspect { file } => inspect(&file),
        Cmd::Extract { file, out } => extract(&file, &out),
        Cmd::Batch {
            input,
            out,
            report,
            ext,
        } => batch(&input, &out, report.as_deref(), &ext),
    }
}

#[derive(Debug, Serialize)]
struct InspectionSummary {
    file: PathBuf,
    odb_type: String,
    client_id: u32,
    xor_mask_size: u32,
    section_sizes: SectionSizes,
    flash_size: u32,
    meta_info_size: u32,
    meta_info_preview: String,
    header_md5_ok: bool,
    header_md5_expected: String,
    header_md5_computed: String,
    body_md5_ok: bool,
    body_md5_expected: String,
    body_md5_computed: String,
    string_table_entries: usize,
    embedded_files: Vec<EmbeddedSummary>,
}

#[derive(Debug, Serialize)]
struct SectionSizes {
    section1_unknown: u32,
    section2_binary: u32,
    section3_strings: u32,
}

#[derive(Debug, Serialize)]
struct EmbeddedSummary {
    offset: usize,
    length: usize,
    kind: &'static str,
    name: String,
}

fn inspect_to_summary(path: &Path) -> Result<InspectionSummary> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    debug!(bytes = bytes.len(), "loaded file");
    let odb = ObjectDbFile::parse(&bytes).with_context(|| format!("parse {}", path.display()))?;

    let embedded = extract_all(&odb.section_binary);
    let mut embedded_summary = Vec::with_capacity(embedded.len());
    let mut zip_id = 0usize;
    for e in &embedded {
        let (kind, name) = match e.kind {
            EmbeddedKind::Dll => ("dll", String::new()),
            EmbeddedKind::Zip => {
                let n = name_for_zip(&e.bytes, zip_id).unwrap_or_default();
                zip_id += 1;
                ("zip", n)
            }
        };
        embedded_summary.push(EmbeddedSummary {
            offset: e.offset,
            length: e.length,
            kind,
            name,
        });
    }

    let preview = odb.meta_info.chars().take(256).collect::<String>();

    Ok(InspectionSummary {
        file: path.to_path_buf(),
        odb_type: format!("0x{:08X}", odb.header.odb_type),
        client_id: odb.header.client_id,
        xor_mask_size: odb.header.xor_mask_size,
        section_sizes: SectionSizes {
            section1_unknown: odb.header.section1_size,
            section2_binary: odb.header.section2_size,
            section3_strings: odb.header.section3_size,
        },
        flash_size: odb.header.flash_size,
        meta_info_size: odb.header.meta_info_size,
        meta_info_preview: preview,
        header_md5_ok: odb.header_md5.ok(),
        header_md5_expected: odb.header_md5.expected_hex(),
        header_md5_computed: odb.header_md5.computed_hex(),
        body_md5_ok: odb.body_md5.ok(),
        body_md5_expected: odb.body_md5.expected_hex(),
        body_md5_computed: odb.body_md5.computed_hex(),
        string_table_entries: odb.read_string_table().len(),
        embedded_files: embedded_summary,
    })
}

fn inspect(path: &Path) -> Result<()> {
    let s = inspect_to_summary(path)?;
    println!("{}", serde_json::to_string_pretty(&s)?);
    Ok(())
}

fn extract(path: &Path, out: &Path) -> Result<()> {
    fs::create_dir_all(out).with_context(|| format!("mkdir {}", out.display()))?;

    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let odb = ObjectDbFile::parse(&bytes).with_context(|| format!("parse {}", path.display()))?;

    fs::write(out.join("section1_unknown.bin"), &odb.section_unknown)?;
    fs::write(out.join("section2_binary.bin"), &odb.section_binary)?;
    fs::write(out.join("section3_strings.bin"), &odb.section_strings)?;
    fs::write(out.join("meta_info.txt"), odb.meta_info.as_bytes())?;
    if !odb.flash.is_empty() {
        fs::write(out.join("flash.bin"), &odb.flash)?;
    }

    let strings = odb.read_string_table();
    let strings_path = out.join("string_table.txt");
    let joined = strings.join("\n");
    fs::write(&strings_path, joined.as_bytes())?;

    let embedded = extract_all(&odb.section_binary);
    let mut zip_id = 0usize;
    let mut dll_id = 0usize;
    for e in embedded {
        let (subdir, name) = match e.kind {
            EmbeddedKind::Dll => {
                dll_id += 1;
                (
                    "embedded_dlls",
                    format!("{:04}_{:08X}.dll", dll_id, e.offset),
                )
            }
            EmbeddedKind::Zip => {
                let n = name_for_zip(&e.bytes, zip_id).unwrap_or_default();
                zip_id += 1;
                ("embedded_zips", sanitize_filename(&n))
            }
        };
        let dir = out.join(subdir);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(name), &e.bytes)?;
    }

    info!(out = %out.display(), "extraction complete");
    Ok(())
}

#[derive(Debug, Serialize, Default)]
struct BatchReport {
    files_total: usize,
    files_ok: usize,
    files_failed: usize,
    items: Vec<BatchItem>,
}

#[derive(Debug, Serialize)]
struct BatchItem {
    file: PathBuf,
    ok: bool,
    error: Option<String>,
    summary: Option<InspectionSummary>,
}

fn batch(input: &Path, out: &Path, report: Option<&Path>, ext: &[String]) -> Result<()> {
    fs::create_dir_all(out)?;
    let mut report_data = BatchReport::default();
    let exts: Vec<String> = ext
        .iter()
        .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
        .collect();

    for entry in walk_files(input) {
        let entry_lower = entry
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !exts.contains(&entry_lower) {
            continue;
        }
        report_data.files_total += 1;

        let stem = entry
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unnamed");
        let suffix = entry.extension().and_then(|s| s.to_str()).unwrap_or("bin");
        let sub_out = out.join(format!("{stem}.{suffix}"));

        match extract(&entry, &sub_out) {
            Ok(()) => {
                let summary = inspect_to_summary(&entry).ok();
                let ok = summary
                    .as_ref()
                    .map_or(true, |s| s.header_md5_ok && s.body_md5_ok);
                if ok {
                    report_data.files_ok += 1;
                } else {
                    warn!(file = %entry.display(), "MD5 mismatch (still extracted)");
                    report_data.files_failed += 1;
                }
                report_data.items.push(BatchItem {
                    file: entry.clone(),
                    ok,
                    error: None,
                    summary,
                });
            }
            Err(e) => {
                report_data.files_failed += 1;
                warn!(file = %entry.display(), error = %e, "extraction failed");
                report_data.items.push(BatchItem {
                    file: entry.clone(),
                    ok: false,
                    error: Some(e.to_string()),
                    summary: None,
                });
            }
        }
    }

    if let Some(p) = report {
        fs::write(p, serde_json::to_string_pretty(&report_data)?)?;
    }
    info!(
        total = report_data.files_total,
        ok = report_data.files_ok,
        failed = report_data.files_failed,
        "batch complete"
    );
    Ok(())
}

/// Tiny recursive directory walker (no extra crate dep).
fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn sanitize_filename(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => out.push('_'),
            _ => out.push(c),
        }
    }
    if out.is_empty() {
        out.push_str("unnamed.bin");
    }
    out
}
