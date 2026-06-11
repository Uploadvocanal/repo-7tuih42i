//! `meru-gui` — desktop capture viewer (binary entry point).
//!
//! On Windows this launches the `eframe`/`egui` window. An optional positional
//! argument pre-loads a capture file:
//!
//! ```text
//! meru-gui                       # empty window; open a file from the UI
//! meru-gui xentry_capture.cmcap  # open this capture on startup
//! meru-gui --auto                # start an automatic capture immediately
//! meru-gui --lang de             # force the UI language (en | ru | de)
//! meru-gui --system-wide         # capture every process (no target filter)
//! ```
//!
//! On non-Windows platforms the GUI stack is not compiled in (so the workspace
//! builds on headless Linux CI); the binary prints an explanation and exits.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() -> eframe::Result<()> {
    use tracing_subscriber::EnvFilter;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .try_init();

    let mut startup = meru_gui::app::Startup::default();
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_string_lossy().as_ref() {
            "--auto" => startup.auto_start = true,
            "--system-wide" => startup.system_wide = true,
            "--lang" => {
                startup.lang = args
                    .next()
                    .and_then(|v| meru_gui::i18n::Lang::from_code(&v.to_string_lossy()));
            }
            other if other.starts_with("--lang=") => {
                startup.lang = meru_gui::i18n::Lang::from_code(&other["--lang=".len()..]);
            }
            _ if startup.initial.is_none() => {
                startup.initial = Some(std::path::PathBuf::from(arg));
            }
            _ => {}
        }
    }
    meru_gui::app::run(startup)
}

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "meru-gui is a native Windows GUI and is not compiled on this platform.\n\
         Use `meru replay <capture> --jsonl out.jsonl` for headless analysis,\n\
         or run meru-gui on Windows."
    );
    std::process::exit(1);
}
