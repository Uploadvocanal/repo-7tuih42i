//! One-click automation: spawn the auxiliary `meru` observers and any
//! external program (e.g. Xentry) alongside the in-app listener, and tear them
//! down again on stop.
//!
//! The command-building logic ([`default_helpers`], [`meru_path`]) is
//! pure and cross-platform so it is unit-tested on every platform; the actual
//! process spawning ([`Supervisor`]) wraps [`std::process`] and is used only
//! from the Windows GUI at runtime.

use std::path::{Path, PathBuf};
use std::process::Child;

/// One auxiliary observer process to run alongside the in-app listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSpec {
    /// Short label for status/logging (e.g. `ETW`).
    pub label: String,
    /// Arguments passed to the `meru` executable.
    pub args: Vec<String>,
}

/// Build the standard observer commands that stream into a TCP listener at
/// `connect_addr`, scoped to the process/window-title substring `target`
/// (empty = capture everything).
///
/// When `system_wide` is set the `target` filter is dropped entirely (ETW and
/// the UI observer capture every process / window) and the UI walk is deepened
/// and polled faster for broader coverage. Mirrors the documented manual flow:
/// `meru etw --connect <addr> [--target <substr>]` and
/// `meru ui  --connect <addr> [--target <substr>] [--max-depth N] [--poll-ms N]`.
#[must_use]
pub fn default_helpers(connect_addr: &str, target: &str, system_wide: bool) -> Vec<HelperSpec> {
    let target = if system_wide { "" } else { target.trim() };
    let build = |sub: &str| {
        let mut args = vec![
            sub.to_owned(),
            "--connect".to_owned(),
            connect_addr.to_owned(),
        ];
        if !target.is_empty() {
            args.push("--target".to_owned());
            args.push(target.to_owned());
        }
        // Broaden the UI walk when capturing system-wide: deeper element trees
        // and a faster poll catch more of the screen.
        if sub == "ui" && system_wide {
            args.push("--max-depth".to_owned());
            args.push("12".to_owned());
            args.push("--poll-ms".to_owned());
            args.push("400".to_owned());
        }
        args
    };
    vec![
        HelperSpec {
            label: "ETW".to_owned(),
            args: build("etw"),
        },
        HelperSpec {
            label: "UI".to_owned(),
            args: build("ui"),
        },
    ]
}

/// Build the `powershell` argument vector that relaunches `program` with
/// `args` elevated (UAC "Run as administrator"). Single quotes are escaped per
/// PowerShell rules (doubled). This is used to restart the GUI as admin so the
/// system-wide ETW observer (which requires elevation) can run as a killable
/// child.
#[must_use]
pub fn powershell_runas(program: &str, args: &[String]) -> Vec<String> {
    use std::fmt::Write as _;
    let esc = |s: &str| s.replace('\'', "''");
    let mut command = format!("Start-Process -FilePath '{}'", esc(program));
    if !args.is_empty() {
        let list = args
            .iter()
            .map(|a| format!("'{}'", esc(a)))
            .collect::<Vec<_>>()
            .join(",");
        let _ = write!(command, " -ArgumentList {list}");
    }
    command.push_str(" -Verb RunAs");
    vec!["-NoProfile".to_owned(), "-Command".to_owned(), command]
}

/// Whether the current process is running elevated (Administrator).
///
/// On Windows this probes with `net session`, which only succeeds for an
/// elevated token. On other platforms it returns `false` (elevation is a
/// Windows concept here).
#[must_use]
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        std::process::Command::new("net")
            .args(["session"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Relaunch the current executable elevated via UAC, forwarding `extra_args`.
///
/// Spawns `powershell -Command Start-Process … -Verb RunAs`, which raises the
/// consent prompt. The caller should exit its (non-elevated) process once this
/// returns `Ok` so a single elevated instance remains.
///
/// # Errors
/// Returns the OS error text if the current exe path is unavailable or the
/// helper process cannot be spawned.
pub fn relaunch_elevated(extra_args: &[String]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let args = powershell_runas(&exe.display().to_string(), extra_args);
    std::process::Command::new("powershell")
        .args(&args)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Platform-correct executable file name for a bare stem.
#[must_use]
pub fn exe_file_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_owned()
    }
}

/// The `meru` executable that ships next to `meru-gui` in the same
/// directory; falls back to a bare name (resolved via `PATH`) if it cannot be
/// located beside the current executable.
#[must_use]
pub fn meru_path() -> PathBuf {
    let file = exe_file_name("meru");
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(&file);
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from(file)
}

/// Tracks helper / external child processes so they can be killed on stop.
#[derive(Debug, Default)]
pub struct Supervisor {
    children: Vec<(String, Child)>,
}

impl Supervisor {
    /// Create an empty supervisor.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Spawn each helper as a child of `program`. Returns `(label, error)` pairs
    /// for any that failed to start; successfully started ones are tracked.
    pub fn spawn_helpers(
        &mut self,
        program: &Path,
        helpers: &[HelperSpec],
    ) -> Vec<(String, String)> {
        let mut errors = Vec::new();
        for helper in helpers {
            match std::process::Command::new(program)
                .args(&helper.args)
                .spawn()
            {
                Ok(child) => self.children.push((helper.label.clone(), child)),
                Err(e) => errors.push((helper.label.clone(), e.to_string())),
            }
        }
        errors
    }

    /// Launch an arbitrary external program (e.g. Xentry) and track it.
    ///
    /// # Errors
    /// Returns the OS error text if the program cannot be started.
    pub fn spawn_program(&mut self, program: &Path, label: &str) -> Result<(), String> {
        std::process::Command::new(program)
            .spawn()
            .map(|child| self.children.push((label.to_owned(), child)))
            .map_err(|e| e.to_string())
    }

    /// Number of tracked children.
    #[must_use]
    pub fn len(&self) -> usize {
        self.children.len()
    }

    /// True if no children are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.children.is_empty()
    }

    /// Kill and reap every tracked child.
    pub fn stop_all(&mut self) {
        for (label, mut child) in self.children.drain(..) {
            if let Err(e) = child.kill() {
                tracing::debug!(%label, error = %e, "could not kill helper process");
            }
            let _ = child.wait();
        }
    }

    /// Snapshot the live state of every tracked child without reaping running
    /// ones (uses `try_wait`). Exited children keep their last-known status so
    /// the UI can show e.g. "ETW: exited (code 1)".
    pub fn statuses(&mut self) -> Vec<ProcessStatus> {
        self.children
            .iter_mut()
            .map(|(label, child)| {
                let pid = child.id();
                let exit = match child.try_wait() {
                    Ok(Some(status)) => Some(status.code()),
                    Ok(None) => None,
                    Err(_) => Some(None),
                };
                ProcessStatus {
                    label: label.clone(),
                    pid,
                    exit_code: exit,
                }
            })
            .collect()
    }
}

/// Live state of one supervised child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessStatus {
    /// Short label (e.g. `ETW`).
    pub label: String,
    /// OS process id.
    pub pid: u32,
    /// `None` while running; `Some(code)` once it has exited (`code` is the
    /// exit code, or `None` if it was terminated without one).
    pub exit_code: Option<Option<i32>>,
}

impl ProcessStatus {
    /// Whether the process is still running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.exit_code.is_none()
    }

    /// Human-readable one-liner, e.g. `ETW (pid 1234): running` or
    /// `ETW: exited (code 0)`.
    #[must_use]
    pub fn describe(&self) -> String {
        match self.exit_code {
            None => format!("{} (pid {}): running", self.label, self.pid),
            Some(Some(code)) => format!("{}: exited (code {code})", self.label),
            Some(None) => format!("{}: terminated", self.label),
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_connect_to_listener() {
        let helpers = default_helpers("127.0.0.1:13401", "Xentry", false);
        assert_eq!(helpers.len(), 2);
        assert_eq!(helpers[0].label, "ETW");
        assert_eq!(helpers[1].label, "UI");
        for h in &helpers {
            assert_eq!(h.args[1], "--connect");
            assert_eq!(h.args[2], "127.0.0.1:13401");
            assert!(h.args.contains(&"--target".to_owned()));
            assert!(h.args.contains(&"Xentry".to_owned()));
        }
        assert_eq!(helpers[0].args[0], "etw");
        assert_eq!(helpers[1].args[0], "ui");
    }

    #[test]
    fn empty_target_is_omitted() {
        let helpers = default_helpers("127.0.0.1:13401", "   ", false);
        for h in &helpers {
            assert!(!h.args.contains(&"--target".to_owned()));
            assert_eq!(h.args.len(), 3);
        }
    }

    #[test]
    fn system_wide_drops_target_and_deepens_ui() {
        let helpers = default_helpers("127.0.0.1:13401", "Xentry", true);
        for h in &helpers {
            // The target filter is dropped even though one was supplied.
            assert!(!h.args.contains(&"--target".to_owned()));
            assert!(!h.args.contains(&"Xentry".to_owned()));
        }
        let ui = &helpers[1];
        assert_eq!(ui.args[0], "ui");
        assert!(ui.args.contains(&"--max-depth".to_owned()));
        assert!(ui.args.contains(&"--poll-ms".to_owned()));
        // ETW is unchanged apart from dropping the filter.
        assert_eq!(helpers[0].args, vec!["etw", "--connect", "127.0.0.1:13401"]);
    }

    #[test]
    fn powershell_runas_quotes_and_elevates() {
        let cmd = powershell_runas(r"C:\Tools\meru-gui.exe", &["--auto".to_owned()]);
        assert_eq!(cmd[0], "-NoProfile");
        assert_eq!(cmd[1], "-Command");
        let script = &cmd[2];
        assert!(script.contains("Start-Process -FilePath 'C:\\Tools\\meru-gui.exe'"));
        assert!(script.contains("-ArgumentList '--auto'"));
        assert!(script.ends_with("-Verb RunAs"));
    }

    #[test]
    fn powershell_runas_escapes_single_quotes() {
        let cmd = powershell_runas("a'b", &[]);
        assert!(cmd[2].contains("'a''b'"));
        // No ArgumentList when there are no args.
        assert!(!cmd[2].contains("-ArgumentList"));
    }

    #[test]
    fn process_status_describes_running_and_exited() {
        let running = ProcessStatus {
            label: "ETW".to_owned(),
            pid: 42,
            exit_code: None,
        };
        assert!(running.is_running());
        assert_eq!(running.describe(), "ETW (pid 42): running");

        let exited = ProcessStatus {
            label: "UI".to_owned(),
            pid: 7,
            exit_code: Some(Some(1)),
        };
        assert!(!exited.is_running());
        assert_eq!(exited.describe(), "UI: exited (code 1)");
    }

    #[test]
    fn exe_name_is_platform_correct() {
        let name = exe_file_name("meru");
        if cfg!(windows) {
            assert_eq!(name, "meru.exe");
        } else {
            assert_eq!(name, "meru");
        }
    }

    #[test]
    fn new_supervisor_is_empty() {
        let sup = Supervisor::new();
        assert!(sup.is_empty());
        assert_eq!(sup.len(), 0);
    }
}
