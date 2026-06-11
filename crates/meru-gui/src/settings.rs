//! Persisted GUI settings.
//!
//! The desktop app remembers the operator's last choices (language, capture
//! target, automation toggles, paths) across launches by serialising this
//! struct to a small JSON file next to the executable. The struct and its
//! (de)serialisation are cross-platform and unit-tested; only the on-disk
//! load/save touches the filesystem.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::i18n::Lang;

/// File name written next to `meru-gui(.exe)` to hold persisted settings.
const FILE_NAME: &str = "meru-gui-settings.json";

/// Operator preferences carried between sessions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct Settings {
    /// UI language code (`en` / `ru` / `de`); `None` = detect from environment.
    pub lang: Option<String>,
    /// Process / window-title substring the observers are scoped to.
    pub target_process: String,
    /// Optional external program (e.g. Xentry) launched on start.
    pub launch_path: String,
    /// TCP bind for the capture writer and the ETW/UI observers.
    pub bind: String,
    /// Spawn the system-wide ETW observer on auto-start.
    pub enable_etw: bool,
    /// Spawn the UI-automation observer on auto-start.
    pub enable_ui: bool,
    /// Open the named-pipe endpoint for the in-process Xentry shim.
    pub enable_pipe: bool,
    /// Capture every process / window (omit the target filter) for broad
    /// coverage, and deepen the UI walk.
    pub system_wide: bool,
    /// Write a `.cmcap` while capturing.
    pub auto_capture: bool,
    /// Keep the table scrolled to the newest row while live.
    pub follow: bool,
    /// Show the in-app "how to run" guide.
    pub show_help: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            lang: None,
            target_process: "Xentry".to_owned(),
            launch_path: String::new(),
            bind: "127.0.0.1:13401".to_owned(),
            enable_etw: true,
            enable_ui: true,
            enable_pipe: cfg!(windows),
            system_wide: false,
            auto_capture: true,
            follow: true,
            show_help: true,
        }
    }
}

impl Settings {
    /// Parsed [`Lang`], if a valid code was stored.
    #[must_use]
    pub fn lang(&self) -> Option<Lang> {
        self.lang.as_deref().and_then(Lang::from_code)
    }

    /// Record the chosen language as its code.
    pub fn set_lang(&mut self, lang: Lang) {
        self.lang = Some(lang.code().to_owned());
    }

    /// Path of the settings file (next to the current executable).
    #[must_use]
    pub fn path() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        Some(exe.parent()?.join(FILE_NAME))
    }

    /// Load settings from disk, falling back to defaults on any error.
    #[must_use]
    pub fn load() -> Self {
        let Some(path) = Self::path() else {
            return Self::default();
        };
        match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    /// Persist settings to disk. Errors are logged but not fatal.
    pub fn save(&self) {
        let Some(path) = Self::path() else {
            return;
        };
        match serde_json::to_vec_pretty(self) {
            Ok(bytes) => {
                if let Err(e) = std::fs::write(&path, bytes) {
                    tracing::debug!(error = %e, path = %path.display(), "could not save settings");
                }
            }
            Err(e) => tracing::debug!(error = %e, "could not serialize settings"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sensible() {
        let s = Settings::default();
        assert_eq!(s.target_process, "Xentry");
        assert_eq!(s.bind, "127.0.0.1:13401");
        assert!(s.enable_etw);
        assert!(!s.system_wide);
        assert_eq!(s.lang(), None);
    }

    #[test]
    fn json_round_trips() {
        let mut s = Settings::default();
        s.set_lang(Lang::De);
        s.system_wide = true;
        s.target_process = "DiagApp".to_owned();
        let bytes = serde_json::to_vec(&s).expect("serialize");
        let back: Settings = serde_json::from_slice(&bytes).expect("deserialize");
        assert_eq!(s, back);
        assert_eq!(back.lang(), Some(Lang::De));
    }

    #[test]
    fn missing_fields_fall_back_to_defaults() {
        // A partial document (e.g. from an older version) still loads.
        let partial = br#"{"target_process":"Xentry"}"#;
        let s: Settings = serde_json::from_slice(partial).expect("partial deserialize");
        assert_eq!(s.bind, "127.0.0.1:13401");
        assert!(s.follow);
    }
}
