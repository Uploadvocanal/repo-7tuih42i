//! Cross-platform localization for the desktop GUI (English / Russian / German).
//!
//! The GUI is immediate-mode, so every frame looks up the strings it needs for
//! the currently selected [`Lang`]. This module has no GUI dependency and is
//! unit-tested on every platform: static labels go through [`t`], while messages
//! that interpolate runtime values (counts, paths, errors) have dedicated
//! helpers ([`loaded`], [`failed_load`], …) so there is no untyped format
//! plumbing.

/// UI language. `English` is the universal fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    /// English.
    #[default]
    En,
    /// Russian (Русский).
    Ru,
    /// German (Deutsch).
    De,
}

impl Lang {
    /// All languages, in menu order.
    #[must_use]
    pub fn all() -> [Lang; 3] {
        [Lang::En, Lang::Ru, Lang::De]
    }

    /// The language's own name, for the selector ("English", "Русский", …).
    #[must_use]
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Ru => "Русский",
            Lang::De => "Deutsch",
        }
    }

    /// ISO 639-1 code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Ru => "ru",
            Lang::De => "de",
        }
    }

    /// Parse a language tag such as `ru`, `RU`, `de-DE`, `en_US.UTF-8`.
    #[must_use]
    pub fn from_code(s: &str) -> Option<Lang> {
        let primary = s
            .trim()
            .split(['-', '_', '.', ':'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Lang::En),
            "ru" => Some(Lang::Ru),
            "de" => Some(Lang::De),
            _ => None,
        }
    }

    /// Detect the UI language from the environment (`LANGUAGE`, `LC_ALL`,
    /// `LC_MESSAGES`, `LANG`), falling back to English.
    #[must_use]
    pub fn detect() -> Lang {
        for var in ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                // LANGUAGE may hold a colon-separated priority list.
                for candidate in val.split(':') {
                    if let Some(lang) = Lang::from_code(candidate) {
                        return lang;
                    }
                }
            }
        }
        Lang::En
    }
}

/// Static (non-interpolated) UI strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    WindowTitle,
    Tagline,
    Language,
    StartLive,
    StartAuto,
    Stop,
    Live,
    WriteCapture,
    Follow,
    NoteHint,
    ShowGuide,
    HideGuide,
    OpenFile,
    Load,
    OpenHint,
    Filter,
    FilterHint,
    Events,
    Shown,
    EventDetail,
    CatHost,
    CatOther,
    StatusInitial,
    // automation panel
    Automation,
    TargetProcess,
    LaunchProgram,
    LaunchHint,
    Browse,
    EnableEtw,
    EnableUi,
    EnablePipe,
    SystemWide,
    AutoStart,
    // engine log / export / panels
    LoadEngineLog,
    Export,
    ProcessStatus,
    NoProcesses,
    CaptureStats,
    FileSize,
    RestartAsAdmin,
    // guide
    GuideTitle,
    GuideStep1,
    GuideStep2,
    GuideStep3,
    GuideStep4,
    GuideStep5,
    GuideStep6,
}

/// Pick the variant for `lang` from the three provided translations.
const fn pick(lang: Lang, en: &'static str, ru: &'static str, de: &'static str) -> &'static str {
    match lang {
        Lang::En => en,
        Lang::Ru => ru,
        Lang::De => de,
    }
}

/// Resolve a static UI string for `lang`.
#[must_use]
pub fn t(lang: Lang, key: Key) -> &'static str {
    match key {
        Key::WindowTitle => pick(
            lang,
            "meru's project — capture viewer",
            "meru's project — просмотр захвата",
            "meru's project — Aufzeichnungsbetrachter",
        ),
        Key::Tagline => pick(
            lang,
            "diagnostic capture viewer",
            "просмотр диагностических захватов",
            "Diagnose-Aufzeichnungsbetrachter",
        ),
        Key::Language => pick(lang, "Language", "Язык", "Sprache"),
        Key::StartLive => pick(
            lang,
            "▶ Start live capture",
            "▶ Запустить захват",
            "▶ Live-Aufzeichnung starten",
        ),
        Key::StartAuto => pick(
            lang,
            "▶ Start (auto)",
            "▶ Старт (авто)",
            "▶ Start (auto)",
        ),
        Key::Stop => pick(lang, "■ Stop", "■ Стоп", "■ Stopp"),
        Key::Live => pick(lang, "● LIVE", "● ЭФИР", "● LIVE"),
        Key::WriteCapture => pick(lang, "write .cmcap", "писать .cmcap", ".cmcap schreiben"),
        Key::Follow => pick(lang, "follow", "следовать", "folgen"),
        Key::NoteHint => pick(
            lang,
            "note (saved in .cmcap)",
            "заметка (в .cmcap)",
            "Notiz (in .cmcap)",
        ),
        Key::ShowGuide => pick(lang, "📖 How to run", "📖 Как запустить", "📖 Anleitung"),
        Key::HideGuide => pick(lang, "✖ Hide guide", "✖ Скрыть подсказку", "✖ Anleitung ausblenden"),
        Key::OpenFile => pick(lang, "Open file:", "Открыть файл:", "Datei öffnen:"),
        Key::Load => pick(lang, "Load", "Загрузить", "Laden"),
        Key::OpenHint => pick(
            lang,
            "path to .cmcap / .bin / .jsonl",
            "путь к .cmcap / .bin / .jsonl",
            "Pfad zu .cmcap / .bin / .jsonl",
        ),
        Key::Filter => pick(lang, "Filter:", "Фильтр:", "Filter:"),
        Key::FilterHint => pick(
            lang,
            "substring (summary / kind / detail)",
            "подстрока (сводка / тип / детали)",
            "Teilstring (Übersicht / Typ / Detail)",
        ),
        Key::Events => pick(lang, "events", "событий", "Ereignisse"),
        Key::Shown => pick(lang, "shown", "показано", "angezeigt"),
        Key::EventDetail => pick(lang, "Event detail", "Детали события", "Ereignisdetails"),
        Key::CatHost => pick(lang, "Host", "Хост", "Host"),
        Key::CatOther => pick(lang, "Other", "Прочее", "Sonstige"),
        Key::StatusInitial => pick(
            lang,
            "Start a capture, or open a .cmcap / .bin / .jsonl file (drag-and-drop works).",
            "Запустите захват или откройте файл .cmcap / .bin / .jsonl (можно перетащить).",
            "Aufzeichnung starten oder eine .cmcap / .bin / .jsonl-Datei öffnen (Drag & Drop möglich).",
        ),
        Key::Automation => pick(lang, "Automation", "Автоматизация", "Automatisierung"),
        Key::TargetProcess => pick(lang, "Target process", "Целевой процесс", "Zielprozess"),
        Key::LaunchProgram => pick(lang, "Launch program", "Запустить программу", "Programm starten"),
        Key::LaunchHint => pick(
            lang,
            "path to Xentry / program to launch on start (optional)",
            "путь к Xentry / программе для запуска при старте (необязательно)",
            "Pfad zu Xentry / Programm beim Start (optional)",
        ),
        Key::Browse => pick(lang, "Browse…", "Обзор…", "Durchsuchen…"),
        Key::EnableEtw => pick(
            lang,
            "system-wide ETW",
            "системный ETW",
            "systemweites ETW",
        ),
        Key::EnableUi => pick(
            lang,
            "UI observer",
            "наблюдатель UI",
            "UI-Beobachter",
        ),
        Key::EnablePipe => pick(
            lang,
            "named pipe (Xentry shim)",
            "named pipe (шим Xentry)",
            "Named Pipe (Xentry-Shim)",
        ),
        Key::SystemWide => pick(
            lang,
            "system-wide (all processes)",
            "по всей системе (все процессы)",
            "systemweit (alle Prozesse)",
        ),
        Key::AutoStart => pick(
            lang,
            "auto-start on launch",
            "автостарт при запуске",
            "Autostart beim Öffnen",
        ),
        Key::LoadEngineLog => pick(
            lang,
            "Load engine log…",
            "Загрузить лог движка…",
            "Engine-Log laden…",
        ),
        Key::Export => pick(lang, "Export…", "Экспорт…", "Exportieren…"),
        Key::ProcessStatus => pick(
            lang,
            "Helper processes",
            "Вспомогательные процессы",
            "Hilfsprozesse",
        ),
        Key::NoProcesses => pick(
            lang,
            "no helper processes running",
            "нет запущенных вспомогательных процессов",
            "keine Hilfsprozesse aktiv",
        ),
        Key::CaptureStats => pick(lang, "Statistics", "Статистика", "Statistik"),
        Key::FileSize => pick(lang, "file", "файл", "Datei"),
        Key::RestartAsAdmin => pick(
            lang,
            "↻ Restart as administrator",
            "↻ Перезапустить от администратора",
            "↻ Als Administrator neu starten",
        ),
        Key::GuideTitle => pick(
            lang,
            "How to run a capture",
            "Как сделать захват",
            "So führen Sie eine Aufzeichnung durch",
        ),
        Key::GuideStep1 => pick(
            lang,
            "1. Press \"Start (auto)\". A TCP listener (127.0.0.1:13401) comes up, a timestamped .cmcap starts recording, the named-pipe endpoint for the Xentry shim opens, and the ETW + UI observers are launched for you.",
            "1. Нажмите «Старт (авто)». Поднимется TCP-слушатель (127.0.0.1:13401), начнётся запись .cmcap с отметкой времени, откроется named-pipe для шима Xentry, а наблюдатели ETW и UI запустятся автоматически.",
            "1. Klicken Sie auf \"Start (auto)\". Ein TCP-Listener (127.0.0.1:13401) startet, eine .cmcap-Aufzeichnung mit Zeitstempel beginnt, der Named-Pipe-Endpunkt für den Xentry-Shim öffnet sich, und die ETW- und UI-Beobachter werden automatisch gestartet.",
        ),
        Key::GuideStep2 => pick(
            lang,
            "2. Launch Xentry and work as usual (open an ECU, run a test). Events appear in the table in real time (DLL / file / registry / UDS / IOCTL / HTTP / UI). Set a program path above to have Xentry launched automatically on start.",
            "2. Запустите Xentry и работайте как обычно (откройте блок, запустите тест). События появляются в таблице в реальном времени (DLL / файлы / реестр / UDS / IOCTL / HTTP / UI). Укажите путь к программе выше, чтобы Xentry запускался автоматически.",
            "2. Starten Sie Xentry und arbeiten Sie wie gewohnt (Steuergerät öffnen, Test ausführen). Ereignisse erscheinen in Echtzeit in der Tabelle (DLL / Datei / Registry / UDS / IOCTL / HTTP / UI). Geben Sie oben einen Programmpfad an, damit Xentry automatisch startet.",
        ),
        Key::GuideStep3 => pick(
            lang,
            "3. Narrow the view: the category checkboxes toggle event classes; the Filter box searches text. Click any row for the decoded JSON on the right.",
            "3. Сузьте обзор: флажки категорий переключают классы событий; поле «Фильтр» ищет по тексту. Кликните строку, чтобы увидеть разобранный JSON справа.",
            "3. Ansicht eingrenzen: Die Kategorie-Kontrollkästchen schalten Ereignisklassen um; das Filterfeld durchsucht Text. Klicken Sie auf eine Zeile für das dekodierte JSON rechts.",
        ),
        Key::GuideStep4 => pick(
            lang,
            "4. Press \"Stop\" to finalize. This stops the listeners and the helper processes, and closes the .cmcap (timestamped, never overwritten) — the single file to send for offline analysis.",
            "4. Нажмите «Стоп» для завершения. Останавливаются слушатели и вспомогательные процессы, закрывается .cmcap (с отметкой времени, не перезаписывается) — единый файл для офлайн-анализа.",
            "4. Klicken Sie auf \"Stopp\". Das stoppt die Listener und Hilfsprozesse und schließt die .cmcap (mit Zeitstempel, nie überschrieben) — die eine Datei für die Offline-Analyse.",
        ),
        Key::GuideStep5 => pick(
            lang,
            "5. To open an existing capture: put a path in \"Open file\" and press Load (drag-and-drop a .cmcap / .bin / .jsonl onto the window also works).",
            "5. Чтобы открыть существующий захват: укажите путь в «Открыть файл» и нажмите «Загрузить» (перетаскивание .cmcap / .bin / .jsonl на окно тоже работает).",
            "5. Eine vorhandene Aufzeichnung öffnen: Pfad in \"Datei öffnen\" eingeben und \"Laden\" drücken (Drag & Drop einer .cmcap / .bin / .jsonl funktioniert ebenfalls).",
        ),
        Key::GuideStep6 => pick(
            lang,
            "6. Offline re-decode without the GUI: meru replay <file>.cmcap --jsonl out.jsonl. For an offline D-PDU/pduSim session, parse the engine log: meru dpdu events InDia_debug.log.",
            "6. Офлайн-перекодирование без GUI: meru replay <файл>.cmcap --jsonl out.jsonl. Для офлайн-сессии D-PDU/pduSim разберите лог движка: meru dpdu events InDia_debug.log.",
            "6. Offline-Neudekodierung ohne GUI: meru replay <Datei>.cmcap --jsonl out.jsonl. Für eine Offline-D-PDU/pduSim-Sitzung das Engine-Log parsen: meru dpdu events InDia_debug.log.",
        ),
    }
}

/// Status: a capture file finished loading.
#[must_use]
pub fn loaded(lang: Lang, n: usize, path: &str) -> String {
    match lang {
        Lang::En => format!("Loaded {n} events from {path}"),
        Lang::Ru => format!("Загружено событий: {n} из {path}"),
        Lang::De => format!("{n} Ereignisse aus {path} geladen"),
    }
}

/// Status: a capture file failed to load.
#[must_use]
pub fn failed_load(lang: Lang, path: &str, err: &str) -> String {
    match lang {
        Lang::En => format!("Failed to load {path}: {err}"),
        Lang::Ru => format!("Не удалось загрузить {path}: {err}"),
        Lang::De => format!("{path} konnte nicht geladen werden: {err}"),
    }
}

/// Status: no path was entered before pressing Load.
#[must_use]
pub fn no_path(lang: Lang) -> &'static str {
    pick(
        lang,
        "No file path given.",
        "Не указан путь к файлу.",
        "Kein Dateipfad angegeben.",
    )
}

/// Status: a live capture is running.
#[must_use]
pub fn live_running(lang: Lang, bind: &str, n: usize, capture: &str) -> String {
    match lang {
        Lang::En => format!("LIVE on {bind} — {n} events, writing {capture}. Run Xentry now."),
        Lang::Ru => {
            format!("ЭФИР на {bind} — событий: {n}, запись в {capture}. Запускайте Xentry.")
        }
        Lang::De => {
            format!(
                "LIVE auf {bind} — {n} Ereignisse, schreibt {capture}. Starten Sie jetzt Xentry."
            )
        }
    }
}

/// Status: a live capture failed to start.
#[must_use]
pub fn live_failed(lang: Lang, err: &str) -> String {
    match lang {
        Lang::En => format!("Failed to start live capture: {err}"),
        Lang::Ru => format!("Не удалось запустить захват: {err}"),
        Lang::De => format!("Live-Aufzeichnung konnte nicht gestartet werden: {err}"),
    }
}

/// Status: the live capture was stopped.
#[must_use]
pub fn stopped(lang: Lang, n: usize) -> String {
    match lang {
        Lang::En => format!("Stopped. {n} events captured."),
        Lang::Ru => format!("Остановлено. Захвачено событий: {n}."),
        Lang::De => format!("Gestoppt. {n} Ereignisse aufgezeichnet."),
    }
}

/// Status: a helper process or external program could not be launched.
#[must_use]
pub fn spawn_failed(lang: Lang, what: &str, err: &str) -> String {
    match lang {
        Lang::En => format!("Could not launch {what}: {err}"),
        Lang::Ru => format!("Не удалось запустить {what}: {err}"),
        Lang::De => format!("{what} konnte nicht gestartet werden: {err}"),
    }
}

/// Status: a Xentry engine log finished loading.
#[must_use]
pub fn engine_log_loaded(lang: Lang, n: usize, path: &str) -> String {
    match lang {
        Lang::En => format!("Loaded engine log: {n} D-PDU rows from {path}"),
        Lang::Ru => format!("Загружен лог движка: {n} строк D-PDU из {path}"),
        Lang::De => format!("Engine-Log geladen: {n} D-PDU-Zeilen aus {path}"),
    }
}

/// Status: rows were exported to a file.
#[must_use]
pub fn exported(lang: Lang, n: usize, path: &str) -> String {
    match lang {
        Lang::En => format!("Exported {n} events to {path}"),
        Lang::Ru => format!("Экспортировано событий: {n} в {path}"),
        Lang::De => format!("{n} Ereignisse nach {path} exportiert"),
    }
}

/// Status: an export failed.
#[must_use]
pub fn export_failed(lang: Lang, err: &str) -> String {
    match lang {
        Lang::En => format!("Export failed: {err}"),
        Lang::Ru => format!("Не удалось экспортировать: {err}"),
        Lang::De => format!("Export fehlgeschlagen: {err}"),
    }
}

/// Status: a listener task reported a runtime error (e.g. port in use).
#[must_use]
pub fn listener_error(lang: Lang, err: &str) -> String {
    match lang {
        Lang::En => format!("⚠ Listener error — {err}"),
        Lang::Ru => format!("⚠ Ошибка слушателя — {err}"),
        Lang::De => format!("⚠ Listener-Fehler — {err}"),
    }
}

/// Warning: system-wide ETW needs administrator rights.
#[must_use]
pub fn admin_needed(lang: Lang) -> &'static str {
    pick(
        lang,
        "⚠ System-wide ETW needs administrator rights — events may be missing.",
        "⚠ Системному ETW нужны права администратора — события могут отсутствовать.",
        "⚠ Systemweites ETW benötigt Administratorrechte — Ereignisse könnten fehlen.",
    )
}

/// Format a byte count as a short human-readable size.
#[must_use]
pub fn human_size(bytes: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", b / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", b / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GiB", b / (1024.0 * 1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_KEYS: &[Key] = &[
        Key::WindowTitle,
        Key::Language,
        Key::StartLive,
        Key::StartAuto,
        Key::Stop,
        Key::Live,
        Key::WriteCapture,
        Key::Follow,
        Key::NoteHint,
        Key::ShowGuide,
        Key::HideGuide,
        Key::OpenFile,
        Key::Load,
        Key::OpenHint,
        Key::Filter,
        Key::FilterHint,
        Key::Events,
        Key::Shown,
        Key::EventDetail,
        Key::CatHost,
        Key::CatOther,
        Key::StatusInitial,
        Key::Automation,
        Key::TargetProcess,
        Key::LaunchProgram,
        Key::LaunchHint,
        Key::Browse,
        Key::EnableEtw,
        Key::EnableUi,
        Key::EnablePipe,
        Key::SystemWide,
        Key::AutoStart,
        Key::LoadEngineLog,
        Key::Export,
        Key::ProcessStatus,
        Key::NoProcesses,
        Key::CaptureStats,
        Key::FileSize,
        Key::RestartAsAdmin,
        Key::GuideTitle,
        Key::GuideStep1,
        Key::GuideStep2,
        Key::GuideStep3,
        Key::GuideStep4,
        Key::GuideStep5,
        Key::GuideStep6,
    ];

    #[test]
    fn every_key_translated_in_every_language() {
        for &lang in &Lang::all() {
            for &key in ALL_KEYS {
                assert!(
                    !t(lang, key).trim().is_empty(),
                    "empty string for {key:?} in {lang:?}",
                );
            }
        }
    }

    #[test]
    fn from_code_handles_locale_tags() {
        assert_eq!(Lang::from_code("ru"), Some(Lang::Ru));
        assert_eq!(Lang::from_code("RU"), Some(Lang::Ru));
        assert_eq!(Lang::from_code("de-DE"), Some(Lang::De));
        assert_eq!(Lang::from_code("en_US.UTF-8"), Some(Lang::En));
        assert_eq!(Lang::from_code("fr"), None);
    }

    #[test]
    fn round_trip_code() {
        for &lang in &Lang::all() {
            assert_eq!(Lang::from_code(lang.code()), Some(lang));
        }
    }

    #[test]
    fn parameterized_messages_include_values() {
        assert!(loaded(Lang::En, 7, "a.cmcap").contains('7'));
        assert!(loaded(Lang::Ru, 7, "a.cmcap").contains("a.cmcap"));
        assert!(stopped(Lang::De, 3).contains('3'));
        assert!(live_running(Lang::Ru, "127.0.0.1:1", 2, "c.cmcap").contains("127.0.0.1:1"));
        assert!(engine_log_loaded(Lang::En, 5, "InDia_debug.log").contains("InDia_debug.log"));
        assert!(exported(Lang::De, 9, "out.jsonl").contains('9'));
        assert!(export_failed(Lang::Ru, "disk full").contains("disk full"));
        assert!(listener_error(Lang::En, "addr in use").contains("addr in use"));
    }

    #[test]
    fn human_size_scales_units() {
        assert_eq!(human_size(512), "512 B");
        assert!(human_size(2048).ends_with("KiB"));
        assert!(human_size(5 * 1024 * 1024).ends_with("MiB"));
        assert!(human_size(3 * 1024 * 1024 * 1024).ends_with("GiB"));
    }
}
