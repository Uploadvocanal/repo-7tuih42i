//! Parser for the offboard **SW-request descriptor** (`.log`).
//!
//! Alongside the encrypted `SW_<FIN>_Request.exf` envelope, Xentry writes a
//! plaintext `SW_<FIN>_Request.log` that describes — in the clear — what the
//! request is for: the vehicle (FIN/VIN, Baumuster, model series), the
//! diagnosis release and, per ECU, the currently installed software part
//! numbers. It is an INI-style file:
//!
//! ```ini
//! [HEADER]
//! VIN=WDC2533841F734875
//! Baumuster=253.384
//! BR=253
//! FlashFileExtension=smr-f
//!
//! [ECU1]
//! SG_DiogName=HU6
//! SG_REFNR=1779012002
//! SG_Current_SW=1679045900|1679026304|…
//! ```
//!
//! This module turns that into a [`SwRequest`] so the analyzer can correlate
//! the request against an observed flash / coding session (e.g. confirm which
//! ECU and which baseline software the operator was trying to update).

use serde::{Deserialize, Serialize};

/// A parsed offboard SW-request descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwRequest {
    /// Decoded `[HEADER]` / `[LoggingInfo]` fields of interest.
    pub header: RequestHeader,
    /// One entry per `[ECUn]` section.
    pub ecus: Vec<EcuSoftware>,
    /// All sections, verbatim, for fields this model does not surface.
    pub sections: Vec<IniSection>,
}

/// The vehicle / session metadata carried in the descriptor header.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RequestHeader {
    /// Vehicle identification number (`VIN` / `FIN_Vehicle`).
    pub vin: Option<String>,
    /// Full Baumuster (model designation), e.g. `253.384`.
    pub baumuster: Option<String>,
    /// Model series (`BR`), e.g. `253`.
    pub br: Option<String>,
    /// Diagnosis release the request was generated under, e.g. `2022_06`.
    pub diagnosis_release: Option<String>,
    /// Flash-data baseline, e.g. `2022.06.000`.
    pub flash_data: Option<String>,
    /// Flash file extension the backend should answer with, e.g. `smr-f`.
    pub flash_file_extension: Option<String>,
    /// Xentry session id, e.g. `WDC2533841F734875.20260608191052`.
    pub session_id: Option<String>,
    /// VCI / device id the session ran on.
    pub device_id: Option<String>,
    /// Generating application, e.g. `XDSIM`.
    pub application: Option<String>,
}

/// Software state of one ECU named in the request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EcuSoftware {
    /// Section name the entry came from, e.g. `ECU1`.
    pub section: String,
    /// Diagnostic short name (`SG_DiogName`), e.g. `HU6`.
    pub diog_name: Option<String>,
    /// Reference number (`SG_REFNR`).
    pub ref_nr: Option<String>,
    /// Whether the ECU is flagged as exchanged (`SG_EXCHANGE`).
    pub exchanged: Option<bool>,
    /// Currently installed software part numbers (`SG_Current_SW`, split on
    /// `|`), i.e. the baseline the request wants the backend to update from.
    pub current_sw: Vec<String>,
    /// Individual `FW_MBSn` module part numbers, in declaration order.
    pub fw_modules: Vec<String>,
}

/// A raw INI section: a name plus its ordered key/value pairs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IniSection {
    /// Section name without brackets, e.g. `HEADER`.
    pub name: String,
    /// Key/value pairs in file order.
    pub entries: Vec<(String, String)>,
}

impl IniSection {
    fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

impl SwRequest {
    /// Parse a descriptor from text.
    pub fn parse(text: &str) -> Self {
        let sections = parse_ini(text);
        let header = RequestHeader::from_sections(&sections);
        let ecus = sections
            .iter()
            .filter(|s| is_ecu_section(&s.name))
            .map(EcuSoftware::from_section)
            .collect();
        Self {
            header,
            ecus,
            sections,
        }
    }

    /// Parse a descriptor from raw bytes (expects UTF-8, lossy on failure).
    pub fn parse_bytes(bytes: &[u8]) -> Self {
        Self::parse(&String::from_utf8_lossy(bytes))
    }
}

impl RequestHeader {
    fn from_sections(sections: &[IniSection]) -> Self {
        let find = |key: &str| sections.iter().find_map(|s| s.get(key)).map(str::to_string);
        Self {
            vin: find("VIN").or_else(|| find("FIN_Vehicle")),
            baumuster: find("Baumuster").or_else(|| find("BM")),
            br: find("BR"),
            diagnosis_release: find("DiagnosisRelease"),
            flash_data: find("FlashData"),
            flash_file_extension: find("FlashFileExtension"),
            session_id: find("SessionID"),
            device_id: find("DeviceID"),
            application: find("Application"),
        }
    }
}

impl EcuSoftware {
    fn from_section(section: &IniSection) -> Self {
        let current_sw = section
            .get("SG_Current_SW")
            .map(split_parts)
            .unwrap_or_default();
        let fw_modules = section
            .entries
            .iter()
            .filter(|(k, _)| {
                k.strip_prefix("FW_MBS")
                    .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
            })
            .map(|(_, v)| v.clone())
            .collect();
        let exchanged = section.get("SG_EXCHANGE").map(|v| v.trim() != "0");
        Self {
            section: section.name.clone(),
            diog_name: section.get("SG_DiogName").map(str::to_string),
            ref_nr: section.get("SG_REFNR").map(str::to_string),
            exchanged,
            current_sw,
            fw_modules,
        }
    }
}

fn is_ecu_section(name: &str) -> bool {
    name.len() > 3
        && name.to_ascii_uppercase().starts_with("ECU")
        && name[3..].chars().all(|c| c.is_ascii_digit())
}

fn split_parts(value: &str) -> Vec<String> {
    value
        .split('|')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parse INI text into ordered sections. Lines before the first `[section]`
/// header are attached to a synthetic empty-named section.
fn parse_ini(text: &str) -> Vec<IniSection> {
    let mut sections: Vec<IniSection> = Vec::new();
    let mut current = IniSection {
        name: String::new(),
        entries: Vec::new(),
    };
    let mut have_named = false;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if have_named || !current.entries.is_empty() {
                sections.push(std::mem::replace(
                    &mut current,
                    IniSection {
                        name: String::new(),
                        entries: Vec::new(),
                    },
                ));
            }
            current.name = name.trim().to_string();
            have_named = true;
        } else if let Some((key, value)) = line.split_once('=') {
            current
                .entries
                .push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    if have_named || !current.entries.is_empty() {
        sections.push(current);
    }
    sections
}
