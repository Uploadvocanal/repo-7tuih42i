//! Catalog data model produced by parsing ODX / PDX, plus the builtin UDS
//! service-id and negative-response-code tables.
//!
//! The model is deliberately flat and analysis-oriented: the goal is to map a
//! captured diagnostic request (e.g. bytes `22 F1 90`) back to a human name
//! ("Read VIN") and to turn a numeric DTC into its display code / text. It is
//! *not* a faithful in-memory representation of the full ODX schema.

use serde::Serialize;

/// The kind of diagnostic layer a [`DiagLayer`] was extracted from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LayerKind {
    /// `ECU-VARIANT` — a concrete ECU variant.
    EcuVariant,
    /// `BASE-VARIANT` — a base variant shared by ECU variants.
    BaseVariant,
    /// `PROTOCOL` — protocol layer.
    Protocol,
    /// `FUNCTIONAL-GROUP` — functional group layer.
    FunctionalGroup,
    /// `ECU-SHARED-DATA` — shared-data layer.
    EcuSharedData,
    /// Any other / unrecognised diagnostic layer element.
    Other,
}

impl LayerKind {
    /// Map an ODX layer element local-name to a [`LayerKind`].
    pub fn from_element(name: &[u8]) -> Option<Self> {
        match name {
            b"ECU-VARIANT" => Some(Self::EcuVariant),
            b"BASE-VARIANT" => Some(Self::BaseVariant),
            b"PROTOCOL" => Some(Self::Protocol),
            b"FUNCTIONAL-GROUP" => Some(Self::FunctionalGroup),
            b"ECU-SHARED-DATA" => Some(Self::EcuSharedData),
            _ => None,
        }
    }
}

/// A diagnostic service extracted from a layer's `DIAG-COMMS`.
#[derive(Debug, Clone, Serialize)]
pub struct DiagService {
    /// `SHORT-NAME` of the service (machine identifier).
    pub short_name: String,
    /// `LONG-NAME` of the service (human label), if present.
    pub long_name: Option<String>,
    /// `SEMANTIC` attribute, if present (e.g. `IDENTIFICATION`).
    pub semantic: Option<String>,
    /// Leading constant request bytes (SID + sub-function / DID / routine id),
    /// reconstructed from the referenced request's `CODED-CONST` parameters.
    #[serde(serialize_with = "ser_hex")]
    pub request: Vec<u8>,
}

impl DiagService {
    /// Service-id byte (first request byte), if known.
    pub fn sid(&self) -> Option<u8> {
        self.request.first().copied()
    }

    /// The 16-bit data identifier addressed by a `ReadDataByIdentifier` (0x22)
    /// or `WriteDataByIdentifier` (0x2E) service, if this is one.
    pub fn did(&self) -> Option<u16> {
        match self.sid() {
            Some(0x22 | 0x2E) if self.request.len() >= 3 => {
                Some(u16::from_be_bytes([self.request[1], self.request[2]]))
            }
            _ => None,
        }
    }

    /// The 16-bit routine identifier addressed by a `RoutineControl` (0x31)
    /// service, if this is one.
    pub fn routine_id(&self) -> Option<u16> {
        match self.sid() {
            // 31 <sub-function:1> <routine-id:2> ...
            Some(0x31) if self.request.len() >= 4 => {
                Some(u16::from_be_bytes([self.request[2], self.request[3]]))
            }
            _ => None,
        }
    }
}

/// A diagnostic trouble code with its display form and text.
#[derive(Debug, Clone, Serialize)]
pub struct Dtc {
    /// `SHORT-NAME` of the DTC entry.
    pub short_name: String,
    /// Numeric `TROUBLE-CODE`.
    pub trouble_code: u32,
    /// `DISPLAY-TROUBLE-CODE` (e.g. `P123400`), if present.
    pub display_code: Option<String>,
    /// Human `TEXT` describing the fault, if present.
    pub text: Option<String>,
}

/// A single diagnostic layer (ECU variant / base variant / …) and the services
/// and DTCs it defines.
#[derive(Debug, Clone, Serialize)]
pub struct DiagLayer {
    /// Which ODX layer element this came from.
    pub kind: LayerKind,
    /// `SHORT-NAME` of the layer.
    pub short_name: String,
    /// `LONG-NAME` of the layer, if present.
    pub long_name: Option<String>,
    /// Diagnostic services defined on the layer.
    pub services: Vec<DiagService>,
    /// Diagnostic trouble codes defined on the layer.
    pub dtcs: Vec<Dtc>,
}

/// The whole catalog parsed from one or more ODX files (a PDX pack).
#[derive(Debug, Clone, Default, Serialize)]
pub struct OdxCatalog {
    /// ODX `MODEL-VERSION`, if any file declared one.
    pub model_version: Option<String>,
    /// All diagnostic layers across every parsed file.
    pub layers: Vec<DiagLayer>,
}

/// A resolved data identifier (DID) view over the catalog.
#[derive(Debug, Clone, Serialize)]
pub struct DidEntry {
    /// 16-bit data identifier.
    pub id: u16,
    /// Owning layer `SHORT-NAME`.
    pub layer: String,
    /// Service `SHORT-NAME`.
    pub service: String,
    /// Service `LONG-NAME`, if present.
    pub long_name: Option<String>,
    /// Whether this is a read (0x22) or write (0x2E) service.
    pub access: &'static str,
}

/// A resolved routine view over the catalog.
#[derive(Debug, Clone, Serialize)]
pub struct RoutineEntry {
    /// 16-bit routine identifier.
    pub id: u16,
    /// Owning layer `SHORT-NAME`.
    pub layer: String,
    /// Service `SHORT-NAME`.
    pub service: String,
    /// Service `LONG-NAME`, if present.
    pub long_name: Option<String>,
}

impl OdxCatalog {
    /// Total number of services across all layers.
    pub fn service_count(&self) -> usize {
        self.layers.iter().map(|l| l.services.len()).sum()
    }

    /// Total number of DTCs across all layers.
    pub fn dtc_count(&self) -> usize {
        self.layers.iter().map(|l| l.dtcs.len()).sum()
    }

    /// All distinct DIDs (0x22 / 0x2E services), sorted by id.
    pub fn dids(&self) -> Vec<DidEntry> {
        let mut out = Vec::new();
        for layer in &self.layers {
            for svc in &layer.services {
                if let Some(id) = svc.did() {
                    out.push(DidEntry {
                        id,
                        layer: layer.short_name.clone(),
                        service: svc.short_name.clone(),
                        long_name: svc.long_name.clone(),
                        access: if svc.sid() == Some(0x22) {
                            "read"
                        } else {
                            "write"
                        },
                    });
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.service.cmp(&b.service)));
        out
    }

    /// All routines (0x31 services), sorted by id.
    pub fn routines(&self) -> Vec<RoutineEntry> {
        let mut out = Vec::new();
        for layer in &self.layers {
            for svc in &layer.services {
                if let Some(id) = svc.routine_id() {
                    out.push(RoutineEntry {
                        id,
                        layer: layer.short_name.clone(),
                        service: svc.short_name.clone(),
                        long_name: svc.long_name.clone(),
                    });
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.service.cmp(&b.service)));
        out
    }

    /// Look up the first service whose constant request prefix matches the
    /// leading bytes of `request` (longest-prefix wins). Returns the owning
    /// layer name and the service.
    pub fn match_request(&self, request: &[u8]) -> Option<(&str, &DiagService)> {
        let mut best: Option<(&str, &DiagService)> = None;
        for layer in &self.layers {
            for svc in &layer.services {
                if !svc.request.is_empty()
                    && request.len() >= svc.request.len()
                    && request[..svc.request.len()] == svc.request[..]
                {
                    let better = match best {
                        Some((_, b)) => svc.request.len() > b.request.len(),
                        None => true,
                    };
                    if better {
                        best = Some((layer.short_name.as_str(), svc));
                    }
                }
            }
        }
        best
    }
}

/// Serialize a byte slice as an uppercase, space-separated hex string so that
/// JSON exports show request signatures the way captures display them.
fn ser_hex<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    let hex = bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    s.serialize_str(&hex)
}

/// Human name for a UDS / KWP service-id (request side, SID < 0x80).
///
/// This is the standardised ISO 14229 table and is independent of any pack, so
/// it is useful even before an ODX catalog is loaded.
pub fn service_name(sid: u8) -> Option<&'static str> {
    Some(match sid {
        0x10 => "DiagnosticSessionControl",
        0x11 => "ECUReset",
        0x14 => "ClearDiagnosticInformation",
        0x19 => "ReadDTCInformation",
        0x22 => "ReadDataByIdentifier",
        0x23 => "ReadMemoryByAddress",
        0x24 => "ReadScalingDataByIdentifier",
        0x27 => "SecurityAccess",
        0x28 => "CommunicationControl",
        0x29 => "Authentication",
        0x2A => "ReadDataByPeriodicIdentifier",
        0x2C => "DynamicallyDefineDataIdentifier",
        0x2E => "WriteDataByIdentifier",
        0x2F => "InputOutputControlByIdentifier",
        0x31 => "RoutineControl",
        0x34 => "RequestDownload",
        0x35 => "RequestUpload",
        0x36 => "TransferData",
        0x37 => "RequestTransferExit",
        0x38 => "RequestFileTransfer",
        0x3D => "WriteMemoryByAddress",
        0x3E => "TesterPresent",
        0x83 => "AccessTimingParameter",
        0x84 => "SecuredDataTransmission",
        0x85 => "ControlDTCSetting",
        0x86 => "ResponseOnEvent",
        0x87 => "LinkControl",
        _ => return None,
    })
}

/// Human text for a UDS negative-response code (NRC).
///
/// Standardised ISO 14229 table, pack-independent.
pub fn nrc_text(code: u8) -> Option<&'static str> {
    Some(match code {
        0x10 => "generalReject",
        0x11 => "serviceNotSupported",
        0x12 => "subFunctionNotSupported",
        0x13 => "incorrectMessageLengthOrInvalidFormat",
        0x14 => "responseTooLong",
        0x21 => "busyRepeatRequest",
        0x22 => "conditionsNotCorrect",
        0x24 => "requestSequenceError",
        0x25 => "noResponseFromSubnetComponent",
        0x26 => "failurePreventsExecutionOfRequestedAction",
        0x31 => "requestOutOfRange",
        0x33 => "securityAccessDenied",
        0x34 => "authenticationRequired",
        0x35 => "invalidKey",
        0x36 => "exceedNumberOfAttempts",
        0x37 => "requiredTimeDelayNotExpired",
        0x38 => "secureDataTransmissionRequired",
        0x39 => "secureDataTransmissionNotAllowed",
        0x3A => "secureDataVerificationFailed",
        0x70 => "uploadDownloadNotAccepted",
        0x71 => "transferDataSuspended",
        0x72 => "generalProgrammingFailure",
        0x73 => "wrongBlockSequenceCounter",
        0x78 => "requestCorrectlyReceived-ResponsePending",
        0x7E => "subFunctionNotSupportedInActiveSession",
        0x7F => "serviceNotSupportedInActiveSession",
        0x81 => "rpmTooHigh",
        0x82 => "rpmTooLow",
        0x83 => "engineIsRunning",
        0x84 => "engineIsNotRunning",
        0x85 => "engineRunTimeTooLow",
        0x86 => "temperatureTooHigh",
        0x87 => "temperatureTooLow",
        0x88 => "vehicleSpeedTooHigh",
        0x89 => "vehicleSpeedTooLow",
        0x8A => "throttle/PedalTooHigh",
        0x8B => "throttle/PedalTooLow",
        0x8C => "transmissionRangeNotInNeutral",
        0x8D => "transmissionRangeNotInGear",
        0x8F => "brakeSwitch(es)NotClosed",
        0x90 => "shifterLeverNotInPark",
        0x91 => "torqueConverterClutchLocked",
        0x92 => "voltageTooHigh",
        0x93 => "voltageTooLow",
        _ => return None,
    })
}
