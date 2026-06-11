//! Tolerant streaming parser for ODX XML and PDX (zip-of-ODX) packs.
//!
//! The parser is intentionally forgiving: ODX files vary across authoring tools
//! and Daimler's exports, so unknown elements are ignored and missing fields
//! simply leave their slot empty rather than aborting the parse. The aim is to
//! reconstruct an analysis catalog (services + request signatures + DTC texts),
//! not to validate the document against the ISO 22901 schema.

use std::collections::HashMap;
use std::io::{Cursor, Read};

use quick_xml::events::Event;
use quick_xml::reader::Reader;

use crate::model::{DiagLayer, DiagService, Dtc, LayerKind, OdxCatalog};

/// Errors that can arise while parsing ODX / PDX input.
#[derive(Debug, thiserror::Error)]
pub enum OdxError {
    /// Underlying XML reader error.
    #[error("xml parse error: {0}")]
    Xml(#[from] quick_xml::Error),
    /// Zip container error (PDX).
    #[error("pdx/zip error: {0}")]
    Zip(#[from] zip::result::ZipError),
    /// I/O error reading a zip member.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parse a single ODX XML document into its diagnostic layers.
pub fn parse_odx_bytes(xml: &[u8]) -> Result<(Option<String>, Vec<DiagLayer>), OdxError> {
    let mut p = OdxParser::default();
    p.run(xml)?;
    Ok((p.model_version, p.layers))
}

/// Parse a PDX pack (a zip archive of ODX files) into a merged catalog.
pub fn parse_pdx_bytes(zip_bytes: &[u8]) -> Result<OdxCatalog, OdxError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))?;
    let mut catalog = OdxCatalog::default();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if !entry.is_file() || !is_odx_member(entry.name()) {
            continue;
        }
        let mut buf = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut buf)?;
        match parse_odx_bytes(&buf) {
            Ok((ver, layers)) => {
                if catalog.model_version.is_none() {
                    catalog.model_version = ver;
                }
                catalog.layers.extend(layers);
            }
            Err(e) => {
                tracing::warn!(member = entry.name(), error = %e, "skipping unparseable ODX member");
            }
        }
    }
    Ok(catalog)
}

/// Auto-detect the input format and parse it into a catalog. Inputs starting
/// with the zip magic (`PK\x03\x04`) are treated as PDX packs; everything else
/// is parsed as a single ODX XML document.
pub fn parse_auto(bytes: &[u8]) -> Result<OdxCatalog, OdxError> {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        parse_pdx_bytes(bytes)
    } else {
        let (model_version, layers) = parse_odx_bytes(bytes)?;
        Ok(OdxCatalog {
            model_version,
            layers,
        })
    }
}

/// Whether a zip member name looks like an ODX document worth parsing.
fn is_odx_member(name: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("odx")
                || ext.eq_ignore_ascii_case("xml")
                || ext.to_ascii_lowercase().starts_with("odx-")
        })
}

/// Builder for a service while its request reference is still unresolved.
#[derive(Default)]
struct ServiceB {
    short_name: String,
    long_name: Option<String>,
    semantic: Option<String>,
    request_ref: Option<String>,
}

/// Builder for a request's leading constant byte prefix.
struct RequestB {
    id: String,
    prefix: Vec<u8>,
    prefix_open: bool,
}

/// Builder for a single coded parameter inside a request.
#[derive(Default)]
struct ParamB {
    coded_const: bool,
    value: Option<u64>,
    bits: Option<u32>,
}

/// Builder for a layer, accumulating raw (unresolved) services and DTCs.
struct LayerB {
    kind: LayerKind,
    short_name: String,
    long_name: Option<String>,
    services: Vec<ServiceB>,
    dtcs: Vec<Dtc>,
}

/// Builder for a DTC entry.
#[derive(Default)]
struct DtcB {
    short_name: String,
    trouble_code: u32,
    display_code: Option<String>,
    text: Option<String>,
}

#[derive(Default)]
struct OdxParser {
    model_version: Option<String>,
    layers: Vec<DiagLayer>,
    stack: Vec<Vec<u8>>,
    text: String,
    cur_layer: Option<LayerB>,
    cur_service: Option<ServiceB>,
    cur_request: Option<RequestB>,
    cur_param: Option<ParamB>,
    cur_dtc: Option<DtcB>,
    requests: HashMap<String, Vec<u8>>,
}

impl OdxParser {
    fn run(&mut self, xml: &[u8]) -> Result<(), OdxError> {
        let mut reader = Reader::from_reader(xml);
        reader.config_mut().trim_text(true);
        let mut buf = Vec::new();
        loop {
            match reader.read_event_into(&mut buf)? {
                Event::Start(e) => {
                    let name = local_name(e.name().as_ref()).to_vec();
                    self.text.clear();
                    self.on_open(&name, &e);
                    self.stack.push(name);
                }
                Event::Empty(e) => {
                    let name = local_name(e.name().as_ref()).to_vec();
                    // An empty element still carries attributes (e.g. refs).
                    self.on_open(&name, &e);
                }
                Event::Text(e) => {
                    if let Ok(t) = e.unescape() {
                        self.text.push_str(t.as_ref());
                    }
                }
                Event::End(e) => {
                    let name = local_name(e.name().as_ref()).to_vec();
                    self.stack.pop();
                    let parent = self.stack.last().cloned().unwrap_or_default();
                    self.on_close(&name, &parent);
                    self.text.clear();
                }
                Event::Eof => break,
                _ => {}
            }
            buf.clear();
        }
        Ok(())
    }

    /// Handle a start / empty element: create builders and read attributes.
    fn on_open(&mut self, name: &[u8], e: &quick_xml::events::BytesStart<'_>) {
        match name {
            b"ODX" => {
                if self.model_version.is_none() {
                    self.model_version = attr(e, b"MODEL-VERSION");
                }
            }
            _ if LayerKind::from_element(name).is_some() => {
                self.cur_layer = Some(LayerB {
                    kind: LayerKind::from_element(name).unwrap(),
                    short_name: String::new(),
                    long_name: None,
                    services: Vec::new(),
                    dtcs: Vec::new(),
                });
                self.requests.clear();
            }
            b"DIAG-SERVICE" => {
                self.cur_service = Some(ServiceB {
                    semantic: attr(e, b"SEMANTIC"),
                    ..ServiceB::default()
                });
            }
            b"REQUEST" => {
                self.cur_request = Some(RequestB {
                    id: attr(e, b"ID").unwrap_or_default(),
                    prefix: Vec::new(),
                    prefix_open: true,
                });
            }
            b"REQUEST-REF" => {
                if let Some(svc) = self.cur_service.as_mut() {
                    svc.request_ref = attr(e, b"ID-REF");
                }
            }
            b"PARAM" if self.cur_request.is_some() => {
                self.cur_param = Some(ParamB {
                    coded_const: attr(e, b"type").as_deref() == Some("CODED-CONST"),
                    ..ParamB::default()
                });
            }
            b"DTC" => {
                self.cur_dtc = Some(DtcB::default());
            }
            _ => {}
        }
    }

    /// Handle an end element: finalize builders and assign captured text.
    fn on_close(&mut self, name: &[u8], parent: &[u8]) {
        let text = self.text.trim().to_string();
        match name {
            b"SHORT-NAME" => self.assign_short_name(parent, text),
            b"LONG-NAME" => self.assign_long_name(parent, text),
            b"CODED-VALUE" => {
                if let Some(p) = self.cur_param.as_mut() {
                    p.value = parse_int(&text);
                }
            }
            b"BIT-LENGTH" => {
                if let Some(p) = self.cur_param.as_mut() {
                    p.bits = parse_int(&text).map(|v| v as u32);
                }
            }
            b"TROUBLE-CODE" => {
                if let Some(d) = self.cur_dtc.as_mut() {
                    d.trouble_code = parse_int(&text).unwrap_or(0) as u32;
                }
            }
            b"DISPLAY-TROUBLE-CODE" => {
                if let Some(d) = self.cur_dtc.as_mut() {
                    d.display_code = non_empty(text);
                }
            }
            b"TEXT" => {
                if parent == b"DTC" {
                    if let Some(d) = self.cur_dtc.as_mut() {
                        d.text = non_empty(text);
                    }
                }
            }
            b"PARAM" => self.finish_param(),
            b"REQUEST" => {
                if let Some(req) = self.cur_request.take() {
                    self.requests.insert(req.id, req.prefix);
                }
            }
            b"DIAG-SERVICE" => {
                if let (Some(svc), Some(layer)) = (self.cur_service.take(), self.cur_layer.as_mut())
                {
                    layer.services.push(svc);
                }
            }
            b"DTC" => {
                if let (Some(d), Some(layer)) = (self.cur_dtc.take(), self.cur_layer.as_mut()) {
                    layer.dtcs.push(Dtc {
                        short_name: d.short_name,
                        trouble_code: d.trouble_code,
                        display_code: d.display_code,
                        text: d.text,
                    });
                }
            }
            _ if LayerKind::from_element(name).is_some() => self.finish_layer(),
            _ => {}
        }
    }

    fn assign_short_name(&mut self, parent: &[u8], text: String) {
        if parent == b"DTC" {
            if let Some(d) = self.cur_dtc.as_mut() {
                d.short_name = text;
                return;
            }
        }
        if parent == b"DIAG-SERVICE" {
            if let Some(s) = self.cur_service.as_mut() {
                s.short_name = text;
                return;
            }
        }
        if let Some(layer) = self.cur_layer.as_mut() {
            if LayerKind::from_element(parent).is_some() && layer.short_name.is_empty() {
                layer.short_name = text;
            }
        }
    }

    fn assign_long_name(&mut self, parent: &[u8], text: String) {
        if parent == b"DIAG-SERVICE" {
            if let Some(s) = self.cur_service.as_mut() {
                s.long_name = non_empty(text);
                return;
            }
        }
        if let Some(layer) = self.cur_layer.as_mut() {
            if LayerKind::from_element(parent).is_some() && layer.long_name.is_none() {
                layer.long_name = non_empty(text);
            }
        }
    }

    fn finish_param(&mut self) {
        let Some(p) = self.cur_param.take() else {
            return;
        };
        let Some(req) = self.cur_request.as_mut() else {
            return;
        };
        if !req.prefix_open {
            return;
        }
        match (p.coded_const, p.value) {
            (true, Some(v)) => {
                let bits = p.bits.unwrap_or(8).clamp(1, 64);
                let nbytes = bits.div_ceil(8) as usize;
                let be = v.to_be_bytes();
                req.prefix.extend_from_slice(&be[8 - nbytes..]);
            }
            // A non-constant (or value-less) parameter terminates the constant
            // prefix: everything after it is variable request data.
            _ => req.prefix_open = false,
        }
    }

    fn finish_layer(&mut self) {
        let Some(layer) = self.cur_layer.take() else {
            return;
        };
        let services = layer
            .services
            .into_iter()
            .map(|s| {
                let request = s
                    .request_ref
                    .as_deref()
                    .and_then(|r| self.requests.get(r))
                    .cloned()
                    .unwrap_or_default();
                DiagService {
                    short_name: s.short_name,
                    long_name: s.long_name,
                    semantic: s.semantic,
                    request,
                }
            })
            .collect();
        self.layers.push(DiagLayer {
            kind: layer.kind,
            short_name: layer.short_name,
            long_name: layer.long_name,
            services,
            dtcs: layer.dtcs,
        });
        self.requests.clear();
    }
}

/// Strip an `ns:` prefix from a qualified element name, returning the local part.
fn local_name(qname: &[u8]) -> &[u8] {
    match qname.iter().rposition(|&b| b == b':') {
        Some(i) => &qname[i + 1..],
        None => qname,
    }
}

/// Read an attribute by local name, returning its unescaped string value.
fn attr(e: &quick_xml::events::BytesStart<'_>, key: &[u8]) -> Option<String> {
    e.attributes().flatten().find_map(|a| {
        if local_name(a.key.as_ref()) == key {
            a.unescape_value().ok().map(|v| v.into_owned())
        } else {
            None
        }
    })
}

/// Parse a decimal (or `0x`-prefixed hex) integer, tolerating surrounding noise.
fn parse_int(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

/// Return `Some(s)` only if `s` is non-empty after trimming.
fn non_empty(s: String) -> Option<String> {
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}
