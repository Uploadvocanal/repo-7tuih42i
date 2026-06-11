//! `meru-odx` — a tolerant parser for PDX / ODX (ISO 22901) diagnostic packs.
//!
//! Xentry drives ECUs from PDX packs: a PDX is a zip of ODX XML files that
//! describe each ECU variant's diagnostic services, data identifiers (DIDs),
//! routines and trouble-code texts. This crate turns such a pack into a flat
//! [`OdxCatalog`] so a captured request like `22 F1 90` can be named
//! ("ReadDataByIdentifier / VIN") and a numeric DTC resolved to its text.
//!
//! It also ships the standardised ISO 14229 service-id ([`service_name`]) and
//! negative-response-code ([`nrc_text`]) tables, which are useful for analysis
//! even before any pack is loaded.

pub mod model;
pub mod parser;

pub use model::{
    nrc_text, service_name, DiagLayer, DiagService, DidEntry, Dtc, LayerKind, OdxCatalog,
    RoutineEntry,
};
pub use parser::{parse_auto, parse_odx_bytes, parse_pdx_bytes, OdxError};

/// CLI front-end, shared by the standalone `meru-odx` binary and `meru`.
pub mod cli {
    use std::fs;
    use std::path::PathBuf;

    use anyhow::{Context, Result};
    use clap::Subcommand;

    use crate::model::{service_name, OdxCatalog};
    use crate::parser::parse_auto;

    /// `odx` subcommands (offline PDX / ODX analysis).
    #[derive(Subcommand, Debug)]
    pub enum OdxCmd {
        /// Parse a PDX/ODX file and print a summary (layers, service/DID/DTC counts).
        Inspect {
            /// Path to a `.pdx` pack or a single `.odx`/`.xml` file.
            file: PathBuf,
        },
        /// List diagnostic services (short name, request signature, semantic).
        Services {
            /// Path to a `.pdx` pack or a single `.odx`/`.xml` file.
            file: PathBuf,
            /// Emit JSON instead of a text table.
            #[arg(long)]
            json: bool,
        },
        /// List data identifiers (DIDs) from ReadDataByIdentifier / Write services.
        Dids {
            /// Path to a `.pdx` pack or a single `.odx`/`.xml` file.
            file: PathBuf,
            /// Emit JSON instead of a text table.
            #[arg(long)]
            json: bool,
        },
        /// List routines from RoutineControl services.
        Routines {
            /// Path to a `.pdx` pack or a single `.odx`/`.xml` file.
            file: PathBuf,
            /// Emit JSON instead of a text table.
            #[arg(long)]
            json: bool,
        },
        /// List diagnostic trouble codes (display code + text).
        Dtcs {
            /// Path to a `.pdx` pack or a single `.odx`/`.xml` file.
            file: PathBuf,
            /// Emit JSON instead of a text table.
            #[arg(long)]
            json: bool,
        },
        /// Export the whole parsed catalog as a single JSON document.
        Export {
            /// Path to a `.pdx` pack or a single `.odx`/`.xml` file.
            file: PathBuf,
            /// Output JSON path (defaults to stdout).
            #[arg(long)]
            out: Option<PathBuf>,
        },
    }

    /// Arguments for the standalone `meru-odx` binary.
    #[derive(clap::Parser, Debug)]
    #[command(name = "meru-odx", version, about = "PDX/ODX diagnostic-pack parser")]
    pub struct OdxArgs {
        #[command(subcommand)]
        pub cmd: OdxCmd,
    }

    fn load(file: &PathBuf) -> Result<OdxCatalog> {
        let bytes = fs::read(file).with_context(|| format!("read {}", file.display()))?;
        let catalog = parse_auto(&bytes).with_context(|| format!("parse {}", file.display()))?;
        Ok(catalog)
    }

    /// Dispatch an `odx` subcommand.
    pub fn run(cmd: OdxCmd) -> Result<()> {
        match cmd {
            OdxCmd::Inspect { file } => {
                inspect(&load(&file)?);
                Ok(())
            }
            OdxCmd::Services { file, json } => services(&load(&file)?, json),
            OdxCmd::Dids { file, json } => dids(&load(&file)?, json),
            OdxCmd::Routines { file, json } => routines(&load(&file)?, json),
            OdxCmd::Dtcs { file, json } => dtcs(&load(&file)?, json),
            OdxCmd::Export { file, out } => export(&load(&file)?, out.as_ref()),
        }
    }

    fn inspect(catalog: &OdxCatalog) {
        println!(
            "ODX catalog: model-version {}, {} layer(s), {} service(s), {} DTC(s)",
            catalog.model_version.as_deref().unwrap_or("?"),
            catalog.layers.len(),
            catalog.service_count(),
            catalog.dtc_count(),
        );
        println!(
            "  DIDs: {}, routines: {}",
            catalog.dids().len(),
            catalog.routines().len()
        );
        for layer in &catalog.layers {
            println!(
                "  [{:?}] {} ({} services, {} DTCs){}",
                layer.kind,
                layer.short_name,
                layer.services.len(),
                layer.dtcs.len(),
                layer
                    .long_name
                    .as_deref()
                    .map(|l| format!(" — {l}"))
                    .unwrap_or_default(),
            );
        }
    }

    fn services(catalog: &OdxCatalog, json: bool) -> Result<()> {
        if json {
            print_json(&catalog.layers)?;
            return Ok(());
        }
        for layer in &catalog.layers {
            for svc in &layer.services {
                let req = svc
                    .request
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let sid_name = svc.sid().and_then(service_name).unwrap_or("");
                println!(
                    "{layer}\t{name}\t[{req}]\t{sid_name}\t{long}",
                    layer = layer.short_name,
                    name = svc.short_name,
                    long = svc.long_name.as_deref().unwrap_or(""),
                );
            }
        }
        Ok(())
    }

    fn dids(catalog: &OdxCatalog, json: bool) -> Result<()> {
        let entries = catalog.dids();
        if json {
            print_json(&entries)?;
            return Ok(());
        }
        for d in &entries {
            println!(
                "0x{:04X}\t{}\t{}\t{}\t{}",
                d.id,
                d.access,
                d.layer,
                d.service,
                d.long_name.as_deref().unwrap_or(""),
            );
        }
        Ok(())
    }

    fn routines(catalog: &OdxCatalog, json: bool) -> Result<()> {
        let entries = catalog.routines();
        if json {
            print_json(&entries)?;
            return Ok(());
        }
        for r in &entries {
            println!(
                "0x{:04X}\t{}\t{}\t{}",
                r.id,
                r.layer,
                r.service,
                r.long_name.as_deref().unwrap_or(""),
            );
        }
        Ok(())
    }

    fn dtcs(catalog: &OdxCatalog, json: bool) -> Result<()> {
        if json {
            let all: Vec<_> = catalog.layers.iter().flat_map(|l| l.dtcs.iter()).collect();
            print_json(&all)?;
            return Ok(());
        }
        for layer in &catalog.layers {
            for d in &layer.dtcs {
                println!(
                    "{}\t0x{:06X}\t{}\t{}",
                    layer.short_name,
                    d.trouble_code,
                    d.display_code.as_deref().unwrap_or(""),
                    d.text.as_deref().unwrap_or(""),
                );
            }
        }
        Ok(())
    }

    fn export(catalog: &OdxCatalog, out: Option<&PathBuf>) -> Result<()> {
        let json = serde_json::to_string_pretty(catalog)?;
        match out {
            Some(path) => {
                fs::write(path, json).with_context(|| format!("write {}", path.display()))?;
                println!("wrote catalog to {}", path.display());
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

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<ODX MODEL-VERSION="2.2.0">
  <DIAG-LAYER-CONTAINER ID="DLC">
    <SHORT-NAME>Container</SHORT-NAME>
    <ECU-VARIANTS>
      <ECU-VARIANT ID="EV_1">
        <SHORT-NAME>ME9</SHORT-NAME>
        <LONG-NAME>Engine ME9.7</LONG-NAME>
        <DIAG-COMMS>
          <DIAG-SERVICE ID="SVC_VIN" SEMANTIC="IDENTIFICATION">
            <SHORT-NAME>Read_VIN</SHORT-NAME>
            <LONG-NAME>Read VIN</LONG-NAME>
            <REQUEST-REF ID-REF="RQ_VIN"/>
          </DIAG-SERVICE>
          <DIAG-SERVICE ID="SVC_RTN" SEMANTIC="ROUTINE">
            <SHORT-NAME>Start_SelfTest</SHORT-NAME>
            <REQUEST-REF ID-REF="RQ_RTN"/>
          </DIAG-SERVICE>
        </DIAG-COMMS>
        <REQUESTS>
          <REQUEST ID="RQ_VIN">
            <SHORT-NAME>RQ_VIN</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST">
                <SHORT-NAME>SID</SHORT-NAME>
                <CODED-VALUE>34</CODED-VALUE>
                <DIAG-CODED-TYPE BASE-DATA-TYPE="A_UINT32"><BIT-LENGTH>8</BIT-LENGTH></DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="CODED-CONST">
                <SHORT-NAME>DID</SHORT-NAME>
                <CODED-VALUE>61840</CODED-VALUE>
                <DIAG-CODED-TYPE BASE-DATA-TYPE="A_UINT32"><BIT-LENGTH>16</BIT-LENGTH></DIAG-CODED-TYPE>
              </PARAM>
            </PARAMS>
          </REQUEST>
          <REQUEST ID="RQ_RTN">
            <SHORT-NAME>RQ_RTN</SHORT-NAME>
            <PARAMS>
              <PARAM xsi:type="CODED-CONST">
                <SHORT-NAME>SID</SHORT-NAME>
                <CODED-VALUE>49</CODED-VALUE>
                <DIAG-CODED-TYPE><BIT-LENGTH>8</BIT-LENGTH></DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="CODED-CONST">
                <SHORT-NAME>SUBFN</SHORT-NAME>
                <CODED-VALUE>1</CODED-VALUE>
                <DIAG-CODED-TYPE><BIT-LENGTH>8</BIT-LENGTH></DIAG-CODED-TYPE>
              </PARAM>
              <PARAM xsi:type="CODED-CONST">
                <SHORT-NAME>RID</SHORT-NAME>
                <CODED-VALUE>514</CODED-VALUE>
                <DIAG-CODED-TYPE><BIT-LENGTH>16</BIT-LENGTH></DIAG-CODED-TYPE>
              </PARAM>
            </PARAMS>
          </REQUEST>
        </REQUESTS>
        <DIAG-DATA-DICTIONARY-SPEC>
          <DTC-DOPS>
            <DTC-DOP ID="DOP_1">
              <SHORT-NAME>DTC_DOP</SHORT-NAME>
              <DTCS>
                <DTC ID="DTC_1">
                  <SHORT-NAME>P0100</SHORT-NAME>
                  <TROUBLE-CODE>1193600</TROUBLE-CODE>
                  <DISPLAY-TROUBLE-CODE>P010000</DISPLAY-TROUBLE-CODE>
                  <TEXT>Mass air flow circuit</TEXT>
                </DTC>
              </DTCS>
            </DTC-DOP>
          </DTC-DOPS>
        </DIAG-DATA-DICTIONARY-SPEC>
      </ECU-VARIANT>
    </ECU-VARIANTS>
  </DIAG-LAYER-CONTAINER>
</ODX>"#;

    fn catalog() -> OdxCatalog {
        let (model_version, layers) = parse_odx_bytes(SAMPLE).expect("parse");
        OdxCatalog {
            model_version,
            layers,
        }
    }

    #[test]
    fn parses_layer_and_model_version() {
        let c = catalog();
        assert_eq!(c.model_version.as_deref(), Some("2.2.0"));
        assert_eq!(c.layers.len(), 1);
        let layer = &c.layers[0];
        assert_eq!(layer.kind, LayerKind::EcuVariant);
        assert_eq!(layer.short_name, "ME9");
        assert_eq!(layer.long_name.as_deref(), Some("Engine ME9.7"));
        assert_eq!(layer.services.len(), 2);
    }

    #[test]
    fn reconstructs_request_signatures() {
        let c = catalog();
        let vin = c.layers[0]
            .services
            .iter()
            .find(|s| s.short_name == "Read_VIN")
            .unwrap();
        // 0x22 (=34) then 0xF190 (=61840).
        assert_eq!(vin.request, vec![0x22, 0xF1, 0x90]);
        assert_eq!(vin.sid(), Some(0x22));
        assert_eq!(vin.did(), Some(0xF190));
        assert_eq!(vin.routine_id(), None);
    }

    #[test]
    fn extracts_dids() {
        let dids = catalog().dids();
        assert_eq!(dids.len(), 1);
        assert_eq!(dids[0].id, 0xF190);
        assert_eq!(dids[0].access, "read");
        assert_eq!(dids[0].service, "Read_VIN");
    }

    #[test]
    fn extracts_routines() {
        let c = catalog();
        let routines = c.routines();
        assert_eq!(routines.len(), 1);
        // 0x31 (=49), sub-function 0x01, routine-id 0x0202 (=514).
        assert_eq!(routines[0].id, 0x0202);
        assert_eq!(routines[0].service, "Start_SelfTest");
    }

    #[test]
    fn extracts_dtc_text() {
        let c = catalog();
        let dtcs = &c.layers[0].dtcs;
        assert_eq!(dtcs.len(), 1);
        assert_eq!(dtcs[0].trouble_code, 1_193_600);
        assert_eq!(dtcs[0].display_code.as_deref(), Some("P010000"));
        assert_eq!(dtcs[0].text.as_deref(), Some("Mass air flow circuit"));
    }

    #[test]
    fn matches_request_to_service_longest_prefix() {
        let c = catalog();
        // A captured ReadDataByIdentifier for VIN plus trailing data.
        let (layer, svc) = c.match_request(&[0x22, 0xF1, 0x90, 0x00]).unwrap();
        assert_eq!(layer, "ME9");
        assert_eq!(svc.short_name, "Read_VIN");
        // A request with no matching service.
        assert!(c.match_request(&[0x10, 0x03]).is_none());
    }

    #[test]
    fn uds_tables_resolve_names() {
        assert_eq!(service_name(0x22), Some("ReadDataByIdentifier"));
        assert_eq!(service_name(0x31), Some("RoutineControl"));
        assert_eq!(nrc_text(0x33), Some("securityAccessDenied"));
        assert_eq!(
            nrc_text(0x78),
            Some("requestCorrectlyReceived-ResponsePending")
        );
        assert_eq!(service_name(0x00), None);
    }

    #[test]
    fn pdx_zip_is_parsed_and_merged() {
        use std::io::Write;
        use zip::write::SimpleFileOptions;
        // Build an in-memory PDX (zip) with the sample ODX as a member.
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            zw.start_file("ME9.odx-d", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(SAMPLE).unwrap();
            // A non-ODX member must be ignored.
            zw.start_file("index.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"not odx").unwrap();
            zw.finish().unwrap();
        }
        let bytes = cursor.into_inner();
        let catalog = parse_auto(&bytes).expect("parse pdx");
        assert_eq!(catalog.layers.len(), 1);
        assert_eq!(catalog.service_count(), 2);
        assert_eq!(catalog.dids().len(), 1);
    }
}
