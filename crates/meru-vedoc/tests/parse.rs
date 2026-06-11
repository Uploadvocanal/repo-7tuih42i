//! Integration tests for the VeDoc artifact parsers, using fixtures shaped
//! like the real Xentry `.exf` / `.log` / LogBook files.

use meru_vedoc::{HlExchange, LogBook, SwRequest};

// 128-byte session key (RSA-1024 sized) and a 48-byte (block-aligned) payload.
const SK_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8=";
const PL_B64: &str = "AAcOFRwjKjE4P0ZNVFtiaXB3foWMk5qhqK+2vcTL0tng5+71/AMKERgfJi00O0JJ";

fn exf_doc() -> String {
    format!(
        "<ns3:hlexchange xmlns:ns3=\"urn:daimler:vponline.hlexchange\">\
         <mapping><name>hlt_0219</name><sessionkey>{SK_B64}</sessionkey></mapping>\
         <payload>{PL_B64}</payload></ns3:hlexchange>"
    )
}

#[test]
fn parses_exf_envelope_and_characterises_crypto() {
    let x = HlExchange::parse(&exf_doc()).expect("exf should parse");
    assert_eq!(x.mapping_name, "hlt_0219");
    assert_eq!(x.session_key.byte_len, 128);
    assert_eq!(x.assessment.session_key_bits, 1024);
    assert!(x.assessment.session_key_scheme.starts_with("RSA-1024"));
    assert_eq!(x.payload.byte_len, 48);
    assert!(x.assessment.payload_block_aligned);
    assert_eq!(x.assessment.payload_block_size, 16);
}

#[test]
fn exf_cannot_be_decrypted_offline() {
    let x = HlExchange::parse(&exf_doc()).unwrap();
    assert!(x.try_decrypt().is_err());
}

#[test]
fn missing_element_is_an_error() {
    let bad = "<ns3:hlexchange><mapping><name>x</name></mapping></ns3:hlexchange>";
    assert!(HlExchange::parse(bad).is_err());
}

const REQUEST_LOG: &str = "\
[HEADER]
DiagnosisRelease=2022_06
Baumuster=253.384
VIN=WDC2533841F734875
BR=253
FlashData=2022.06.000
FlashFileExtension=smr-f

[LoggingInfo]
SessionID=WDC2533841F734875.20260608191052
DeviceID=45FE0B7D8A09
Application=XDSIM

[ECU1]
SG_DiogName=HU6
SG_REFNR=1779012002
FW_MBS1=1679045900
FW_MBS2=1679026304
SG_Current_SW=1679045900|1679026304|1679026704
SG_EXCHANGE=0
";

#[test]
fn parses_sw_request_descriptor() {
    let req = SwRequest::parse(REQUEST_LOG);
    assert_eq!(req.header.vin.as_deref(), Some("WDC2533841F734875"));
    assert_eq!(req.header.br.as_deref(), Some("253"));
    assert_eq!(req.header.baumuster.as_deref(), Some("253.384"));
    assert_eq!(req.header.application.as_deref(), Some("XDSIM"));
    assert_eq!(req.header.flash_file_extension.as_deref(), Some("smr-f"));

    assert_eq!(req.ecus.len(), 1);
    let ecu = &req.ecus[0];
    assert_eq!(ecu.section, "ECU1");
    assert_eq!(ecu.diog_name.as_deref(), Some("HU6"));
    assert_eq!(ecu.ref_nr.as_deref(), Some("1779012002"));
    assert_eq!(ecu.exchanged, Some(false));
    assert_eq!(ecu.current_sw.len(), 3);
    assert_eq!(ecu.fw_modules, vec!["1679045900", "1679026304"]);
}

const LOGBOOK_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<logbook version="1.1.0">
  <entries>
    <entry parentid="logBook">
      <timestamp><starttime>2026-06-08T19:10:25+03:00</starttime><endtime>2026-06-08T19:12:59+03:00</endtime></timestamp>
      <id>root1</id>
      <entries>
        <entry parentid="root1">
          <timestamp><starttime>2026-06-08T19:10:53+03:00</starttime><endtime>2026-06-08T19:11:00+03:00</endtime></timestamp>
          <id>step1</id>
          <properties>
            <property><key>FUNCTION_ID</key><value>getServertime</value></property>
            <property><key>MODULE_ID</key><value>ModuleInit</value></property>
            <property><key>RESULT</key><value>FAILED</value></property>
            <property><key>RESULT_FAILDREASON</key><value>No BO in response</value></property>
            <property><key>RESULT_MESSAGE</key><value>Ascc usecase failed usCase=GetServertime</value></property>
            <property><key>STATUS</key><value>ABORTED</value></property>
          </properties>
        </entry>
        <entry parentid="root1">
          <id>step2</id>
          <properties>
            <property><key>FUNCTION_ID</key><value>StartCom</value></property>
            <property><key>RESULT</key><value>PASSED</value></property>
            <property><key>STATUS</key><value>FINISHED</value></property>
          </properties>
        </entry>
      </entries>
      <properties>
        <property><key>RESULT</key><value>PASSED</value></property>
      </properties>
    </entry>
  </entries>
</logbook>"#;

#[test]
fn parses_logbook_and_surfaces_failures() {
    let lb = LogBook::parse(LOGBOOK_XML).expect("logbook should parse");
    let summary = lb.summary();
    assert_eq!(summary.total_entries, 3);
    assert_eq!(summary.passed, 2);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.aborted, 1);

    let failures = lb.failures();
    assert_eq!(failures.len(), 1);
    let f = &failures[0];
    assert_eq!(f.result, "FAILED");
    assert_eq!(f.function_id.as_deref(), Some("getServertime"));
    assert_eq!(f.reason.as_deref(), Some("No BO in response"));
    assert_eq!(f.status.as_deref(), Some("ABORTED"));
    // Path runs from the root entry down to the failing step.
    assert_eq!(f.path.last().map(String::as_str), Some("getServertime"));
}
