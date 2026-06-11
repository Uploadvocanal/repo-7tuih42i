//! Integration tests against real `InDia_debug.log` lines.

use meru_dpdu::{parse_line, parse_log, LinkProtocol};
use meru_trace::{Direction, TransportLayer};

/// A representative slice of a real Xentry FuSoKo / InDia engine log.
const SAMPLE: &str = "\
[2026-06-08 19:34:02,873] INFO   [UDS_CAN_D_PING01-SERIAL] [com.daimler.fusoko.ping.Protocol:127:pingRealComm] Protocol ecus: WPRA205;
[2026-06-08 19:34:02,873] INFO   [UDS_CAN_D_PING02] [com.daimler.fusoko.ping.PingCANThread:238:pingCanID] CanID Request: 656 Response: 5d6 hasSerialEcus = false hasLINs = true took: 45ms
[2026-06-08 19:34:02,874] INFO   [UDS_CAN_D_PING08] [com.daimler.fusoko.ping.PingLogicalLinkSofting:236:startComm] KWP_CAN_D_PING_KWP08 - Starting Comm for KWP Simulation link
[2026-06-08 19:34:02,874] INFO   [UDS_CAN_D_PING04] [com.daimler.fusoko.ping.AbstractPingLogicalLink:173:setRequestParameter] KWP_CAN_D_PING_KWP04 - Setting request parameter: CP_P2Max to: 100000
[2026-06-08 19:34:02,875] INFO   [UDS_CAN_D_PING01-SERIAL] [com.daimler.fusoko.ping.Protocol:138:pingRealComm] Request: 22F100
[2026-06-08 19:34:02,876] INFO   [UDS_CAN_D_PING02] [com.daimler.fusoko.ping.PingCANThread:208:pingCanID] Pinging CanID Request: 612 Response: 592 hasSerialEcus = false hasLINs = false
[2026-06-08 19:34:02,876] DEBUG  [UDS_CAN_D_PING02] [com.daimler.fusoko.ping.AbstractPingLogicalLink:68:setComParameters] UDS_CAN_D_PING02 - Param already set: CP_RepeatReqCountApp value: 0
[2026-06-08 19:34:02,880] INFO   [UDS_CAN_D_PING05] [com.daimler.fusoko.ping.PingCANThread:307:pingExtAdress] LIN CanID Request: 6a5 Response: 685 ExtAdresse: 8 took: 22ms
[2026-06-08 19:34:02,880] INFO   [UDS_CAN_D_PING05] [com.daimler.fusoko.ping.ECU:110:findVariant] Variant found: LCU_FL222_LCU
[2026-06-08 19:34:02,883] INFO   [UDS_CAN_D_PING08] [com.daimler.fusoko.ping.PingCANThread:220:pingCanID] Found Ecu: TEL55.TEL55_TEL55_NAD_BTH_Dev5
this line is unrelated noise and must be skipped
";

#[test]
fn parses_a_single_request_line() {
    let line = parse_line(
        "[2026-06-08 19:34:02,875] INFO   [UDS_CAN_D_PING01-SERIAL] \
         [com.daimler.fusoko.ping.Protocol:138:pingRealComm] Request: 22F100",
    )
    .expect("line should parse");
    assert_eq!(line.level, "INFO");
    assert_eq!(line.link.as_deref(), Some("UDS_CAN_D_PING01-SERIAL"));
    assert_eq!(
        line.logger.as_deref(),
        Some("com.daimler.fusoko.ping.Protocol")
    );
    assert_eq!(line.line, Some(138));
    assert_eq!(line.method.as_deref(), Some("pingRealComm"));
    assert_eq!(line.message, "Request: 22F100");
    assert!(line.tod_us.is_some());
}

#[test]
fn non_conforming_lines_are_skipped() {
    assert!(parse_line("").is_none());
    assert!(parse_line("plain text with no brackets").is_none());
}

#[test]
fn extracts_all_record_kinds() {
    let report = parse_log(SAMPLE);

    // The noise line is counted as a line only if it parsed; it does not, so
    // total_lines counts the 10 well-formed records.
    assert_eq!(report.total_lines, 10);
    assert!(
        report.simulation,
        "Simulation link must set the offline flag"
    );

    // Requests: one UDS ReadDataByIdentifier (22 F1 00).
    assert_eq!(report.requests.len(), 1);
    let req = &report.requests[0];
    assert_eq!(req.payload, vec![0x22, 0xF1, 0x00]);
    assert_eq!(req.service_id, 0x22);
    assert_eq!(req.service.as_deref(), Some("ReadDataByIdentifier"));
    assert_eq!(req.link.as_deref(), Some("UDS_CAN_D_PING01-SERIAL"));

    // CAN pings: two ordinary (656, 612) and one LIN sub-bus (6a5).
    assert_eq!(report.can_pings.len(), 3);
    let phys = report.can_pings.iter().find(|p| !p.is_lin).unwrap();
    assert_eq!(phys.request_id, 0x656);
    assert_eq!(phys.response_id, 0x5d6);
    assert_eq!(phys.has_lins, Some(true));
    assert_eq!(phys.took_ms, Some(45));
    let lin = report.can_pings.iter().find(|p| p.is_lin).unwrap();
    assert_eq!(lin.ext_address, Some(8));
    assert_eq!(lin.request_id, 0x6a5);

    // ComParameters: the embedded link name wins over the thread tag.
    assert_eq!(report.com_params.len(), 2);
    let p2max = report
        .com_params
        .iter()
        .find(|c| c.name == "CP_P2Max")
        .unwrap();
    assert_eq!(p2max.value, "100000");
    assert_eq!(p2max.link.as_deref(), Some("KWP_CAN_D_PING_KWP04"));

    // ECUs come only from the authoritative `Found Ecu:` line; the intermediate
    // "Protocol ecus" (WPRA205) and "Variant found" traces are not counted.
    assert_eq!(report.ecus.len(), 1);
    let tel = &report.ecus[0];
    assert_eq!(tel.ecu, "TEL55");
    assert_eq!(tel.variant.as_deref(), Some("TEL55_TEL55_NAD_BTH_Dev5"));

    // The link list is built from D-PDU records, not Java thread tags.
    assert!(report.links.iter().any(|l| l == "KWP_CAN_D_PING_KWP08"));
    assert!(report.links.iter().any(|l| l == "UDS_CAN_D_PING02"));
}

#[test]
fn trace_events_are_relative_and_tagged_dpdu() {
    let report = parse_log(SAMPLE);
    let events = report.to_trace_events("InDia_debug.log");
    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(ev.transport, TransportLayer::DPdu);
    assert_eq!(ev.direction, Direction::Request);
    assert_eq!(ev.payload, vec![0x22, 0xF1, 0x00]);
    assert_eq!(ev.source, "InDia_debug.log");
    // First line in the sample is the time origin (873 ms); the request is at
    // 875 ms, i.e. 2 ms = 2000 us later.
    assert_eq!(ev.timestamp_us, 2_000);
}

#[test]
fn link_protocol_inference() {
    assert_eq!(
        LinkProtocol::from_link_name("UDS_CAN_D_PING02"),
        LinkProtocol::Uds
    );
    assert_eq!(
        LinkProtocol::from_link_name("KWP_CAN_D_PING_KWP08"),
        LinkProtocol::Kwp
    );
}
