use meru_support::{parse_log, Level};

const LOG: &str = "2026-06-09 15:40:51,071 [1 ] [INFO ] [Platform]: ##### 'PlatformAPI' v'3.5.0.0' was called from 'PlatformAPI', a '32' bit process.
2026-06-09 15:40:51,156 [1 ] [INFO ] [Platform]: <<<< Exiting Daimler.DiagnosisPlatform.Platform.IsXentryConnect with return value: False
2026-06-09 15:40:55,310 [1 ] [ERROR] [TracingAspect]: !!!! Exception in Daimler.DiagnosisPlatform.Platform.GetImageVersion
2026-06-09 15:40:55,313 [1 ] [ERROR] [Program]: Exception message=System.Reflection.TargetInvocationException
   at Daimler.DiagnosisPlatform.Platform.GetImageVersion()
   at System.RuntimeMethodHandle.InvokeMethod()
2026-06-09 15:41:09,340 [1 ] [INFO ] [Http]: Http Request (http://www.msftncsi.com/ncsi.txt) statusCode = '200' in 0,773 seconds
2026-06-09 15:41:11,483 [8 ] [INFO ] [Http]: Http Request ('http://openshell.aftersales.daimler.com/msi-updates/') failed. Could not resolve remote name: 'openshell.aftersales.daimler.com' in '0,009' seconds
2026-06-09 15:41:11,484 [8 ] [DEBUG] [Http]: [WebException]: Status : WebExceptionStatus.NameResolutionFailure
2026-06-09 15:41:11,483 [8 ] [INFO ] [ApplicationServerManger]: IsAppServerAvailable(451) return 'False'
2026-06-09 15:41:10,474 [1 ] [INFO ] [Network]: <<<< Exiting Daimler.DiagnosisPlatform.Network.IsTimeServerAvailable with return value: True
2026-06-09 15:41:11,080 [3 ] [WARN ] [ApplicationProxyManager]: 'ProxyConfiguration' saving problem (retryCounter=1), try again...
";

#[test]
fn parses_entries_and_folds_continuations() {
    let r = parse_log(LOG, "DiagnosisPlatformApiSelfdiagnosis.log");
    // 12 physical lines, but the two stack-trace lines fold into the ERROR entry.
    assert_eq!(r.total_lines, 12);
    assert_eq!(r.entries, 10);
    assert_eq!(
        r.first_timestamp.as_deref(),
        Some("2026-06-09 15:40:51,071")
    );
    assert_eq!(r.last_timestamp.as_deref(), Some("2026-06-09 15:41:11,080"));

    // Component tally is present and Http appears (3 Http entries).
    let http = r
        .component_counts
        .iter()
        .find(|(c, _)| c == "Http")
        .map(|(_, n)| *n);
    assert_eq!(http, Some(3));
}

#[test]
fn classifies_http_probes() {
    let r = parse_log(LOG, "x");
    assert_eq!(r.http_probes.len(), 2);

    let ncsi = &r.http_probes[0];
    assert!(ncsi.ok);
    assert_eq!(ncsi.status, Some(200));
    assert_eq!(ncsi.url, "http://www.msftncsi.com/ncsi.txt");
    assert!((ncsi.duration_s.unwrap() - 0.773).abs() < 1e-9);

    let backend = &r.http_probes[1];
    assert!(!backend.ok);
    assert_eq!(
        backend.url,
        "http://openshell.aftersales.daimler.com/msi-updates/"
    );
    assert!(backend.error.as_deref().unwrap().contains("resolve"));
    assert!((backend.duration_s.unwrap() - 0.009).abs() < 1e-9);
}

#[test]
fn extracts_backend_checks() {
    let r = parse_log(LOG, "x");
    assert_eq!(r.backend_checks.len(), 1);
    assert_eq!(r.backend_checks[0].target, "451");
    assert!(!r.backend_checks[0].available);
}

#[test]
fn surfaces_problems_with_method() {
    let r = parse_log(LOG, "x");
    // 1 ERROR (TracingAspect) + 1 ERROR (Program) + 1 WARN.
    assert_eq!(r.problems.len(), 3);
    let exc = r
        .problems
        .iter()
        .find(|p| p.level == Level::Error && p.method.is_some())
        .expect("exception problem with method");
    assert_eq!(
        exc.method.as_deref(),
        Some("Daimler.DiagnosisPlatform.Platform.GetImageVersion")
    );
}

#[test]
fn assessment_detects_offline_with_internet() {
    let r = parse_log(LOG, "x");
    let a = &r.assessment;
    assert!(a.internet_reachable, "NCSI probe succeeded");
    assert!(!a.backend_reachable, "all Daimler backends failed");
    assert_eq!(a.name_resolution_failures, 1);
    assert!(a.verdict.contains("offline"));
}
