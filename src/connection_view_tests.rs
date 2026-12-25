use super::*;
use crate::{model::ConnectionProtocol, monitor::Monitor};

fn sample(id: u64, kind: Kind, peer: &str) -> Row {
    Row {
        dns: None,
        detail: None,
        executable: None,
        id,
        kind,
        flow: (kind != Kind::Observed).then_some(id),
        process: "chrome.exe".into(),
        pid: Some(42),
        protocol: "TCP",
        target: peer.into(),
        decision: String::new(),
        state: String::new(),
        source: "192.0.2.2:50000".parse().unwrap(),
        destination: peer.parse().unwrap(),
        at: UNIX_EPOCH,
        closed_at: None,
        last_event: None,
        bytes: Some([0, 360]),
    }
}
fn ids(m: &Monitor, p: &ConnectionPrefs) -> Vec<u64> {
    m.view(p, "").indices().map(|i| m.rows[i].id).collect()
}

#[test]
fn new_and_legacy_profiles_default_to_smart_tcp_all_actions_recent() {
    let mut m = Monitor::default();
    m.rows.push(sample(1, Kind::Proxy, "192.0.2.1:443"));
    m.rows.push(sample(2, Kind::Direct, "192.0.2.2:443"));
    let mut udp = sample(3, Kind::Proxy, "192.0.2.3:443");
    udp.protocol = "UDP";
    m.rows.push(udp);
    for p in [
        ConnectionPrefs::default(),
        serde_json::from_str(r#"{"mode":"Smart","grouped":true}"#).unwrap(),
    ] {
        assert_eq!(p.mode, Mode::Smart);
        assert_eq!(p.protocol, ConnectionProtocol::Tcp);
        assert_eq!(p.kind, None);
        assert_eq!(p.status.effective(p.mode), Status::Recent);
        assert_eq!(ids(&m, &p), [1, 2]);
    }
}

#[test]
fn dns_reset_rows_keep_resolver_and_group_by_question_and_side_but_not_latency() {
    use crate::rule_engine::{EndReason, Failure};
    use crate::traffic::{DnsQuery, IoFailure, Operation};
    let mut m = Monitor::default();
    let mut p = ConnectionPrefs::default();
    m.now = Some(UNIX_EPOCH);
    let reason = EndReason::Failure(Failure::Reset, "TCP transfer: os error 10054".into());
    let sent = std::time::Instant::now();
    for id in 0..5 {
        let mut row = sample(id, Kind::Failed, "192.0.2.1:53");
        row.closed_at = Some(UNIX_EPOCH);
        row.detail = Some("TCP transfer: os error 10054".into());
        let label = match id {
            2 => "AAAA one.test",
            3 => "A two.test",
            _ => "A one.test",
        };
        row.tcp_diagnostics(
            Some(DnsQuery {
                label: label.into(),
                pending: 1,
                sent: Some(sent),
            }),
            Some(IoFailure {
                upstream: id != 4,
                operation: Operation::Read,
                at: sent + Duration::from_millis(18 + id),
            }),
            Some(&reason),
            true,
        );
        let columns = row.columns(true, UNIX_EPOCH);
        assert_eq!(row.host(), "192.0.2.1");
        assert!(columns[1].contains(label) && columns[1].contains("192.0.2.1:53"));
        assert!(columns[2].contains(&format!("{} ms", 18 + id)));
        assert!(row.detail.as_ref().unwrap().contains("10054"));
        assert!(row
            .state
            .contains(if id == 4 { "客户端侧" } else { "上游侧" }));
        m.record_connection(UNIX_EPOCH, &row);
        m.rows.push(row);
    }
    assert_eq!(ids(&m, &p), [0, 2, 3, 4]);
    assert_eq!(m.view(&p, "two.test").count, 1);
    assert_eq!(m.view(&p, "AAAA").count, 1);
    assert!(m
        .log
        .iter()
        .any(|e| e.text.contains("A one.test") && e.text.contains("18 ms")));
    p.status = Status::History;
    assert_eq!(ids(&m, &p).len(), 5);
}

#[test]
fn only_matching_recent_failures_collapse_after_filters() {
    let mut m = Monitor::default();
    let mut p = ConnectionPrefs::default();
    p.protocol = ConnectionProtocol::All;
    m.now = Some(UNIX_EPOCH + Duration::from_secs(10));
    for id in 0..7 {
        let mut r = sample(id, Kind::Failed, "192.0.2.1:443");
        r.closed_at = Some(UNIX_EPOCH);
        r.detail = Some("os error 10060".into());
        r.state = "连接超时".into();
        match id {
            1 => r.pid = Some(123),
            2 => r.protocol = "UDP",
            3 => r.decision = "SOCKS5".into(),
            4 => r.detail = Some("different error".into()),
            5 => r.process = "other.exe".into(),
            6 => r.target = "other.test:443".into(),
            _ => {}
        }
        m.rows.push(r);
    }
    let view = m.view(&p, "");
    assert_eq!(view.count, 7);
    assert_eq!(view.repeats.get(&0), Some(&2));
    assert_eq!(ids(&m, &p), [0, 2, 3, 4, 5, 6]);
    assert_eq!(m.view(&p, "10060").count, 6);
    m.filters.process = Some(("chrome.exe".into(), Some(123)));
    assert_eq!(ids(&m, &p), [1]);
    m.filters.process = None;
    p.grouped = true;
    assert!(matches!(
        m.view(&p, "").items[0],
        Item::Group { count: 6, .. }
    ));
    p.status = Status::History;
    assert_eq!(ids(&m, &p).len(), 7);
    assert!(m.view(&p, "").repeats.is_empty());
}

#[test]
fn unknown_process_has_no_synthetic_pid_in_table_or_log() {
    for (process, pid, zh, expected) in [
        ("", None, true, "未知进程"),
        ("PID 0", Some(0), false, "Unknown process"),
        ("", Some(123), true, "PID 123"),
        ("app.exe", Some(123), true, "app.exe (123)"),
    ] {
        let mut m = Monitor::default();
        let mut row = sample(1, Kind::Direct, "[fe80::2]:53");
        row.process = process.into();
        row.pid = pid;
        row.normalize_process(zh);
        assert_eq!(row.columns(true, UNIX_EPOCH)[0], expected);
        m.record_connection(UNIX_EPOCH, &row);
        for entry in &m.log {
            assert!(entry.text.contains(expected));
            assert!(!entry.text.contains("(0)") && !entry.text.contains("PID 0"));
        }
    }
}
#[test]
fn smart_filters_observations_but_never_hides_managed_flows() {
    let mut m = Monitor::default();
    let mut p = ConnectionPrefs::default();
    p.protocol = ConnectionProtocol::All;
    for (i, peer) in [
        "[fe80::b19d:7ebe:19bc:82a8]:49329",
        "198.18.0.1:49327",
        "127.0.0.1:80",
        "[::1]:80",
        "169.254.1.12:443",
        "224.0.0.251:5353",
        "255.255.255.255:67",
        "[ff02::1]:81",
        "0.0.0.0:0",
    ]
    .iter()
    .enumerate()
    {
        m.rows.push(sample(i as u64, Kind::Observed, peer));
    }
    m.rows.push(sample(10, Kind::Observed, "203.0.113.3:80"));
    let mut udp = sample(11, Kind::Observed, "203.0.113.4:443");
    udp.protocol = "UDP";
    m.rows.push(udp);
    m.rows.push(sample(12, Kind::Proxy, "127.0.0.1:8080"));
    assert_eq!(ids(&m, &p), [10, 12]);
    m.routed = true;
    assert_eq!(ids(&m, &p), [12]);
    p.mode = Mode::All;
    assert_eq!(ids(&m, &p).len(), 12);
    p.mode = Mode::Routed;
    assert_eq!(ids(&m, &p), [12]);
}
#[test]
fn interruptions_have_their_own_filter_and_fold_without_hiding_history() {
    let mut m = Monitor::default();
    let mut p = ConnectionPrefs::default();
    m.now = Some(UNIX_EPOCH + Duration::from_secs(29));
    for (id, kind) in [
        (1, Kind::Interrupted),
        (2, Kind::Interrupted),
        (3, Kind::Failed),
    ] {
        let mut r = sample(id, kind, "192.0.2.1:443");
        r.closed_at = Some(UNIX_EPOCH);
        m.record_connection(UNIX_EPOCH, &r);
        m.rows.push(r);
    }
    m.sort_rows(&p);
    assert_eq!(ids(&m, &p), [3, 1]);
    p.kind = Some(Kind::Interrupted);
    assert_eq!(ids(&m, &p), [1]);
    assert_eq!(m.view(&p, "").count, 2);
    m.now = Some(UNIX_EPOCH + Duration::from_secs(30));
    assert!(ids(&m, &p).is_empty());
    p.status = Status::History;
    assert_eq!(ids(&m, &p), [1, 2]);
    p.kind = Some(Kind::Failed);
    assert_eq!(ids(&m, &p), [3]);
    assert_eq!(m.log.iter().filter(|e| e.level == 0).count(), 1);
}

#[test]
fn expiry_starts_when_closed_and_history_remains_available() {
    let mut m = Monitor::default();
    let mut p = ConnectionPrefs::default();
    m.now = Some(UNIX_EPOCH + Duration::from_secs(100));
    for (id, kind, age) in [
        (1, Kind::Direct, 2),
        (2, Kind::Proxy, 3),
        (3, Kind::Blocked, 14),
        (4, Kind::Blocked, 15),
        (5, Kind::Failed, 29),
        (6, Kind::Failed, 30),
    ] {
        let mut row = sample(id, kind, "192.0.2.1:80");
        row.closed_at = Some(UNIX_EPOCH + Duration::from_secs(100 - age));
        m.rows.push(row);
    }
    assert_eq!(ids(&m, &p), [1, 3, 5]);
    p.closed_secs = 0;
    assert_eq!(ids(&m, &p), [3, 5]);
    p.status = Status::Closed;
    assert_eq!(ids(&m, &p).len(), 6);
    p.status = Status::Active;
    assert!(ids(&m, &p).is_empty());
}
#[test]
fn custom_exclusions_and_udp_idle_only_affect_display() {
    let mut p = ConnectionPrefs::default();
    p.protocol = ConnectionProtocol::All;
    p.show_udp = true;
    let mut m = Monitor::default();
    let mut udp = sample(1, Kind::Observed, "203.0.113.2:443");
    udp.protocol = "UDP";
    udp.last_event = Some(UNIX_EPOCH);
    udp.bytes = Some([77, 1]);
    m.rows.push(udp);
    m.rows.push(sample(2, Kind::Proxy, "203.0.113.2:443"));
    m.now = Some(UNIX_EPOCH + Duration::from_secs(5));
    assert_eq!(ids(&m, &p), [2]);
    p.udp_secs = 6;
    assert_eq!(ids(&m, &p), [1, 2]);
    p.exclude_hosts = "203.0.113.0/24".into();
    assert_eq!(ids(&m, &p), [2]);
    p.exclude_hosts.clear();
    p.exclude_processes = "test.exe; CHROME*".into();
    assert_eq!(ids(&m, &p), [2]);
    p.mode = Mode::All;
    assert_eq!(ids(&m, &p), [1, 2]);
    p.kind = Some(Kind::Observed);
    p.protocol = ConnectionProtocol::Udp;
    assert_eq!(ids(&m, &p), [1]);
    p.protocol = ConnectionProtocol::Tcp;
    assert!(ids(&m, &p).is_empty());
}
#[test]
fn collapsed_rows_cannot_be_selected_or_targeted() {
    let mut m = Monitor::default();
    let mut p = ConnectionPrefs::default();
    p.grouped = true;
    m.rows.push(sample(1, Kind::Proxy, "192.0.2.1:443"));
    m.rows.push(sample(2, Kind::Direct, "192.0.2.2:443"));
    m.filters.collapsed.insert("chrome.exe".into());
    let view = m.view(&p, "");
    assert_eq!(view.count, 2);
    assert_eq!(view.items.len(), 1);
    assert!(ids(&m, &p).is_empty());
    m.filters.collapsed.clear();
    m.filters.host = Some("192.0.2.1".into());
    assert_eq!(ids(&m, &p), [1]);
    m.filters.process = Some(("chrome.exe".into(), Some(123)));
    assert!(ids(&m, &p).is_empty());
}

#[test]
fn default_order_prioritizes_recent_problems_and_respects_manual_sort() {
    let mut m = Monitor::default();
    let mut p = ConnectionPrefs::default();
    m.now = Some(UNIX_EPOCH + Duration::from_secs(50));
    for (id, kind) in [
        (1, Kind::Observed),
        (2, Kind::Direct),
        (3, Kind::Proxy),
        (4, Kind::Blocked),
        (5, Kind::Failed),
    ] {
        let mut r = sample(id, kind, "203.0.113.7:443");
        r.bytes = Some([id, 0]);
        r.closed_at = match id {
            4 => m.now,
            5 => Some(UNIX_EPOCH),
            _ => None,
        };
        m.rows.push(r);
    }
    p.status = Status::History;
    m.sort_rows(&p);
    assert_eq!(ids(&m, &p), [4, 3, 2, 1, 5]);
    m.sort = Some(4);
    m.sort_rows(&p);
    assert_eq!(ids(&m, &p), [1, 2, 3, 4, 5]);
}
