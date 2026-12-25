use super::*;
use crate::connection_view::{Filters, Kind};
use crate::flow_router::SelectedRoute;
use crate::rule_engine::{Counts, EndReason, Failure, Interruption};
use crate::traffic::{DnsQuery, IoFailure, Operation};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    hash::{DefaultHasher, Hash, Hasher},
    net::SocketAddr,
    time::Instant,
};

pub fn bytes(n: u64) -> String {
    for (unit, factor) in [("GB", 1 << 30), ("MB", 1 << 20), ("KB", 1 << 10)] {
        if n >= factor {
            return format!("{:.1} {unit}", n as f64 / factor as f64);
        }
    }
    format!("{n} B")
}
pub fn duration(n: u64) -> String {
    format!("{:02}:{:02}:{:02}", n / 3600, n / 60 % 60, n % 60)
}

pub fn process_label(name: &str, pid: Option<u32>) -> String {
    match pid {
        Some(id) if id != 0 && !name.starts_with("PID ") => format!("{name} ({id})"),
        _ => name.to_owned(),
    }
}

pub(super) fn end_status(
    reason: &EndReason,
    zh: bool,
    dns: bool,
) -> (&'static str, Option<String>) {
    let (kind, detail) = match reason {
        EndReason::ProxyLoop => {
            return (
                if zh {
                    "本地代理循环"
                } else {
                    "Local proxy loop"
                },
                None,
            )
        }
        EndReason::Idle => return (if zh { "空闲关闭" } else { "Idle close" }, None),
        EndReason::Cancelled => return (if zh { "主动关闭" } else { "Cancelled" }, None),
        EndReason::Interrupted(cause, detail) => {
            let (cn, en) = match cause {
                Interruption::Reset => ("连接中断", "Interrupted"),
                Interruption::ClientClosed => ("客户端连接已关闭", "Client closed"),
            };
            return (if zh { cn } else { en }, Some(detail.clone()));
        }
        EndReason::Failure(kind, detail) => (kind, detail),
    };
    let (cn, en) = match kind {
        Failure::ConnectTimeout if dns => ("DNS 连接超时", "DNS connect timeout"),
        Failure::ConnectTimeout => ("连接超时", "Connect timeout"),
        Failure::TransferTimeout => ("传输超时", "Transfer timeout"),
        Failure::Refused => ("连接被拒绝", "Connection refused"),
        Failure::Reset => ("对端重置", "Reset by peer"),
        Failure::Aborted => ("本机中止", "Locally aborted"),
        Failure::Unreachable => ("目标不可达", "Unreachable"),
        Failure::Other => ("连接失败", "Connection failed"),
    };
    (if zh { cn } else { en }, Some(detail.clone()))
}

#[test]
fn resetting_statistics_only_counts_new_interruptions_and_failures() {
    let mut m = Monitor::default();
    let counts = Counts {
        processed: 8,
        failed: 3,
        interrupted: 5,
        blocked: 0,
    };
    m.update_counts(counts);
    assert_eq!(m.counts, counts);
    m.reset([0; 2], counts);
    assert_eq!(m.counts, Counts::default());
    m.update_counts(Counts {
        processed: 9,
        interrupted: 6,
        ..counts
    });
    assert_eq!(
        m.counts,
        Counts {
            processed: 1,
            interrupted: 1,
            ..Default::default()
        }
    );
}

#[test]
fn end_status_distinguishes_cancellation_reset_and_abort() {
    for (zh, cancelled, reset, aborted) in [
        (true, "主动关闭", "对端重置", "本机中止"),
        (false, "Cancelled", "Reset by peer", "Locally aborted"),
    ] {
        assert_eq!(
            end_status(&EndReason::Cancelled, zh, false),
            (cancelled, None)
        );
        for (kind, label, detail) in [
            (Failure::Reset, reset, "os error 10054"),
            (Failure::Aborted, aborted, "os error 10053"),
        ] {
            let reason = EndReason::Failure(kind, detail.into());
            assert_eq!(end_status(&reason, zh, false), (label, Some(detail.into())));
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsDisplay {
    pub label: Arc<str>,
    pub elapsed_ms: Option<u128>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: u64,
    pub flow: Option<u64>,
    pub process: String,
    pub executable: Option<std::sync::Arc<str>>,
    pub pid: Option<u32>,
    pub protocol: &'static str,
    pub target: String,
    pub dns: Option<DnsDisplay>,
    pub decision: String,
    pub state: String,
    pub detail: Option<String>,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub at: SystemTime,
    pub kind: Kind,
    pub closed_at: Option<SystemTime>,
    pub last_event: Option<SystemTime>,
    pub bytes: Option<[u64; 2]>,
}
impl Row {
    // Keep target as the actual resolver for Copy Target, filters and rule creation.
    pub(crate) fn target_label(&self) -> String {
        match &self.dns {
            Some(dns) => format!("{} → {}", dns.label, self.target),
            None => self.target.clone(),
        }
    }

    fn status_label(&self) -> String {
        match self.dns.as_ref().and_then(|d| d.elapsed_ms) {
            Some(ms) => format!("{} · {ms} ms", self.state),
            None => self.state.clone(),
        }
    }

    pub(crate) fn tcp_diagnostics(
        &mut self,
        query: Option<DnsQuery>,
        failure: Option<IoFailure>,
        reason: Option<&EndReason>,
        zh: bool,
    ) {
        let failure = failure.filter(|_| {
            matches!(
                reason,
                Some(EndReason::Failure(..) | EndReason::Interrupted(..))
            )
        });
        if let Some(err) = failure {
            let (side, reset) = match (zh, err.upstream) {
                (true, true) => ("上游侧", "上游侧重置"),
                (true, false) => ("客户端侧", "客户端侧重置"),
                (false, true) => ("Upstream", "Upstream reset"),
                (false, false) => ("Client", "Client reset"),
            };
            let (cn, en) = match err.operation {
                Operation::Connect => ("建连或握手", "connect or handshake"),
                Operation::Read => ("读取", "read"),
                Operation::Write => ("写入", "write"),
                Operation::Flush => ("刷新", "flush"),
                Operation::Shutdown => ("关闭写端", "shutdown"),
            };
            let op = if zh { cn } else { en };
            if matches!(reason, Some(EndReason::Failure(Failure::Reset, _))) {
                self.state = reset.into();
            }
            if let Some(detail) = &mut self.detail {
                *detail = format!("{side} · {op} · {detail}");
            }
        }
        if let Some(q) = query {
            let label = match (zh, q.pending) {
                (true, 0) => "最近查询已应答".into(),
                (false, 0) => "Last query answered".into(),
                (true, 1) => "查询未应答".into(),
                (false, 1) => "Unanswered query".into(),
                (true, n) => format!("最近未应答查询（共 {n} 条未应答）"),
                (false, n) => format!("Latest pending query ({n} pending)"),
            };
            let mut text = format!("TCP DNS · {label} · {}", q.label);
            if let Some(error) = &self.detail {
                text.push_str(" · ");
                text.push_str(error);
            }
            self.detail = Some(text);
            self.dns = Some(DnsDisplay {
                label: q.label,
                elapsed_ms: failure
                    .zip(q.sent)
                    .map(|(e, sent)| e.at.saturating_duration_since(sent).as_millis()),
            });
        }
    }

    pub(crate) fn normalize_process(&mut self, zh: bool) {
        self.pid = self.pid.filter(|&pid| pid != 0);
        if self.process.is_empty() || self.process == "PID 0" {
            self.process = match self.pid {
                Some(pid) => format!("PID {pid}"),
                None if zh => "未知进程".into(),
                None => "Unknown process".into(),
            };
        }
    }

    pub fn matches_filter(&self, filter: &str) -> bool {
        filter.is_empty()
            || self
                .detail
                .as_ref()
                .is_some_and(|s| s.to_lowercase().contains(filter))
            || format!(
                "{} {} {} {} {} {}",
                process_label(&self.process, self.pid),
                self.target,
                self.destination,
                self.protocol,
                self.decision,
                self.state
            )
            .to_lowercase()
            .contains(filter)
    }
    pub fn columns(&self, verbose: bool, now: SystemTime) -> [String; 6] {
        let app = if verbose {
            process_label(&self.process, self.pid)
        } else {
            self.process.clone()
        };
        let mut host = self.target_label();
        if verbose || self.protocol == "UDP" {
            host.push_str("  ");
            host.push_str(self.protocol);
        }
        let status = if self.state.is_empty() {
            duration(now.duration_since(self.at).unwrap_or_default().as_secs())
        } else {
            self.status_label()
        };
        [
            app,
            host,
            status,
            self.decision.clone(),
            self.bytes.map_or("—".into(), |b| bytes(b[0])),
            self.bytes.map_or("—".into(), |b| bytes(b[1])),
        ]
    }
    fn line(&self, verbose: bool) -> String {
        let mut s = self.columns(true, self.at).join("  ");
        if verbose && !(self.flow.is_none() && self.protocol == "UDP" && self.bytes.is_none()) {
            s.push_str(&format!("  {} → {}", self.source, self.destination));
            if let Some(detail) = &self.detail {
                s.push_str("  ");
                s.push_str(detail);
            }
        }
        s
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub level: u8,
    pub text: String,
    pub connection: Option<Arc<Row>>,
    pub routed: bool,
}

#[derive(Default)]
pub struct Monitor {
    pub rows: Vec<Row>,
    pub filters: Filters,
    pub selected: Option<u64>,
    pub sort: Option<usize>,
    pub descending: bool,
    pub paused: bool,
    pub trace: bool,
    pub failure: Option<String>,
    pub rates: [u64; 2],
    pub samples: VecDeque<[u64; 2]>,
    pub totals: [u64; 2],
    pub active: usize,
    pub counts: Counts,
    pub routed: bool,
    pub now: Option<SystemTime>,
    pub log: VecDeque<LogEntry>,
    pub connections_scroll: gpui::UniformListScrollHandle,
    pub scroll: gpui::UniformListScrollHandle,
    last: Option<(Instant, [u64; 2])>,
    base: [u64; 2],
    base_counts: Counts,
    started: Option<Instant>,
    seen: HashMap<u64, bool>,
    rows_zh: Option<bool>,
}
impl Monitor {
    pub fn reset(&mut self, bytes: [u64; 2], counts: Counts) {
        self.base = bytes;
        self.base_counts = counts;
        self.last = Some((Instant::now(), bytes));
        self.totals = [0; 2];
        self.counts = Counts::default();
        self.rates = [0; 2];
        self.samples.clear();
        self.started = Some(Instant::now());
    }
    fn update_counts(&mut self, current: Counts) {
        let base = self.base_counts;
        self.counts = Counts {
            processed: current.processed.saturating_sub(base.processed),
            failed: current.failed.saturating_sub(base.failed),
            interrupted: current.interrupted.saturating_sub(base.interrupted),
            blocked: current.blocked.saturating_sub(base.blocked),
        };
    }
    pub fn uptime(&self) -> String {
        duration(self.started.map_or(0, |t| t.elapsed().as_secs()))
    }
    fn sample(&mut self, now: Instant, raw: [u64; 2], speed: u8) {
        self.started.get_or_insert(now);
        self.totals = std::array::from_fn(|i| raw[i].saturating_sub(self.base[i]));
        let (prev, last) = *self.last.get_or_insert((now, raw));
        let elapsed = now.duration_since(prev).as_secs_f64();
        if elapsed >= [0.48, 0.98, 1.98][speed.min(2) as usize] {
            self.rates = std::array::from_fn(|i| {
                (raw[i].saturating_sub(last[i]) as f64 / elapsed).round() as u64
            });
            self.samples.push_back(self.rates);
            if self.samples.len() > 120 {
                self.samples.pop_front();
            }
            self.last = Some((now, raw));
        }
    }
    pub fn record_connection(&mut self, at: SystemTime, row: &Row) {
        let level = if row.failed() {
            0
        } else if self.routed && row.flow.is_none() {
            2
        } else {
            1
        };
        let event = if row.failed() {
            "!"
        } else if row.kind == Kind::Interrupted {
            "~"
        } else if row.closed_at.is_some() {
            "−"
        } else {
            "+"
        };
        let text = format!(
            "{event}  {}  {}  {}  {}  {}",
            process_label(&row.process, row.pid),
            row.target_label(),
            row.protocol,
            row.decision,
            row.status_label()
        );
        let snapshot = Arc::new(row.clone());
        self.append_log(at, level, text, Some(snapshot.clone()));
        self.append_log(at, 3, row.line(true), Some(snapshot));
    }
    pub fn push(&mut self, at: SystemTime, level: u8, text: String) {
        self.append_log(at, level, text, None);
    }
    fn append_log(
        &mut self,
        at: SystemTime,
        level: u8,
        text: String,
        connection: Option<Arc<Row>>,
    ) {
        let time = display_time(
            at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
            true,
        );
        self.log.push_back(LogEntry {
            level,
            text: format!("[{time}]  {text}"),
            connection,
            routed: self.routed,
        });
        if self.log.len() > 3000 {
            self.log.pop_front();
        }
        if self.scroll.is_scrolled_to_end() != Some(false) {
            self.scroll.scroll_to_bottom();
        }
    }
    pub fn sort_rows(&mut self, p: &model::ConnectionPrefs) {
        if let Some(col) = self.sort {
            self.rows.sort_by(|a, b| {
                let cmp = match col {
                    0 => a.process.cmp(&b.process),
                    1 => a.target.cmp(&b.target),
                    2 => a.state.cmp(&b.state).then(b.at.cmp(&a.at)),
                    3 => a.decision.cmp(&b.decision),
                    _ => a
                        .bytes
                        .map(|v| v[col - 4])
                        .cmp(&b.bytes.map(|v| v[col - 4])),
                };
                if self.descending {
                    cmp.reverse()
                } else {
                    cmp
                }
            });
        } else {
            let now = self.now.unwrap_or_else(SystemTime::now);
            self.rows.sort_by_key(|r| {
                (
                    r.priority(now, p),
                    std::cmp::Reverse(if r.failed() || r.kind == Kind::Interrupted {
                        r.closed_at.unwrap_or(r.at)
                    } else {
                        r.at
                    }),
                    r.id,
                )
            });
        }
    }
}
impl RelayApp {
    pub fn reset_statistics(&mut self) {
        let (b, counts) = self.rule_engine.totals();
        let raw = if self.monitor.routed {
            b
        } else {
            self.network_events.bytes()
        };
        self.monitor.reset(raw, counts);
    }
    pub fn refresh_monitor(&mut self) {
        let zh = self.state.settings.locale == Locale::ZhCn;
        let now = SystemTime::now();
        let (events, err) = self.network_events.snapshot();
        self.observer.set_udp_polling(err.is_some());
        let sockets = self.observer.snapshot();
        let routed = self.rule_engine.active();
        let (b, counts) = self.rule_engine.totals();
        let raw = if routed {
            b
        } else {
            self.network_events.bytes()
        };
        let failure = match self.rule_engine.status() {
            rule_engine::Status::Failed(e) => Some(e),
            _ => sockets.error.clone(),
        };
        let m = &mut self.monitor;
        if m.routed != routed {
            m.routed = routed;
            m.reset([0; 2], Counts::default());
            m.last = None;
            m.seen.clear();
        }
        m.trace = err.is_none();
        if m.failure != failure {
            if let Some(s) = &failure {
                m.push(now, 0, s.clone());
            }
        }
        m.failure = failure;
        m.now = Some(now);
        let tick = Instant::now();
        m.sample(tick, raw, self.state.settings.layout.speed);
        let me = std::process::id();
        let mut rows = Vec::with_capacity(m.rows.len());
        let reuse = m.rows_zh.replace(zh) == Some(zh);
        let mut taken = HashSet::new();
        let overload = self.rule_engine.take_overload(tick, routed);
        if overload != 0 {
            let limit = rule_engine::SESSION_LIMIT;
            m.push(
                now,
                0,
                if zh {
                    format!("达到并发上限 {limit}，已阻止 {overload} 个新会话")
                } else {
                    format!("Session limit {limit} reached. Blocked {overload} new sessions.")
                },
            );
        }
        if routed {
            let mut previous = HashMap::new();
            if reuse {
                for row in std::mem::take(&mut m.rows) {
                    if let Some(id) = row.flow {
                        previous.insert(id, row);
                    }
                }
            }
            for r in self.rule_engine.records() {
                if r.pid == Some(me) {
                    continue;
                }
                taken.insert((
                    r.pid.unwrap_or_default(),
                    r.source,
                    r.observed_destination,
                    r.protocol,
                ));
                if let Some(mut row) = previous
                    .remove(&r.id)
                    .filter(|row| row.at == r.at && row.closed_at == r.closed_at)
                {
                    if !r.ended {
                        row.bytes = Some(r.meter.read());
                        if r.protocol == "TCP" && r.destination.port() == 53 {
                            row.detail = None;
                            row.dns = None;
                            row.tcp_diagnostics(r.meter.dns_query(), None, None, zh);
                        }
                    }
                    rows.push(row);
                    continue;
                }
                let block = r.route == SelectedRoute::Block;
                let direct_dns = r.destination.port() == 53 && r.route == SelectedRoute::Direct;
                let kind = if block {
                    Kind::Blocked
                } else if matches!(r.end_reason, Some(EndReason::Failure(..))) {
                    Kind::Failed
                } else if matches!(r.end_reason, Some(EndReason::Interrupted(..))) {
                    Kind::Interrupted
                } else if r.route == SelectedRoute::Direct {
                    Kind::Direct
                } else {
                    Kind::Proxy
                };
                let action = match &r.route {
                    SelectedRoute::Block => if zh { "阻止" } else { "Block" }.to_string(),
                    SelectedRoute::Direct => if zh { "直连" } else { "Direct" }.to_string(),
                    SelectedRoute::Proxy(p) => format!("{}:{} {:?}", p.host, p.port, p.protocol),
                    SelectedRoute::Chain(name, _, _) => name.clone(),
                };
                let (state, detail) = match &r.end_reason {
                    Some(reason) => end_status(reason, zh, direct_dns),
                    None if block => (if zh { "已阻止" } else { "Blocked" }, None),
                    None if r.ended => (if zh { "关闭" } else { "Closed" }, None),
                    None => ("", None),
                };
                let target = r
                    .host
                    .as_ref()
                    .map(|h| format!("{h}:{}", r.destination.port()))
                    .unwrap_or_else(|| r.destination.to_string());
                let origin = if r.inferred {
                    if zh {
                        "（DNS 推断）"
                    } else {
                        " (DNS hint)"
                    }
                } else {
                    ""
                };
                let mut row = Row {
                    id: r.id,
                    flow: Some(r.id),
                    process: r.process.clone(),
                    executable: r.executable.clone(),
                    pid: r.pid,
                    protocol: r.protocol,
                    source: r.source,
                    destination: r.destination,
                    target,
                    dns: None,
                    at: r.at,
                    state: state.into(),
                    detail,
                    decision: format!("{} : {action}{origin}", r.name),
                    closed_at: r.closed_at,
                    kind,
                    last_event: None,
                    bytes: Some(r.meter.read()),
                };
                if r.protocol == "TCP" {
                    row.tcp_diagnostics(
                        r.meter.dns_query(),
                        r.meter.failure(),
                        r.end_reason.as_ref(),
                        zh,
                    );
                }
                rows.push(row);
            }
        }
        {
            let observed = if zh { "仅观察" } else { "Observed" };
            let mut by_key = HashMap::new();
            for e in events {
                let key = (e.pid, e.source, e.destination, e.protocol);
                // Suppress a mirrored receive only when a routed tuple confirms the
                // same PID and both endpoints. Other peers on this port are distinct.
                let mirrored = e.protocol == "UDP"
                    && e.destination.ip() == rule_engine::RULES_ADDRESS
                    && taken.contains(&(e.pid, e.destination, e.source, e.protocol));
                if e.pid != me && !taken.contains(&key) && !mirrored {
                    by_key.insert(key, e);
                }
            }
            let routed_udp: HashSet<_> = taken
                .iter()
                .filter(|(_, _, _, protocol)| *protocol == "UDP")
                .map(|(pid, source, _, _)| (*pid, source.port(), source.is_ipv6()))
                .collect();
            for t in &sockets.rows {
                let (protocol, destination) = match t.remote {
                    Some(remote) => ("TCP", remote),
                    None => {
                        if m.trace
                            || routed_udp.contains(&(t.pid, t.local.port(), t.local.is_ipv6()))
                        {
                            continue;
                        }
                        ("UDP", t.local)
                    }
                };
                let key = (t.pid, t.local, destination, protocol);
                if t.pid == me || taken.contains(&key) {
                    continue;
                }
                let target = if t.remote.is_some() {
                    destination.to_string()
                } else {
                    let label = if zh { "本地" } else { "Local" };
                    format!("{label} {}", t.local)
                };
                let delta = by_key.remove(&key).map(|e| e.bytes);
                rows.push(Row {
                    id: 0,
                    flow: None,
                    process: t.process.clone(),
                    dns: None,
                    detail: None,
                    executable: t.executable.clone(),
                    pid: Some(t.pid),
                    protocol,
                    source: t.local,
                    destination,
                    target,
                    decision: observed.into(),
                    state: match t.state {
                        "ESTABLISHED" => "",
                        "BOUND" if zh => "已绑定",
                        "CLOSED" if zh => "关闭",
                        v => v,
                    }
                    .into(),
                    closed_at: t.closed_at,
                    kind: Kind::Observed,
                    last_event: None,
                    at: t.first_seen,
                    bytes: delta,
                });
            }
            for e in by_key.into_values() {
                // Keep accounting independent of the display's UDP timeout.
                let end = e.at + Duration::from_secs(5);
                let ended = now >= end;
                rows.push(Row {
                    id: 0,
                    flow: None,
                    process: e.process,
                    dns: None,
                    detail: None,
                    executable: e.executable,
                    pid: Some(e.pid),
                    source: e.source,
                    destination: e.destination,
                    protocol: e.protocol,
                    target: e.destination.to_string(),
                    decision: observed.into(),
                    state: if ended { "—" } else { "ETW" }.into(),
                    closed_at: ended.then_some(end),
                    kind: Kind::Observed,
                    last_event: Some(e.at),
                    at: e.first,
                    bytes: Some(e.bytes),
                });
            }
        }
        if m.sort.is_some() {
            rows.sort_unstable_by_key(|r| (r.at, r.source, r.destination));
        }
        let mut changes = Vec::new();
        let mut seen = HashMap::with_capacity(rows.len());
        m.active = 0;
        for (index, r) in rows.iter_mut().enumerate() {
            r.normalize_process(zh);
            if r.flow.is_none() {
                let mut hash = DefaultHasher::new();
                (r.pid, r.source, r.destination, r.at, r.protocol).hash(&mut hash);
                r.id = hash.finish() | (1 << 63);
            }
            let local_binding = r.flow.is_none() && r.protocol == "UDP" && r.bytes.is_none();
            let ended = r.closed_at.is_some();
            if !local_binding && !ended && (!routed || r.flow.is_some()) {
                m.active += 1;
            }
            let old = m.seen.get(&r.id);
            if old != Some(&ended) {
                if old.is_none() && !routed && !local_binding {
                    m.counts.processed += 1;
                }
                let at = if old.is_none() { r.at } else { now };
                changes.push((index, at));
            }
            seen.insert(r.id, ended);
        }
        changes.sort_unstable_by_key(|&(index, _)| {
            let r = &rows[index];
            (r.at, r.source, r.destination)
        });
        for (index, at) in changes {
            m.record_connection(at, &rows[index]);
        }
        m.seen = seen;
        if routed {
            m.update_counts(counts);
        }
        if m.sort.is_some() {
            rows.reverse();
        }
        m.rows = rows;
        m.sort_rows(&self.state.settings.layout.connection_view);
        self.check_selection();
    }
}
