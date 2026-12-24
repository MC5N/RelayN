use super::*;
use crate::flow_router::SelectedRoute;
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

#[derive(Clone)]
pub struct Row {
    pub id: u64,
    pub flow: Option<u64>,
    pub process: String,
    pub pid: Option<u32>,
    pub protocol: &'static str,
    pub target: String,
    pub decision: String,
    pub state: String,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub at: SystemTime,
    pub ended: bool,
    pub failed: bool,
    pub bytes: Option<[u64; 2]>,
}
impl Row {
    pub fn columns(&self, verbose: bool, now: SystemTime) -> [String; 6] {
        let app = if verbose {
            format!("{} ({})", self.process, self.pid.unwrap_or_default())
        } else {
            self.process.clone()
        };
        let host = if verbose || self.protocol == "UDP" {
            format!("{}  {}", self.target, self.protocol)
        } else {
            self.target.clone()
        };
        let status = if self.state.is_empty() {
            duration(now.duration_since(self.at).unwrap_or_default().as_secs())
        } else {
            self.state.clone()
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
        if verbose {
            s.push_str(&format!("  {} → {}", self.source, self.destination));
        }
        s
    }
}
#[derive(Default)]
pub struct Monitor {
    pub rows: Vec<Row>,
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
    pub processed: u64,
    pub failed: u64,
    pub blocked: u64,
    pub routed: bool,
    pub now: Option<SystemTime>,
    pub log: VecDeque<(u8, String)>,
    pub scroll: gpui::UniformListScrollHandle,
    last: Option<(Instant, [u64; 2])>,
    base: [u64; 2],
    base_counts: [u64; 3],
    started: Option<Instant>,
    seen: HashMap<u64, bool>,
}
impl Monitor {
    pub fn selected(&self) -> Option<&Row> {
        self.rows.iter().find(|r| Some(r.id) == self.selected)
    }
    pub fn reset(&mut self, bytes: [u64; 2], counts: [u64; 3]) {
        self.base = bytes;
        self.base_counts = counts;
        self.last = Some((Instant::now(), bytes));
        self.totals = [0; 2];
        self.processed = 0;
        self.failed = 0;
        self.blocked = 0;
        self.rates = [0; 2];
        self.samples.clear();
        self.started = Some(Instant::now());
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
    pub fn push(&mut self, at: SystemTime, level: u8, text: String) {
        let time = display_time(
            at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
            true,
        );
        self.log.push_back((level, format!("[{time}]  {text}")));
        if self.log.len() > 3000 {
            self.log.pop_front();
        }
        self.scroll.scroll_to_bottom();
    }
    pub fn sort_rows(&mut self) {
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
        }
    }
}
impl RelayApp {
    pub fn reset_statistics(&mut self) {
        let (b, n, f, k) = self.rule_engine.totals();
        let raw = if self.monitor.routed {
            b
        } else {
            self.network_events.bytes()
        };
        self.monitor.reset(raw, [n, f, k]);
    }
    pub fn refresh_monitor(&mut self) {
        let zh = self.state.settings.locale == Locale::ZhCn;
        let now = SystemTime::now();
        let tcp = self.observer.snapshot();
        let (events, err) = self.network_events.snapshot();
        let routed = self.rule_engine.active();
        let (b, n, f, k) = self.rule_engine.totals();
        let raw = if routed {
            b
        } else {
            self.network_events.bytes()
        };
        let failure = match self.rule_engine.status() {
            rule_engine::Status::Failed(e) => Some(e),
            _ => tcp.error.clone(),
        };
        let m = &mut self.monitor;
        if m.routed != routed {
            m.routed = routed;
            m.reset([0; 2], [0; 3]);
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
        m.sample(Instant::now(), raw, self.state.settings.layout.speed);
        let me = std::process::id();
        let mut rows = Vec::new();
        let mut taken = HashSet::new();
        if routed {
            for r in self.rule_engine.records() {
                if r.pid == Some(me) {
                    continue;
                }
                taken.insert((
                    r.pid.unwrap_or_default(),
                    r.source,
                    r.destination,
                    r.protocol,
                ));
                let block = r.route == SelectedRoute::Block;
                let action = match r.route {
                    SelectedRoute::Block => if zh { "阻止" } else { "Block" }.to_string(),
                    SelectedRoute::Direct => if zh { "直连" } else { "Direct" }.to_string(),
                    SelectedRoute::Proxy(p) => format!("{}:{} {:?}", p.host, p.port, p.protocol),
                    SelectedRoute::Chain(name, _, _) => name,
                };
                let state = r.error.clone().unwrap_or_else(|| {
                    if block {
                        if zh {
                            "已阻止"
                        } else {
                            "Blocked"
                        }
                    } else if r.ended {
                        if zh {
                            "关闭"
                        } else {
                            "Closed"
                        }
                    } else {
                        ""
                    }
                    .into()
                });
                let target = r
                    .host
                    .map(|h| format!("{h}:{}", r.destination.port()))
                    .unwrap_or_else(|| r.destination.to_string());
                rows.push(Row {
                    id: r.id,
                    flow: Some(r.id),
                    process: r.process,
                    pid: r.pid,
                    protocol: r.protocol,
                    source: r.source,
                    destination: r.destination,
                    target,
                    at: r.at,
                    state,
                    decision: format!("{} : {action}", r.name),
                    ended: r.ended,
                    failed: r.error.is_some() || block,
                    bytes: Some(r.bytes),
                });
            }
        }
        if !self.routed_only {
            let observed = if zh { "仅观察" } else { "Observed" };
            let mut by_key = HashMap::new();
            for e in events {
                let key = (e.pid, e.source, e.destination, e.protocol);
                if e.pid != me && !taken.contains(&key) {
                    by_key.insert(key, e);
                }
            }
            for t in &tcp.rows {
                let key = (t.pid, t.local, t.remote, "TCP");
                if t.pid == me || taken.contains(&key) {
                    continue;
                }
                let delta = by_key.remove(&key).map(|e| e.bytes);
                rows.push(Row {
                    id: 0,
                    flow: None,
                    process: t.process.clone(),
                    pid: Some(t.pid),
                    protocol: "TCP",
                    source: t.local,
                    destination: t.remote,
                    target: t.remote.to_string(),
                    decision: observed.into(),
                    state: match t.state {
                        "ESTABLISHED" => "",
                        "CLOSED" if zh => "关闭",
                        v => v,
                    }
                    .into(),
                    ended: t.ended,
                    failed: false,
                    at: t.first_seen,
                    bytes: delta,
                });
            }
            for e in by_key.into_values() {
                let ended = now.duration_since(e.at).unwrap_or_default() > Duration::from_secs(5);
                rows.push(Row {
                    id: 0,
                    flow: None,
                    process: e.process,
                    pid: Some(e.pid),
                    source: e.source,
                    destination: e.destination,
                    protocol: e.protocol,
                    target: e.destination.to_string(),
                    decision: observed.into(),
                    state: if ended { "—" } else { "ETW" }.into(),
                    ended,
                    failed: false,
                    at: e.first,
                    bytes: Some(e.bytes),
                });
            }
        }
        rows.sort_unstable_by_key(|r| (r.at, r.source, r.destination));
        let mut seen = HashMap::with_capacity(rows.len());
        m.active = 0;
        for r in &mut rows {
            if r.process.is_empty() {
                r.process = format!("PID {}", r.pid.unwrap_or_default());
            }
            if r.flow.is_none() {
                let mut hash = DefaultHasher::new();
                (r.pid, r.source, r.destination, r.at, r.protocol).hash(&mut hash);
                r.id = hash.finish() | (1 << 63);
            }
            if !r.ended && (!routed || r.flow.is_some()) {
                m.active += 1;
            }
            let old = m.seen.get(&r.id);
            if old != Some(&r.ended) {
                if old.is_none() && !routed {
                    m.processed += 1;
                }
                let level = if r.failed {
                    0
                } else if routed && r.flow.is_none() {
                    2
                } else {
                    1
                };
                let event = if r.failed {
                    "!"
                } else if r.ended {
                    "−"
                } else {
                    "+"
                };
                m.push(
                    if old.is_none() { r.at } else { now },
                    level,
                    format!(
                        "{event}  {} ({})  {}  {}  {}  {}",
                        r.process,
                        r.pid.unwrap_or_default(),
                        r.target,
                        r.protocol,
                        r.decision,
                        r.state
                    ),
                );
                m.push(now, 3, r.line(true));
            }
            seen.insert(r.id, r.ended);
        }
        m.seen = seen;
        if routed {
            m.processed = n.saturating_sub(m.base_counts[0]);
            m.failed = f.saturating_sub(m.base_counts[1]);
            m.blocked = k.saturating_sub(m.base_counts[2]);
        }
        rows.reverse();
        rows.sort_by_key(|r| r.ended);
        m.rows = rows;
        m.sort_rows();
        if m.selected().is_none() {
            m.selected = None;
        }
    }
}
