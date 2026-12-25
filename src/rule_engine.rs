use crate::flow_router::{FlowPolicy, SelectedRoute};
use crate::model::{AppState, ChainKind, ProxyEndpoint};
use crate::traffic::{Counters, Meter};
use anyhow::{ensure, Context as _, Result};
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex, RwLock},
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime},
};
use tun2proxy::CancellationToken;

#[cfg(windows)]
pub(crate) const RULE_MTU: u16 = 1500;

pub(crate) const SESSION_LIMIT: usize = 8192;
const TCP_IDLE: Duration = Duration::from_secs(300);

#[derive(Debug, thiserror::Error)]
#[error("{0} transfer")]
pub(crate) struct Transfer(pub &'static str);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndReason {
    ProxyLoop,
    Idle,
    Cancelled,
    Interrupted(Interruption, String),
    Failure(Failure, String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interruption {
    Reset,
    ClientClosed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    ConnectTimeout,
    TransferTimeout,
    Refused,
    Reset,
    Aborted,
    Unreachable,
    Other,
}

impl EndReason {
    fn from_error(error: anyhow::Error, meter: &Meter) -> Self {
        use crate::traffic::{IoFailure, Operation};
        use std::io::ErrorKind;
        if error.is::<crate::traffic::LocalIdle>() {
            return Self::Idle;
        }
        let kind = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .map(std::io::Error::kind);
        // Only TCP payload forwarding qualifies. A handshake, UDP error or
        // unanswered reset still counts as a failure.
        if matches!(error.downcast_ref::<Transfer>(), Some(Transfer("TCP"))) {
            let [sent, received] = meter.read();
            let interruption = match kind {
                Some(ErrorKind::ConnectionReset) if sent > 0 && received > 0 => {
                    Some(Interruption::Reset)
                }
                Some(ErrorKind::BrokenPipe)
                    if matches!(
                        meter.failure(),
                        Some(IoFailure {
                            upstream: false,
                            operation: Operation::Write,
                            ..
                        })
                    ) =>
                {
                    Some(Interruption::ClientClosed)
                }
                _ => None,
            };
            if let Some(cause) = interruption {
                return Self::Interrupted(cause, format!("{error:#}"));
            }
        }
        let failure =
            if kind == Some(ErrorKind::TimedOut) || error.is::<tokio::time::error::Elapsed>() {
                if error.is::<Transfer>() {
                    Failure::TransferTimeout
                } else {
                    Failure::ConnectTimeout
                }
            } else {
                match kind {
                    Some(ErrorKind::ConnectionRefused) => Failure::Refused,
                    Some(ErrorKind::ConnectionReset) => Failure::Reset,
                    Some(ErrorKind::ConnectionAborted) => Failure::Aborted,
                    Some(ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable) => {
                        Failure::Unreachable
                    }
                    _ => Failure::Other,
                }
            };
        Self::Failure(failure, format!("{error:#}"))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Off,
    Starting,
    Running,
    Stopping,
    Failed(String),
}

#[derive(Clone)]
pub struct FlowRecord {
    pub at: SystemTime,
    pub process: String,
    pub executable: Option<std::sync::Arc<str>>,
    pub pid: Option<u32>,
    pub destination: SocketAddr,
    pub observed_destination: SocketAddr,
    pub source: SocketAddr,
    pub host: Option<String>,
    pub inferred: bool,
    pub protocol: &'static str,
    pub rule: Option<u32>,
    pub route: SelectedRoute,
    pub end_reason: Option<EndReason>,
    pub ended: bool,
    pub id: u64,
    pub name: String,
    pub closed_at: Option<SystemTime>,
    pub(crate) meter: Meter,
    cancel: Option<CancellationToken>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub processed: u64,
    pub failed: u64,
    pub interrupted: u64,
    pub blocked: u64,
}

#[derive(Default)]
struct History {
    counts: Counts,
    total: Arc<Counters>,
    rows: BTreeMap<u64, Arc<FlowRecord>>,
    overload: u64,
    last_report: Option<Instant>,
    closed: VecDeque<u64>,
}

impl History {
    fn admit(history: &Events, active: usize) -> bool {
        if active < SESSION_LIMIT {
            return true;
        }
        let mut h = history.lock().unwrap();
        h.overload += 1;
        h.counts.processed += 1;
        h.counts.blocked += 1;
        false
    }
    fn start(&mut self, mut row: FlowRecord) -> u64 {
        self.counts.processed += 1;
        row.id = self.counts.processed;
        if row.ended {
            self.counts.blocked += 1;
            self.closed.push_back(row.id);
        }
        self.rows.insert(row.id, Arc::new(row));
        self.trim();
        self.counts.processed
    }
    fn trim(&mut self) {
        while self.closed.len() > 2000 {
            if let Some(id) = self.closed.pop_front() {
                self.rows.remove(&id);
            }
        }
    }
    fn finish(&mut self, id: u64, result: Result<()>) {
        if let Some(row) = self.rows.get_mut(&id).filter(|row| !row.ended) {
            let row = Arc::make_mut(row);
            let cancelled = row.cancel.take().is_some_and(|c| c.is_cancelled());
            row.ended = true;
            row.closed_at = Some(SystemTime::now());
            row.end_reason = match result {
                Err(error) => Some(EndReason::from_error(error, &row.meter)),
                Ok(()) if cancelled => Some(EndReason::Cancelled),
                Ok(()) => None,
            };
            match row.end_reason {
                Some(EndReason::Failure(..)) => self.counts.failed += 1,
                Some(EndReason::Interrupted(..)) => self.counts.interrupted += 1,
                _ => {}
            }
            self.closed.push_back(id);
            self.trim();
        }
    }
}

pub const RULES_ADDRESS: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 18, 0, 1);

pub struct RuleEngine {
    policy: Policy,
    status: Arc<Mutex<Status>>,
    history: Arc<Mutex<History>>,
    stop: CancellationToken,
    worker: Option<JoinHandle<()>>,
}

impl RuleEngine {
    pub fn new(state: &AppState) -> Self {
        let stop = CancellationToken::new();
        Self {
            policy: Arc::new(RwLock::new(ActivePolicy {
                rules: Arc::new(FlowPolicy::new(state)),
                udp: stop.child_token(),
            })),
            status: Arc::new(Mutex::new(Status::Off)),
            history: Default::default(),
            stop,
            worker: None,
        }
    }
    pub fn update(&self, state: &AppState) {
        let rules = Arc::new(FlowPolicy::new(state));
        let mut current = self.policy.write().unwrap();
        if current.rules.udp != rules.udp {
            // Rotate the UDP generation atomically with the policy, including
            // requests still waiting for owner lookup. Leave TCP untouched.
            current.udp.cancel();
            current.udp = self.stop.child_token();
        }
        current.rules = rules;
    }
    pub fn status(&self) -> Status {
        self.status.lock().unwrap().clone()
    }
    pub fn active(&self) -> bool {
        matches!(
            self.status(),
            Status::Starting | Status::Running | Status::Stopping
        )
    }
    pub fn take_overload(&self, now: Instant, running: bool) -> u64 {
        let mut history = self.history.lock().unwrap();
        if !running {
            history.last_report = None;
        } else if history.overload == 0
            || history
                .last_report
                .is_some_and(|last| now.duration_since(last) < Duration::from_secs(10))
        {
            return 0;
        } else {
            history.last_report = Some(now);
        }
        std::mem::take(&mut history.overload)
    }
    pub fn records(&self) -> Vec<Arc<FlowRecord>> {
        self.history
            .lock()
            .unwrap()
            .rows
            .values()
            .rev()
            .cloned()
            .collect()
    }
    pub fn totals(&self) -> ([u64; 2], Counts) {
        let h = self.history.lock().unwrap();
        (h.total.read(), h.counts)
    }
    pub fn disconnect(&self, id: u64) -> bool {
        if let Some(r) = self
            .history
            .lock()
            .unwrap()
            .rows
            .get(&id)
            .filter(|r| !r.ended)
        {
            if let Some(cancel) = &r.cancel {
                cancel.cancel();
            }
            true
        } else {
            false
        }
    }
    pub fn start(&mut self) -> Result<()> {
        ensure!(!self.active(), "Rule routing is already active");
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.stop = CancellationToken::new();
        self.policy.write().unwrap().udp = self.stop.child_token();
        let stop = self.stop.clone();
        let status = self.status.clone();
        let policy = self.policy.clone();
        let history = self.history.clone();
        *status.lock().unwrap() = Status::Starting;
        let worker = std::thread::Builder::new()
            .name("relay-rule-engine".into())
            .spawn(move || {
                let result =
                    crate::network_worker::run(run(policy, history.clone(), status.clone(), stop));
                {
                    let mut history = history.lock().unwrap();
                    let active: Vec<_> = history
                        .rows
                        .values()
                        .filter(|r| !r.ended)
                        .map(|r| r.id)
                        .collect();
                    for id in active {
                        history.finish(id, Ok(()));
                    }
                }
                *status.lock().unwrap() = match result {
                    Ok(()) => Status::Off,
                    Err(error) => Status::Failed(format!("{error:#}")),
                };
            });
        match worker {
            Ok(worker) => {
                self.worker = Some(worker);
                Ok(())
            }
            Err(error) => {
                *self.status.lock().unwrap() = Status::Failed(error.to_string());
                Err(error.into())
            }
        }
    }
    pub fn stop(&self) {
        let mut state = self.status.lock().unwrap();
        if matches!(*state, Status::Starting | Status::Running) {
            *state = Status::Stopping;
            self.stop.cancel();
        }
    }
}

impl Drop for RuleEngine {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct ActivePolicy {
    rules: Arc<FlowPolicy>,
    udp: CancellationToken,
}
type Policy = Arc<RwLock<ActivePolicy>>;
type Events = Arc<Mutex<History>>;

#[cfg(windows)]
async fn run_session(
    history: &Events,
    id: u64,
    cancel: &CancellationToken,
    forward: impl std::future::Future<Output = Result<()>>,
) {
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(()),
        result = forward => result,
    };
    history.lock().unwrap().finish(id, result);
}

#[cfg(not(windows))]
async fn run(_: Policy, _: Events, _: Arc<Mutex<Status>>, _: CancellationToken) -> Result<()> {
    anyhow::bail!("System rule routing requires Windows")
}

#[cfg(windows)]
async fn run(
    policy: Policy,
    history: Events,
    status: Arc<Mutex<Status>>,
    stop: CancellationToken,
) -> Result<()> {
    use crate::transparent_net::{CaptureRoutes, Egress};
    use ipstack::{IpStack, IpStackConfig, IpStackStream};
    use tun::AbstractDevice;

    let egress = Arc::new(Egress::snapshot()?);
    let dll = std::env::current_exe()?.with_file_name("wintun.dll");
    ensure!(dll.is_file(), "Missing wintun.dll beside relay.exe");
    let mut config = tun::Configuration::default();
    // Do not specify a destination: the Windows tun backend would install a default route.
    config
        .tun_name(format!("Relay Rules {:016x}", rand::random::<u64>()))
        .address(RULES_ADDRESS)
        .netmask((255, 255, 255, 255))
        .mtu(RULE_MTU)
        .up()
        .platform_config(|cfg| {
            cfg.wintun_file(dll);
            cfg.wait_for_interfaces(
                true,
                egress.default_family(true),
                std::time::Duration::from_secs(5),
            );
        });
    let device = tun::create_as_async(&config).context(
        "无法创建 Wintun 网卡，请以管理员身份打开 RelayN / Start RelayN as administrator",
    )?;
    if stop.is_cancelled() {
        return Ok(());
    }
    let index: u32 = device.tun_index()?.try_into()?;
    let mut settings = IpStackConfig::default();
    settings.mtu(RULE_MTU)?;
    let mut tcp = ipstack::TcpConfig::default();
    tcp.timeout = TCP_IDLE;
    settings.with_tcp_config(tcp);
    let mut stack = IpStack::new(settings, egress.unicast_device(device));
    let _routes = CaptureRoutes::install(index, &egress)?;
    {
        let mut state = status.lock().unwrap();
        if stop.is_cancelled() {
            return Ok(());
        }
        *state = Status::Running;
    }
    let mut sessions = tokio::task::JoinSet::new();
    let owners = Arc::new(crate::observer::lookup::Lookup::new());
    let total = history.lock().unwrap().total.clone();
    let dns = Arc::new(crate::flow_dns::DnsHints::default());
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                if let Err(error) = result {
                    tracing::error!(%error, "rule-routing session task failed");
                }
            },
            connection = stack.accept() => {
                let connection = connection?;
                let protocol = match connection {
                    IpStackStream::Tcp(_) => "TCP", IpStackStream::Udp(_) => "UDP", _ => continue,
                };
                let src = connection.local_addr();
                let dst = connection.peer_addr();
                if protocol == "UDP" && egress.udp_senders.contains(src, dst) {
                    continue;
                }
                if !History::admit(&history,sessions.len()) {continue;}
                let (policy,cancel) = {
                    let current = policy.read().unwrap();
                    let parent = if protocol=="UDP" {&current.udp} else {&stop};
                    (current.rules.clone(),parent.child_token())
                };
                let egress = egress.clone();
                let history = history.clone();
                let dns = dns.clone();
                let owners = owners.clone();
                let total = total.clone();
                sessions.spawn(async move {
                    let owner = tokio::select! {
                        _ = cancel.cancelled() => return,
                        result = owners.owner(src, dst, protocol=="UDP") => result,
                    };
                    let (pid, process, src, dst) = owner.map_or((None, String::new(), src, dst),
                        |(id, name, local, remote)| (Some(id), name, local, remote));
                    let mut connection = connection;
                    let (visible, prefix) = match &mut connection {
                        IpStackStream::Tcp(tcp) => tokio::select! {
                            _ = cancel.cancelled() => return,
                            result = policy.inspect_tcp(tcp, &process,pid, dst.port()) => result,
                        },
                        _ => (None,Vec::new()),
                    };
                    // DNS observations are hints for policy and display only.
                    // Never substitute an inferred name for the original destination.
                    let hint = if visible.is_none() && dst.port() != 53 {
                        dns.lookup(dst.ip(), std::time::Instant::now())
                    } else { None };
                    let (rule, mut route) = policy.select_observed(&process, pid, visible.as_deref(),
                        hint.as_deref(), dst, protocol=="UDP");
                    let recursive = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return,
                        recursive = owners.prevent_loop(pid,&mut route) => recursive,
                    };
                    // Retain the original endpoint for matching Windows observer rows.
                    let observed_destination = dst;
                    let dst = if route == SelectedRoute::Direct {
                        egress.captured_destination(dst, index)
                    } else {
                        dst
                    };
                    let inferred = hint.is_some();
                    let host = visible.clone().or(hint);
                    let (process,executable)=crate::observer::split_executable(process);
                    let remote_dns=policy.resolve_remotely(visible.as_deref());
                    let meter=Meter::new(total);
                    let blocked = route == SelectedRoute::Block;
                    let id = history.lock().unwrap().start(FlowRecord { id:0, at:SystemTime::now(),
                        process,executable, pid, source:src, destination:dst, observed_destination, host, inferred, protocol, rule,
                        route:route.clone(), end_reason:recursive.then_some(EndReason::ProxyLoop), ended:blocked, name:policy.rule_name(rule), closed_at:blocked.then(SystemTime::now),
                        cancel:(!blocked).then(||cancel.clone()),meter:meter.clone() });
                    if blocked { return; }
                    let run=async { match connection {
                        IpStackStream::Tcp(mut client) => forward_tcp(&mut client, prefix, dst, visible, route, remote_dns, &egress,&meter).await,
                        IpStackStream::Udp(client) => crate::rule_udp::forward(client,dst,route,&egress,&meter,&dns).await,
                        _ => unreachable!(),
                    }};
                    run_session(&history, id, &cancel, run).await;
                });
            }
        }
    }
    while let Some(result) = sessions.join_next().await {
        if let Err(error) = result {
            tracing::error!(%error, "rule-routing session task failed during shutdown");
        }
    }
    Ok(())
}

#[cfg(windows)]
async fn forward_tcp(
    client: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    prefix: Vec<u8>,
    dst: SocketAddr,
    host: Option<String>,
    route: SelectedRoute,
    remote_dns: bool,
    egress: &crate::transparent_net::Egress,
    meter: &Meter,
) -> Result<()> {
    use crate::flow_router::{negotiate, negotiate_stream, try_destination_candidates, Socket};
    async fn dial(
        egress: &crate::transparent_net::Egress,
        p: &ProxyEndpoint,
    ) -> Result<tokio::net::TcpStream> {
        let mut last = anyhow::anyhow!("No proxy address");
        for addr in tokio::net::lookup_host((p.host.as_str(), p.port)).await? {
            match egress.tcp(addr).await {
                Ok(s) => return Ok(s),
                Err(e) => last = e.into(),
            }
        }
        Err(last)
    }
    let target = host.unwrap_or_else(|| dst.ip().to_string());
    // Include resolution, all addresses and every chain member in the same budget.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let connect = async {
        let candidates = if !remote_dns
            && target.parse::<std::net::IpAddr>().is_err()
            && !matches!(&route, SelectedRoute::Direct | SelectedRoute::Block)
        {
            let mut candidates = Vec::new();
            for address in tokio::net::lookup_host((target.as_str(), dst.port())).await? {
                let candidate = address.ip().to_string();
                if !candidates.contains(&candidate) {
                    candidates.push(candidate);
                }
            }
            anyhow::ensure!(
                !candidates.is_empty(),
                "No destination address was resolved"
            );
            candidates
        } else {
            vec![target]
        };
        try_destination_candidates(candidates, |target| {
            let route = route.clone();
            async move {
                let io: Socket = match route {
                    SelectedRoute::Block => anyhow::bail!("Blocked"),
                    SelectedRoute::Direct => Box::new(egress.tcp(dst).await?),
                    SelectedRoute::Proxy(p) => {
                        negotiate(dial(egress, &p).await?, &p, &target, dst.port(), true).await?
                    }
                    SelectedRoute::Chain(_, ChainKind::Sequential, nodes) => {
                        let mut io: Socket = Box::new(dial(egress, &nodes[0]).await?);
                        for (i, node) in nodes.iter().enumerate() {
                            let (host, port, dns) = nodes
                                .get(i + 1)
                                .map_or((target.as_str(), dst.port(), true), |p| {
                                    (p.host.as_str(), p.port, true)
                                });
                            io = negotiate_stream(io, node, host, port, dns).await?;
                        }
                        io
                    }
                    SelectedRoute::Chain(_, _, nodes) => {
                        let mut last = anyhow::anyhow!("No available proxies");
                        let mut nodes = nodes.into_iter();
                        while let Some(p) = nodes.next() {
                            let remaining =
                                deadline.saturating_duration_since(tokio::time::Instant::now());
                            let budget =
                                (remaining / (nodes.len() as u32 + 1)).min(Duration::from_secs(5));
                            let attempt = async {
                                negotiate(dial(egress, &p).await?, &p, &target, dst.port(), true)
                                    .await
                            };
                            match tokio::time::timeout(budget, attempt).await {
                                Ok(Ok(io)) => return Ok(io),
                                Ok(Err(e)) => last = e,
                                Err(e) => last = e.into(),
                            }
                        }
                        return Err(last);
                    }
                };
                Ok::<_, anyhow::Error>(io)
            }
        })
        .await
    };
    let mut upstream = tokio::time::timeout_at(deadline, connect)
        .await
        .context("TCP connection timed out during resolution or handshake")
        .and_then(|result| result)
        .inspect_err(|_| meter.record_failure(true, crate::traffic::Operation::Connect))?;
    meter
        .relay(client, &mut upstream, &prefix, dst.port() == 53)
        .await
        .context(Transfer("TCP"))?;
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::model::{Health, PortRange, ProxyEndpoint, ProxyProtocol, RouteAction, RouteRule};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn timeout_cause_survives_context_and_localization() {
        let timeout = || anyhow::Error::from(std::io::Error::from_raw_os_error(10060));
        let meter = Meter::default();
        assert!(matches!(EndReason::from_error(timeout(), &meter),
            EndReason::Failure(Failure::ConnectTimeout, detail) if detail.contains("10060")));
        assert!(matches!(
            EndReason::from_error(timeout().context(Transfer("TCP")), &meter),
            EndReason::Failure(Failure::TransferTimeout, _)
        ));
        let deadline = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .context("handshake")
            .unwrap_err();
        assert!(matches!(
            EndReason::from_error(deadline, &meter),
            EndReason::Failure(Failure::ConnectTimeout, _)
        ));
        assert_eq!(
            EndReason::from_error(
                anyhow::Error::new(crate::traffic::LocalIdle).context(Transfer("TCP")),
                &meter
            ),
            EndReason::Idle
        );
    }

    #[test]
    fn interruption_requires_tcp_transfer_and_specific_io_evidence() {
        use crate::traffic::Operation;
        use std::io::{Error, ErrorKind};
        let reset = || anyhow::Error::from(Error::from_raw_os_error(10054));
        for (sent, received) in [(0, 0), (41, 0), (0, 20), (17, 29)] {
            let meter = Meter::default();
            meter.sent(sent);
            meter.received(received);
            let reason = EndReason::from_error(reset().context(Transfer("TCP")), &meter);
            if sent > 0 && received > 0 {
                assert!(
                    matches!(reason, EndReason::Interrupted(Interruption::Reset, d) if d.contains("10054"))
                );
            } else {
                assert!(matches!(reason, EndReason::Failure(Failure::Reset, _)));
            }
            for e in [reset(), reset().context(Transfer("UDP"))] {
                assert!(matches!(
                    EndReason::from_error(e, &meter),
                    EndReason::Failure(Failure::Reset, _)
                ));
            }
        }
        for (upstream, op, interrupted) in [
            (false, Operation::Write, true),
            (true, Operation::Write, false),
            (false, Operation::Read, false),
        ] {
            let meter = Meter::default();
            meter.record_failure(upstream, op);
            let error =
                anyhow::Error::from(Error::new(ErrorKind::BrokenPipe, "TCP connection closed"))
                    .context(Transfer("TCP"));
            let reason = EndReason::from_error(error, &meter);
            assert_eq!(
                matches!(reason, EndReason::Interrupted(Interruption::ClientClosed, ref d) if d.contains("TCP connection closed")),
                interrupted
            );
        }
    }

    #[test]
    fn reset_and_abort_keep_their_windows_error_details() {
        for (code, expected) in [(10054, Failure::Reset), (10053, Failure::Aborted)] {
            let error = anyhow::Error::from(std::io::Error::from_raw_os_error(code))
                .context(Transfer("TCP"));
            let detail = format!("{error:#}");
            assert!(detail.contains(&code.to_string()));
            assert_eq!(
                EndReason::from_error(error, &Meter::default()),
                EndReason::Failure(expected, detail)
            );
        }
    }

    #[tokio::test]
    async fn user_disconnect_closes_session_without_counting_a_failure() -> Result<()> {
        let engine = RuleEngine::new(&AppState::default());
        for disconnect in [true, false] {
            let cancel = CancellationToken::new();
            let id = engine.history.lock().unwrap().start(FlowRecord {
                executable: None,
                id: 0,
                at: SystemTime::now(),
                process: "sample".into(),
                pid: Some(123),
                source: "127.0.0.1:12345".parse()?,
                destination: "192.0.2.1:443".parse()?,
                observed_destination: "192.0.2.1:443".parse()?,
                host: None,
                inferred: false,
                protocol: "TCP",
                rule: None,
                route: SelectedRoute::Direct,
                name: "Default".into(),
                end_reason: None,
                ended: false,
                closed_at: None,
                meter: Meter::default(),
                cancel: Some(cancel.clone()),
            });
            if disconnect {
                assert!(engine.disconnect(id));
                run_session(&engine.history, id, &cancel, std::future::pending()).await;
            } else {
                run_session(&engine.history, id, &cancel, async {
                    anyhow::bail!("network error")
                })
                .await;
            }
            let record = &engine.records()[0];
            assert!(record.ended && record.closed_at.is_some());
            assert_eq!(
                record.end_reason,
                Some(if disconnect {
                    EndReason::Cancelled
                } else {
                    EndReason::Failure(Failure::Other, "network error".into())
                })
            );
            assert_eq!(engine.totals().1.failed, u64::from(!disconnect));
        }
        Ok(())
    }

    #[tokio::test]
    async fn engine_stop_cancels_child_sessions_and_finishes_their_records() -> Result<()> {
        let engine = RuleEngine::new(&AppState::default());
        let engine_stop = CancellationToken::new();
        let session_stop = engine_stop.child_token();
        let id = engine.history.lock().unwrap().start(FlowRecord {
            executable: None,
            id: 0,
            at: SystemTime::now(),
            process: "sample".into(),
            pid: Some(123),
            source: "127.0.0.1:12345".parse()?,
            destination: "192.0.2.1:443".parse()?,
            observed_destination: "192.0.2.1:443".parse()?,
            host: None,
            inferred: false,
            protocol: "TCP",
            rule: None,
            route: SelectedRoute::Direct,
            name: "Default".into(),
            end_reason: None,
            ended: false,
            closed_at: None,
            meter: Meter::default(),
            cancel: Some(session_stop.clone()),
        });

        engine_stop.cancel();
        run_session(&engine.history, id, &session_stop, std::future::pending()).await;

        let record = &engine.records()[0];
        assert!(record.ended && record.closed_at.is_some());
        assert_eq!(record.end_reason, Some(EndReason::Cancelled));
        assert_eq!(engine.totals().1.failed, 0);
        Ok(())
    }

    #[test]
    fn overload_drops_only_new_sessions_and_coalesces_reports() {
        let engine = RuleEngine::new(&AppState::default());
        assert!(History::admit(&engine.history, SESSION_LIMIT - 1));
        for _ in 0..100 {
            assert!(!History::admit(&engine.history, SESSION_LIMIT));
        }
        let now = Instant::now();
        assert_eq!(engine.take_overload(now, true), 100);
        assert_eq!(engine.take_overload(now, true), 0);
        assert!(engine.records().is_empty());
        assert_eq!(
            engine.totals().1,
            Counts {
                processed: 100,
                blocked: 100,
                ..Default::default()
            }
        );
        assert!(History::admit(&engine.history, 0));
        for n in 1..20 {
            assert!(!History::admit(&engine.history, SESSION_LIMIT));
            assert_eq!(
                engine.take_overload(now + Duration::from_millis(n * 500), true),
                0
            );
        }
        let next = now + Duration::from_secs(10);
        assert_eq!(engine.take_overload(next, true), 19);
        assert!(!History::admit(&engine.history, SESSION_LIMIT));
        assert_eq!(engine.take_overload(next, false), 1);
        assert_eq!(engine.take_overload(next, false), 0);
        assert!(!History::admit(&engine.history, SESSION_LIMIT));
        assert_eq!(engine.take_overload(next, true), 1);
    }

    #[test]
    fn udp_mode_change_only_retires_old_udp_sessions() {
        let mut state = AppState::default();
        let engine = RuleEngine::new(&state);
        let tcp = engine.stop.child_token();
        let old = engine.policy.read().unwrap().udp.child_token();
        engine.update(&state);
        assert!(!old.is_cancelled());
        state.settings.toggle_udp();
        engine.update(&state);
        assert!(old.is_cancelled() && !tcp.is_cancelled());
        let new = engine.policy.read().unwrap().udp.child_token();
        assert!(!new.is_cancelled());
        engine.stop.cancel();
        assert!(new.is_cancelled() && tcp.is_cancelled());
    }

    fn sample_record(cancel: CancellationToken) -> FlowRecord {
        FlowRecord {
            executable: None,
            id: 0,
            at: SystemTime::now(),
            process: "sample".into(),
            pid: None,
            source: "127.0.0.1:12345".parse().unwrap(),
            destination: "192.0.2.1:443".parse().unwrap(),
            observed_destination: "192.0.2.1:443".parse().unwrap(),
            host: None,
            inferred: false,
            protocol: "TCP",
            rule: None,
            route: SelectedRoute::Direct,
            end_reason: None,
            ended: false,
            closed_at: None,
            name: "Default".into(),
            meter: Meter::default(),
            cancel: Some(cancel),
        }
    }

    #[cfg(feature = "ui-tests")]
    #[test]
    fn refresh_reuses_unchanged_rows_and_updates_bytes_language_and_closures() {
        use gpui::prelude::*;
        let mut test = gpui::HeadlessAppContext::with_platform(
            gpui_platform::current_text_system(),
            Arc::new(()),
            gpui_platform::current_headless_renderer,
        );
        test.update(|cx| {
            cx.new(crate::desktop_tests::fixture).update(cx, |app, _| {
                app.state.settings.locale = crate::model::Locale::ZhCn;
                app.monitor = Default::default();
                *app.rule_engine.status.lock().unwrap() = Status::Running;
                {
                    let mut h = app.rule_engine.history.lock().unwrap();
                    for port in 10000..14000 {
                        let mut r = sample_record(CancellationToken::new());
                        r.source.set_port(port);
                        h.start(r);
                    }
                }
                app.refresh_monitor();
                assert_eq!(app.monitor.active, 4000);
                let current = |a: &crate::RelayApp| {
                    a.monitor
                        .rows
                        .iter()
                        .find(|r| r.id == 1)
                        .unwrap()
                        .target
                        .as_ptr()
                };
                let ptr = current(app);
                let log = app.monitor.log.back().cloned();
                app.rule_engine.history.lock().unwrap().rows[&1]
                    .meter
                    .sent(400);
                let start = std::time::Instant::now();
                for _ in 0..20 {
                    app.refresh_monitor();
                }
                eprintln!("4000 active flows, 20 refreshes: {:?}", start.elapsed());
                assert_eq!(ptr, current(app));
                assert_eq!(log, app.monitor.log.back().cloned());
                let r = app.monitor.rows.iter().find(|r| r.id == 1).unwrap();
                assert_eq!(r.bytes, Some([400, 0]));
                assert!(r.decision.contains("直连"));
                app.state.settings.locale = crate::model::Locale::En;
                app.refresh_monitor();
                assert!(app
                    .monitor
                    .rows
                    .iter()
                    .all(|r| r.decision.contains("Direct")));
                app.rule_engine.history.lock().unwrap().finish(1, Ok(()));
                app.refresh_monitor();
                assert_eq!(app.monitor.active, 3999);
                let row = app.monitor.rows.iter().find(|r| r.id == 1).unwrap();
                assert_eq!(row.state, "Closed");
                assert!(row.closed_at.is_some());
            })
        });
    }

    #[test]
    fn history_retires_only_finished_connections() -> Result<()> {
        let engine = RuleEngine::new(&AppState::default());
        let mut oldest = None;
        for index in 0..2001 {
            let cancel = CancellationToken::new();
            if index == 0 {
                oldest = Some(cancel.clone());
            }
            engine.history.lock().unwrap().start(sample_record(cancel));
        }
        let oldest = oldest.unwrap();
        assert!(!oldest.is_cancelled());
        let snapshot = engine.records();
        assert_eq!(snapshot.len(), 2001);
        assert!(Arc::ptr_eq(&snapshot[0], &engine.records()[0]));
        engine
            .history
            .lock()
            .unwrap()
            .finish(2, Err(crate::traffic::LocalIdle.into()));
        assert_eq!(engine.totals().1.failed, 0);
        assert_eq!(
            engine.history.lock().unwrap().rows[&2].end_reason,
            Some(EndReason::Idle)
        );
        {
            let mut history = engine.history.lock().unwrap();
            let meter = &history.rows[&4].meter;
            meter.sent(1700);
            meter.received(2000);
            let reset = anyhow::Error::from(std::io::Error::from_raw_os_error(10054))
                .context(Transfer("TCP"));
            history.finish(4, Err(reset));
            history.finish(4, Err(anyhow::anyhow!("duplicate")));
            assert_eq!(history.counts.interrupted, 1);
            assert_eq!(history.counts.failed, 0);
        }
        for id in 3..=2001 {
            engine.history.lock().unwrap().finish(id, Ok(()));
        }
        assert!(!snapshot[0].ended);
        assert!(engine.records()[0].ended);
        assert!(engine.history.lock().unwrap().rows[&3].cancel.is_none());
        assert_eq!(engine.history.lock().unwrap().rows[&3].end_reason, None);
        assert!(engine.disconnect(1));
        assert!(oldest.is_cancelled());
        engine
            .history
            .lock()
            .unwrap()
            .finish(1, Err(anyhow::anyhow!("late error")));
        assert_eq!(engine.totals().1.failed, 1);
        assert_eq!(engine.totals().1.interrupted, 1);
        assert_eq!(engine.records().len(), 2000);
        Ok(())
    }

    #[tokio::test]
    async fn tcp_failover_reaches_seventh_proxy_after_six_handshake_timeouts() -> Result<()> {
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let node = ProxyEndpoint {
            id: "test".into(),
            name: "test".into(),
            host: "127.0.0.1".into(),
            port: proxy.local_addr()?.port(),
            protocol: ProxyProtocol::Http,
            enabled: true,
            username: None,
            password_ref: None,
            latency_ms: None,
            health: Health::Unknown,
        };
        let serve = async {
            for _ in 0..6 {
                let (mut stalled, _) = proxy.accept().await?;
                let mut request = Vec::new();
                stalled.read_to_end(&mut request).await?;
                assert!(request.starts_with(b"CONNECT "));
            }
            let (mut healthy, _) = proxy.accept().await?;
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(healthy.read_u8().await?);
            }
            healthy.write_all(b"HTTP/1.1 200 OK\r\n\r\nok").await?;
            Ok(())
        };
        let egress = crate::transparent_net::Egress::snapshot()?;
        let (mut client, mut stream) = tokio::io::duplex(64);
        client.shutdown().await?;
        let route = SelectedRoute::Chain("backup".into(), ChainKind::Failover, vec![node; 7]);
        let meter = Meter::default();
        let forward = forward_tcp(
            &mut stream,
            vec![],
            "192.0.2.1:443".parse()?,
            None,
            route,
            false,
            &egress,
            &meter,
        );
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::try_join!(serve, forward)
        })
        .await??;
        let mut reply = [0; 2];
        client.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"ok");
        Ok(())
    }

    // Exercises the actual Windows routing table. Run only in a disposable guest.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires a disposable elevated Windows guest with Wintun"]
    async fn wintun_routes_process_and_applies_live_edits() -> Result<()> {
        ensure!(
            std::env::var("RELAY_DISPOSABLE_ROUTE_TEST").as_deref() == Ok("1"),
            "Guest test not enabled"
        );
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let mut profile = AppState::default();
        let process = std::env::current_exe()?
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        profile.proxies.push(ProxyEndpoint {
            id: "local".into(),
            name: "Local test".into(),
            host: "127.0.0.1".into(),
            port: proxy.local_addr()?.port(),
            protocol: ProxyProtocol::Http,
            enabled: true,
            username: None,
            password_ref: None,
            latency_ms: None,
            health: Health::Unknown,
        });
        profile.rules.push(RouteRule {
            name: String::new(),
            id: "test".into(),
            enabled: true,
            order: 1,
            process_pattern: Some(process.clone()),
            host_pattern: Some("203.0.113.80".into()),
            ports: vec![PortRange {
                start: 21911,
                end: 21911,
            }],
            action: RouteAction::Proxy,
            proxy_id: Some("local".into()),
        });
        let mut engine = RuleEngine::new(&profile);
        engine.start()?;
        tokio::time::timeout(Duration::from_secs(45), async {
            while engine.status() == Status::Starting {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await?;
        ensure!(engine.status() == Status::Running, "{:?}", engine.status());
        let upstream = tokio::spawn(async move {
            let (mut io, _) = proxy.accept().await?;
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") && header.len() < 4096 {
                header.push(io.read_u8().await?);
            }
            ensure!(
                header.starts_with(b"CONNECT 203.0.113.80:21911 HTTP/1.1\r\n"),
                "Incorrect CONNECT destination"
            );
            io.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
            ensure!(io.read_u8().await? == 42, "Incorrect payload");
            io.write_u8(43).await?;
            Ok::<_, anyhow::Error>(())
        });
        tokio::time::timeout(Duration::from_secs(15), async {
            let mut client = TcpStream::connect("203.0.113.80:21911").await?;
            client.write_u8(42).await?;
            ensure!(
                client.read_u8().await? == 43,
                "Proxy relay payload mismatch"
            );
            upstream.await??;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("Transparent proxy request timed out")??;
        let rows = engine.records();
        ensure!(
            rows.iter().any(|r| r.pid == Some(std::process::id())
                && r.rule == Some(1)
                && matches!(&r.route, SelectedRoute::Proxy(p) if p.id=="local")),
            "Missing process-specific proxy event"
        );
        profile.rules[0].action = RouteAction::Block;
        engine.update(&profile);
        let blocked = tokio::spawn(async {
            if let Ok(mut c) = TcpStream::connect("203.0.113.80:21911").await {
                let _ = c.write_u8(7).await;
                let _ = c.read_u8().await;
            }
        });
        tokio::time::timeout(Duration::from_secs(8), async {
            while !engine
                .records()
                .iter()
                .any(|r| r.route == SelectedRoute::Block && r.rule == Some(1))
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .context("The next connection did not match the edited block rule")?;
        blocked.abort();

        // The browser connects to an IP but supplies the name and custom port
        // in Host. Check the SOCKS5 request, the original bytes and the log.
        let socks = TcpListener::bind("127.0.0.1:0").await?;
        profile.proxies[0].protocol = ProxyProtocol::Socks5;
        profile.proxies[0].port = socks.local_addr()?.port();
        profile.rules[0].action = RouteAction::Proxy;
        profile.rules[0].host_pattern = Some("web.example.test".into());
        profile.rules[0].ports.clear();
        profile.rules[0].process_pattern = None;
        engine.update(&profile);
        let request = b"GET /index HTTP/1.1\r\nHost: web.example.test:8085\r\n\r\n";
        let server = async {
            let (mut io, _) = socks.accept().await?;
            let mut greeting = [0; 3];
            io.read_exact(&mut greeting).await?;
            ensure!(greeting == [5, 1, 0], "Incorrect SOCKS5 greeting");
            io.write_all(&[5, 0]).await?;
            let mut header = [0; 5];
            io.read_exact(&mut header).await?;
            ensure!(
                header[..4] == [5, 1, 0, 3],
                "Expected a SOCKS5 domain request"
            );
            let mut domain = vec![0; usize::from(header[4])];
            io.read_exact(&mut domain).await?;
            ensure!(
                domain == b"web.example.test" && io.read_u16().await? == 8085,
                "Unexpected SOCKS5 target"
            );
            io.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).await?;
            let mut received = vec![0; request.len()];
            io.read_exact(&mut received).await?;
            ensure!(
                received == request,
                "HTTP request changed during forwarding"
            );
            io.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
            Ok::<_, anyhow::Error>(())
        };
        let browser = async {
            let mut client = TcpStream::connect("203.0.113.80:8085").await?;
            client.write_all(request).await?;
            let mut response = [0; 12];
            client.read_exact(&mut response).await?;
            ensure!(&response == b"HTTP/1.1 204", "HTTP response not relayed");
            Ok::<_, anyhow::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(12), async {
            tokio::try_join!(browser, server)
        })
        .await
        .context("Custom-port domain routing timed out")??;
        ensure!(engine.records().iter().any(|r| r.rule==Some(1)
            && r.host.as_deref() == Some("web.example.test") && r.destination.port()==8085
            && matches!(&r.route, SelectedRoute::Proxy(p) if p.id=="local" && p.protocol==ProxyProtocol::Socks5)),
            "Missing 8085 domain route event");
        engine.stop();
        tokio::time::timeout(Duration::from_secs(10), async {
            while engine.active() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await?;
        ensure!(engine.status() == Status::Off, "Stop failed");
        Ok(())
    }
}
