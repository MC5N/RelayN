use crate::flow_router::{FlowPolicy, SelectedRoute};
use crate::model::{AppState, ChainKind, ProxyEndpoint};
use crate::traffic::{Counters, Meter};
use anyhow::{ensure, Context as _, Result};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Mutex, RwLock},
    thread::JoinHandle,
    time::{Duration, SystemTime},
};
use tun2proxy::CancellationToken;

#[cfg(windows)]
pub(crate) const RULE_MTU: u16 = 1500;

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
    pub pid: Option<u32>,
    pub destination: SocketAddr,
    pub source: SocketAddr,
    pub host: Option<String>,
    pub protocol: &'static str,
    pub rule: Option<u32>,
    pub route: SelectedRoute,
    pub error: Option<String>,
    pub ended: bool,
    pub id: u64,
    pub name: String,
    pub bytes: [u64; 2],
    pub closed_at: Option<SystemTime>,
    meter: Meter,
    cancel: CancellationToken,
}

#[derive(Default)]
struct History {
    sequence: u64,
    failed: u64,
    blocked: u64,
    total: Arc<Counters>,
    rows: VecDeque<FlowRecord>,
}

impl History {
    fn start(&mut self, mut row: FlowRecord) -> u64 {
        self.sequence += 1;
        row.id = self.sequence;
        if row.ended {
            self.blocked += 1;
        }
        self.rows.push_front(row);
        while self.rows.len() > 2000 {
            let Some(index) = self.rows.iter().rposition(|r| r.ended) else {
                break;
            };
            self.rows.remove(index);
        }
        self.sequence
    }
    fn finish(&mut self, id: u64, result: Result<()>) {
        if let Some(row) = self.rows.iter_mut().find(|row| row.id == id) {
            row.ended = true;
            row.closed_at = Some(SystemTime::now());
            row.error = result.err().map(|error| format!("{error:#}"));
            if row.error.is_some() {
                self.failed += 1;
            }
        }
    }
}

pub struct RuleEngine {
    policy: Arc<RwLock<Arc<FlowPolicy>>>,
    status: Arc<Mutex<Status>>,
    history: Arc<Mutex<History>>,
    stop: CancellationToken,
    worker: Option<JoinHandle<()>>,
}

impl RuleEngine {
    pub fn new(state: &AppState) -> Self {
        Self {
            policy: Arc::new(RwLock::new(Arc::new(FlowPolicy::new(state)))),
            status: Arc::new(Mutex::new(Status::Off)),
            history: Default::default(),
            stop: CancellationToken::new(),
            worker: None,
        }
    }
    pub fn update(&self, state: &AppState) {
        *self.policy.write().unwrap() = Arc::new(FlowPolicy::new(state));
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
    pub fn records(&self) -> Vec<FlowRecord> {
        self.history
            .lock()
            .unwrap()
            .rows
            .iter()
            .cloned()
            .map(|mut r| {
                r.bytes = r.meter.read();
                r
            })
            .collect()
    }
    pub fn totals(&self) -> ([u64; 2], u64, u64, u64) {
        let h = self.history.lock().unwrap();
        (h.total.read(), h.sequence, h.failed, h.blocked)
    }
    pub fn disconnect(&self, id: u64) -> bool {
        if let Some(r) = self
            .history
            .lock()
            .unwrap()
            .rows
            .iter()
            .find(|r| r.id == id && !r.ended)
        {
            r.cancel.cancel();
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
        let stop = self.stop.clone();
        let status = self.status.clone();
        let policy = self.policy.clone();
        let history = self.history.clone();
        *status.lock().unwrap() = Status::Starting;
        let worker = std::thread::Builder::new()
            .name("relay-rule-engine".into())
            .spawn(move || {
                let result = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .map_err(anyhow::Error::from)
                    .and_then(|rt| rt.block_on(run(policy, history.clone(), status.clone(), stop)));
                for row in &mut history.lock().unwrap().rows {
                    row.ended = true;
                    row.closed_at.get_or_insert_with(SystemTime::now);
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

type Policy = Arc<RwLock<Arc<FlowPolicy>>>;
type Events = Arc<Mutex<History>>;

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
        .tun_name(format!("Relay Rules {}", std::process::id()))
        .address((198, 18, 0, 1))
        .netmask((255, 255, 255, 255))
        .mtu(RULE_MTU)
        .up()
        .platform_config(|cfg| {
            cfg.wintun_file(dll);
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
    let mut stack = IpStack::new(settings, device);
    let _routes = CaptureRoutes::install(index, &egress)?;
    {
        let mut state = status.lock().unwrap();
        if stop.is_cancelled() {
            return Ok(());
        }
        *state = Status::Running;
    }
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            Some(_) = sessions.join_next(), if !sessions.is_empty() => (),
            connection = stack.accept() => {
                let connection = connection?;
                let protocol = match connection {
                    IpStackStream::Tcp(_) => "TCP", IpStackStream::Udp(_) => "UDP", _ => continue,
                };
                let src = connection.local_addr();
                let dst = connection.peer_addr();
                let policy = policy.read().unwrap().clone();
                let egress = egress.clone();
                let history = history.clone();
                sessions.spawn(async move {
                    let owner = tokio::task::spawn_blocking(move || if protocol == "TCP" {
                        crate::observer::tcp_process(src,dst)
                    } else { crate::rule_udp::owner(src) }).await.ok().flatten();
                    let (pid, process) = owner.map_or((None,String::new()), |(id,name)| (Some(id),name));
                    let mut connection = connection;
                    let (host, prefix) = match &mut connection {
                        IpStackStream::Tcp(tcp) => policy.inspect_tcp(tcp, &process,pid, dst.port()).await,
                        _ => (None,Vec::new()),
                    };
                    let ip = dst.ip().to_string();
                    let (rule, route) = policy.select_flow(&process,pid, host.as_deref(), &ip, dst.port(),protocol=="UDP");
                    let process=process.rsplit(['/', '\\']).next().unwrap_or_default().to_owned();
                    let remote_dns=policy.resolve_remotely(host.as_deref());
                    let meter=Meter::new(history.lock().unwrap().total.clone());
                    let cancel=CancellationToken::new();
                    let blocked = route == SelectedRoute::Block;
                    let id = history.lock().unwrap().start(FlowRecord { id:0, at:SystemTime::now(),
                        process, pid, source:src, destination:dst, host:host.clone(), protocol, rule,
                        route:route.clone(), error:None, ended:blocked, name:policy.rule_name(rule), closed_at:blocked.then(SystemTime::now),
                        cancel:cancel.clone(),meter:meter.clone(),bytes:[0;2] });
                    if blocked { return; }
                    let run=async { match connection {
                        IpStackStream::Tcp(mut client) => forward_tcp(&mut client, prefix, dst, host, route, remote_dns, &egress,&meter).await,
                        IpStackStream::Udp(client) => crate::rule_udp::forward(client,dst,route,&egress,&meter).await,
                        _ => unreachable!(),
                    }};
                    let result=tokio::select!{
                        _=cancel.cancelled()=>Err(anyhow::anyhow!("Canceled")),
                        result=run=>result,
                    };
                    history.lock().unwrap().finish(id,result);
                });
            }
        }
    }
    sessions.shutdown().await;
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
    use crate::flow_router::{negotiate, negotiate_stream, Socket};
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
    let target = host
        .filter(|_| remote_dns)
        .unwrap_or_else(|| dst.ip().to_string());
    let connect = async {
        let io: Socket = match route {
            SelectedRoute::Block => anyhow::bail!("Blocked"),
            SelectedRoute::Direct => Box::new(egress.tcp(dst).await?),
            SelectedRoute::Proxy(p) => {
                negotiate(dial(egress, &p).await?, &p, &target, dst.port(), remote_dns).await?
            }
            SelectedRoute::Chain(_, ChainKind::Sequential, nodes) => {
                let mut io: Socket = Box::new(dial(egress, &nodes[0]).await?);
                for (i, node) in nodes.iter().enumerate() {
                    let (host, port, dns) = nodes
                        .get(i + 1)
                        .map_or((target.as_str(), dst.port(), remote_dns), |p| {
                            (p.host.as_str(), p.port, true)
                        });
                    io = negotiate_stream(io, node, host, port, dns).await?;
                }
                io
            }
            SelectedRoute::Chain(_, _, nodes) => {
                let mut last = anyhow::anyhow!("No available proxies");
                for p in nodes {
                    let attempt = async {
                        negotiate(dial(egress, &p).await?, &p, &target, dst.port(), remote_dns)
                            .await
                    };
                    match tokio::time::timeout(Duration::from_secs(5), attempt).await {
                        Ok(Ok(io)) => return Ok(io),
                        Ok(Err(e)) => last = e,
                        Err(e) => last = e.into(),
                    }
                }
                return Err(last);
            }
        };
        Ok::<_, anyhow::Error>(io)
    };
    let mut upstream = tokio::time::timeout(Duration::from_secs(30), connect).await??;
    meter.relay(client, &mut upstream, &prefix).await?;
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::model::{Health, PortRange, ProxyEndpoint, ProxyProtocol, RouteAction, RouteRule};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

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
