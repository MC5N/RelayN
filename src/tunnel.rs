use std::{
    net::IpAddr,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread::{self, JoinHandle},
};

use crate::model::{DnsMode, ProxyEndpoint, ProxyProtocol};
use clap::Parser;
use tun2proxy::{ArgDns, Args, CancellationToken, DEFAULT_MTU};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed(String),
}

impl TunnelState {
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Starting | Self::Running | Self::Stopping)
    }

    pub fn label(&self, is_zh: bool) -> String {
        match self {
            Self::Stopped => if is_zh { "已停止" } else { "Stopped" }.into(),
            Self::Starting => if is_zh { "正在启动" } else { "Starting" }.into(),
            Self::Running => if is_zh {
                "隧道已启动 · 请验证连接"
            } else {
                "Tunnel active · verify traffic"
            }
            .into(),
            Self::Stopping => if is_zh {
                "正在恢复网络"
            } else {
                "Restoring network"
            }
            .into(),
            Self::Failed(error) => {
                if is_zh {
                    format!("启动失败：{error}")
                } else {
                    format!("Start failed: {error}")
                }
            }
        }
    }
}

enum WorkerEvent {
    Ready,
    Finished(Result<(), String>),
}

pub struct TunnelController {
    state: TunnelState,
    endpoint: Option<ProxyEndpoint>,
    stop: Option<CancellationToken>,
    worker: Option<JoinHandle<()>>,
    result: Option<Receiver<WorkerEvent>>,
}

impl Default for TunnelController {
    fn default() -> Self {
        Self {
            state: TunnelState::Stopped,
            endpoint: None,
            stop: None,
            worker: None,
            result: None,
        }
    }
}

impl TunnelController {
    pub fn state(&self) -> &TunnelState {
        &self.state
    }

    pub fn endpoint(&self) -> Option<&ProxyEndpoint> {
        self.endpoint.as_ref()
    }

    pub fn is_active(&self) -> bool {
        self.state.is_active()
    }

    pub fn start(&mut self, endpoint: &ProxyEndpoint, dns_mode: &DnsMode) -> Result<(), String> {
        if self.is_active() {
            return Err("The global tunnel is already active.".into());
        }
        self.reap_worker();

        let password = resolve_proxy_password(endpoint)?;
        let proxy = proxy_url(endpoint, password.as_deref())?;
        let mut args = Args::try_parse_from([
            "relay-tunnel",
            "--proxy",
            proxy.as_str(),
            "--setup",
            "--exit-on-fatal-error",
            "--verbosity",
            "info",
        ])
        .map_err(|_| "The selected proxy cannot be used by the tunnel.".to_string())?;
        configure_dns(&mut args, dns_mode)?;

        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let (sender, receiver) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("relay-global-tunnel".into())
            .spawn(move || {
                let result = crate::network_worker::run(run_tunnel(args, worker_stop, &sender))
                    .map_err(|error| error.to_string());
                let _ = sender.send(WorkerEvent::Finished(result));
            })
            .map_err(|error| format!("Could not start the tunnel worker: {error}"))?;

        self.stop = Some(stop);
        self.endpoint = Some(endpoint.clone());
        self.worker = Some(worker);
        self.result = Some(receiver);
        self.state = TunnelState::Starting;
        Ok(())
    }

    pub fn stop(&mut self) -> Result<(), String> {
        let Some(stop) = &self.stop else {
            return Err("The global tunnel is not running.".into());
        };
        stop.cancel();
        self.state = TunnelState::Stopping;
        Ok(())
    }

    /// Collects worker completion and reports asynchronous setup/runtime errors.
    pub fn poll(&mut self) -> Option<String> {
        let receiver = self.result.as_ref()?;
        let mut ready = false;
        // A terminal event takes precedence if setup and exit happened between UI polls.
        let result = loop {
            match receiver.try_recv() {
                Ok(WorkerEvent::Ready) => ready = true,
                Ok(WorkerEvent::Finished(result)) => break result,
                Err(TryRecvError::Disconnected) => {
                    break Err("Tunnel worker ended without reporting a result.".into())
                }
                Err(TryRecvError::Empty) => {
                    if ready && self.state == TunnelState::Starting {
                        self.state = TunnelState::Running;
                        return Some(
                            "全局隧道网卡和路由已就绪 / Tunnel adapter and routes are ready."
                                .into(),
                        );
                    }
                    return None;
                }
            }
        };
        self.reap_worker();
        self.stop = None;
        self.endpoint = None;
        match result {
            Ok(()) => {
                self.state = TunnelState::Stopped;
                Some("全局隧道已停止 / Global tunnel stopped.".into())
            }
            Err(error) => {
                tracing::warn!(%error, "global tunnel exited with an error");
                self.state = TunnelState::Failed(error.clone());
                Some(format!("Global tunnel failed: {error}"))
            }
        }
    }

    fn reap_worker(&mut self) {
        self.result = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for TunnelController {
    fn drop(&mut self) {
        if let Some(stop) = &self.stop {
            stop.cancel();
        }
        self.reap_worker();
    }
}

#[cfg(windows)]
async fn run_tunnel(
    mut args: Args,
    stop: CancellationToken,
    events: &mpsc::Sender<WorkerEvent>,
) -> std::io::Result<()> {
    use crate::transparent_net::{CaptureRoutes, Egress};
    use std::io::{Error, ErrorKind};
    use tun::AbstractDevice;

    let address = args
        .proxy
        .addr
        .as_ref()
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "Missing proxy address"))?;
    let resolved = tokio::select! {
        _ = stop.cancelled() => return Ok(()),
        resolved = tokio::time::timeout(std::time::Duration::from_secs(10), address.resolve_using_tokio()) =>
            resolved.map_err(|_| Error::new(ErrorKind::TimedOut, "Proxy DNS lookup timed out"))??,
    };
    let credentials = args.proxy.credentials.as_ref();
    let username = credentials.map_or("", |value| value.username.as_str());
    let password = credentials.map(|value| value.password.as_str());
    let proxy = tokio::select! {
        biased;
        _ = stop.cancelled() => return Ok(()),
        result = select_ready_proxy_address(resolved, username, password) => result?,
    };
    args.proxy.addr = Some(proxy.into());

    if stop.is_cancelled() {
        return Ok(());
    }
    let dll = std::env::current_exe()?.with_file_name("wintun.dll");
    if !dll.is_file() {
        return Err(Error::new(
            ErrorKind::NotFound,
            "Missing wintun.dll beside relay.exe",
        ));
    }
    let egress = Egress::snapshot().map_err(Error::other)?;
    args.ipv6_enabled = egress.default_family(true);
    // Use a synthetic listener outside the virtual DNS pool. Never change DNS
    // on physical interfaces or install a gateway on the Wintun adapter.
    let dns_listener = (args.dns != ArgDns::Direct).then_some(IpAddr::from([192, 0, 2, 53]));
    let mut config = tun::Configuration::default();
    config
        .tun_name(format!("Relay Tunnel {:016x}", rand::random::<u64>()))
        .address((192, 0, 2, 1))
        .netmask((255, 255, 255, 255))
        .mtu(DEFAULT_MTU)
        .up()
        .platform_config(|cfg| {
            cfg.wintun_file(dll);
            cfg.wait_for_interfaces(true, args.ipv6_enabled, std::time::Duration::from_secs(5));
            if let Some(ip) = dns_listener {
                cfg.dns_servers(&[ip]);
            }
        });
    if dns_listener.is_some() {
        config.metric(1);
    }
    let device = tun::create_as_async(&config)?;
    if stop.is_cancelled() {
        return Ok(());
    }
    let index = u32::try_from(device.tun_index()?).map_err(Error::other)?;
    let mut routes = CaptureRoutes::install(index, &egress).map_err(Error::other)?;
    if let Some(ip) = dns_listener {
        routes.add(index, ip, 32).map_err(Error::other)?;
    }
    if args.dns == ArgDns::Virtual {
        // Synthetic destinations must be reachable even on IPv6-only uplinks.
        let pool = args.virtual_dns_pool;
        routes
            .add(index, pool.first_address(), pool.network_length())
            .map_err(Error::other)?;
    }
    let device = egress.unicast_device(device);
    let sockets = tun2proxy::WindowsEgress {
        bind: Box::new(move |socket, ip| egress.bind_raw(socket, ip)),
        dns_listener,
    };
    if stop.is_cancelled() {
        return Ok(());
    }
    let max_sessions = args.max_sessions;
    let exit_on_limit = args.exit_on_fatal_error;
    let _ = events.send(WorkerEvent::Ready);
    let sessions = tun2proxy::run_with_egress(device, DEFAULT_MTU, args, stop, sockets)
        .await
        .map_err(Error::other)?;
    drop(routes);
    if exit_on_limit && sessions >= max_sessions {
        return Err(Error::other("Global tunnel session limit reached"));
    }
    Ok(())
}

#[cfg(windows)]
async fn select_ready_proxy_address(
    addresses: impl IntoIterator<Item = std::net::SocketAddr>,
    username: &str,
    password: Option<&str>,
) -> std::io::Result<std::net::SocketAddr> {
    use std::io::Error;
    let mut last_error = None;
    for address in addresses {
        let probe = async {
            let mut stream = tokio::net::TcpStream::connect(address).await?;
            crate::flow_router::socks5_authenticate(&mut stream, username, password)
                .await
                .map_err(Error::other)?;
            Ok::<(), std::io::Error>(())
        };
        match tokio::time::timeout(std::time::Duration::from_secs(5), probe).await {
            Ok(Ok(())) => {
                return Ok(address);
            }
            Ok(Err(error)) => last_error = Some(error),
            Err(error) => last_error = Some(Error::other(error)),
        }
    }
    Err(last_error.unwrap_or_else(|| Error::other("No proxy addresses")))
}

#[cfg(not(windows))]
async fn run_tunnel(
    args: Args,
    stop: CancellationToken,
    _events: &mpsc::Sender<WorkerEvent>,
) -> std::io::Result<()> {
    tun2proxy::general_run_async(args, DEFAULT_MTU, false, stop)
        .await
        .map(|_| ())
}

fn resolve_proxy_password(endpoint: &ProxyEndpoint) -> Result<Option<String>, String> {
    match (
        endpoint.username.as_deref(),
        endpoint.password_ref.as_deref(),
    ) {
        (None, None) => Ok(None),
        (Some(_), Some(reference)) => {
            #[cfg(windows)]
            {
                use crate::core::proxy_service::CredentialProvider;
                let credential = crate::platform::credentials::WindowsCredentialProvider
                    .resolve(reference)
                    .ok_or_else(|| {
                        "Saved proxy credentials are unavailable; edit and save this proxy again."
                            .to_string()
                    })?;
                Ok(Some(credential.password))
            }
            #[cfg(not(windows))]
            {
                let _ = reference;
                Err("Saved proxy credentials are supported only on Windows.".into())
            }
        }
        (Some(_), None) => Err("The selected proxy has a username but no saved password.".into()),
        (None, Some(_)) => {
            Err("The selected proxy has a password reference but no username.".into())
        }
    }
}

fn proxy_url(endpoint: &ProxyEndpoint, password: Option<&str>) -> Result<String, String> {
    if endpoint.protocol != ProxyProtocol::Socks5 {
        return Err("Global TCP/UDP/DNS tunnel currently requires a SOCKS5 proxy.".into());
    }
    if endpoint.host.trim().is_empty() || endpoint.port == 0 {
        return Err("The selected proxy has an invalid host or port.".into());
    }
    let host = endpoint.host.trim();
    let host = if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let credentials = match (endpoint.username.as_deref(), password) {
        (None, None) => String::new(),
        (Some(username), Some(password)) => {
            format!("{}:{}@", percent_encode(username), percent_encode(password))
        }
        (Some(_), None) => return Err("The selected proxy password is missing.".into()),
        (None, Some(_)) => return Err("The selected proxy username is missing.".into()),
    };
    Ok(format!("socks5://{credentials}{host}:{}", endpoint.port))
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn configure_dns(args: &mut Args, mode: &DnsMode) -> Result<(), String> {
    args.dns_fallback.clear();
    match mode {
        DnsMode::System => args.dns = ArgDns::Direct,
        DnsMode::Remote => args.dns = ArgDns::Virtual,
        DnsMode::Custom { servers } => {
            let resolvers = servers
                .iter()
                .map(|server| server.trim().parse::<IpAddr>())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "Custom DNS mode contains an invalid resolver IP.".to_string())?;
            let (resolver, fallback) = resolvers
                .split_first()
                .ok_or_else(|| "Custom DNS mode requires at least one resolver IP.".to_string())?;
            args.dns = ArgDns::OverTcp;
            args.dns_addr = *resolver;
            args.dns_fallback.extend_from_slice(fallback);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::model::{DnsMode, Health, ProxyEndpoint, ProxyProtocol};
    use clap::Parser;
    #[cfg(windows)]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tun2proxy::{ArgDns, Args};

    use super::{configure_dns, proxy_url, TunnelController, TunnelState, WorkerEvent};

    #[test]
    fn readiness_requires_worker_confirmation_and_yields_to_stop_or_failure() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut tunnel = TunnelController::default();
        tunnel.result = Some(rx);
        tunnel.state = TunnelState::Starting;
        let mut primary = endpoint(ProxyProtocol::Socks5, "192.0.2.1", None);
        tunnel.endpoint = Some(primary.clone());
        primary.host = "192.0.2.2".into();
        assert!(tunnel.poll().is_none());
        assert_eq!(tunnel.state, TunnelState::Starting);
        tx.send(WorkerEvent::Ready).unwrap();
        assert!(tunnel.poll().is_some());
        assert_eq!(tunnel.state, TunnelState::Running);
        assert_ne!(tunnel.endpoint().unwrap().host, primary.host);
        tunnel.state = TunnelState::Stopping;
        tx.send(WorkerEvent::Ready).unwrap();
        assert!(tunnel.poll().is_none());
        assert_eq!(tunnel.state, TunnelState::Stopping);
        tunnel.state = TunnelState::Starting;
        tx.send(WorkerEvent::Ready).unwrap();
        tx.send(WorkerEvent::Finished(Err("setup failed".into())))
            .unwrap();
        assert!(tunnel.poll().is_some());
        assert_eq!(tunnel.state, TunnelState::Failed("setup failed".into()));
        assert!(!tunnel.is_active());
        assert!(tunnel.endpoint().is_none());
    }

    fn endpoint(protocol: ProxyProtocol, host: &str, username: Option<&str>) -> ProxyEndpoint {
        ProxyEndpoint {
            id: "test".into(),
            name: "test".into(),
            protocol,
            host: host.into(),
            port: 1080,
            username: username.map(str::to_owned),
            password_ref: None,
            enabled: true,
            health: Health::Unknown,
            latency_ms: None,
        }
    }

    #[test]
    fn proxy_url_encodes_credentials_and_brackets_ipv6() {
        let endpoint = endpoint(ProxyProtocol::Socks5, "2001:db8::1", Some("user@realm"));
        let url = proxy_url(&endpoint, Some("p:a ss")).unwrap();
        assert_eq!(url, "socks5://user%40realm:p%3Aa%20ss@[2001:db8::1]:1080");
        Args::try_parse_from(["relay-tunnel", "--proxy", url.as_str(), "--setup"])
            .expect("the tunnel engine accepts the generated endpoint URI");
    }

    #[test]
    fn proxy_url_rejects_non_socks5_endpoints_for_full_tunnel() {
        let endpoint = endpoint(ProxyProtocol::Http, "proxy.example", None);
        assert!(proxy_url(&endpoint, None).is_err());
    }

    #[test]
    fn proxy_url_requires_a_secret_when_username_is_set() {
        let endpoint = endpoint(ProxyProtocol::Socks5, "127.0.0.1", Some("user"));
        assert!(proxy_url(&endpoint, None).is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn stop_interrupts_a_stalled_startup_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut args = args();
        args.proxy.addr = Some(listener.local_addr().unwrap().into());
        let token = tun2proxy::CancellationToken::new();
        let (tx, _rx) = std::sync::mpsc::channel();
        let run = super::run_tunnel(args, token.clone(), &tx);
        let stall = async {
            let (mut io, _) = listener.accept().await.unwrap();
            io.read_exact(&mut [0; 3]).await.unwrap();
            token.cancel();
            assert_eq!(io.read(&mut [0]).await.unwrap(), 0);
        };
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            let (result, ()) = tokio::join!(run, stall);
            result.unwrap();
        })
        .await
        .unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn global_tunnel_tries_later_proxy_addresses() {
        let unavailable = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let first = unavailable.local_addr().unwrap();
        drop(unavailable);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
        });

        assert_eq!(
            super::select_ready_proxy_address([first, second], "", None)
                .await
                .unwrap(),
            second
        );
        server.await.unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn global_tunnel_retries_when_first_proxy_rejects_socks5() {
        let rejected = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = rejected.local_addr().unwrap();
        let ready = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = ready.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut rejected, _) = rejected.accept().await.unwrap();
            let mut greeting = [0; 3];
            rejected.read_exact(&mut greeting).await.unwrap();
            rejected.write_all(&[5, 0xff]).await.unwrap();

            let (mut ready, _) = ready.accept().await.unwrap();
            ready.read_exact(&mut greeting).await.unwrap();
            ready.write_all(&[5, 0]).await.unwrap();
        });

        assert_eq!(
            super::select_ready_proxy_address([first, second], "", None)
                .await
                .unwrap(),
            second
        );
        server.await.unwrap();
    }

    fn args() -> Args {
        Args::try_parse_from([
            "relay-tunnel",
            "--proxy",
            "socks5://127.0.0.1:1080",
            "--setup",
        ])
        .unwrap()
    }

    #[test]
    fn dns_modes_map_to_the_tunnel_dns_strategies() {
        let mut args = args();
        configure_dns(&mut args, &DnsMode::System).unwrap();
        assert_eq!(args.dns, ArgDns::Direct);

        configure_dns(&mut args, &DnsMode::Remote).unwrap();
        assert_eq!(args.dns, ArgDns::Virtual);

        configure_dns(
            &mut args,
            &DnsMode::Custom {
                servers: vec!["9.9.9.9".into(), "192.0.2.53".into(), "2001:db8::53".into()],
            },
        )
        .unwrap();
        assert_eq!(args.dns, ArgDns::OverTcp);
        assert_eq!(args.dns_addr.to_string(), "9.9.9.9");
        assert_eq!(
            args.dns_fallback
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["192.0.2.53", "2001:db8::53"]
        );
    }

    #[test]
    fn custom_dns_requires_a_valid_resolver_address() {
        let mut args = args();
        assert!(configure_dns(
            &mut args,
            &DnsMode::Custom {
                servers: vec!["192.0.2.1".into(), "not-an-ip".into()],
            },
        )
        .is_err());
    }

    #[test]
    fn custom_dns_requires_at_least_one_resolver() {
        let mut args = args();
        assert!(configure_dns(&mut args, &DnsMode::Custom { servers: vec![] }).is_err());
    }
}
