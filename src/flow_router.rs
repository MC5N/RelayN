use crate::core::policy::{
    matched_process_rule, matches_host, matches_port, matches_process, ConnectionMeta,
};
use crate::model::{
    AppState, ChainKind, ProxyChain, ProxyEndpoint, ProxyProtocol, RouteAction, RouteRule,
    UdpPolicy,
};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};

#[derive(Clone)]
pub struct FlowPolicy {
    rules: Vec<RouteRule>,
    proxies: Vec<ProxyEndpoint>,
    pub remote_dns: bool,
    dns_names: String,
    dns_only: bool,
    pub udp: UdpPolicy,
    chains: Vec<ProxyChain>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedRoute {
    Direct,
    Block,
    Proxy(ProxyEndpoint),
    Chain(String, ChainKind, Vec<ProxyEndpoint>),
}

impl FlowPolicy {
    pub fn new(state: &AppState) -> Self {
        Self {
            rules: state.rules.clone(),
            dns_names: state.settings.dns_names.clone(),
            dns_only: state.settings.dns_only,
            udp: state.settings.udp_policy,
            chains: state.chains.clone(),
            proxies: state.proxies.clone(),
            remote_dns: state.settings.resolve_hostnames_remotely,
        }
    }

    pub fn select(&self, process: &str, host: &str, port: u16) -> (Option<u32>, SelectedRoute) {
        self.select_target(process, None, host, port)
    }

    pub fn resolve_remotely(&self, host: Option<&str>) -> bool {
        self.remote_dns
            && host.is_some_and(|h| matches_host(Some(&self.dns_names), h) == self.dns_only)
    }
    pub fn rule_name(&self, order: Option<u32>) -> String {
        self.rules
            .iter()
            .find(|r| Some(r.order) == order)
            .map(RouteRule::label)
            .unwrap_or_else(|| "Default".into())
    }
    pub async fn inspect_tcp(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        process: &str,
        pid: Option<u32>,
        port: u16,
    ) -> (Option<String>, Vec<u8>) {
        // Keep names in the standard web logs. On other ports, avoid delaying
        // server-first protocols unless a domain rule could affect this flow.
        let needs_name = matches!(port, 80 | 443)
            || self.rules.iter().any(|rule| {
                rule.enabled
                    && matches_port(&rule.ports, port)
                    && rule.host_pattern.as_deref().is_some_and(|host| {
                        !matches!(host, "" | "*") && host.parse::<IpAddr>().is_err()
                    })
                    && matches_process(rule.process_pattern.as_deref(), process, pid)
            });
        if !needs_name {
            return (None, Vec::new());
        }
        crate::flow_names::sniff(stream).await
    }

    pub fn select_target(
        &self,
        process: &str,
        name: Option<&str>,
        ip: &str,
        port: u16,
    ) -> (Option<u32>, SelectedRoute) {
        self.select_flow(process, None, name, ip, port, false)
    }
    pub fn select_flow(
        &self,
        process: &str,
        pid: Option<u32>,
        name: Option<&str>,
        ip: &str,
        port: u16,
        udp: bool,
    ) -> (Option<u32>, SelectedRoute) {
        if udp && self.udp == UdpPolicy::Direct {
            return (None, SelectedRoute::Direct);
        }
        let find = |host| {
            matched_process_rule(
                &self.rules,
                ConnectionMeta {
                    process_name: process,
                    host,
                    port,
                },
                pid,
            )
        };
        let first = find(ip)
            .into_iter()
            .chain(name.and_then(find))
            .min_by_key(|r| r.order);
        let Some(rule) = first else {
            return (None, SelectedRoute::Direct);
        };
        let route = match rule.action {
            RouteAction::Block => SelectedRoute::Block,
            RouteAction::Direct => SelectedRoute::Direct,
            RouteAction::Proxy => {
                let id = rule.proxy_id.as_deref().unwrap_or_default();
                let proxy = |id: &str| {
                    self.proxies
                        .iter()
                        .find(|p| p.id == id && p.enabled)
                        .cloned()
                };
                if udp
                    && (self.udp == UdpPolicy::BlockMatched
                        || (port == 443 && self.udp == UdpPolicy::BlockQuic))
                {
                    SelectedRoute::Block
                } else if let Some(p) = proxy(id) {
                    SelectedRoute::Proxy(p)
                } else if let Some(chain) = self.chains.iter().find(|c| c.id == id) {
                    let nodes = chain
                        .members
                        .iter()
                        .filter_map(|id| proxy(id))
                        .collect::<Vec<_>>();
                    if nodes.is_empty()
                        || (chain.kind == ChainKind::Sequential
                            && nodes.len() != chain.members.len())
                    {
                        SelectedRoute::Block
                    } else if chain.kind == ChainKind::Balance {
                        SelectedRoute::Proxy(nodes[rand::random_range(0..nodes.len())].clone())
                    } else {
                        SelectedRoute::Chain(chain.name.clone(), chain.kind, nodes)
                    }
                } else {
                    SelectedRoute::Block
                }
            }
        };
        (Some(rule.order), route)
    }
}

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
pub type Socket = Box<dyn Stream>;

/// The caller establishes the TCP connection to the proxy outside the capture interface.
pub async fn negotiate(
    socket: TcpStream,
    endpoint: &ProxyEndpoint,
    host: &str,
    port: u16,
    remote_dns: bool,
) -> Result<Socket> {
    negotiate_stream(Box::new(socket), endpoint, host, port, remote_dns).await
}
pub async fn negotiate_stream(
    mut io: Socket,
    endpoint: &ProxyEndpoint,
    host: &str,
    port: u16,
    remote_dns: bool,
) -> Result<Socket> {
    ensure!(
        port != 0
            && !host.is_empty()
            && !host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
        "Invalid proxy destination"
    );
    if endpoint.protocol == ProxyProtocol::Https {
        let tls = tokio_native_tls::TlsConnector::from(native_tls::TlsConnector::new()?);
        io = Box::new(tls.connect(&endpoint.host, io).await?);
    }
    let username = endpoint.username.as_deref().unwrap_or("");
    let password = proxy_password(endpoint)?;
    let goal = if !remote_dns && host.parse::<IpAddr>().is_err() {
        lookup_host((host, port))
            .await?
            .find(|addr| endpoint.protocol != ProxyProtocol::Socks4 || addr.is_ipv4())
            .context("No suitable destination address")?
            .ip()
            .to_string()
    } else {
        host.to_owned()
    };
    match endpoint.protocol {
        ProxyProtocol::Http | ProxyProtocol::Https => {
            http_connect(&mut io, &goal, port, username, password.as_deref()).await?
        }
        ProxyProtocol::Socks4 => socks4_connect(&mut io, &goal, port, username).await?,
        ProxyProtocol::Socks5 => {
            socks5_connect(&mut io, &goal, port, username, password.as_deref()).await?
        }
    }
    Ok(io)
}

pub(crate) fn proxy_password(endpoint: &ProxyEndpoint) -> Result<Option<String>> {
    if endpoint.protocol == ProxyProtocol::Socks4 {
        return Ok(None);
    }
    let Some(reference) = endpoint.password_ref.as_deref() else {
        ensure!(endpoint.username.is_none(), "Proxy password is missing");
        return Ok(None);
    };
    ensure!(
        endpoint.username.is_some() && reference == format!("Relay/Proxy/{}", endpoint.id),
        "Invalid proxy credential reference"
    );
    #[cfg(windows)]
    {
        use crate::core::proxy_service::CredentialProvider;
        let credential = crate::platform::credentials::WindowsCredentialProvider
            .resolve(reference)
            .context("Proxy credentials are unavailable")?;
        Ok(Some(credential.password))
    }
    #[cfg(not(windows))]
    bail!("Credential store unavailable")
}

async fn http_connect(
    io: &mut Socket,
    host: &str,
    port: u16,
    username: &str,
    password: Option<&str>,
) -> Result<()> {
    let authority = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(password) = password {
        let encoded = STANDARD.encode(format!("{username}:{password}"));
        request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    request.push_str("\r\n");
    io.write_all(request.as_bytes()).await?;
    // Read through the delimiter only: an upstream may already have sent application bytes.
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        ensure!(response.len() < 16384, "Oversized proxy response");
        response.push(io.read_u8().await?);
    }
    let status_line = std::str::from_utf8(response.split(|&b| b == b'\n').next().unwrap_or(&[]))?;
    let mut fields = status_line.split_ascii_whitespace();
    ensure!(
        fields.next().is_some_and(|v| v.starts_with("HTTP/")),
        "Invalid HTTP proxy response"
    );
    let status: u16 = fields.next().context("Missing HTTP status")?.parse()?;
    ensure!(
        (200..300).contains(&status),
        "Upstream CONNECT returned {status}"
    );
    Ok(())
}

async fn socks4_connect(io: &mut Socket, host: &str, port: u16, username: &str) -> Result<()> {
    ensure!(!username.contains('\0'), "Invalid SOCKS4 user ID");
    let mut request = vec![4, 1];
    request.extend(port.to_be_bytes());
    let domain = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.extend(ip.octets());
            false
        }
        Ok(IpAddr::V6(_)) => bail!("SOCKS4 requires IPv4"),
        Err(_) => {
            request.extend([0, 0, 0, 1]);
            true
        }
    };
    request.extend(username.as_bytes());
    request.push(0);
    if domain {
        request.extend(host.as_bytes());
        request.push(0);
    }
    io.write_all(&request).await?;
    let mut reply = [0; 8];
    io.read_exact(&mut reply).await?;
    ensure!(reply[..2] == [0, 90], "SOCKS4 rejected the destination");
    Ok(())
}

async fn socks5_connect(
    io: &mut Socket,
    host: &str,
    port: u16,
    username: &str,
    password: Option<&str>,
) -> Result<()> {
    socks5_authenticate(io, username, password).await?;
    socks5_request(io, host, port).await
}

pub(crate) async fn socks5_authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    username: &str,
    password: Option<&str>,
) -> Result<()> {
    let method = if password.is_some() { 2 } else { 0 };
    io.write_all(&[5, 1, method]).await?;
    let mut selection = [0; 2];
    io.read_exact(&mut selection).await?;
    ensure!(
        selection == [5, method],
        "SOCKS5 authentication method rejected"
    );
    if let Some(password) = password {
        ensure!(
            (1..=255).contains(&username.len()) && (1..=255).contains(&password.len()),
            "Invalid SOCKS5 credential length"
        );
        let mut auth = vec![1, username.len() as u8];
        auth.extend(username.as_bytes());
        auth.push(password.len() as u8);
        auth.extend(password.as_bytes());
        io.write_all(&auth).await?;
        io.read_exact(&mut selection).await?;
        ensure!(selection == [1, 0], "SOCKS5 authentication failed");
    }
    Ok(())
}

async fn socks5_request(io: &mut Socket, host: &str, port: u16) -> Result<()> {
    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend(ip.octets())
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend(ip.octets())
        }
        Err(_) => {
            ensure!(host.len() <= 255, "SOCKS5 destination name is too long");
            request.extend([3, host.len() as u8]);
            request.extend(host.as_bytes())
        }
    };
    request.extend(port.to_be_bytes());
    io.write_all(&request).await?;
    let mut reply = [0; 4];
    io.read_exact(&mut reply).await?;
    ensure!(
        reply[..3] == [5, 0, 0],
        "SOCKS5 connection rejected (code {})",
        reply[1]
    );
    let length = match reply[3] {
        1 => 4,
        4 => 16,
        3 => io.read_u8().await? as usize,
        _ => bail!("Invalid SOCKS5 reply address"),
    };
    io.read_exact(&mut vec![0; length + 2]).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Health, PortRange};
    use tokio::net::TcpListener;

    fn endpoint(protocol: ProxyProtocol) -> ProxyEndpoint {
        ProxyEndpoint {
            id: "edge".into(),
            name: "Edge".into(),
            protocol,
            host: "127.0.0.1".into(),
            port: 1080,
            username: None,
            password_ref: None,
            enabled: true,
            health: Health::Unknown,
            latency_ms: None,
        }
    }

    #[test]
    fn ordered_process_rule_uses_selected_node_and_fails_closed_when_removed() {
        let mut profile = AppState::default();
        let node = endpoint(ProxyProtocol::Http);
        profile.proxies.push(node.clone());
        profile.rules.push(RouteRule {
            name: String::new(),
            id: "browser".into(),
            order: 1,
            enabled: true,
            process_pattern: Some("BROWSER.EXE".into()),
            host_pattern: Some("*.example.org".into()),
            ports: vec![PortRange {
                start: 443,
                end: 443,
            }],
            action: RouteAction::Proxy,
            proxy_id: Some(node.id.clone()),
        });
        let decide = |profile: &AppState, name: &str| {
            FlowPolicy::new(profile).select(name, "www.example.org", 443)
        };
        assert_eq!(
            decide(&profile, r"C:\Apps\browser.exe"),
            (Some(1), SelectedRoute::Proxy(node))
        );
        assert_eq!(decide(&profile, "other.exe"), (None, SelectedRoute::Direct));
        profile.proxies[0].enabled = false;
        assert_eq!(
            decide(&profile, "browser.exe"),
            (Some(1), SelectedRoute::Block)
        );
    }

    #[test]
    fn chain_modes_udp_policies_and_dns_lists() {
        let mut s = AppState::default();
        let a = endpoint(ProxyProtocol::Socks5);
        let mut b = a.clone();
        b.id = "second".into();
        s.proxies = vec![a.clone(), b.clone()];
        s.chains.push(ProxyChain {
            id: "chain".into(),
            name: "pair".into(),
            kind: ChainKind::Sequential,
            members: vec![a.id.clone(), b.id.clone()],
        });
        s.rules.push(RouteRule {
            action: RouteAction::Proxy,
            proxy_id: Some("chain".into()),
            ..crate::model::default_rule()
        });
        let route = |s: &AppState, udp: bool| {
            FlowPolicy::new(s)
                .select_flow("app.exe", Some(2), None, "192.0.2.1", 443, udp)
                .1
        };
        assert_eq!(
            route(&s, false),
            SelectedRoute::Chain("pair".into(), ChainKind::Sequential, s.proxies.clone())
        );
        s.proxies[0].enabled = false;
        assert_eq!(route(&s, false), SelectedRoute::Block);
        s.chains[0].kind = ChainKind::Failover;
        assert_eq!(
            route(&s, false),
            SelectedRoute::Chain("pair".into(), ChainKind::Failover, vec![b.clone()])
        );
        s.chains[0].kind = ChainKind::Balance;
        assert_eq!(route(&s, false), SelectedRoute::Proxy(b));
        s.settings.udp_policy = UdpPolicy::BlockQuic;
        assert_eq!(route(&s, true), SelectedRoute::Block);
        s.settings.udp_policy = UdpPolicy::Direct;
        assert_eq!(route(&s, true), SelectedRoute::Direct);
        s.settings.dns_names = "localhost; *.example.test".into();
        assert!(!FlowPolicy::new(&s).resolve_remotely(Some("a.example.test")));
        assert!(FlowPolicy::new(&s).resolve_remotely(Some("outside.test")));
        s.settings.dns_only = true;
        assert!(FlowPolicy::new(&s).resolve_remotely(Some("a.example.test")));
        assert!(!FlowPolicy::new(&s).resolve_remotely(None));
    }

    #[tokio::test]
    async fn browser_http_on_custom_port_uses_domain_rule_and_keeps_payload() {
        let mut profile = AppState::default();
        let node = endpoint(ProxyProtocol::Socks5);
        profile.proxies.push(node.clone());
        profile.rules.push(RouteRule {
            name: String::new(),
            id: "web".into(),
            order: 1,
            enabled: true,
            process_pattern: None,
            host_pattern: Some("web.example.test".into()),
            ports: vec![],
            action: RouteAction::Proxy,
            proxy_id: Some(node.id.clone()),
        });
        let request = b"GET /index HTTP/1.1\r\nHost: web.example.test:8085\r\n\r\n";
        let policy = FlowPolicy::new(&profile);
        let (host, prefix) = policy
            .inspect_tcp(&mut &request[..], "chrome.exe", None, 8085)
            .await;
        let route = |state: &AppState| {
            FlowPolicy::new(state).select_target(
                "chrome.exe",
                host.as_deref(),
                "203.0.113.80",
                8085,
            )
        };
        assert_eq!(route(&profile), (Some(1), SelectedRoute::Proxy(node)));
        assert_eq!(prefix, request);
        profile.proxies[0].enabled = false;
        assert_eq!(route(&profile), (Some(1), SelectedRoute::Block));
        profile.rules[0].ports.push(PortRange {
            start: 8000,
            end: 8080,
        });
        assert_eq!(route(&profile), (None, SelectedRoute::Direct));
        let mut untouched = &request[..];
        assert_eq!(
            FlowPolicy::new(&profile)
                .inspect_tcp(&mut untouched, "chrome.exe", None, 8085)
                .await,
            (None, vec![])
        );
        assert_eq!(untouched, request);
    }

    #[tokio::test]
    async fn sends_actual_target_to_each_proxy_and_preserves_first_payload() -> Result<()> {
        for protocol in [
            ProxyProtocol::Http,
            ProxyProtocol::Socks4,
            ProxyProtocol::Socks5,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let server = tokio::spawn(async move {
                let (mut io, _) = listener.accept().await?;
                match protocol {
                    ProxyProtocol::Http => {
                        let mut req = Vec::new();
                        while !req.ends_with(b"\r\n\r\n") {
                            req.push(io.read_u8().await?);
                        }
                        assert_eq!(
                            req,
                            b"CONNECT test.invalid:443 HTTP/1.1\r\nHost: test.invalid:443\r\n\r\n"
                        );
                        io.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                    }
                    ProxyProtocol::Socks4 => {
                        let mut req = [0; 22];
                        io.read_exact(&mut req).await?;
                        assert_eq!(&req[..9], &[4, 1, 1, 187, 0, 0, 0, 1, 0]);
                        assert_eq!(&req[9..], b"test.invalid\0");
                        io.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await?;
                    }
                    ProxyProtocol::Socks5 => {
                        let mut greeting = [0; 3];
                        io.read_exact(&mut greeting).await?;
                        assert_eq!(greeting, [5, 1, 0]);
                        io.write_all(&[5, 0]).await?;
                        let mut req = [0; 19];
                        io.read_exact(&mut req).await?;
                        assert_eq!(&req[..5], &[5, 1, 0, 3, 12]);
                        assert_eq!(&req[5..17], b"test.invalid");
                        assert_eq!(&req[17..], &[1, 187]);
                        io.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).await?;
                    }
                    ProxyProtocol::Https => unreachable!(),
                }
                io.write_all(b"payload").await?;
                Ok::<_, anyhow::Error>(())
            });
            let mut session = negotiate(
                TcpStream::connect(address).await?,
                &endpoint(protocol),
                "test.invalid",
                443,
                true,
            )
            .await?;
            let mut received = Vec::new();
            session.read_to_end(&mut received).await?;
            assert_eq!(received, b"payload");
            server.await??;
        }
        Ok(())
    }
}
