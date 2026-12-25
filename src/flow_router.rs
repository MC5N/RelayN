use crate::core::policy::{
    matched_process_rule, matches_host, matches_port, matches_process, ConnectionMeta,
};
use crate::model::{
    AppState, ChainKind, ProxyChain, ProxyEndpoint, ProxyProtocol, RouteAction, RouteRule,
    UdpPolicy,
};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::future::Future;
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone)]
pub struct FlowPolicy {
    rules: Vec<RouteRule>,
    proxies: Vec<ProxyEndpoint>,
    pub remote_dns: bool,
    dns_names: String,
    dns_only: bool,
    strict_domains: bool,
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

fn domain_candidate(rule: &RouteRule, process: &str, pid: Option<u32>, port: u16) -> bool {
    let Some(pattern) = rule.host_pattern.as_deref() else {
        return false;
    };
    rule.enabled
        && pattern != crate::model::LOCALHOST_PATTERN
        && matches_port(&rule.ports, port)
        && matches_process(rule.process_pattern.as_deref(), process, pid)
        && crate::core::policy::patterns(pattern).any(|part| {
            part != "*"
                && part.parse::<IpAddr>().is_err()
                && !part.contains('/')
                && !part.split_once('-').is_some_and(|(lo, hi)| {
                    lo.trim().parse::<IpAddr>().is_ok() && hi.trim().parse::<IpAddr>().is_ok()
                })
        })
}

impl FlowPolicy {
    pub fn new(state: &AppState) -> Self {
        Self {
            rules: state.rules.clone(),
            dns_names: state.settings.dns_names.clone(),
            dns_only: state.settings.dns_only,
            strict_domains: state.settings.strict_domains,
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
        let domain_rule = self
            .rules
            .iter()
            .any(|rule| domain_candidate(rule, process, pid, port));
        if !domain_rule && !matches!(port, 80 | 443) {
            return (None, Vec::new());
        }
        crate::flow_names::sniff(stream, domain_rule).await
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
    pub fn select_observed(
        &self,
        process: &str,
        pid: Option<u32>,
        visible: Option<&str>,
        hint: Option<&str>,
        dst: std::net::SocketAddr,
        udp: bool,
    ) -> (Option<u32>, SelectedRoute) {
        if udp && self.udp == UdpPolicy::Direct {
            return (None, SelectedRoute::Direct);
        }
        let ip = dst.ip().to_string();
        let select = |name| self.select_flow(process, pid, name, &ip, dst.port(), udp);
        if visible.is_some() {
            return select(visible);
        }
        // A cached answer may refer to another connection. Keep an IP block
        // and never allow an inferred name to turn a proxy route into direct.
        let original = select(None);
        if original.1 == SelectedRoute::Block {
            return original;
        }
        if let Some(name) = hint {
            let inferred = select(Some(name));
            if inferred.1 != SelectedRoute::Direct {
                return inferred;
            }
        }
        let port = dst.port();
        if self.strict_domains
            && original.1 == SelectedRoute::Direct
            && (port == 443 || (!udp && port == 80))
        {
            // A missing name matters only ahead of the selected direct route.
            if let Some(guard) = self
                .rules
                .iter()
                .filter(|r| {
                    original.0.is_none_or(|order| r.order < order)
                        && r.action != RouteAction::Direct
                        && domain_candidate(r, process, pid, port)
                })
                .min_by_key(|r| r.order)
            {
                return (Some(guard.order), SelectedRoute::Block);
            }
        }
        original
    }

    fn select_flow(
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
                } else if udp {
                    // Sequential and failover chains are TCP-only. Keep an
                    // unsupported UDP match closed instead of creating a route
                    // that the UDP forwarder must fail after connection setup.
                    SelectedRoute::Block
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

pub(crate) async fn try_destination_candidates<F, Fut>(
    candidates: impl IntoIterator<Item = String>,
    mut attempt: F,
) -> Result<Socket>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Socket>>,
{
    let mut last_error = None;
    for candidate in candidates {
        match attempt(candidate).await {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("No destination addresses")))
}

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
    ensure!(
        remote_dns || host.parse::<IpAddr>().is_ok(),
        "Local DNS destinations must be resolved and retried before proxy negotiation"
    );
    let goal = host.to_owned();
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
    fn dns_hint_cannot_override_an_ip_block_or_proxy_with_direct() {
        let mut profile = AppState::default();
        let edge = endpoint(ProxyProtocol::Socks5);
        profile.proxies.push(edge.clone());
        profile.rules = vec![
            RouteRule {
                host_pattern: Some("shared.test".into()),
                order: 1,
                ..crate::model::localhost_rule()
            },
            RouteRule {
                host_pattern: Some("192.0.2.42".into()),
                order: 2,
                action: RouteAction::Block,
                ..crate::model::default_rule()
            },
        ];
        let decide = |profile: &AppState| {
            FlowPolicy::new(profile).select_observed(
                "app.exe",
                None,
                None,
                Some("shared.test"),
                "192.0.2.42:443".parse().unwrap(),
                true,
            )
        };
        assert_eq!(decide(&profile), (Some(2), SelectedRoute::Block));
        profile.rules[1].action = RouteAction::Proxy;
        profile.rules[1].proxy_id = Some(edge.id.clone());
        assert_eq!(decide(&profile), (Some(2), SelectedRoute::Proxy(edge)));
    }

    #[test]
    fn strict_domains_still_allows_a_dns_matched_proxy() {
        let mut profile = AppState::default();
        let proxy = endpoint(ProxyProtocol::Socks5);
        profile.proxies.push(proxy.clone());
        profile.settings.strict_domains = true;
        profile.rules = vec![RouteRule {
            host_pattern: Some("*.example.test".into()),
            action: RouteAction::Proxy,
            proxy_id: Some(proxy.id.clone()),
            ..crate::model::localhost_rule()
        }];
        let policy = FlowPolicy::new(&profile);
        let decide = |hint: Option<&str>| {
            policy
                .select_observed(
                    "browser.exe",
                    None,
                    None,
                    hint,
                    "192.0.2.4:443".parse().unwrap(),
                    true,
                )
                .1
        };
        assert_eq!(decide(None), SelectedRoute::Block);
        assert_eq!(
            decide(Some("cdn.example.test")),
            SelectedRoute::Proxy(proxy)
        );
        assert_eq!(decide(Some("other.test")), SelectedRoute::Block);
    }

    #[test]
    fn unknown_web_name_guard_respects_rule_order_ports_and_udp_mode() {
        let mut profile = AppState::default();
        profile.rules = vec![
            RouteRule {
                host_pattern: Some("*.example.test".into()),
                order: 2,
                process_pattern: Some("app.exe".into()),
                action: RouteAction::Block,
                ports: vec![PortRange {
                    start: 443,
                    end: 443,
                }],
                ..crate::model::localhost_rule()
            },
            RouteRule {
                order: 3,
                ..crate::model::default_rule()
            },
        ];
        let decide = |profile: &AppState, app, name: Option<&str>, port, udp| {
            FlowPolicy::new(profile)
                .select_observed(app, None, name, None, ([192, 0, 2, 1], port).into(), udp)
                .1
        };
        assert_eq!(
            decide(&profile, "app.exe", None, 443, false),
            SelectedRoute::Direct
        );
        profile.settings.strict_domains = true;
        for udp in [false, true] {
            assert_eq!(
                decide(&profile, "app.exe", None, 443, udp),
                SelectedRoute::Block
            );
            assert_eq!(
                decide(&profile, "app.exe", Some("other.test"), 443, udp),
                SelectedRoute::Direct
            );
            assert_eq!(
                decide(&profile, "app.exe", None, 80, udp),
                SelectedRoute::Direct
            );
            assert_eq!(
                decide(&profile, "other.exe", None, 443, udp),
                SelectedRoute::Direct
            );
        }
        profile.settings.udp_policy = UdpPolicy::Direct;
        assert_eq!(
            decide(&profile, "app.exe", None, 443, true),
            SelectedRoute::Direct
        );
        profile.rules[1].order = 1;
        assert_eq!(
            decide(&profile, "app.exe", None, 443, false),
            SelectedRoute::Direct
        );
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
        assert_eq!(route(&s, true), SelectedRoute::Block);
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
    async fn domain_rule_waits_for_delayed_http_headers() {
        let mut profile = AppState::default();
        profile.rules.push(RouteRule {
            host_pattern: Some("*.example.test".into()),
            action: RouteAction::Block,
            ..crate::model::localhost_rule()
        });
        let policy = FlowPolicy::new(&profile);
        let (mut writer, mut reader) = tokio::io::duplex(128);
        let request = b"GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n";
        let send = async {
            writer.write_all(&request[..22]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            writer.write_all(&request[22..]).await.unwrap();
        };
        let ((), (host, replay)) =
            tokio::join!(send, policy.inspect_tcp(&mut reader, "app.exe", None, 80));
        assert_eq!(
            policy
                .select_target("app.exe", host.as_deref(), "192.0.2.1", 80)
                .1,
            SelectedRoute::Block
        );
        assert_eq!(replay, request);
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

    #[tokio::test]
    async fn destination_fallback_retries_later_dns_addresses() -> Result<()> {
        let attempted = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let socket = try_destination_candidates(
            ["192.0.2.1".to_owned(), "2001:db8::2".to_owned()],
            |candidate| {
                let attempted = attempted.clone();
                async move {
                    attempted.lock().unwrap().push(candidate.clone());
                    if candidate == "192.0.2.1" {
                        anyhow::bail!("first address was rejected")
                    }
                    let (socket, _peer) = tokio::io::duplex(16);
                    Ok(Box::new(socket) as Socket)
                }
            },
        )
        .await?;
        drop(socket);
        assert_eq!(*attempted.lock().unwrap(), ["192.0.2.1", "2001:db8::2"]);
        Ok(())
    }

    #[tokio::test]
    async fn local_dns_requires_a_retrying_caller() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let result = negotiate(
            stream,
            &endpoint(ProxyProtocol::Socks5),
            "example.test",
            443,
            false,
        )
        .await;
        let error = match result {
            Ok(_) => panic!("hostname should be resolved before negotiation"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("resolved and retried"));
    }
}
