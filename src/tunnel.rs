use std::{
    net::IpAddr,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::model::{DnsMode, ProxyEndpoint, ProxyProtocol};
use clap::Parser;
use tun2proxy::{general_run_async, ArgDns, Args, CancellationToken, DEFAULT_MTU};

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

pub struct TunnelController {
    state: TunnelState,
    stop: Option<CancellationToken>,
    worker: Option<JoinHandle<()>>,
    result: Option<Receiver<Result<(), String>>>,
    started_at: Option<Instant>,
}

impl Default for TunnelController {
    fn default() -> Self {
        Self {
            state: TunnelState::Stopped,
            stop: None,
            worker: None,
            result: None,
            started_at: None,
        }
    }
}

impl TunnelController {
    pub fn state(&self) -> &TunnelState {
        &self.state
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
                let result = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime
                        .block_on(general_run_async(args, DEFAULT_MTU, false, worker_stop))
                        .map(|_| ()),
                    Err(error) => Err(error),
                }
                .map_err(|error| error.to_string());
                let _ = sender.send(result);
            })
            .map_err(|error| format!("Could not start the tunnel worker: {error}"))?;

        self.stop = Some(stop);
        self.worker = Some(worker);
        self.result = Some(receiver);
        self.started_at = Some(Instant::now());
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
        let result = match self.result.as_ref().map(Receiver::try_recv) {
            Some(Ok(result)) => Some(result),
            Some(Err(TryRecvError::Disconnected)) => {
                Some(Err("Tunnel worker ended without reporting a result.".into()))
            }
            Some(Err(TryRecvError::Empty)) | None => None,
        };

        if let Some(result) = result {
            self.reap_worker();
            self.started_at = None;
            self.stop = None;
            match result {
                Ok(()) => {
                    self.state = TunnelState::Stopped;
                    return Some("Global tunnel stopped and network routes were restored.".into());
                }
                Err(error) => {
                    tracing::warn!(%error, "global tunnel exited with an error");
                    self.state = TunnelState::Failed(error.clone());
                    return Some(format!("Global tunnel failed: {error}"));
                }
            }
        }

        if matches!(self.state, TunnelState::Starting)
            && self
                .started_at
                .is_some_and(|started| started.elapsed() >= Duration::from_secs(3))
        {
            self.state = TunnelState::Running;
            return Some(
                "Tunnel worker is active. Confirm TCP, UDP, and DNS in the acceptance checklist."
                    .into(),
            );
        }
        None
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
    match mode {
        DnsMode::System => args.dns = ArgDns::Direct,
        DnsMode::Remote => args.dns = ArgDns::Virtual,
        DnsMode::Custom { servers } => {
            let resolver = servers
                .first()
                .ok_or_else(|| "Custom DNS mode requires at least one resolver IP.".to_string())?
                .parse::<IpAddr>()
                .map_err(|_| "Custom DNS mode contains an invalid resolver IP.".to_string())?;
            args.dns = ArgDns::OverTcp;
            args.dns_addr = resolver;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::model::{DnsMode, Health, ProxyEndpoint, ProxyProtocol};
    use clap::Parser;
    use tun2proxy::{ArgDns, Args};

    use super::{configure_dns, proxy_url};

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
                servers: vec!["9.9.9.9".into()],
            },
        )
        .unwrap();
        assert_eq!(args.dns, ArgDns::OverTcp);
        assert_eq!(args.dns_addr.to_string(), "9.9.9.9");
    }

    #[test]
    fn custom_dns_requires_a_valid_resolver_address() {
        let mut args = args();
        assert!(configure_dns(
            &mut args,
            &DnsMode::Custom {
                servers: vec!["not-an-ip".into()],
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
