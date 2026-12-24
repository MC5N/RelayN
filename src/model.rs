use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Locale {
    ZhCn,
    En,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProxyProtocol {
    Http,
    Https,
    Socks4,
    Socks5,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RouteAction {
    Direct,
    Block,
    Proxy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Health {
    Unknown,
    Checking,
    Online,
    Degraded,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub id: String,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password_ref: Option<String>,
    pub enabled: bool,
    pub health: Health,
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteRule {
    #[serde(default)]
    pub name: String,
    pub id: String,
    pub order: u32,
    pub enabled: bool,
    pub process_pattern: Option<String>,
    pub host_pattern: Option<String>,
    pub ports: Vec<PortRange>,
    pub action: RouteAction,
    pub proxy_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DnsMode {
    System,
    Remote,
    Custom { servers: Vec<String> },
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub theme: ThemeMode,
    #[serde(default)]
    pub dns_names: String,
    #[serde(default)]
    pub dns_only: bool,
    #[serde(default)]
    pub udp_policy: UdpPolicy,
    #[serde(default)]
    pub layout: Layout,
    #[serde(default)]
    pub rule_routing_on_open: bool,
    pub locale: Locale,
    pub dns_mode: DnsMode,
    pub resolve_hostnames_remotely: bool,
    pub allow_loopback: bool,
    pub log_retention_days: u32,
    pub start_with_windows: bool,
    #[serde(default = "default_minimize_to_tray")]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub close_to_tray: bool,
}

fn default_minimize_to_tray() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficStats {
    pub active_rules: usize,
    pub bytes_today: u64,
    pub blocked_requests: u64,
    pub median_latency_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub at: String,
    pub kind: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppState {
    #[serde(default)]
    pub chains: Vec<ProxyChain>,
    pub running: bool,
    pub proxies: Vec<ProxyEndpoint>,
    pub rules: Vec<RouteRule>,
    pub settings: Settings,
    pub stats: TrafficStats,
    pub activity: Vec<ActivityEvent>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            running: false,
            proxies: Vec::new(),
            chains: Vec::new(),
            rules: Vec::new(),
            settings: Settings {
                theme: ThemeMode::System,
                dns_names: String::new(),
                dns_only: false,
                udp_policy: Default::default(),
                layout: Default::default(),
                rule_routing_on_open: false,
                locale: Locale::ZhCn,
                dns_mode: DnsMode::System,
                resolve_hostnames_remotely: true,
                allow_loopback: true,
                log_retention_days: 7,
                start_with_windows: false,
                minimize_to_tray: default_minimize_to_tray(),
                close_to_tray: false,
            },
            stats: TrafficStats {
                active_rules: 0,
                bytes_today: 0,
                blocked_requests: 0,
                median_latency_ms: 0,
            },
            activity: Vec::new(),
        }
    }
}

pub const DEFAULT_RULE: &str = "relay-default-action";

impl RouteRule {
    pub fn label(&self) -> String {
        if self.id == DEFAULT_RULE {
            "Default".into()
        } else if self.name.is_empty() {
            format!("#{}", self.order)
        } else {
            self.name.clone()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default, Copy)]
pub enum UdpPolicy {
    #[default]
    Rules,
    Direct,
    BlockQuic,
    BlockMatched,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Copy, Default)]
pub enum ChainKind {
    #[default]
    Sequential,
    Failover,
    Balance,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProxyChain {
    pub id: String,
    pub name: String,
    pub kind: ChainKind,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Layout {
    pub traffic: bool,
    pub statistics: bool,
    pub connections: bool,
    pub output: bool,
    pub verbose: bool,
    pub large: bool,
    pub log_level: u8,
    pub font: u8,
    pub speed: u8,
    pub direction: u8,
    pub bottom_height: f32,
    pub side_width: f32,
}
impl Default for Layout {
    fn default() -> Self {
        Self {
            traffic: true,
            statistics: true,
            connections: true,
            output: true,
            verbose: false,
            large: false,
            log_level: 1,
            font: 1,
            speed: 1,
            direction: 0,
            bottom_height: 174.,
            side_width: 260.,
        }
    }
}

pub fn localhost_rule() -> RouteRule {
    RouteRule {
        id: "relay-localhost".into(),
        name: "Localhost".into(),
        enabled: true,
        order: 1,
        process_pattern: None,
        host_pattern: Some("localhost; 127.0.0.1; ::1; %ComputerName%".into()),
        ports: vec![],
        action: RouteAction::Direct,
        proxy_id: None,
    }
}
pub fn default_rule() -> RouteRule {
    RouteRule {
        id: DEFAULT_RULE.into(),
        name: "Default".into(),
        host_pattern: None,
        order: u32::MAX,
        ..localhost_rule()
    }
}
