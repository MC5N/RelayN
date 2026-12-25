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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_udp_policy: Option<UdpPolicy>,
    #[serde(default)]
    pub strict_domains: bool,
    #[serde(default)]
    pub layout: Layout,
    #[serde(default)]
    pub rule_routing_on_open: bool,
    pub locale: Locale,
    pub dns_mode: DnsMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub saved_dns_servers: Vec<String>,
    pub resolve_hostnames_remotely: bool,
    // Retained for compatibility with profiles read by earlier releases.
    #[serde(default = "default_allow_loopback")]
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

fn default_allow_loopback() -> bool {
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

impl AppState {
    pub fn prune_activity(&mut self, now: std::time::SystemTime) -> bool {
        let Ok(elapsed) = now.duration_since(std::time::UNIX_EPOCH) else {
            return false;
        };
        let days = self.settings.log_retention_days;
        let cutoff = elapsed.as_secs().saturating_sub(u64::from(days) * 86_400);
        let before = self.activity.len();
        self.activity
            .retain(|event| days > 0 && event.at.parse::<u64>().is_ok_and(|at| at >= cutoff));
        before != self.activity.len()
    }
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
                previous_udp_policy: None,
                strict_domains: false,
                layout: Default::default(),
                rule_routing_on_open: false,
                locale: Locale::ZhCn,
                dns_mode: DnsMode::System,
                saved_dns_servers: Vec::new(),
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

#[cfg(test)]
mod retention_tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn age_controls_retention_even_for_large_and_unsorted_histories() {
        let now = UNIX_EPOCH + Duration::from_secs(8 * 86_400);
        let mut state = AppState::default();
        let event = |at: &str| ActivityEvent {
            at: at.into(),
            kind: "INFO".into(),
            title: String::new(),
            detail: String::new(),
        };
        state.activity = vec![event("86400"); 2100];
        state
            .activity
            .extend([event("86399"), event("86401"), event("invalid")]);
        assert!(state.prune_activity(now));
        assert_eq!(state.activity.len(), 2101);
        assert_eq!(state.activity.last().unwrap().at, "86401");
        assert!(!state.prune_activity(now));
        state.settings.log_retention_days = 0;
        assert!(state.prune_activity(now));
        assert!(state.activity.is_empty());
    }
}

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

impl Settings {
    pub fn set_udp_policy(&mut self, mode: UdpPolicy) {
        if mode == self.udp_policy {
            return;
        }
        self.previous_udp_policy = (mode == UdpPolicy::Direct).then_some(self.udp_policy);
        self.udp_policy = mode;
    }
    pub fn toggle_udp(&mut self) {
        let mode = if self.udp_policy == UdpPolicy::Direct {
            self.previous_udp_policy
                .filter(|p| *p != UdpPolicy::Direct)
                .unwrap_or_default()
        } else {
            UdpPolicy::Direct
        };
        self.set_udp_policy(mode);
    }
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

pub const DEFAULT_COLUMNS: [f32; 6] = [0.20, 0.235, 0.145, 0.20, 0.11, 0.11];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Layout {
    pub connection_columns: [f32; 6],
    pub connection_view: ConnectionPrefs,
    pub traffic: bool,
    pub statistics: bool,
    pub connections: bool,
    pub output: bool,
    pub verbose: bool,
    pub large: bool,
    pub log_level: u8,
    pub follow_connections: bool,
    pub font: u8,
    pub speed: u8,
    pub direction: u8,
    pub bottom_height: f32,
    pub side_width: f32,
}
impl Default for Layout {
    fn default() -> Self {
        Self {
            connection_columns: DEFAULT_COLUMNS,
            connection_view: Default::default(),
            traffic: true,
            statistics: true,
            connections: true,
            output: true,
            verbose: false,
            large: false,
            log_level: 1,
            follow_connections: false,
            font: 1,
            speed: 1,
            direction: 0,
            bottom_height: 174.,
            side_width: 260.,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionMode {
    #[default]
    Smart,
    Routed,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionProtocol {
    All,
    Tcp,
    Udp,
}

impl ConnectionProtocol {
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Tcp => Some("TCP"),
            Self::Udp => Some("UDP"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConnectionKind {
    Proxy,
    Direct,
    Blocked,
    Failed,
    Interrupted,
    Observed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionStatus {
    Auto,
    Recent,
    Active,
    Closed,
    History,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionPrefs {
    pub mode: ConnectionMode,
    pub protocol: ConnectionProtocol,
    pub kind: Option<ConnectionKind>,
    pub status: ConnectionStatus,
    pub grouped: bool,
    pub show_udp: bool,
    pub exclude_processes: String,
    pub exclude_hosts: String,
    pub closed_secs: u32,
    pub udp_secs: u32,
    pub blocked_secs: u32,
    pub failed_secs: u32,
}
impl Default for ConnectionPrefs {
    fn default() -> Self {
        Self {
            mode: ConnectionMode::Smart,
            protocol: ConnectionProtocol::Tcp,
            kind: None,
            status: ConnectionStatus::Auto,
            grouped: false,
            show_udp: false,
            exclude_processes: String::new(),
            exclude_hosts: String::new(),
            closed_secs: 3,
            udp_secs: 5,
            blocked_secs: 15,
            failed_secs: 30,
        }
    }
}

pub const LOCALHOST_PATTERN: &str = "localhost; 127.0.0.1; ::1; %ComputerName%";
pub fn localhost_rule() -> RouteRule {
    RouteRule {
        id: "relay-localhost".into(),
        name: "Localhost".into(),
        enabled: true,
        order: 1,
        process_pattern: None,
        host_pattern: Some(LOCALHOST_PATTERN.into()),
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
