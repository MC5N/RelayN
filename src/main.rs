#![cfg_attr(windows, windows_subsystem = "windows")]

mod connections;
mod controls;
mod core;
mod desktop;
#[cfg(all(test, feature = "ui-tests", windows))]
mod desktop_tests;
mod editor;
mod flow_names;
mod flow_router;
mod forms;
mod i18n;
mod inputs;
mod model;
mod monitor;
mod net_events;
mod observer;
mod platform;
mod rule_engine;
#[cfg(all(test, windows))]
mod rule_engine_guest_tests;
#[cfg(windows)]
mod rule_udp;
mod storage;
mod theme;
mod titlebar;
mod traffic;
#[cfg(windows)]
mod transparent_net;
#[cfg(windows)]
mod tray;
mod tunnel;
#[cfg(windows)]
mod windows_instance;

#[cfg(windows)]
use core::ipc::{Command, Reply};
use core::proxy_service::ProxyService;
use gpui::{
    div, prelude::*, px, Animation, AnimationExt, App, Context, FocusHandle, PathPromptOptions,
    Window, WindowOptions,
};
use gpui_platform::application;
use model::{
    AppState, DnsMode, Health, Locale, PortRange, ProxyEndpoint, ProxyProtocol, RouteAction,
    RouteRule, ThemeMode,
};
#[cfg(windows)]
use platform::windows_ipc::NamedPipeClient;
use platform::{create_router, TrafficRouter};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::time::Instant;
use std::{
    path::PathBuf,
    process::Child,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use storage::profile_store::ProfileStore;
use theme::Theme;
use tunnel::{TunnelController, TunnelState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Panel {
    Connections,
    Dns,
    Chains,
    About,
    NewProfile,
    Proxies,
    Rules,
    Logs,
    Tunnel,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettingToggle {
    ResolveHostnamesRemotely,
    AllowLoopback,
    StartWithWindows,
    MinimizeToTray,
    CloseToTray,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum EditField {
    ProxyName,
    ProxyHost,
    ProxyPort,
    ProxyUsername,
    ProxyPassword,
    RuleName,
    ChainName,
    DnsNames,
    RuleProcess,
    RuleHost,
    RulePort,
    ConnectionFilter,
    LogFilter,
}

struct RelayApp {
    #[cfg(windows)]
    tray: Option<tray::Tray>,
    state: AppState,
    panel: Panel,
    theme: Theme,
    router: Arc<dyn TrafficRouter>,
    profile_store: ProfileStore,
    service_child: Option<Child>,
    tunnel: TunnelController,
    observer: observer::ConnectionObserver,
    network_events: net_events::NetEvents,
    rule_engine: rule_engine::RuleEngine,
    connection_filter: String,
    routed_only: bool,
    tunnel_confirmation_open: bool,
    notice: Option<String>,
    notice_version: u64,
    proxy_checks: std::collections::HashMap<String, u64>,
    check_version: u64,
    proxy_editor_open: bool,
    proxy_editing: Option<String>,
    proxy_name: String,
    proxy_host: String,
    proxy_port: String,
    proxy_username: String,
    proxy_password: String,
    proxy_protocol: ProxyProtocol,
    rule_editor_open: bool,
    rule_editing: Option<String>,
    rule_name: String,
    rule_enabled: bool,
    rule_process: String,
    rule_host: String,
    rule_ports: String,
    rule_action: RouteAction,
    rule_proxy_id: Option<String>,
    delete_pending: Option<String>,
    field_error: Option<(EditField, String)>,
    desk: desktop::Desktop,
    monitor: monitor::Monitor,
    log_filter: String,
    active_field: Option<EditField>,
    inputs: inputs::Inputs,
    focus_pending: Option<EditField>,
    input_focus: FocusHandle,
}

impl RelayApp {
    fn new(cx: &mut Context<Self>) -> Self {
        let profile_store = ProfileStore::new(ProfileStore::default_path());
        let mut state = profile_store.load().unwrap_or_default();
        if !profile_store.path().exists() {
            state.rules.push(model::localhost_rule());
        }
        normalize_rule_order(&mut state.rules);
        state.stats.active_rules = state.rules.iter().filter(|rule| rule.enabled).count();
        #[cfg(windows)]
        if state.settings.start_with_windows {
            if let Ok(executable) = std::env::current_exe() {
                if let Err(error) = platform::windows_startup::set_enabled(true, &executable) {
                    tracing::warn!(%error, "could not restore startup registration");
                }
            }
        }
        let (service_child, service_ready) = start_bundled_service();
        if !service_ready {
            state.running = false;
        }
        let mut rule_engine = rule_engine::RuleEngine::new(&state);
        if state.settings.rule_routing_on_open && !state.running {
            let _ = rule_engine.start();
        }
        RelayApp::blink(cx);
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(500))
                .await;
            if this
                .update(cx, |this, cx| {
                    #[cfg(windows)]
                    this.sync_tray();
                    if this.rule_engine.status() == rule_engine::Status::Running
                        && !this.state.settings.rule_routing_on_open
                    {
                        this.state.settings.rule_routing_on_open = true;
                        this.persist(cx);
                    }
                    if !this.monitor.paused {
                        this.refresh_monitor();
                        cx.notify();
                    } else if this.rule_engine.active() {
                        cx.notify();
                    }
                })
                .is_err()
            {
                break;
            }
        })
        .detach();
        Self::with_sources(
            state,
            profile_store,
            service_child,
            rule_engine,
            observer::ConnectionObserver::start(),
            net_events::NetEvents::start(),
            cx,
        )
    }

    fn with_sources(
        state: AppState,
        profile_store: ProfileStore,
        service_child: Option<Child>,
        rule_engine: rule_engine::RuleEngine,
        observer: observer::ConnectionObserver,
        network_events: net_events::NetEvents,
        cx: &mut Context<Self>,
    ) -> Self {
        Self {
            #[cfg(windows)]
            tray: None,
            theme: Theme::new(state.settings.theme.is_dark(cx.window_appearance())),
            state,
            panel: Panel::Connections,
            observer,
            network_events,
            rule_engine,
            connection_filter: String::new(),
            routed_only: false,
            router: create_router(),
            profile_store,
            service_child,
            tunnel: TunnelController::default(),
            tunnel_confirmation_open: false,
            notice: None,
            notice_version: 0,
            proxy_checks: Default::default(),
            check_version: 0,
            proxy_editor_open: false,
            proxy_editing: None,
            proxy_name: String::new(),
            proxy_host: String::new(),
            proxy_port: String::new(),
            proxy_username: String::new(),
            proxy_password: String::new(),
            proxy_protocol: ProxyProtocol::Socks5,
            rule_editor_open: false,
            rule_editing: None,
            rule_name: String::new(),
            rule_enabled: true,
            rule_process: String::new(),
            rule_host: String::new(),
            rule_ports: String::new(),
            rule_action: RouteAction::Proxy,
            rule_proxy_id: None,
            delete_pending: None,
            field_error: None,
            desk: Default::default(),
            monitor: Default::default(),
            log_filter: String::new(),
            active_field: None,
            inputs: Default::default(),
            focus_pending: None,
            input_focus: cx.focus_handle(),
        }
    }

    fn set_notice(&mut self, message: impl Into<String>, cx: &mut Context<Self>) {
        self.notice = Some(message.into());
        self.notice_version = self.notice_version.wrapping_add(1);
        let version = self.notice_version;
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(5)).await;
            let _ = this.update(cx, |this, cx| {
                if this.notice_version == version {
                    this.notice = None;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    fn record_event(&mut self, kind: &str, title: impl Into<String>, detail: impl Into<String>) {
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let title = title.into();
        let detail = detail.into();
        self.monitor.push(
            SystemTime::now(),
            if kind == "ERROR" { 0 } else { 1 },
            format!("[{kind}] {title}  {detail}"),
        );
        self.state.activity.push(model::ActivityEvent {
            at: format!("{at}"),
            kind: kind.to_string(),
            title,
            detail,
        });
        if self.state.activity.len() > 2000 {
            self.state
                .activity
                .drain(0..self.state.activity.len() - 2000);
        }
    }

    fn mutate_field(&mut self, field: EditField, f: impl FnOnce(&mut String)) {
        let target = match field {
            EditField::ProxyName => &mut self.proxy_name,
            EditField::ProxyHost => &mut self.proxy_host,
            EditField::ProxyPort => &mut self.proxy_port,
            EditField::ProxyUsername => &mut self.proxy_username,
            EditField::ProxyPassword => &mut self.proxy_password,
            EditField::RuleName => &mut self.rule_name,
            EditField::ChainName => &mut self.desk.chain.name,
            EditField::DnsNames => &mut self.desk.dns_names,
            EditField::RuleProcess => &mut self.rule_process,
            EditField::RuleHost => &mut self.rule_host,
            EditField::RulePort => &mut self.rule_ports,
            EditField::ConnectionFilter => &mut self.connection_filter,
            EditField::LogFilter => &mut self.log_filter,
        };
        f(target);
        if self
            .field_error
            .as_ref()
            .is_some_and(|(invalid, _)| *invalid == field)
        {
            self.field_error = None;
        }
    }

    fn open_proxy_editor(&mut self, id: Option<String>, cx: &mut Context<Self>) {
        self.cancel_editor(cx);
        self.proxy_editing = id.clone();
        if let Some(id) = id {
            if let Some(proxy) = self.state.proxies.iter().find(|proxy| proxy.id == id) {
                self.proxy_name = proxy.name.clone();
                self.proxy_host = proxy.host.clone();
                self.proxy_port = proxy.port.to_string();
                self.proxy_username = proxy.username.clone().unwrap_or_default();
                self.proxy_protocol = proxy.protocol;
            }
        } else {
            self.proxy_name.clear();
            self.proxy_host.clear();
            self.proxy_port.clear();
            self.proxy_username.clear();
            self.proxy_password.clear();
            self.proxy_protocol = ProxyProtocol::Socks5;
        }
        self.proxy_editor_open = true;
        self.active_field = None;
        self.focus_pending = Some(EditField::ProxyHost);
        cx.notify();
    }

    fn save_proxy(&mut self, cx: &mut Context<Self>) {
        let name = self.proxy_name.trim();
        let host = self.proxy_host.trim();
        if host.is_empty() || host.contains("://") || host.contains(char::is_whitespace) {
            return self.invalid(
                EditField::ProxyHost,
                self.tr(
                    "请输入 IP 或主机名，例如 127.0.0.1。",
                    "Enter an IP or host name, e.g. 127.0.0.1.",
                ),
                cx,
            );
        }
        let Some(port) = self
            .proxy_port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
        else {
            return self.invalid(
                EditField::ProxyPort,
                self.tr(
                    "端口应为 1 到 65535 的整数。",
                    "Enter a port between 1 and 65535.",
                ),
                cx,
            );
        };
        let id = self
            .proxy_editing
            .clone()
            .unwrap_or_else(|| next_id("proxy"));
        let previous = self
            .state
            .proxies
            .iter()
            .position(|proxy| proxy.id == id)
            .map(|index| (index, self.state.proxies[index].clone()));
        let mut endpoint =
            previous
                .as_ref()
                .map(|(_, proxy)| proxy.clone())
                .unwrap_or(ProxyEndpoint {
                    id: id.clone(),
                    name: String::new(),
                    protocol: self.proxy_protocol,
                    host: String::new(),
                    port,
                    username: None,
                    password_ref: None,
                    enabled: true,
                    health: Health::Unknown,
                    latency_ms: None,
                });
        endpoint.name = if name.is_empty() {
            format!("{}:{}", host, port)
        } else {
            name.to_owned()
        };
        endpoint.protocol = self.proxy_protocol;
        endpoint.host = host.to_string();
        endpoint.port = port;
        endpoint.username = (!self.proxy_username.trim().is_empty())
            .then(|| self.proxy_username.trim().to_string());
        if self.proxy_password.trim().is_empty()
            && endpoint.username != previous.as_ref().and_then(|(_, p)| p.username.clone())
            && previous
                .as_ref()
                .and_then(|(_, p)| p.password_ref.as_ref())
                .is_some()
        {
            return self.invalid(
                EditField::ProxyPassword,
                self.tr(
                    "修改用户名时请一并输入新密码。",
                    "Enter the new password when changing the username.",
                ),
                cx,
            );
        }
        endpoint.password_ref = if !self.proxy_password.trim().is_empty() {
            let reference = format!("Relay/Proxy/{}", endpoint.id);
            #[cfg(windows)]
            {
                if let Err(error) = platform::credentials::save(
                    &reference,
                    self.proxy_username.trim(),
                    self.proxy_password.trim(),
                ) {
                    self.set_notice(format!("Credential was not saved: {error}"), cx);
                    return;
                }
            }
            Some(reference)
        } else if self.proxy_username.trim().is_empty() {
            None
        } else {
            previous
                .as_ref()
                .and_then(|(_, proxy)| proxy.password_ref.clone())
        };
        endpoint.health = Health::Unknown;
        endpoint.latency_ms = None;
        if let Some((index, _)) = &previous {
            self.state.proxies[*index] = endpoint.clone();
        } else {
            self.state.proxies.push(endpoint.clone());
        }
        if self.state.running
            && self
                .state
                .proxies
                .iter()
                .find(|p| p.enabled)
                .is_some_and(|p| p.id == id)
        {
            if let Err(error) = self.router.configure_proxy(Some(&endpoint)) {
                if let Some((index, old)) = previous {
                    self.state.proxies[index] = old;
                    let restored = self.state.proxies[index].clone();
                    let _ = self.router.configure_proxy(Some(&restored));
                } else {
                    self.state.proxies.pop();
                    let fallback = self
                        .state
                        .proxies
                        .iter()
                        .find(|proxy| proxy.enabled)
                        .cloned();
                    let _ = self.router.configure_proxy(fallback.as_ref());
                }
                self.set_notice(format!("Proxy was not saved: {error}"), cx);
                return;
            }
        }
        self.proxy_checks.remove(&id);
        self.record_event(
            "PROXY",
            "Proxy saved",
            format!("{} · {}:{}", endpoint.name, endpoint.host, endpoint.port),
        );
        self.cancel_editor(cx);
        if !self.persist(cx) {
            return;
        }
        self.set_notice(self.tr("代理节点已保存。", "Proxy saved."), cx);
    }

    fn delete_proxy(&mut self, id: String, cx: &mut Context<Self>) {
        if self.state.chains.iter().any(|c| c.members.contains(&id))
            || self.state.rules.iter().any(|rule| {
                rule.action == RouteAction::Proxy && rule.proxy_id.as_deref() == Some(&id)
            })
        {
            self.set_notice(
                self.tr(
                    "仍有规则或代理链使用此节点，请先修改。",
                    "Update the rules or chains using this proxy first.",
                ),
                cx,
            );
            return;
        }
        let Some(index) = self.state.proxies.iter().position(|proxy| proxy.id == id) else {
            return;
        };
        let was_primary = self.state.proxies.iter().position(|p| p.enabled) == Some(index);
        let removed = self.state.proxies.remove(index);
        if self.state.running && was_primary {
            let replacement = self
                .state
                .proxies
                .iter()
                .find(|proxy| proxy.enabled)
                .cloned();
            if let Err(error) = self.router.configure_proxy(replacement.as_ref()) {
                self.state.proxies.insert(index, removed);
                let _ = self
                    .router
                    .configure_proxy(Some(&self.state.proxies[index]));
                self.set_notice(format!("Proxy was not removed: {error}"), cx);
                return;
            }
        }
        #[cfg(windows)]
        if let Some(reference) = removed.password_ref.as_deref() {
            let _ = platform::credentials::remove(reference);
        }
        self.proxy_checks.remove(&id);
        self.record_event("PROXY", "Proxy removed", removed.name);
        if !self.persist(cx) {
            return;
        }
        self.set_notice(self.tr("代理节点已删除。", "Proxy removed."), cx);
    }

    fn test_proxy(&mut self, id: String, cx: &mut Context<Self>) {
        let Some(endpoint) = self
            .state
            .proxies
            .iter()
            .find(|proxy| proxy.id == id)
            .cloned()
        else {
            return;
        };
        if self.proxy_checks.contains_key(&id) {
            return;
        }
        self.check_version = self.check_version.wrapping_add(1);
        let version = self.check_version;
        self.proxy_checks.insert(id.clone(), version);
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    #[cfg(windows)]
                    {
                        ProxyService::new(std::time::Duration::from_secs(4)).check_with_credentials(
                            &endpoint,
                            &platform::credentials::WindowsCredentialProvider,
                        )
                    }
                    #[cfg(not(windows))]
                    {
                        ProxyService::new(std::time::Duration::from_secs(4)).check(&endpoint)
                    }
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.proxy_checks.get(&id) != Some(&version) {
                    return;
                }
                this.proxy_checks.remove(&id);
                let Some(proxy) = this.state.proxies.iter_mut().find(|proxy| proxy.id == id) else {
                    return;
                };
                proxy.health = result.health;
                proxy.latency_ms = result.latency_ms;
                let name = proxy.name.clone();
                let detail = result
                    .error
                    .unwrap_or_else(|| format!("{} ms", result.latency_ms.unwrap_or_default()));
                let status = if result.health == Health::Online {
                    this.tr("连接成功", "Reachable")
                } else {
                    this.tr("连接失败", "Check failed")
                };
                let message = format!("{name} · {status} · {detail}");
                this.record_event(
                    "CHECK",
                    this.tr("代理连接测试", "Proxy connection check"),
                    message.clone(),
                );
                if !this.persist(cx) {
                    return;
                }
                this.set_notice(message, cx);
            });
        })
        .detach();
    }

    fn open_rule_editor(&mut self, id: Option<String>, cx: &mut Context<Self>) {
        self.cancel_editor(cx);
        self.rule_editing = id.clone();
        if let Some(id) = id {
            let default = model::default_rule();
            if let Some(rule) = self
                .state
                .rules
                .iter()
                .find(|rule| rule.id == id)
                .or_else(|| (id == model::DEFAULT_RULE).then_some(&default))
            {
                self.rule_name = rule.label();
                self.rule_enabled = rule.enabled;
                self.rule_process = rule.process_pattern.clone().unwrap_or_default();
                self.rule_host = rule.host_pattern.clone().unwrap_or_default();
                self.rule_ports = forms::port_list(&rule.ports);
                self.rule_action = rule.action;
                self.rule_proxy_id = rule.proxy_id.clone();
            }
        } else {
            self.rule_name.clear();
            self.rule_enabled = true;
            self.rule_process.clear();
            self.rule_host.clear();
            self.rule_ports.clear();
            self.rule_proxy_id = self
                .state
                .proxies
                .iter()
                .find(|p| p.enabled)
                .or(self.state.proxies.first())
                .map(|p| p.id.clone());
            self.rule_action = if self.rule_proxy_id.is_some() {
                RouteAction::Proxy
            } else {
                RouteAction::Direct
            };
        }
        self.rule_editor_open = true;
        self.active_field = None;
        self.focus_pending = (self.rule_editing.as_deref() != Some(model::DEFAULT_RULE))
            .then_some(EditField::RuleName);
        cx.notify();
    }

    fn save_rule(&mut self, cx: &mut Context<Self>) {
        let Ok(ports) = parse_ports(&self.rule_ports.replace('，', ",")) else {
            return self.invalid(
                EditField::RulePort,
                self.tr(
                    "端口范围为 1 到 65535，可填写 80, 443, 8000-8080。",
                    "Use ports in 1–65535, e.g. 80, 443, 8000-8080.",
                ),
                cx,
            );
        };
        let proxy_id = if self.rule_action == RouteAction::Proxy {
            match self
                .state
                .proxies
                .iter()
                .find(|p| Some(&p.id) == self.rule_proxy_id.as_ref())
            {
                Some(proxy) => Some(proxy.id.clone()),
                None if self
                    .state
                    .chains
                    .iter()
                    .any(|c| Some(&c.id) == self.rule_proxy_id.as_ref()) =>
                {
                    self.rule_proxy_id.clone()
                }
                None => {
                    self.set_notice(
                        self.tr("请先添加并选择代理节点。", "Add and select a proxy first."),
                        cx,
                    );
                    return;
                }
            }
        } else {
            None
        };
        let id = self.rule_editing.clone().unwrap_or_else(|| next_id("rule"));
        let order = self
            .state
            .rules
            .iter()
            .find(|rule| rule.id == id)
            .map(|rule| rule.order)
            .unwrap_or(self.state.rules.len() as u32 + 1);
        let enabled = self.rule_enabled;
        let rule = RouteRule {
            name: self.rule_name.trim().to_owned(),
            id: id.clone(),
            order,
            enabled,
            process_pattern: (!self.rule_process.trim().is_empty())
                .then(|| self.rule_process.trim().to_string()),
            host_pattern: (!self.rule_host.trim().is_empty())
                .then(|| self.rule_host.trim().to_string()),
            ports,
            action: self.rule_action,
            proxy_id,
        };
        let old_rules = self.state.rules.clone();
        if let Some(existing) = self
            .state
            .rules
            .iter_mut()
            .find(|existing| existing.id == id)
        {
            *existing = rule;
        } else {
            let pos = self
                .state
                .rules
                .iter()
                .position(|r| r.id == model::DEFAULT_RULE)
                .unwrap_or(self.state.rules.len());
            self.state.rules.insert(pos, rule);
        }
        normalize_rule_order(&mut self.state.rules);
        if self.state.running {
            if let Err(error) = self.router.apply_rules(&self.state.rules) {
                self.state.rules = old_rules;
                self.set_notice(format!("Rule was not saved: {error}"), cx);
                return;
            }
        }
        self.state.stats.active_rules = self.state.rules.iter().filter(|rule| rule.enabled).count();
        self.record_event("RULE", "Routing rule saved", id);
        self.cancel_editor(cx);
        if !self.persist(cx) {
            return;
        }
        self.set_notice(
            self.tr(
                "规则已保存，按列表顺序匹配。",
                "Rule saved in priority order.",
            ),
            cx,
        );
    }

    fn delete_rule(&mut self, id: String, cx: &mut Context<Self>) {
        let previous = self.state.rules.clone();
        self.state.rules.retain(|rule| rule.id != id);
        normalize_rule_order(&mut self.state.rules);
        if self.state.running {
            if let Err(error) = self.router.apply_rules(&self.state.rules) {
                self.state.rules = previous;
                self.set_notice(format!("Rule was not removed: {error}"), cx);
                return;
            }
        }
        self.state.stats.active_rules = self.state.rules.iter().filter(|rule| rule.enabled).count();
        self.record_event("RULE", "Routing rule removed", id);
        if !self.persist(cx) {
            return;
        }
        self.set_notice(self.tr("规则已删除。", "Rule removed."), cx);
    }

    fn move_rule(&mut self, id: String, direction: isize, cx: &mut Context<Self>) {
        let Some(index) = self.state.rules.iter().position(|rule| rule.id == id) else {
            return;
        };
        let next = index as isize + direction;
        if next < 0 || next >= self.state.rules.len() as isize {
            return;
        }
        if id == model::DEFAULT_RULE || self.state.rules[next as usize].id == model::DEFAULT_RULE {
            return;
        }
        let previous = self.state.rules.clone();
        self.state.rules.swap(index, next as usize);
        normalize_rule_order(&mut self.state.rules);
        if self.state.running {
            if let Err(error) = self.router.apply_rules(&self.state.rules) {
                self.state.rules = previous;
                self.set_notice(format!("Priority was not changed: {error}"), cx);
                return;
            }
        }
        self.persist(cx);
        cx.notify();
    }

    fn export_profile(&mut self, ppx: bool, cx: &mut Context<Self>) {
        let name = if ppx {
            "relay-profile.ppx"
        } else {
            "relay-profile.json"
        };
        let receiver = cx.prompt_for_new_path(&PathBuf::new(), Some(name));
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(path))) = receiver.await else {
                return;
            };
            let _ = this.update(cx, |a, cx| {
                let result = if ppx {
                    storage::ppx::export(&a.state)
                } else {
                    let mut portable = a.state.clone();
                    portable.running = false;
                    portable.settings.rule_routing_on_open = false;
                    portable.activity.clear();
                    for p in &mut portable.proxies {
                        p.password_ref = None;
                        p.health = Health::Unknown;
                        p.latency_ms = None;
                    }
                    serde_json::to_vec_pretty(&portable).map_err(anyhow::Error::from)
                };
                match result.and_then(|bytes| Ok(std::fs::write(&path, bytes)?)) {
                    Ok(()) => a.set_notice(
                        format!(
                            "{}  {}",
                            a.tr("已导出，不含密码。", "Exported without passwords."),
                            path.display()
                        ),
                        cx,
                    ),
                    Err(e) => a.set_notice(format!("导出失败 / Export failed · {e}"), cx),
                }
            });
        })
        .detach();
    }
    fn replace_profile(&mut self, mut imported: AppState, cx: &mut Context<Self>) {
        if self.state.running || self.rule_engine.active() || self.tunnel.is_active() {
            return self.set_notice(
                self.tr(
                    "请先停止分流、系统代理和隧道。",
                    "Stop routing, system proxy and tunnel first.",
                ),
                cx,
            );
        }
        if let Err(e) = storage::ppx::validate(&imported) {
            return self.set_notice(format!("Invalid profile · {e}"), cx);
        }
        let backup = ProfileStore::new(
            self.profile_store
                .path()
                .with_file_name(format!("{}.json", next_id("backup"))),
        );
        if let Err(e) = backup.save(&self.state) {
            return self.set_notice(format!("Backup failed · {e}"), cx);
        }
        normalize_rule_order(&mut imported.rules);
        imported.stats.active_rules = imported.rules.iter().filter(|r| r.enabled).count();
        imported.running = false;
        imported.settings.rule_routing_on_open = false;
        imported.settings.start_with_windows = self.state.settings.start_with_windows;
        imported.settings.minimize_to_tray = self.state.settings.minimize_to_tray;
        imported.settings.close_to_tray = self.state.settings.close_to_tray;
        imported.settings.locale = self.state.settings.locale;
        imported.settings.theme = self.state.settings.theme;
        imported.settings.layout = self.state.settings.layout.clone();
        for p in &mut imported.proxies {
            p.health = Health::Unknown;
            p.latency_ms = None;
            // A file must never select a credential belonging to another endpoint.
            p.password_ref = self
                .state
                .proxies
                .iter()
                .find(|old| {
                    old.id == p.id
                        && old.host == p.host
                        && old.port == p.port
                        && old.username == p.username
                        && old.protocol == p.protocol
                })
                .and_then(|old| old.password_ref.clone());
        }
        if let Err(e) = self.profile_store.save(&imported) {
            return self.set_notice(format!("Import failed · {e}"), cx);
        }
        self.proxy_checks.clear();
        self.state = imported;
        self.rule_engine.update(&self.state);
        self.open_panel(Panel::Connections, cx);
        self.set_notice(
            self.tr(
                "已切换配置，旧配置已备份。需要认证的代理请核对密码。",
                "Profile loaded and backed up. Check passwords for authenticated proxies.",
            ),
            cx,
        );
    }
    fn import_profile(&mut self, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("RelayN JSON / Proxifier PPX".into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let Some(path) = paths.first() else {
                return;
            };
            let result = std::fs::read(path)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| {
                    if path
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("ppx"))
                    {
                        storage::ppx::read(&bytes)
                    } else {
                        Ok(serde_json::from_slice::<AppState>(&bytes)?)
                    }
                });
            let _ = this.update(cx, |a, cx| match result {
                Ok(s) => a.replace_profile(s, cx),
                Err(e) => a.set_notice(format!("导入失败 / Import failed · {e}"), cx),
            });
        })
        .detach();
    }

    fn persist(&mut self, cx: &mut Context<Self>) -> bool {
        #[cfg(windows)]
        self.sync_tray();
        self.rule_engine.update(&self.state);
        if let Err(error) = self.profile_store.save(&self.state) {
            tracing::warn!(%error, "failed to persist Relay profile");
            self.set_notice(
                format!(
                    "{} · {error}",
                    self.tr(
                        "配置写入失败，改动仅在当前会话生效",
                        "Could not save changes to disk"
                    )
                ),
                cx,
            );
            return false;
        }
        true
    }

    fn toggle_running(&mut self, cx: &mut Context<Self>) {
        if self.rule_engine.active() {
            self.set_notice("请先停止规则分流 / Stop rule routing first.", cx);
            return;
        }
        if self.tunnel.is_active() {
            self.set_notice(
                "Stop the global tunnel before changing the WinINet system proxy.",
                cx,
            );
            return;
        }
        let next = !self.state.running;
        let endpoint = self
            .state
            .proxies
            .iter()
            .find(|proxy| proxy.enabled)
            .cloned();
        if next && endpoint.is_none() {
            self.set_notice(
                "Add and enable a proxy endpoint before starting the system proxy.",
                cx,
            );
            return;
        }
        if next {
            let mut installed = false;
            let result = self.router.install().and_then(|_| {
                installed = true;
                self.router
                    .apply_rules(&self.state.rules)
                    .and_then(|_| self.router.configure_proxy(endpoint.as_ref()))
                    .and_then(|_| self.router.set_running(true))
            });
            if let Err(error) = result {
                if installed {
                    let _ = self.router.set_running(false);
                    let _ = self.router.uninstall();
                }
                tracing::warn!(%error, "failed to start router");
                self.set_notice(format!("Routing change failed: {error}"), cx);
                return;
            }
        } else {
            if let Err(error) = self.router.configure_proxy(None) {
                tracing::warn!(%error, "failed to restore system proxy");
                self.set_notice(format!("Could not restore system proxy: {error}"), cx);
                return;
            }
            let service_result = self.router.set_running(false);
            let uninstall_result = self.router.uninstall();
            if let Err(error) = service_result.or(uninstall_result) {
                tracing::warn!(%error, "system proxy restored but service shutdown reported an error");
            }
        }
        self.state.running = next;
        self.record_event(
            "SYSTEM",
            if next {
                "System proxy enabled"
            } else {
                "System proxy disabled"
            },
            "WinINet proxy state",
        );
        if !self.persist(cx) {
            return;
        }
        self.set_notice(
            if next {
                self.tr("已启动系统代理。", "System proxy enabled.")
            } else {
                self.tr(
                    "已恢复原系统代理设置。",
                    "Original system proxy settings restored.",
                )
            },
            cx,
        );
    }

    fn cancel_editor(&mut self, cx: &mut Context<Self>) {
        self.proxy_editor_open = false;
        self.rule_editor_open = false;
        self.proxy_editing = None;
        self.rule_editing = None;
        self.proxy_password.clear();
        self.field_error = None;
        self.delete_pending = None;
        self.focus_pending = None;
        self.inputs = Default::default();
        self.blur_input(cx);
    }

    fn tr(&self, zh: &'static str, en: &'static str) -> &'static str {
        if self.state.settings.locale == Locale::ZhCn {
            zh
        } else {
            en
        }
    }

    fn invalid(&mut self, field: EditField, message: &'static str, cx: &mut Context<Self>) {
        self.focus_pending = Some(field);
        self.field_error = Some((field, message.to_owned()));
        cx.notify();
    }

    fn request_tunnel_toggle(&mut self, cx: &mut Context<Self>) {
        if self.rule_engine.active() {
            self.set_notice("请先停止规则分流 / Stop rule routing first.", cx);
            return;
        }
        if self.tunnel.is_active() {
            if let Err(error) = self.tunnel.stop() {
                self.set_notice(format!("Could not stop global tunnel: {error}"), cx);
                return;
            }
            self.tunnel_confirmation_open = false;
            self.set_notice("Stopping tunnel and restoring network routes…", cx);
            return;
        }
        if self.state.running {
            self.set_notice(
                "Stop the WinINet system proxy before starting the global tunnel.",
                cx,
            );
            return;
        }
        let Some(endpoint) = self.state.proxies.iter().find(|proxy| proxy.enabled) else {
            self.set_notice(
                "Add and enable a proxy node before starting the global tunnel.",
                cx,
            );
            return;
        };
        if endpoint.protocol != ProxyProtocol::Socks5 {
            self.set_notice(
                "Global TCP/UDP/DNS tunnel currently requires a SOCKS5 proxy.",
                cx,
            );
            return;
        }
        self.tunnel_confirmation_open = true;
        cx.notify();
    }

    fn confirm_tunnel_start(&mut self, cx: &mut Context<Self>) {
        let Some(endpoint) = self
            .state
            .proxies
            .iter()
            .find(|proxy| proxy.enabled)
            .cloned()
        else {
            self.tunnel_confirmation_open = false;
            self.set_notice(
                "Add and enable a proxy node before starting the global tunnel.",
                cx,
            );
            return;
        };
        match self.tunnel.start(&endpoint, &self.state.settings.dns_mode) {
            Ok(()) => {
                self.tunnel_confirmation_open = false;
                self.record_event(
                    "TUNNEL",
                    "Global tunnel starting",
                    format!("{} · {}:{}", endpoint.name, endpoint.host, endpoint.port),
                );
                self.set_notice(
                    "Tunnel starting. If Windows denies adapter or route access, run RelayN as administrator.",
                    cx,
                );
                self.watch_tunnel(cx);
            }
            Err(error) => {
                self.tunnel_confirmation_open = false;
                self.set_notice(format!("Could not start global tunnel: {error}"), cx);
            }
        }
    }

    fn watch_tunnel(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(400))
                .await;
            let still_active = match this.update(cx, |this, cx| {
                if let Some(message) = this.tunnel.poll() {
                    let title = if matches!(this.tunnel.state(), TunnelState::Failed(_)) {
                        "Global tunnel stopped with an error"
                    } else if this.tunnel.is_active() {
                        "Global tunnel active"
                    } else {
                        "Global tunnel stopped"
                    };
                    this.record_event("TUNNEL", title, message.clone());
                    this.set_notice(message, cx);
                }
                this.tunnel.is_active()
            }) {
                Ok(active) => active,
                Err(_) => return,
            };
            if !still_active {
                return;
            }
        })
        .detach();
    }

    fn select_locale(&mut self, locale: Locale, cx: &mut Context<Self>) {
        if self.state.settings.locale != locale {
            self.state.settings.locale = locale;
            self.persist(cx);
            cx.notify();
        }
    }

    fn toggle_proxy(&mut self, id: String, cx: &mut Context<Self>) {
        let Some(index) = self.state.proxies.iter().position(|proxy| proxy.id == id) else {
            return;
        };
        let previous = self.state.proxies.clone();
        let was_enabled = self.state.proxies[index].enabled;
        self.state.proxies[index].enabled = !was_enabled;
        let endpoint = self
            .state
            .proxies
            .iter()
            .find(|proxy| proxy.enabled)
            .cloned();

        if self.state.running
            && previous.iter().find(|p| p.enabled).map(|p| &p.id)
                != endpoint.as_ref().map(|p| &p.id)
        {
            if let Err(error) = self.router.configure_proxy(endpoint.as_ref()) {
                self.state.proxies = previous;
                self.set_notice(format!("Proxy selection failed: {error}"), cx);
                return;
            }
        }

        self.record_event(
            "PROXY",
            self.tr("节点状态变更", "Proxy status changed"),
            format!(
                "{} · {}",
                self.state.proxies[index].name,
                if was_enabled {
                    self.tr("已停用", "Disabled")
                } else {
                    self.tr("已启用", "Enabled")
                }
            ),
        );
        self.persist(cx);
        cx.notify();
    }

    fn toggle_rule(&mut self, id: String, cx: &mut Context<Self>) {
        let Some(index) = self.state.rules.iter().position(|rule| rule.id == id) else {
            return;
        };
        let previous = self.state.rules[index].enabled;
        self.state.rules[index].enabled = !previous;

        if self.state.running {
            if let Err(error) = self.router.apply_rules(&self.state.rules) {
                self.state.rules[index].enabled = previous;
                tracing::warn!(%error, "failed to apply updated rules");
                return;
            }
        }

        self.state.stats.active_rules = self.state.rules.iter().filter(|rule| rule.enabled).count();
        self.persist(cx);
        cx.notify();
    }

    fn toggle_setting(&mut self, setting: SettingToggle, cx: &mut Context<Self>) {
        match setting {
            SettingToggle::MinimizeToTray => {
                self.state.settings.minimize_to_tray = !self.state.settings.minimize_to_tray;
            }
            SettingToggle::CloseToTray => {
                self.state.settings.close_to_tray = !self.state.settings.close_to_tray;
            }
            SettingToggle::ResolveHostnamesRemotely => {
                self.state.settings.resolve_hostnames_remotely =
                    !self.state.settings.resolve_hostnames_remotely;
            }
            SettingToggle::AllowLoopback => {
                self.state.settings.allow_loopback = !self.state.settings.allow_loopback;
            }
            SettingToggle::StartWithWindows => {
                let enabled = !self.state.settings.start_with_windows;
                #[cfg(windows)]
                {
                    let executable = match std::env::current_exe() {
                        Ok(path) => path,
                        Err(error) => {
                            self.set_notice(
                                format!("Could not locate RelayN executable: {error}"),
                                cx,
                            );
                            return;
                        }
                    };
                    if let Err(error) = platform::windows_startup::set_enabled(enabled, &executable)
                    {
                        self.set_notice(format!("Startup setting was not changed: {error}"), cx);
                        return;
                    }
                }
                self.state.settings.start_with_windows = enabled;
            }
        }
        self.persist(cx);
        cx.notify();
    }

    fn cycle_dns_mode(&mut self, cx: &mut Context<Self>) {
        self.state.settings.dns_mode = match &self.state.settings.dns_mode {
            DnsMode::System => DnsMode::Remote,
            DnsMode::Remote | DnsMode::Custom { .. } => DnsMode::System,
        };
        self.persist(cx);
        cx.notify();
    }

    fn logs_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let is_zh = self.state.settings.locale == Locale::ZhCn;
        let mut count = 0;
        let mut rows = div().flex().flex_col().gap(px(8.0));

        let needle = self.log_filter.trim().to_lowercase();
        for event in self.state.activity.iter().rev().filter(|event| {
            needle.is_empty()
                || format!("{} {} {}", event.kind, event.title, event.detail)
                    .to_lowercase()
                    .contains(&needle)
        }) {
            count += 1;
            rows = rows.child(
                div()
                    .w_full()
                    .p(px(14.0))
                    .rounded(px(9.0))
                    .flex()
                    .items_center()
                    .gap(px(14.0))
                    .bg(self.theme.panel)
                    .child(
                        div()
                            .w(px(118.0))
                            .text_size(px(12.0))
                            .text_color(self.theme.muted)
                            .child(
                                event
                                    .at
                                    .parse()
                                    .map(|at| display_time(at, true))
                                    .unwrap_or_else(|_| event.at.clone()),
                            ),
                    )
                    .child(
                        div()
                            .w(px(84.0))
                            .text_size(px(12.0))
                            .text_color(self.theme.accent)
                            .child(event.kind.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(self.theme.text)
                                    .child(event.title.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(self.theme.muted)
                                    .child(event.detail.clone()),
                            ),
                    ),
            );
        }

        let total = self.state.activity.len();
        div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(self.text_field(
                        self.tr("筛选日志", "Filter logs"),
                        EditField::LogFilter,
                        cx,
                    ))
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(self.theme.muted)
                            .child(if is_zh {
                                format!("{count} / {total} 条事件 · 最新在前")
                            } else {
                                format!("{count} / {total} events · newest first")
                            }),
                    ),
            )
            .child(if count == 0 {
                div()
                    .w_full()
                    .p(px(22.0))
                    .rounded(px(10.0))
                    .bg(self.theme.panel)
                    .text_color(self.theme.muted)
                    .text_size(px(13.0))
                    .child(if total > 0 {
                        self.tr("没有匹配的日志。", "No matching events.")
                    } else if is_zh {
                        "还没有操作记录。应用的网络连接显示在「连接」页。"
                    } else {
                        "No activity yet. Open Connections to see application traffic."
                    })
                    .into_any_element()
            } else {
                rows.into_any_element()
            })
    }

    fn settings_toggle_row(
        &self,
        title: &'static str,
        detail: &'static str,
        enabled: bool,
        setting: SettingToggle,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .id(title)
            .w_full()
            .px(px(16.))
            .py(px(10.))
            .rounded(px(8.))
            .border_1()
            .border_color(self.theme.border)
            .flex()
            .items_center()
            .gap(px(14.0))
            .bg(self.theme.canvas)
            .child(
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        div()
                            .text_size(px(14.0))
                            .text_color(self.theme.text)
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(self.theme.muted)
                            .child(detail),
                    ),
            )
            .child(self.toggle_switch(enabled, cx, move |this, _, _, cx| {
                this.toggle_setting(setting, cx)
            }))
    }

    fn tunnel_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let is_zh = self.state.settings.locale == Locale::ZhCn;
        let active = self.tunnel.is_active();
        let endpoint = self.state.proxies.iter().find(|proxy| proxy.enabled);
        let endpoint_summary = endpoint
            .map(|proxy| {
                format!(
                    "{} · {}:{} · {:?}",
                    proxy.name, proxy.host, proxy.port, proxy.protocol
                )
            })
            .unwrap_or_else(|| {
                if is_zh {
                    "尚未启用代理节点"
                } else {
                    "No enabled proxy node"
                }
                .into()
            });
        let status = self.tunnel.state().label(is_zh);

        let confirmation = if self.tunnel_confirmation_open {
            div()
                .w_full()
                .p(px(14.0))
                .rounded(px(9.0))
                .flex()
                .flex_col()
                .gap(px(10.0))
                .bg(self.theme.elevated)
                .child(div().text_size(px(14.0)).text_color(self.theme.text).child(
                    if is_zh { "确认开始全局流量接管？" } else { "Start global traffic routing?" },
                ))
                .child(div().text_size(px(12.0)).text_color(self.theme.muted).child(
                    if is_zh {
                        "这会修改系统路由，并将 IPv4 TCP、UDP 与 DNS 流量导向当前 SOCKS5 节点。只在可回滚的隔离 VM 中继续；停止按钮会请求恢复原网络设置。"
                    } else {
                        "This changes system routes and directs IPv4 TCP, UDP, and DNS through the selected SOCKS5 node. Continue only in a disposable VM; Stop requests restoration of the original network settings."
                    },
                ))
                .child(div().flex().gap(px(8.0))
                    .child(self.action_chip(
                        if is_zh { "取消".into() } else { "Cancel".into() },
                        false,
                        cx,
                        |this, _, _, cx| { this.tunnel_confirmation_open = false; cx.notify(); },
                    ))
                    .child(self.action_chip(
                        if is_zh { "确认并启动".into() } else { "Confirm and start".into() },
                        true,
                        cx,
                        |this, _, _, cx| this.confirm_tunnel_start(cx),
                    )))
                .into_any_element()
        } else {
            div()
                .flex()
                .items_start()
                .child(self.action_chip(
                    if active {
                        if is_zh {
                            "停止全局隧道".into()
                        } else {
                            "Stop global tunnel".into()
                        }
                    } else if is_zh {
                        "启动全局隧道".into()
                    } else {
                        "Start global tunnel".into()
                    },
                    !active,
                    cx,
                    |this, _, _, cx| this.request_tunnel_toggle(cx),
                ))
                .into_any_element()
        };

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(div().w_full().p(px(16.0)).rounded(px(10.0)).flex().flex_col().gap(px(8.0)).bg(self.theme.panel)
                .child(div().text_size(px(16.0)).font_weight(gpui::FontWeight::SEMIBOLD).text_color(self.theme.text)
                    .child(if is_zh { "全局流量隧道" } else { "Global traffic tunnel" }))
                .child(div().text_size(px(12.0)).text_color(self.theme.muted).child(if is_zh {
                    "通过 Wintun 与 tun2proxy 接管系统 IPv4 TCP/UDP；DNS 按当前 DNS 模式处理。"
                } else {
                    "Uses Wintun and tun2proxy for system IPv4 TCP/UDP; DNS follows the selected DNS mode."
                }))
                .child(div().mt(px(4.0)).p(px(10.0)).rounded(px(7.0)).bg(self.theme.canvas).text_size(px(12.0)).text_color(self.theme.warning)
                    .child(if is_zh {
                        "需要管理员权限与同目录 wintun.dll。当前仅接管 IPv4（IPv6 可能直连）；UDP 要求 SOCKS5 服务端支持 UDP ASSOCIATE；此模式暂不执行规则页分流。"
                    } else {
                        "Requires administrator rights and wintun.dll beside RelayN. Only IPv4 is captured (IPv6 may go direct); UDP requires SOCKS5 UDP ASSOCIATE; routing rules are not applied yet."
                    })))
            .child(div().w_full().p(px(14.0)).rounded(px(9.0)).flex().items_center().gap(px(12.0)).bg(self.theme.panel)
                .child(div().flex_1().flex().flex_col().gap(px(4.0))
                    .child(div().text_size(px(13.0)).text_color(self.theme.text).child(if is_zh { "当前节点" } else { "Selected node" }))
                    .child(div().text_size(px(12.0)).text_color(self.theme.muted).child(endpoint_summary)))
                .child(div().px(px(9.0)).py(px(6.0)).rounded(px(7.0)).bg(self.theme.elevated).text_size(px(12.0))
                    .text_color(if matches!(self.tunnel.state(), TunnelState::Failed(_)) { self.theme.warning } else { self.theme.accent })
                    .child(status)))
            .child(if self.state.running {
                div().w_full().p(px(12.0)).rounded(px(8.0)).bg(self.theme.elevated).text_size(px(12.0)).text_color(self.theme.warning)
                    .child(if is_zh { "请先停止 WinINet 系统代理；两种接管模式不能同时运行。" } else { "Stop the WinINet system proxy first; the two routing modes cannot run together." }).into_any_element()
            } else { div().into_any_element() })
            .child(confirmation)
            .child(div().w_full().p(px(14.0)).rounded(px(9.0)).flex().flex_col().gap(px(6.0)).bg(self.theme.panel)
                .child(div().text_size(px(13.0)).text_color(self.theme.text).child(if is_zh { "启动后请实测" } else { "After starting, verify" }))
                .child(div().text_size(px(12.0)).text_color(self.theme.muted).child(if is_zh {
                    "1. 不设置 curl 代理时 HTTPS 可访问；2. 受控 iperf3 服务端收到 UDP；3. nslookup 成功且物理网卡抓包无直连 DNS；4. 停止后路由与 DNS 恢复。详见 docs/TESTING-TRAFFIC.md。"
                } else {
                    "1. HTTPS works without a curl proxy; 2. a controlled iperf3 server receives UDP; 3. nslookup succeeds without direct DNS on the physical adapter; 4. routes and DNS restore after Stop. See docs/TESTING-TRAFFIC.md."
                })))
    }

    fn apply_appearance(&mut self, window: &Window) {
        let dark = self.state.settings.theme.is_dark(window.appearance());
        self.theme = Theme::new(dark);
        #[cfg(windows)]
        self.theme.apply_title_bar(window, dark);
    }

    fn select_theme(&mut self, mode: ThemeMode, window: &Window, cx: &mut Context<Self>) {
        if self.state.settings.theme != mode {
            self.state.settings.theme = mode;
            self.apply_appearance(window);
            self.persist(cx);
            cx.notify();
        }
    }

    fn theme_options(&self, compact: bool, cx: &mut Context<Self>) -> gpui::Div {
        let mut options = div().flex().items_center().justify_center().gap(px(5.));
        for (mode, title) in [
            (
                ThemeMode::System,
                self.tr(
                    "跟随系统",
                    if compact {
                        "System"
                    } else {
                        "Use system setting"
                    },
                ),
            ),
            (ThemeMode::Light, self.tr("浅色", "Light")),
            (ThemeMode::Dark, self.tr("深色", "Dark")),
        ] {
            let icon = titlebar::theme_icon(mode);
            let selected = self.state.settings.theme == mode;
            let color = if selected {
                self.theme.on_accent
            } else {
                self.theme.text
            };
            let hint = match mode {
                ThemeMode::System => self.tr(
                    "随 Windows 的应用模式自动切换",
                    "Follow the Windows app color mode",
                ),
                ThemeMode::Light => self.tr("始终使用浅色主题", "Always use the light theme"),
                ThemeMode::Dark => self.tr("始终使用深色主题", "Always use the dark theme"),
            };
            options = options.child(
                div()
                    .id(("theme-option", mode as usize))
                    .tooltip(self.tip(hint))
                    .child(self.choice_chip(
                        format!("theme-{mode:?}"),
                        controls::icon_label(icon, title, color),
                        selected,
                        cx,
                        move |app, _, window, cx| {
                            app.execute(desktop::Action::Theme(mode), window, cx)
                        },
                    )),
            );
        }
        options
    }

    fn theme_picker(&self, cx: &mut Context<Self>) -> gpui::Div {
        div()
            .w_full()
            .flex()
            .items_center()
            .justify_between()
            .rounded(px(8.))
            .border_1()
            .border_color(self.theme.border)
            .bg(self.theme.canvas)
            .px(px(16.))
            .py(px(12.))
            .child(
                div()
                    .text_size(px(14.))
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .child(self.tr("应用主题", "App theme")),
            )
            .child(self.theme_options(false, cx))
    }

    fn settings_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let is_zh = self.state.settings.locale == Locale::ZhCn;
        let dns_mode = match &self.state.settings.dns_mode {
            DnsMode::System => {
                if is_zh {
                    "系统 DNS"
                } else {
                    "System DNS"
                }
            }
            DnsMode::Remote => {
                if is_zh {
                    "远程解析"
                } else {
                    "Remote resolution"
                }
            }
            DnsMode::Custom { .. } => {
                if is_zh {
                    "自定义 DNS"
                } else {
                    "Custom DNS"
                }
            }
        };
        div()
            .flex()
            .flex_col()
            .gap(px(8.0))
            .flex_shrink_0()
            .child(self.theme_picker(cx))
            .child(
                div()
                    .w_full()
                    .p(px(10.0))
                    .rounded(px(8.0))
                    .bg(self.theme.elevated)
                    .text_size(px(12.0))
                    .text_color(self.theme.muted)
                    .child(if is_zh {
                        "系统代理模式不会接管 DNS；全局隧道按 DNS 模式处理查询。回环偏好仍只保存在配置中，尚未应用到流量。"
                    } else {
                        "System Proxy mode does not intercept DNS; the global tunnel applies the selected DNS mode. Loopback preference is saved but not yet applied to traffic."
                    }),
            )
            .child(
                div()
                    .w_full()
                    .px(px(16.)).py(px(10.))
                    .rounded(px(8.))
                    .flex()
                    .items_center()
                    .gap(px(14.0))
                    .bg(self.theme.canvas).border_1().border_color(self.theme.border)
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .text_color(self.theme.text)
                                    .child(if is_zh { "DNS 模式" } else { "DNS mode" }),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(self.theme.muted)
                                    .child(if is_zh {
                                        "此选项应用于全局隧道；系统代理模式不接管 DNS"
                                    } else {
                                        "Applied by the global tunnel; System Proxy does not intercept DNS"
                                    }),
                            ),
                    )
                    .child(self.action_chip(format!("{dns_mode}  ⇄"),false,cx,|this,_,_,cx|this.cycle_dns_mode(cx))),
            )
            .child(self.settings_toggle_row(
                if is_zh {
                    "远程解析偏好"
                } else {
                    "Remote resolution preference"
                },
                if is_zh {
                    "分流时，向代理提交可识别的目标名称。全局隧道以 DNS 模式为准。"
                } else {
                    "Use recognized hostnames for proxy requests. Global Tunnel follows its DNS mode."
                },
                self.state.settings.resolve_hostnames_remotely,
                SettingToggle::ResolveHostnamesRemotely,
                cx,
            ))
            .child(self.settings_toggle_row(
                if is_zh {
                    "允许回环连接"
                } else {
                    "Allow loopback"
                },
                if is_zh {
                    "允许本机服务直接访问 127.0.0.1"
                } else {
                    "Allow local services to reach 127.0.0.1 directly"
                },
                self.state.settings.allow_loopback,
                SettingToggle::AllowLoopback,
                cx,
            ))
            .child(self.settings_toggle_row(
                if is_zh {
                    "登录时启动"
                } else {
                    "Start with Windows"
                },
                if is_zh {
                    "将 RelayN 写入当前用户启动项"
                } else {
                    "Register RelayN in the current user's startup list"
                },
                self.state.settings.start_with_windows,
                SettingToggle::StartWithWindows,
                cx,
            ))
            .when(cfg!(windows), |v| v.child(
                div()
                    .w_full()
                    .bg(self.theme.canvas).border_1().border_color(self.theme.border)
                    .rounded(px(8.))
                    .px(px(16.))
                    .py(px(10.))
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .child(self.tray_setting(
                        self.tr("最小化到系统托盘", "Minimize to system tray"),
                        self.state.settings.minimize_to_tray,
                        SettingToggle::MinimizeToTray, cx,
                    ))
                    .child(self.tray_setting(
                        self.tr("关闭窗口时收起到系统托盘", "Close to system tray"),
                        self.state.settings.close_to_tray,
                        SettingToggle::CloseToTray, cx,
                    ))
            ))
            .child(
                div()
                    .flex()
                    .gap(px(8.0))
                    .child(self.action_chip(
                        if is_zh {
                            "导入配置".into()
                        } else {
                            "Import profile".into()
                        },
                        false,
                        cx,
                        |this, _, _, cx| this.import_profile(cx),
                    ))
                    .child(self.action_chip(
                        if is_zh {
                            "导出配置".into()
                        } else {
                            "Export profile".into()
                        },
                        false,
                        cx,
                        |this, _, _, cx| this.export_profile(false, cx),
                    )),
            )
            .child(
                div()
                    .w_full()
                    .px(px(16.)).py(px(10.))
                    .rounded(px(8.))
                    .bg(self.theme.canvas).border_1().border_color(self.theme.border)
                    .text_size(px(13.0))
                    .text_color(self.theme.muted)
                    .child(if is_zh {
                        format!("日志保留 {} 天", self.state.settings.log_retention_days)
                    } else {
                        format!(
                            "Log retention: {} days",
                            self.state.settings.log_retention_days
                        )
                    }),
            )
    }

    fn tray_setting(
        &self,
        label: &'static str,
        enabled: bool,
        setting: SettingToggle,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .id(label)
            .flex()
            .items_center()
            .justify_between()
            .child(label)
            .child(self.toggle_switch(enabled, cx, move |this, _, _, cx| {
                this.toggle_setting(setting, cx)
            }))
    }
}

impl Drop for RelayApp {
    fn drop(&mut self) {
        if self.state.running {
            if let Err(error) = self.router.set_running(false) {
                tracing::warn!(%error, "could not stop routing service during shutdown");
            }
            if let Err(error) = self.router.uninstall() {
                tracing::error!(%error, "could not restore WinINet proxy state during shutdown");
            }
            self.state.running = false;
            if let Err(error) = self.profile_store.save(&self.state) {
                tracing::warn!(%error, "could not persist stopped state during shutdown");
            }
        }

        #[cfg(windows)]
        if let Some(mut child) = self.service_child.take() {
            let shutdown_sent = self.router.shutdown_service().is_ok();
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if shutdown_sent && Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Ok(None) | Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
    }
}

impl Render for RelayApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(field) = self.focus_pending.take() {
            self.focus_field(field, window, cx);
        }
        self.desktop_view(window, cx)
            .when_some(self.notice.clone(), |el, notice| {
                el.child(
                    div()
                        .absolute()
                        .right(px(22.))
                        .bottom(px(18.))
                        .max_w(px(480.))
                        .occlude()
                        .shadow_lg()
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .p(px(12.))
                        .rounded(px(10.))
                        .bg(self.theme.elevated)
                        .border_1()
                        .border_color(self.theme.border)
                        .text_size(px(13.))
                        .text_color(self.theme.text)
                        .child(div().min_w(px(0.)).child(notice))
                        .child(
                            div()
                                .id("close-notice")
                                .tooltip(self.tip(self.tr("关闭提示", "Dismiss notification")))
                                .flex_shrink_0()
                                .size(px(24.))
                                .rounded(px(6.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .cursor_pointer()
                                .text_size(px(17.))
                                .hover(|s| s.bg(self.theme.border))
                                .active(|s| s.opacity(0.65))
                                .child(
                                    gpui::svg()
                                        .data(include_bytes!("icons/x.svg"))
                                        .size(px(15.))
                                        .text_color(self.theme.text),
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.notice = None;
                                    cx.notify();
                                })),
                        )
                        .with_animation(
                            ("notice", self.notice_version),
                            Animation::new(Duration::from_millis(140)),
                            |el, t| el.opacity(t).bottom(px(12. + 6. * t)),
                        ),
                )
            })
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter("relay=info")
        .init();
    #[cfg(windows)]
    let Some(_ui_instance) = windows_instance::acquire_or_activate() else {
        return;
    };
    application().run(|cx: &mut App| {
        let options = WindowOptions {
            window_min_size: Some(gpui::size(px(940.), px(610.))),
            window_bounds: Some(gpui::WindowBounds::Windowed(gpui::Bounds::centered(
                None,
                gpui::size(px(1180.), px(760.)),
                cx,
            ))),
            titlebar: Some(gpui::TitlebarOptions {
                title: Some(titlebar::TITLE.into()),
                appears_transparent: cfg!(windows),
                ..Default::default()
            }),
            ..Default::default()
        };
        cx.open_window(options, |window, cx| {
            #[cfg(windows)]
            windows_instance::register(window);
            cx.new(|cx| {
                let mut app = RelayApp::new(cx);
                app.apply_appearance(window);
                cx.observe_window_activation(window, |app, window, cx| {
                    if !window.is_window_active() {
                        app.dismiss_menus();
                        cx.notify();
                    }
                })
                .detach();
                cx.observe_window_appearance(window, |app, window, cx| {
                    app.apply_appearance(window);
                    cx.notify();
                })
                .detach();
                #[cfg(windows)]
                app.install_tray(window, cx);
                window.focus(&app.input_focus, cx);
                app
            })
        })
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}

fn display_time(seconds: u64, include_date: bool) -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::{
            Foundation::{FILETIME, SYSTEMTIME},
            System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime},
        };
        // FILETIME counts 100 ns intervals since January 1601.
        let ticks = seconds
            .saturating_add(11_644_473_600)
            .saturating_mul(10_000_000);
        let file_time = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        let mut utc = SYSTEMTIME::default();
        let mut local = SYSTEMTIME::default();
        // Passing a null time zone asks Windows to use this computer's time zone.
        if unsafe {
            FileTimeToSystemTime(&file_time, &mut utc) != 0
                && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0
        } {
            let time = format!(
                "{:02}:{:02}:{:02}",
                local.wHour, local.wMinute, local.wSecond
            );
            return if include_date {
                format!("{:02}-{:02} {time}", local.wMonth, local.wDay)
            } else {
                time
            };
        }
    }
    format!(
        "{:02}:{:02}:{:02} UTC",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

fn next_id(prefix: &str) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("{prefix}-{millis}")
}

fn parse_ports(value: &str) -> Result<Vec<PortRange>, String> {
    let mut result = Vec::new();
    for token in value
        .split([',', '，', ';', '；'])
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        let (start, end) = if let Some((left, right)) = token.split_once('-') {
            (
                left.trim()
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid port range: {token}"))?,
                right
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid port range: {token}"))?,
            )
        } else {
            let port = token
                .parse::<u16>()
                .map_err(|_| format!("Invalid port: {token}"))?;
            (port, port)
        };
        if start == 0 || end == 0 || start > end {
            return Err(format!("Invalid port range: {token}"));
        }
        result.push(PortRange { start, end });
    }
    Ok(result)
}

fn normalize_rule_order(rules: &mut [RouteRule]) {
    rules.sort_by_key(|r| r.id == model::DEFAULT_RULE);
    for (index, rule) in rules.iter_mut().enumerate() {
        rule.order = index as u32 + 1;
    }
}

#[cfg(windows)]
fn routing_service_ready(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(client) = NamedPipeClient::connect(Duration::from_millis(100)) {
            if matches!(client.request("ui", Command::Ping), Ok(Reply::Pong)) {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
}

fn start_bundled_service() -> (Option<Child>, bool) {
    #[cfg(windows)]
    {
        let current = match std::env::current_exe() {
            Ok(current) => current,
            Err(error) => {
                tracing::warn!(%error, "could not locate RelayN executable");
                return (None, false);
            }
        };
        let service_path = current.with_file_name("relay-service.exe");
        if !service_path.exists() {
            return (None, false);
        }
        if routing_service_ready(Duration::from_millis(250)) {
            return (None, true);
        }
        if let Err(error) = platform::windows::recover_stale_system_proxy_snapshot() {
            tracing::warn!(%error, "could not recover stale WinINet proxy state");
        }
        match std::process::Command::new(service_path)
            .creation_flags(0x08000000)
            .spawn()
        {
            Ok(mut child) => {
                if routing_service_ready(Duration::from_secs(3)) {
                    (Some(child), true)
                } else {
                    let _ = child.kill();
                    let _ = child.wait();
                    (None, false)
                }
            }
            Err(error) => {
                tracing::warn!(%error, "could not start bundled routing service");
                (None, false)
            }
        }
    }
    #[cfg(not(windows))]
    {
        (None, false)
    }
}
