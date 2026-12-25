use super::*;
use crate::{
    connection_view::{Kind, Status},
    model::ConnectionMode as Mode,
};
use gpui::{point, Div, MouseButton, Pixels, Point, Stateful};
use model::{ProxyChain, UdpPolicy};
use monitor::bytes;

// GPUI clips descendants to a rectangle. Let the parent paint shared backgrounds
// and match edge controls to the inside of the one-pixel border.
pub(super) const PANE_RADIUS: f32 = 8.;
const DIALOG_RADIUS: f32 = 10.;
const UI_FONT: &str = "Segoe UI";
const UI_FONT_SIZE: f32 = 13.;
const MENU_ROW_HEIGHT: f32 = 23.;
const MENU_MARK_WIDTH: f32 = 27.;
const MENU_ICON_SIZE: f32 = 16.;
const MENU_ICON_GAP: f32 = 8.;

fn parse_dns_servers(input: &str) -> Result<Vec<String>, ()> {
    let servers = input
        .split([';', ','])
        .map(str::trim)
        .filter(|server| !server.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if servers
        .iter()
        .any(|server| server.parse::<std::net::IpAddr>().is_err())
    {
        Err(())
    } else {
        Ok(servers)
    }
}

#[cfg(test)]
mod dns_input_tests {
    use super::parse_dns_servers;

    #[test]
    fn dns_editor_accepts_ipv4_ipv6_and_delimited_lists() {
        assert_eq!(
            parse_dns_servers(" 9.9.9.9; 2001:4860:4860::8888, 1.1.1.1 ").unwrap(),
            ["9.9.9.9", "2001:4860:4860::8888", "1.1.1.1"]
        );
        assert!(parse_dns_servers(" ; , ").unwrap().is_empty());
        assert!(parse_dns_servers("9.9.9.9; dns.example").is_err());
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Menu {
    File,
    Profile,
    Log,
    View,
    Help,
    Appearance,
    Languages,
    Connection,
    ModePicker,
    ProtocolPicker,
    KindPicker,
    StatusPicker,
    Output,
    Quick,
}
impl Menu {
    fn caption_picker(self) -> bool {
        matches!(self, Self::Appearance | Self::Languages)
    }

    fn context(self) -> bool {
        matches!(
            self,
            Self::Connection
                | Self::Output
                | Self::Quick
                | Self::ModePicker
                | Self::ProtocolPicker
                | Self::KindPicker
                | Self::StatusPicker
        )
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Open(Panel),
    Import,
    Export,
    ExportPpx,
    Toggle(SettingToggle),
    Theme(ThemeMode),
    Exit,
    Profiles,
    Routing,
    System,
    Checker,
    Language(Locale),
    Pause,
    Verbose,
    Verbosity,
    Large,
    SetMode(Mode),
    Protocol(model::ConnectionProtocol),
    Decision(Option<Kind>),
    ShowStatus(Status),
    GroupProcesses,
    OnlyProcess,
    OnlyHost,
    ClearFilters,
    RevealAll,
    Connections,
    Statistics,
    Traffic,
    Output,
    ResetLayout,
    CopyStats,
    ResetStats,
    Speed,
    Direction,
    ClearGraph,
    ClearLog,
    FollowConnections,
    CopyLog,
    Level(u8),
    Font(u8),
    Find,
    Disconnect,
    MakeRule,
    CopyRow,
    CopyTarget,
    CopyName,
    ToggleUdp,
    Udp(UdpPolicy),
    StrictDomains,
    Help,
}
#[derive(Default)]
pub struct Desktop {
    pub menu: Option<(Menu, Point<Pixels>)>,
    pending_hover: Option<gpui::Task<()>>,
    pub(super) hovered_menu: Option<(Menu, bool)>,
    pub hint: Option<&'static str>,
    pub resize: Option<bool>,
    pub list_drag: Option<list_controls::Drag>,
    pub picked: Option<String>,
    pub chain: ProxyChain,
    pub editing_chain: bool,
    pub display: model::ConnectionPrefs,
    pub retention: [String; 4],
    pub dns_names: String,
    pub dns_servers: String,
    pub dns_only: bool,
    pub dns_remote: bool,
}
impl RelayApp {
    pub(super) fn dismiss_menus(&mut self) {
        self.desk.pending_hover = None;
        self.desk.hovered_menu = None;
        self.desk.menu = None;
        self.desk.hint = None;
    }

    pub(super) fn context_menu(
        &mut self,
        menu: Menu,
        position: Point<Pixels>,
        cx: &mut Context<Self>,
    ) {
        self.dismiss_menus();
        self.desk.menu = Some((menu, position));
        cx.stop_propagation();
        cx.notify();
    }

    pub(super) fn hover_menu(
        &mut self,
        menu: Menu,
        pos: Point<Pixels>,
        popup: bool,
        over: bool,
        cx: &mut Context<Self>,
    ) {
        if (self.panel != Panel::Connections && !menu.caption_picker())
            || self.desk.resize.is_some()
            || self.desk.list_drag.is_some()
            || self.desk.menu.is_some_and(|(m, _)| m.context())
        {
            return;
        }
        if over {
            self.desk.hovered_menu = Some((menu, popup));
            self.desk.pending_hover = None;
            if let Some((current, _)) = self.desk.menu {
                if current != menu {
                    self.desk.menu = Some((menu, pos));
                    cx.notify();
                }
                return;
            }
        } else {
            // GPUI can deliver the new target's enter before the previous leave.
            if self.desk.hovered_menu != Some((menu, popup)) {
                return;
            }
            self.desk.hovered_menu = None;
            self.desk.pending_hover = None;
            if self.desk.menu.is_none() {
                return;
            }
        }
        // Dropping the task cancels a fly-by or a close while crossing to the popup.
        let task = cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(if over { 180 } else { 240 }))
                .await;
            let _ = this.update(cx, |app, cx| {
                app.desk.pending_hover = None;
                app.desk.menu = over.then_some((menu, pos));
                app.desk.hint = None;
                cx.notify();
            });
        });
        self.desk.pending_hover = Some(task);
    }

    pub fn open_panel(&mut self, p: Panel, cx: &mut Context<Self>) {
        self.cancel_editor(cx);
        self.desk.picked = None;
        self.desk.editing_chain = false;
        self.dismiss_menus();
        self.tunnel_confirmation_open = false;
        if p == Panel::Dns {
            self.desk.dns_names = self.state.settings.dns_names.clone();
            self.desk.dns_only = self.state.settings.dns_only;
            self.desk.dns_remote = self.state.settings.resolve_hostnames_remotely;
        }
        if p == Panel::ConnectionSettings {
            self.edit_connection_settings(self.state.settings.layout.connection_view.clone());
        }
        if p == Panel::Settings {
            self.desk.dns_servers = match &self.state.settings.dns_mode {
                DnsMode::Custom { servers } => servers.join("; "),
                _ => self.state.settings.saved_dns_servers.join("; "),
            };
        }
        self.panel = p;
        cx.notify();
    }
    pub fn execute(&mut self, cmd: Action, window: &Window, cx: &mut Context<Self>) {
        use Action::*;
        self.dismiss_menus();
        let l = &mut self.state.settings.layout;
        let mut copy = None;
        match cmd {
            Open(p) => self.open_panel(p, cx),
            Exit => cx.quit(),
            Import => self.import_profile(cx),
            Export => self.export_profile(false, cx),
            ExportPpx => self.export_profile(true, cx),
            Profiles => {
                if let Some(dir) = self.profile_store.path().parent() {
                    if let Err(e) = std::fs::create_dir_all(dir) {
                        self.set_notice(e.to_string(), cx);
                    } else {
                        cx.open_with_system(dir);
                    }
                }
            }
            Routing => self.toggle_rule_engine(cx),
            System => self.toggle_running(cx),
            Toggle(setting) => self.toggle_setting(setting, cx),
            Theme(mode) => self.select_theme(mode, window, cx),
            Language(locale) => self.select_locale(locale, cx),
            Checker => {
                self.open_panel(Panel::Proxies, cx);
                for id in self
                    .state
                    .proxies
                    .iter()
                    .map(|p| p.id.clone())
                    .collect::<Vec<_>>()
                {
                    self.test_proxy(id, cx);
                }
            }
            Pause => {
                self.monitor.paused = !self.monitor.paused;
                if !self.monitor.paused {
                    self.refresh_monitor();
                }
            }
            SetMode(mode) => {
                l.connection_view.mode = mode;
                l.connection_view.status = Status::Auto;
                if mode != Mode::All && l.connection_view.kind == Some(Kind::Observed) {
                    l.connection_view.kind = None;
                }
            }
            Protocol(value) => l.connection_view.protocol = value,
            Decision(value) => {
                l.connection_view.kind = value;
                if value == Some(Kind::Observed) {
                    l.connection_view.mode = Mode::All;
                    l.connection_view.status = Status::Auto;
                }
            }
            ShowStatus(status) => l.connection_view.status = status,
            GroupProcesses => {
                l.connection_view.grouped = !l.connection_view.grouped;
                self.monitor.filters.collapsed.clear();
            }
            OnlyProcess | OnlyHost => {
                if let Some(row) = self.visible_selection() {
                    if cmd == OnlyProcess {
                        self.monitor.filters.process = Some((row.process.clone(), row.pid));
                    } else {
                        self.monitor.filters.host = Some(row.host().to_owned());
                    }
                }
            }
            ClearFilters | RevealAll => {
                if cmd == RevealAll {
                    l.connection_view.mode = Mode::All;
                }
                l.connection_view.protocol = model::ConnectionProtocol::All;
                l.connection_view.kind = None;
                l.connection_view.status = Status::Auto;
                self.clear_connection_filters(cx);
            }
            Verbose | Verbosity => l.verbose = !l.verbose,
            Large => l.large = !l.large,
            Connections => l.connections = !l.connections,
            Traffic => l.traffic = !l.traffic,
            Statistics => l.statistics = !l.statistics,
            Output => l.output = !l.output,
            Speed => {
                l.speed = (l.speed.min(2) + 1) % 3;
                self.monitor.samples.clear();
            }
            Direction => l.direction = (l.direction.min(2) + 1) % 3,
            Level(i) => l.log_level = i,
            Font(i) => l.font = i,
            ResetLayout => {
                *l = Default::default();
                self.monitor.sort = None;
                self.monitor.sort_rows(&l.connection_view);
                self.clear_connection_filters(cx);
            }
            CopyStats => {
                copy = Some(
                    self.stats_lines()
                        .into_iter()
                        .map(|(key, v)| format!("{key}\t{v}"))
                        .collect::<Vec<_>>()
                        .join("\r\n"),
                )
            }
            ResetStats => self.reset_statistics(),
            ClearGraph => self.monitor.samples.clear(),
            FollowConnections => l.follow_connections = !l.follow_connections,
            ClearLog => self.monitor.log.clear(),
            CopyLog => {
                copy = Some(
                    self.output_indices()
                        .map(|i| self.monitor.log[i].text.as_str())
                        .collect::<Vec<_>>()
                        .join("\r\n"),
                )
            }
            Find => {
                l.output = true;
                self.focus_pending = Some(EditField::LogFilter);
            }
            Disconnect => {
                let ok = self
                    .visible_selection()
                    .and_then(|r| r.flow)
                    .is_some_and(|id| self.rule_engine.disconnect(id));
                if !ok {
                    self.set_notice(
                        self.tr(
                            "请选择由 RelayN 分流的活动连接。",
                            "Select an active connection routed by RelayN.",
                        ),
                        cx,
                    );
                }
            }
            MakeRule | CopyRow | CopyTarget | CopyName => {
                if let Some(r) = self.visible_selection() {
                    let name = r.process.clone();
                    match cmd {
                        CopyRow => {
                            let mut columns = r.display_columns(
                                true,
                                self.monitor.now.unwrap_or_else(SystemTime::now),
                                &self.state.settings.layout.connection_view,
                            );
                            if let Some(detail) = &r.detail {
                                columns[2].push_str(&format!(" · {detail}"));
                            }
                            copy = Some(columns.join("\t"));
                        }
                        CopyTarget => copy = Some(r.target.clone()),
                        CopyName => copy = Some(name),
                        _ => {
                            let Some(pid) = r.pid else {
                                self.set_notice(
                                    self.tr(
                                        "无法识别进程，不能为此连接创建应用规则。",
                                        "Cannot create an application rule for an unknown process.",
                                    ),
                                    cx,
                                );
                                return;
                            };
                            let pat = if name.starts_with("PID ") {
                                format!("pid={pid}")
                            } else {
                                name.clone()
                            };
                            self.open_panel(Panel::Rules, cx);
                            self.open_rule_editor(None, cx);
                            self.rule_process = pat;
                            self.rule_name = name;
                        }
                    }
                } else {
                    self.set_notice(self.tr("请先选择连接。", "Select a connection first."), cx);
                }
            }
            ToggleUdp => self.state.settings.toggle_udp(),
            Udp(mode) => self.state.settings.set_udp_policy(mode),
            StrictDomains => {
                self.state.settings.strict_domains = !self.state.settings.strict_domains
            }
            Help => {
                let bundled = std::env::current_exe()
                    .ok()
                    .map(|p| p.with_file_name("docs").join("guide.html"));
                let source =
                    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/guide.html");
                if let Some(path) = bundled
                    .filter(|p| p.is_file())
                    .or_else(|| source.is_file().then_some(source))
                {
                    cx.open_with_system(&path);
                } else {
                    self.set_notice(
                        self.tr(
                            "未找到 guide.html，请重新解压完整程序包或重新安装。",
                            "Missing guide.html. Extract the complete package or reinstall RelayN.",
                        ),
                        cx,
                    );
                }
            }
        }
        if matches!(
            cmd,
            SetMode(_)
                | Protocol(_)
                | Decision(_)
                | ShowStatus(_)
                | GroupProcesses
                | OnlyProcess
                | OnlyHost
                | ClearFilters
                | RevealAll
                | ResetLayout
        ) {
            self.check_selection();
        }
        if matches!(
            cmd,
            SetMode(_)
                | Protocol(_)
                | Decision(_)
                | ShowStatus(_)
                | ClearFilters
                | GroupProcesses
                | RevealAll
                | Verbose
                | Large
                | Connections
                | Traffic
                | Statistics
                | Output
                | Speed
                | Direction
                | FollowConnections
                | Level(_)
                | Font(_)
                | ResetLayout
                | ToggleUdp
                | Udp(_)
                | StrictDomains
                | Find
        ) {
            self.persist(cx);
        }
        if let Some(s) = copy {
            cx.write_to_clipboard(gpui::ClipboardItem::new_string(s));
        }
        cx.notify();
    }

    pub fn desktop_key(
        &mut self,
        key: &str,
        control: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        use Action::*;
        if key == "escape" {
            if self.desk.menu.is_some() || self.desk.pending_hover.is_some() {
                self.dismiss_menus();
                cx.notify();
                return true;
            }
            if self.delete_pending.take().is_some() || self.tunnel_confirmation_open {
                self.tunnel_confirmation_open = false;
                cx.notify();
                return true;
            }
            if self.desk.editing_chain {
                self.open_panel(Panel::Chains, cx);
                return true;
            }
            if self.panel != Panel::Connections && !self.proxy_editor_open && !self.rule_editor_open
            {
                self.open_panel(Panel::Connections, cx);
                return true;
            }
        }
        if self.panel == Panel::Rules || self.panel == Panel::Proxies || self.panel == Panel::Chains
        {
            if !self.proxy_editor_open
                && !self.rule_editor_open
                && !self.desk.editing_chain
                && self.delete_pending.is_none()
            {
                match key {
                    "delete" => self.list_action("remove", cx),
                    "enter" => self.list_action("edit", cx),
                    "insert" => self.list_action("add", cx),
                    _ => return false,
                }
                return true;
            }
        }
        if self.panel != Panel::Connections {
            return false;
        }
        let cmd = match (control, key) {
            (true, "o") => Import,
            (true, "s") => Export,
            (true, "n") => Open(Panel::NewProfile),
            (true, "m") => Profiles,
            (true, "p") => Profiles,
            (true, "c") if self.active_field.is_none() => CopyRow,
            (true, "f") if self.active_field.is_none() => {
                self.execute(Find, window, cx);
                return true;
            }
            (false, "f3") => Find,
            (false, "f1") => Help,
            (false, "space") if self.active_field.is_none() => Pause,
            (false, "delete")
                if self.active_field.is_none() && self.visible_selection().is_some() =>
            {
                Disconnect
            }
            (false, "up" | "down") if self.active_field.is_none() => {
                self.move_selection(key == "down");
                cx.notify();
                return true;
            }
            _ => return false,
        };
        self.execute(cmd, window, cx);
        true
    }
    fn entries(&self, menu: Menu) -> Vec<(&'static str, Action, bool)> {
        use Action::*;
        let t = |z, e| self.tr(z, e);
        let l = &self.state.settings.layout;
        let mut items = match menu {
            Menu::Appearance => [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark]
                .into_iter()
                .map(|mode| {
                    (
                        self.theme_name(mode),
                        Theme(mode),
                        self.state.settings.theme == mode,
                    )
                })
                .collect(),
            Menu::Languages => [Locale::ZhCn, Locale::En]
                .into_iter()
                .map(|locale| {
                    (
                        titlebar::language_name(locale),
                        Language(locale),
                        self.state.settings.locale == locale,
                    )
                })
                .collect(),
            Menu::Quick => vec![],
            Menu::File => vec![
                (
                    t("新建配置文件    Ctrl+N", "New Profile    Ctrl+N"),
                    Open(Panel::NewProfile),
                    false,
                ),
                (
                    t("载入配置文件…    Ctrl+O", "Load Profile…    Ctrl+O"),
                    Import,
                    false,
                ),
                (
                    t("配置另存为…    Ctrl+S", "Save Profile As…    Ctrl+S"),
                    Export,
                    false,
                ),
                (
                    t("管理配置文件…    Ctrl+M", "Manage Profiles…    Ctrl+M"),
                    Profiles,
                    false,
                ),
                (t("导出为 PPX…", "Export Profile as PPX…"), ExportPpx, false),
                (
                    t("开机自动启动", "Autostart"),
                    Toggle(SettingToggle::StartWithWindows),
                    self.state.settings.start_with_windows,
                ),
                (t("退出", "Exit"), Exit, false),
            ],
            Menu::Profile => vec![
                (
                    t("代理服务器…", "Proxy Servers…"),
                    Open(Panel::Proxies),
                    false,
                ),
                (
                    t("代理规则…", "Proxification Rules…"),
                    Open(Panel::Rules),
                    false,
                ),
                (t("名称解析…", "Name Resolution…"), Open(Panel::Dns), false),
                (t("代理链…", "Proxy Chains…"), Open(Panel::Chains), false),
                (
                    t("按规则处理 UDP", "Route UDP by rules"),
                    Udp(UdpPolicy::Rules),
                    self.state.settings.udp_policy == UdpPolicy::Rules,
                ),
                (
                    t("关闭 UDP 分流（全部直连）", "UDP routing off (all direct)"),
                    Udp(UdpPolicy::Direct),
                    self.state.settings.udp_policy == UdpPolicy::Direct,
                ),
                (
                    t("阻止代理规则命中的 UDP 443", "Block matched UDP 443 (QUIC)"),
                    Udp(UdpPolicy::BlockQuic),
                    self.state.settings.udp_policy == UdpPolicy::BlockQuic,
                ),
                (
                    t("阻止代理规则命中的所有 UDP", "Block all matched UDP"),
                    Udp(UdpPolicy::BlockMatched),
                    self.state.settings.udp_policy == UdpPolicy::BlockMatched,
                ),
                (
                    t("域名未知时阻止网页直连", "Block direct if web host unknown"),
                    StrictDomains,
                    self.state.settings.strict_domains,
                ),
                (t("系统代理", "System Proxy"), System, self.state.running),
                (
                    t("全局隧道…", "Global Tunnel…"),
                    Open(Panel::Tunnel),
                    matches!(self.tunnel.state(), TunnelState::Running),
                ),
                (t("首选项…", "Preferences…"), Open(Panel::Settings), false),
            ],
            Menu::Log | Menu::Output => vec![
                (t("仅错误", "Errors only"), Level(0), l.log_level == 0),
                (t("普通", "Normal"), Level(1), l.log_level == 1),
                (t("详细", "Verbose"), Level(2), l.log_level == 2),
                (t("调试", "Debug"), Level(3), l.log_level == 3),
                (
                    t("跟随连接列表筛选", "Follow connection filters"),
                    FollowConnections,
                    l.follow_connections,
                ),
                (t("小字体", "Small font"), Font(0), l.font == 0),
                (t("中字体", "Medium font"), Font(1), l.font == 1),
                (t("大字体", "Large font"), Font(2), l.font == 2),
                (t("复制输出", "Copy output"), CopyLog, false),
                (t("清空输出", "Clear output"), ClearLog, false),
                (t("查找…    F3", "Find…    F3"), Find, false),
                (
                    t("操作记录…", "Activity history…"),
                    Open(Panel::Logs),
                    false,
                ),
            ],
            Menu::View => vec![
                (t("连接", "Connections"), Connections, l.connections),
                (t("流量", "Traffic"), Traffic, l.traffic),
                (t("统计", "Statistics"), Statistics, l.statistics),
                (t("输出", "Output"), Output, l.output),
                (
                    t("代理检查器 · 检查全部", "Proxy Checker · Check all"),
                    Checker,
                    false,
                ),
                (
                    t("仅显示已分流连接", "Routed only"),
                    SetMode(if l.connection_view.mode == Mode::Routed {
                        Mode::Smart
                    } else {
                        Mode::Routed
                    }),
                    l.connection_view.mode == Mode::Routed,
                ),
                (
                    t("连接显示设置…", "Connection display…"),
                    Open(Panel::ConnectionSettings),
                    false,
                ),
                (
                    t("按进程分组", "Group by process"),
                    GroupProcesses,
                    l.connection_view.grouped,
                ),
                (t("暂停刷新", "Pause display"), Pause, self.monitor.paused),
                (t("重置布局", "Reset Layout"), ResetLayout, false),
                #[cfg(not(windows))]
                (
                    "简体中文 / English",
                    Language(if self.state.settings.locale == Locale::ZhCn {
                        Locale::En
                    } else {
                        Locale::ZhCn
                    }),
                    false,
                ),
            ],
            Menu::Help => vec![
                (t("使用说明    F1", "User Guide    F1"), Help, false),
                (
                    t("关于 RelayN…", "About RelayN…"),
                    Open(Panel::About),
                    false,
                ),
            ],
            Menu::ModePicker | Menu::ProtocolPicker | Menu::KindPicker | Menu::StatusPicker => {
                self.filter_entries(menu)
            }
            Menu::Connection => vec![
                (t("只显示此进程", "Only this process"), OnlyProcess, false),
                (
                    t("只显示此域名或 IP", "Only this host or IP"),
                    OnlyHost,
                    false,
                ),
                (t("清除筛选", "Clear filters"), ClearFilters, false),
                (t("断开分流连接", "Disconnect"), Disconnect, false),
                (
                    t("为应用添加规则…", "Create application rule…"),
                    MakeRule,
                    false,
                ),
                (
                    t("复制连接    Ctrl+C", "Copy connection    Ctrl+C"),
                    CopyRow,
                    false,
                ),
                (t("复制应用名称", "Copy application name"), CopyName, false),
                (t("复制目标", "Copy target"), CopyTarget, false),
                (t("详细信息", "Verbose"), Verbosity, l.verbose),
                (t("大图标", "Large icons"), Large, l.large),
            ],
        };
        if matches!(menu, Menu::Quick | Menu::Connection | Menu::Output) {
            let settings = &self.state.settings;
            items.extend([
                (
                    t("开机自动启动", "Start with Windows"),
                    Toggle(SettingToggle::StartWithWindows),
                    settings.start_with_windows,
                ),
                (
                    t("最小化到系统托盘", "Minimize to system tray"),
                    Toggle(SettingToggle::MinimizeToTray),
                    settings.minimize_to_tray,
                ),
                (
                    t("关闭窗口时收起到系统托盘", "Close to system tray"),
                    Toggle(SettingToggle::CloseToTray),
                    settings.close_to_tray,
                ),
                (t("首选项…", "Preferences…"), Open(Panel::Settings), false),
            ]);
        }
        items
    }

    pub fn tool(
        &self,
        glyph: impl IntoElement,
        hint: &'static str,
        cmd: Action,
        selected: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        div()
            .id(format!("tool-{cmd:?}"))
            .size(px(25.))
            .flex()
            .items_center()
            .justify_center()
            .flex_shrink_0()
            .text_size(px(16.))
            .rounded(px(4.))
            .cursor_pointer()
            .text_color(if matches!(cmd, Action::Disconnect) {
                self.theme.warning
            } else {
                self.theme.accent
            })
            .when(selected, |s| s.bg(self.theme.selected))
            .hover(|s| s.bg(self.theme.hover))
            .active(|s| s.bg(self.theme.pressed))
            .on_hover(cx.listener(move |app, on: &bool, _, cx| {
                app.desk.hint = on.then_some(hint);
                cx.notify();
            }))
            .tooltip(self.tip(hint))
            .on_click(cx.listener(move |a, _, w, cx| a.execute(cmd, w, cx)))
            .child(glyph)
    }
    pub fn caption(&self, label: String, cmd: Action, cx: &mut Context<Self>) -> Div {
        self.caption_with_hidden(label, cmd, 0, cx)
    }
    pub fn caption_with_hidden(
        &self,
        label: String,
        cmd: Action,
        hidden: usize,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex()
            .h(px(27.))
            .flex_shrink_0()
            .items_center()
            .pl(px(10.))
            .pr(px(2.))
            .justify_between()
            .border_b_1()
            .border_color(self.theme.border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(7.))
                    .child(
                        div()
                            .w(px(3.))
                            .h(px(13.))
                            .rounded_full()
                            .bg(self.theme.accent),
                    )
                    .child(div().font_weight(gpui::FontWeight::SEMIBOLD).child(label))
                    .when(hidden > 0, |v| {
                        v.child(
                            div()
                                .id("reveal-all")
                                .text_size(px(12.))
                                .cursor_pointer()
                                .text_color(self.theme.accent)
                                .ml(px(6.))
                                .child(if self.state.settings.locale == Locale::ZhCn {
                                    format!("已隐藏 {hidden} 条 · 查看全部")
                                } else {
                                    format!("{hidden} hidden · Show all")
                                })
                                .on_click(
                                    cx.listener(|a, _, w, cx| a.execute(Action::RevealAll, w, cx)),
                                ),
                        )
                    }),
            )
            .child(
                div()
                    .id(format!("hide-{cmd:?}"))
                    .w(px(21.))
                    .h(px(20.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(4.))
                    .cursor_pointer()
                    .text_color(self.theme.muted)
                    .hover(|s| s.bg(self.theme.hover).text_color(self.theme.warning))
                    .child(
                        gpui::svg()
                            .data(include_bytes!("icons/x.svg"))
                            .size(px(14.))
                            .text_color(self.theme.muted),
                    )
                    .tooltip(self.tip(self.tr(
                        "隐藏面板，可从「视图」恢复",
                        "Hide panel · Restore from View",
                    )))
                    .on_click(cx.listener(move |a, _, w, cx| a.execute(cmd, w, cx))),
            )
    }
    pub(super) fn menu_button(
        &self,
        menu: Menu,
        width: f32,
        pos: Point<Pixels>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        div()
            .id(format!("menu-{menu:?}"))
            .rounded(px(4.))
            .w(px(width))
            .h(px(if cfg!(windows) { 27. } else { 25. }))
            .flex()
            .items_center()
            .justify_center()
            .when(self.desk.menu.is_some_and(|(m, _)| menu == m), |v| {
                v.bg(self.theme.selected)
            })
            .when(
                self.panel == Panel::Connections || menu.caption_picker(),
                |v| {
                    v.cursor_pointer()
                        .hover(|v| v.bg(self.theme.hover))
                        .on_hover(cx.listener(move |a, over: &bool, _, cx| {
                            a.hover_menu(menu, pos, false, *over, cx);
                        }))
                        .on_click(cx.listener(move |a, _, _, cx| {
                            a.blur_input(cx);
                            a.dismiss_menus();
                            a.desk.hovered_menu = Some((menu, false));
                            a.desk.menu = Some((menu, pos));
                            cx.notify();
                        }))
                },
            )
    }

    pub(super) fn menubar(&self, mut left: f32, height: f32, cx: &mut Context<Self>) -> Div {
        let enabled = self.panel == Panel::Connections;
        let mut bar = div()
            .flex()
            .items_center()
            .h(px(height))
            .text_size(px(13.))
            .when(!enabled, |v| v.opacity(0.5))
            .flex_shrink_0()
            .bg(self.theme.chrome);
        for (menu, label) in [
            (Menu::File, self.tr("文件", "File")),
            (Menu::Profile, self.tr("配置文件", "Profile")),
            (Menu::Log, self.tr("日志", "Log")),
            (Menu::View, self.tr("视图", "View")),
            (Menu::Help, self.tr("帮助", "Help")),
        ] {
            let width = if cfg!(windows) {
                if menu == Menu::Profile {
                    76.
                } else {
                    50.
                }
            } else {
                68.
            };
            let pos = point(px(left), px(height));
            left += width;
            bar = bar.child(self.menu_button(menu, width, pos, cx).child(label));
        }
        bar
    }
    fn popup(
        &self,
        menu: Menu,
        pos: Point<Pixels>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let viewport = window.viewport_size();
        let width = f32::from(viewport.width);
        let height = f32::from(viewport.height);
        let entries = self.entries(menu);
        let divider = || div().mx(px(6.)).my(px(3.)).h(px(1.)).bg(self.theme.border);
        let theme_height = 58.;
        let extra = match menu {
            Menu::Quick => theme_height + 7.,
            Menu::Output | Menu::Connection => theme_height + 14.,
            _ => 0.,
        };
        // The context menus also contain three theme buttons in a single row.
        let popup_width = if matches!(menu, Menu::Quick | Menu::Output | Menu::Connection) {
            278.
        } else {
            let font = gpui::font(UI_FONT);
            let widest = entries
                .iter()
                .map(|&(label, cmd, _)| {
                    let run = gpui::TextRun {
                        len: label.len(),
                        font: font.clone(),
                        ..Default::default()
                    };
                    let line =
                        window
                            .text_system()
                            .layout_line(label, px(UI_FONT_SIZE), &[run], None);
                    let icon = if matches!(cmd, Action::Theme(_)) {
                        MENU_ICON_SIZE + MENU_ICON_GAP
                    } else {
                        0.
                    };
                    f32::from(line.width).ceil() + icon
                })
                .fold(0., f32::max);
            // Include both borders and padding (8 px), plus 12 px after the label.
            (widest + MENU_MARK_WIDTH + 8. + 12.).max(104.)
        };
        let x = if menu.caption_picker() {
            titlebar::button_right(width, menu) - popup_width
        } else {
            f32::from(pos.x).min(width - popup_width - 2.).max(0.)
        };
        let y = f32::from(pos.y)
            .min(height - entries.len() as f32 * MENU_ROW_HEIGHT - extra - 10.)
            .max(titlebar::HEIGHT);
        let mut popup = div()
            .id(format!("popup-{menu:?}"))
            .absolute()
            .top(px(y))
            .left(px(x))
            .w(px(popup_width))
            .p(px(3.))
            .flex()
            .flex_col()
            .bg(self.theme.panel)
            .rounded(px(8.))
            .border_1()
            .border_color(self.theme.control_border)
            .shadow_lg()
            .occlude()
            .when(!menu.context(), |el| {
                el.on_hover(cx.listener(move |a, over: &bool, _, cx| {
                    a.hover_menu(menu, pos, true, *over, cx);
                }))
            })
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .on_mouse_down_out(cx.listener(|a, _: &gpui::MouseDownEvent, _, cx| {
                a.dismiss_menus();
                cx.notify();
            }));
        for (i, (label, cmd, checked)) in entries.into_iter().enumerate() {
            if menu.context() && cmd == Action::Toggle(SettingToggle::StartWithWindows) {
                if i > 0 {
                    popup = popup.child(divider());
                }
                popup = popup.child(
                    div()
                        .h(px(theme_height))
                        .flex()
                        .flex_col()
                        .justify_center()
                        .gap(px(5.))
                        .child(
                            div()
                                .pl(px(10.))
                                .text_color(self.theme.muted)
                                .text_size(px(12.))
                                .child(self.tr("应用主题", "App theme")),
                        )
                        .child(self.theme_options(true, cx)),
                );
            }
            if menu.context() && cmd == Action::Open(Panel::Settings) {
                popup = popup.child(divider());
            }
            popup = popup.child(
                div()
                    .id(("item", i))
                    .rounded(px(4.))
                    .flex()
                    .items_center()
                    .h(px(MENU_ROW_HEIGHT))
                    .hover(|s| s.bg(self.theme.hover))
                    .child(
                        div()
                            .w(px(MENU_MARK_WIDTH))
                            .flex()
                            .justify_center()
                            .text_color(self.theme.accent)
                            .when(checked, |v| v.child("✓"))
                            .when(cmd == Action::Open(Panel::Settings), |v| {
                                v.child(
                                    gpui::svg()
                                        .data(include_bytes!("icons/settings.svg"))
                                        .size(px(15.))
                                        .text_color(self.theme.muted),
                                )
                            }),
                    )
                    .when_some(
                        match cmd {
                            Action::Theme(mode) => Some(mode),
                            _ => None,
                        },
                        |v, mode| {
                            v.child(
                                gpui::svg()
                                    .data(titlebar::theme_icon(mode))
                                    .size(px(MENU_ICON_SIZE))
                                    .mr(px(MENU_ICON_GAP))
                                    .text_color(self.theme.text),
                            )
                        },
                    )
                    .child(label)
                    .on_click(cx.listener(move |a, _, w, cx| a.execute(cmd, w, cx))),
            );
        }
        popup
    }
    fn toolbar(&self, width: f32, cx: &mut Context<Self>) -> Div {
        use Action::*;
        let mut bar = div()
            .flex()
            .h(px(41.))
            .gap(px(2.))
            .items_center()
            .flex_shrink_0()
            .px(px(5.))
            .border_y_1()
            .border_color(self.theme.border)
            .bg(self.theme.panel);
        let udp = self.state.settings.udp_policy != UdpPolicy::Direct;
        let items: [(&'static [u8], _, _, _); 10] = [
            (
                include_bytes!("icons/server.svg"),
                self.tr("代理服务器", "Proxy Servers"),
                Open(Panel::Proxies),
                self.theme.accent,
            ),
            (
                include_bytes!("icons/list-filter.svg"),
                self.tr("代理规则", "Rules"),
                Open(Panel::Rules),
                self.theme.success,
            ),
            (
                include_bytes!("icons/activity.svg"),
                self.tr("名称解析", "Name Resolution"),
                Open(Panel::Dns),
                self.theme.accent,
            ),
            (
                include_bytes!("icons/plus.svg"),
                self.tr("新建", "New"),
                Open(Panel::NewProfile),
                self.theme.success,
            ),
            (
                include_bytes!("icons/folder.svg"),
                self.tr("载入", "Load"),
                Import,
                self.theme.folder,
            ),
            (
                include_bytes!("icons/save.svg"),
                self.tr("另存为", "Save As"),
                Export,
                self.theme.accent,
            ),
            (
                include_bytes!("icons/shield.svg"),
                self.tr("检查", "Checker"),
                Checker,
                self.theme.success,
            ),
            (
                if self.monitor.paused {
                    include_bytes!("icons/play.svg")
                } else {
                    include_bytes!("icons/pause.svg")
                },
                if self.monitor.paused {
                    self.tr("继续", "Resume")
                } else {
                    self.tr("暂停", "Pause")
                },
                Pause,
                self.theme.text,
            ),
            (
                include_bytes!("icons/arrow-up.svg"),
                if self.rule_engine.active() {
                    self.tr("停止分流", "Stop Routing")
                } else {
                    self.tr("启动分流", "Start Routing")
                },
                Routing,
                self.theme.success,
            ),
            (
                include_bytes!("icons/transfer.svg"),
                if udp {
                    self.tr("UDP 分流", "UDP on")
                } else {
                    self.tr("UDP 直连", "UDP off")
                },
                ToggleUdp,
                if udp {
                    self.theme.success
                } else {
                    self.theme.muted
                },
            ),
        ];
        for (i, (icon, label, cmd, color)) in items.into_iter().enumerate() {
            let hint = match cmd {
                Open(Panel::Proxies) => {
                    self.tr("管理和测试代理服务器", "Manage and test proxy servers")
                }
                Open(Panel::Rules) => self.tr(
                    "编辑应用和目标的分流规则",
                    "Edit application and destination rules",
                ),
                Open(Panel::Dns) => self.tr("设置主机名解析方式", "Configure name resolution"),
                Open(Panel::NewProfile) => self.tr("新建配置文件  Ctrl+N", "New profile  Ctrl+N"),
                Import => self.tr("载入配置文件  Ctrl+O", "Load profile  Ctrl+O"),
                Export => self.tr("配置另存为  Ctrl+S", "Save profile as  Ctrl+S"),
                Checker => self.tr("检查全部代理服务器", "Test all proxy servers"),
                Pause if self.monitor.paused => {
                    self.tr("继续刷新连接列表  空格", "Resume display  Space")
                }
                Pause => self.tr(
                    "暂停刷新连接列表，不影响分流  空格",
                    "Pause display only  Space",
                ),
                ToggleUdp if udp => self.tr("关闭 UDP 分流，UDP 单播将直连，包括 DNS 和 QUIC。切换会重建 UDP 会话。","Turn off UDP routing. Unicast UDP, including DNS and QUIC, goes direct. UDP sessions will restart."),
                ToggleUdp => self.tr("开启 UDP 分流，恢复上次的 UDP 策略。切换会重建 UDP 会话。","Restore the previous UDP policy and restart UDP sessions."),
                Routing if self.rule_engine.active() => {
                    self.tr("停止按规则分流", "Stop rule-based routing")
                }
                Routing => self.tr("按当前规则开始分流", "Start routing with current rules"),
                _ => label,
            };
            if matches!(i, 3 | 6 | 8) {
                bar = bar.child(div().h(px(19.)).w(px(1.)).bg(self.theme.border));
            }
            bar = bar.child(
                div()
                    .id(("toolbar", i))
                    .rounded(px(5.))
                    .cursor_pointer()
                    .h(px(31.))
                    .flex_shrink_0()
                    .px(px(if width >= 1100. { 9. } else { 5. }))
                    .gap(px(if width >= 1100. { 6. } else { 4. }))
                    .flex()
                    .items_center()
                    .when(
                        (cmd == Pause && self.monitor.paused)
                            || (cmd == ToggleUdp && udp)
                            || (cmd == Routing && self.rule_engine.active()),
                        |e| e.bg(self.theme.selected),
                    )
                    .hover(|s| s.bg(self.theme.hover))
                    .active(|s| s.bg(self.theme.pressed))
                    .when(
                        width >= 1050.
                            || !matches!(cmd, Import | Export | Checker | Open(Panel::NewProfile)),
                        |e| e.child(gpui::svg().data(icon).size(px(18.)).text_color(color)),
                    )
                    .child(label)
                    .tooltip(self.tip(hint))
                    .on_click(cx.listener(move |a, _, w, cx| a.execute(cmd, w, cx))),
            );
        }
        bar.child(div().flex_1()).child(
            div()
                .w(px((width - 900.).clamp(108., 196.)))
                .min_w(px(102.))
                .flex()
                .child(self.text_field(
                    self.tr("筛选连接", "Filter"),
                    EditField::ConnectionFilter,
                    cx,
                )),
        )
    }
    // Both the virtualized panel and Copy Output consume this exact sequence.
    pub(super) fn output_indices(&self) -> impl Iterator<Item = usize> + '_ {
        let layout = &self.state.settings.layout;
        let prefs = &layout.connection_view;
        let level = layout.log_level;
        let search = self.log_filter.trim().to_lowercase();
        let connection_search = self.connection_filter.trim().to_lowercase();
        let monitor = &self.monitor;
        monitor
            .log
            .iter()
            .enumerate()
            .filter_map(move |(i, entry)| {
                if entry.level > level {
                    return None;
                }
                if let Some(row) = &entry.connection {
                    if layout.follow_connections {
                        if !row.in_mode(prefs.mode, prefs, monitor.routed)
                            || !monitor.filters.matches_event(row, prefs)
                            || !row.matches_filter(&connection_search)
                        {
                            return None;
                        }
                    } else if level == 1 && !row.in_mode(Mode::Smart, prefs, entry.routed) {
                        return None;
                    }
                }
                (search.is_empty()
                    || entry.text.to_lowercase().contains(&search)
                    || entry
                        .connection
                        .as_ref()
                        .and_then(|r| r.detail.as_ref())
                        .is_some_and(|detail| detail.to_lowercase().contains(&search)))
                .then_some(i)
            })
    }
    fn output_view(&self, cx: &mut Context<Self>) -> Div {
        let indices = self.output_indices().collect::<Vec<_>>();
        let follow = self.state.settings.layout.follow_connections;
        let font = [11., 13., 15.][self.state.settings.layout.font.min(2) as usize];
        let owner = cx.entity().downgrade();
        let lines = gpui::uniform_list("log-lines", indices.len(), move |range, _, cx| {
            let Some(app) = owner.upgrade() else {
                return vec![];
            };
            let app = app.read(cx);
            range
                .filter_map(|i| {
                    let index = *indices.get(i)?;
                    Some((index, app.monitor.log.get(index)?))
                })
                .map(|(index, entry)| {
                    div()
                        .id(("log-line", index))
                        .when_some(
                            entry.connection.as_ref().and_then(|r| r.detail.as_ref()),
                            |v, detail| v.tooltip(app.tip(detail.clone())),
                        )
                        .h(px(font + 6.))
                        .px(px(5.))
                        .text_size(px(font))
                        .line_height(px(font + 6.))
                        .truncate()
                        .text_color(match entry.level {
                            0 => app.theme.warning,
                            _ if entry
                                .connection
                                .as_ref()
                                .is_some_and(|r| r.kind == Kind::Interrupted) =>
                            {
                                app.theme.interruption
                            }
                            1 => app.theme.text,
                            2 => app.theme.accent,
                            _ => app.theme.muted,
                        })
                        .child(entry.text.clone())
                })
                .collect()
        })
        .track_scroll(&self.monitor.scroll)
        .min_h(px(0.))
        .flex_1();
        div()
            .flex()
            .flex_col()
            .size_full()
            .rounded(px(PANE_RADIUS))
            .overflow_hidden()
            .border_1()
            .border_color(self.theme.border)
            .bg(self.theme.canvas)
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|a, e: &gpui::MouseDownEvent, _, cx| {
                    a.context_menu(Menu::Output, e.position, cx);
                }),
            )
            .child(self.caption(self.tr("输出", "Output").into(), Action::Output, cx))
            .child(
                div()
                    .flex()
                    .h(px(33.))
                    .flex_shrink_0()
                    .items_center()
                    .bg(self.theme.panel)
                    .px(px(4.))
                    .gap(px(4.))
                    .child(
                        self.tool(
                            gpui::svg()
                                .data(include_bytes!("icons/copy.svg"))
                                .size(px(15.))
                                .text_color(self.theme.accent),
                            self.tr("复制输出", "Copy output"),
                            Action::CopyLog,
                            false,
                            cx,
                        ),
                    )
                    .child(
                        self.tool(
                            gpui::svg()
                                .data(include_bytes!("icons/x.svg"))
                                .size(px(16.))
                                .text_color(self.theme.accent),
                            self.tr("清空输出", "Clear output"),
                            Action::ClearLog,
                            false,
                            cx,
                        ),
                    )
                    .child(
                        div()
                            .w(px(235.))
                            .flex()
                            .when(self.panel != Panel::Logs, |v| {
                                v.child(self.text_field(
                                    self.tr("查找输出  F3", "Search output  F3"),
                                    EditField::LogFilter,
                                    cx,
                                ))
                            }),
                    )
                    .child(
                        div()
                            .id("follow-connection-filters")
                            .ml(px(5.))
                            .px(px(8.))
                            .h(px(24.))
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .cursor_pointer()
                            .rounded(px(4.))
                            .text_size(px(12.))
                            .when(follow, |v| {
                                v.bg(self.theme.selected).text_color(self.theme.accent)
                            })
                            .hover(|s| s.bg(self.theme.hover))
                            .tooltip(self.tip(self.tr(
                                "同步连接模式和筛选条件，保留历史事件",
                                "Apply connection mode and filters without expiring log entries",
                            )))
                            .child(
                                div()
                                    .size(px(14.))
                                    .rounded(px(3.))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .border_1()
                                    .border_color(if follow {
                                        self.theme.accent
                                    } else {
                                        self.theme.control_border
                                    })
                                    .when(follow, |v| {
                                        v.bg(self.theme.accent)
                                            .text_color(self.theme.on_accent)
                                            .child("✓")
                                    }),
                            )
                            .child(self.tr("跟随连接列表筛选", "Follow connection filters"))
                            .on_click(cx.listener(|a, _, w, cx| {
                                a.execute(Action::FollowConnections, w, cx)
                            })),
                    ),
            )
            .child(self.list_with_scrollbar(list_controls::List::Output, lines, cx))
    }

    pub fn save_dns(&mut self, cx: &mut Context<Self>) {
        let s = &mut self.state.settings;
        s.dns_names = self.desk.dns_names.trim().to_owned();
        s.dns_only = self.desk.dns_only;
        s.resolve_hostnames_remotely = self.desk.dns_remote;
        if self.persist(cx) {
            self.open_panel(Panel::Connections, cx);
        }
    }

    pub fn save_custom_dns(&mut self, cx: &mut Context<Self>) {
        let Ok(servers) = parse_dns_servers(&self.desk.dns_servers) else {
            self.invalid(
                EditField::DnsServers,
                self.tr(
                    "请输入有效的 IPv4 或 IPv6 地址。",
                    "Enter valid IPv4 or IPv6 addresses.",
                ),
                cx,
            );
            return;
        };
        if matches!(&self.state.settings.dns_mode, DnsMode::Custom { .. }) && servers.is_empty() {
            self.invalid(
                EditField::DnsServers,
                self.tr(
                    "自定义 DNS 至少需要一个解析器地址。",
                    "Custom DNS requires at least one resolver address.",
                ),
                cx,
            );
            return;
        }
        self.state.settings.saved_dns_servers = servers.clone();
        if matches!(&self.state.settings.dns_mode, DnsMode::Custom { .. }) {
            self.state.settings.dns_mode = DnsMode::Custom { servers };
        }
        if self.persist(cx) {
            self.set_notice(self.tr("DNS 解析器已保存。", "DNS resolvers saved."), cx);
        }
    }
    fn about_view(&self, cx: &mut Context<Self>) -> Div {
        let t = |z, e| self.tr(z, e);
        let row = |label: &'static str, value: String| {
            div()
                .flex()
                .items_center()
                .child(div().w(px(100.)).text_color(self.theme.muted).child(label))
                .child(value)
        };
        let profile = self
            .profile_store
            .path()
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(gpui::img(titlebar::LOGO.clone()).size(px(44.)))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(21.))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .child("RelayN"),
                            )
                            .child(t(
                                "按应用、域名或端口监视连接并分流。",
                                "Monitor and route connections by app, host or port.",
                            )),
                    ),
            )
            .child(
                div()
                    .border_y_1()
                    .border_color(self.theme.control_border)
                    .py(px(10.))
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(row(
                        t("开发者", "Developer"),
                        env!("CARGO_PKG_AUTHORS").into(),
                    ))
                    .child(row(
                        t("版本", "Version"),
                        format!(
                            "{}  ·  Windows {}",
                            env!("CARGO_PKG_VERSION"),
                            if cfg!(target_arch = "x86_64") {
                                "x64"
                            } else {
                                std::env::consts::ARCH
                            }
                        ),
                    ))
                    .child(row(
                        t("许可证", "License"),
                        env!("CARGO_PKG_LICENSE").into(),
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(row(t("当前配置", "Profile"), profile.into_owned()))
                    .child(div().text_color(self.theme.muted).child(t(
                        "此文件自动保存代理节点、代理链、分流规则和偏好设置。",
                        "This file stores your proxies, chains, rules and preferences.",
                    ))),
            )
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(8.))
                    .child(self.action_chip(
                        t("打开配置目录", "Open profile folder").into(),
                        false,
                        cx,
                        |a, _, w, cx| a.execute(Action::Profiles, w, cx),
                    ))
                    .child(self.action_chip(
                        t("使用说明", "User guide").into(),
                        true,
                        cx,
                        |a, _, w, cx| a.execute(Action::Help, w, cx),
                    )),
            )
    }

    fn dialog(&self, height: f32, cx: &mut Context<Self>) -> Div {
        let t = |z, e| self.tr(z, e);
        let title = match self.panel {
            Panel::Proxies => t("代理服务器", "Proxy Servers"),
            Panel::Rules => t("代理规则", "Proxification Rules"),
            Panel::Chains => t("代理链", "Proxy Chains"),
            Panel::Logs => t("操作记录", "Activity History"),
            Panel::Dns => t("名称解析", "Name Resolution"),
            Panel::ConnectionSettings => t("连接显示设置", "Connection display"),
            Panel::Settings => t("首选项", "Preferences"),
            Panel::About => t("关于 RelayN", "About RelayN"),
            Panel::Tunnel => t("全局隧道", "Global Tunnel"),
            Panel::NewProfile => t("新建配置文件", "New Profile"),
            Panel::Connections => "",
        };
        let mut body = div()
            .id(format!(
                "dialog-{:?}-{}-{}-{}",
                self.panel, self.rule_editor_open, self.proxy_editor_open, self.desk.editing_chain
            ))
            .max_h(px(height - 96.))
            .overflow_y_scroll()
            .p(px(13.))
            .flex()
            .flex_col()
            .gap(px(12.));
        body=match self.panel{
            Panel::Proxies=>body.child(self.proxies_view(cx)),
            Panel::Rules=>body.child(self.rules_view(cx)),
            Panel::Chains=>body.child(self.chains_view(cx)),
            Panel::Logs=>body.child(self.logs_view(cx)),
            Panel::ConnectionSettings=>body.child(self.connection_settings(cx)),
            Panel::Settings=>body.child(self.settings_view(cx)),
            Panel::Tunnel=>body.child(self.tunnel_view(cx)),
            Panel::Dns=>body
                .child(t("对于已识别出主机名的连接，可将主机名交给代理解析。此设置不会接管系统 DNS 查询。","Send a known host name to the proxy when possible. This does not intercept system DNS queries."))
                .child(div().flex().gap(px(7.))
                    .child(self.choice_chip("remote",t("通过代理解析","Resolve via proxy"),self.desk.dns_remote,cx,|a,_,_,cx|{a.desk.dns_remote=true;cx.notify();}))
                    .child(self.choice_chip("local",t("使用目标 IP","Use destination IP"),!self.desk.dns_remote,cx,|a,_,_,cx|{a.desk.dns_remote=false;cx.notify();})))
                .when(self.desk.dns_remote,|v|v
                    .child(div().flex().gap(px(7.))
                      .child(self.choice_chip("exclude",t("排除下列主机","Exclude these names"),!self.desk.dns_only,cx,|a,_,_,cx|{a.desk.dns_only=false;cx.notify();}))
                      .child(self.choice_chip("only",t("仅限下列主机","Only these names"),self.desk.dns_only,cx,|a,_,_,cx|{a.desk.dns_only=true;cx.notify();})))
                    .child(div().flex().child(self.text_field(t("主机名（分号分隔，例如 *.local; localhost）","Names separated by semicolons, e.g. *.local; localhost"),EditField::DnsNames,cx))))
                .child(div().flex().justify_end().gap(px(8.))
                    .child(self.action_chip(t("确定","OK").into(),true,cx,|a,_,_,cx|a.save_dns(cx)))
                    .child(self.action_chip(t("取消","Cancel").into(),false,cx,|a,_,_,cx|a.open_panel(Panel::Connections,cx)))),
            Panel::NewProfile=>body
                .child(t("将当前配置备份到配置目录，然后创建只有 Localhost 和 Default 规则的配置。","Back up the current profile and create a new profile with Localhost and Default rules."))
                .child(div().flex().justify_end().gap(px(8.))
                    .child(self.action_chip(t("新建","New").into(),true,cx,|a,_,_,cx|{
                        let mut s=AppState::default();s.rules.push(model::localhost_rule());
                        a.replace_profile(s,cx);
                    }))
                    .child(self.action_chip(t("取消","Cancel").into(),false,cx,|a,_,_,cx|a.open_panel(Panel::Connections,cx)))),
            Panel::About=>body.child(self.about_view(cx)),
            _=>body
        };
        let width = match self.panel {
            Panel::NewProfile | Panel::About => 480.,
            Panel::Dns | Panel::ConnectionSettings => 620.,
            Panel::Rules => 875.,
            _ => 800.,
        };
        div()
            .absolute()
            .inset_0()
            .top(px(titlebar::HEIGHT))
            .occlude()
            .bg(self.theme.scrim)
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .w(px(width))
                    .max_h(px(height - 48.))
                    .flex()
                    .flex_col()
                    .shadow_lg()
                    .bg(self.theme.panel)
                    .border_1()
                    .border_color(self.theme.control_border)
                    .rounded(px(DIALOG_RADIUS))
                    .overflow_hidden()
                    .child(
                        div()
                            .h(px(38.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_between()
                            .pl(px(12.))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_size(px(15.))
                            .child(title)
                            .child(
                                div()
                                    .id("close-dialog")
                                    .tooltip(self.tip(self.tr("关闭对话框", "Close dialog")))
                                    .h_full()
                                    .w(px(44.))
                                    .rounded_tr(px(DIALOG_RADIUS - 1.))
                                    .flex()
                                    .justify_center()
                                    .items_center()
                                    .text_size(px(19.))
                                    .hover(|v| {
                                        v.bg(self.theme.warning).text_color(self.theme.on_accent)
                                    })
                                    .child("×")
                                    .on_click(cx.listener(|a, _, _, cx| {
                                        a.open_panel(Panel::Connections, cx)
                                    })),
                            ),
                    )
                    .child(body),
            )
    }
    fn splitter(&self, vertical: bool, cx: &mut Context<Self>) -> Stateful<Div> {
        div()
            .id(if vertical { "vsplit" } else { "hsplit" })
            .flex_shrink_0()
            .when(vertical, |v| {
                v.w(px(5.)).h_full().cursor(gpui::CursorStyle::ResizeColumn)
            })
            .when(!vertical, |v| {
                v.h(px(5.)).w_full().cursor(gpui::CursorStyle::ResizeRow)
            })
            .hover(|v| v.bg(self.theme.accent))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |a, _, _, cx| {
                    a.desk.resize = Some(vertical);
                    cx.notify();
                }),
            )
    }
    pub fn desktop_view(&self, w: &mut Window, cx: &mut Context<Self>) -> Stateful<Div> {
        let viewport = w.viewport_size();
        let width = f32::from(viewport.width);
        let height = f32::from(viewport.height);
        let l = &self.state.settings.layout;
        let side = l.traffic || l.statistics;
        let top = side || l.connections;
        let side_limit = (width - 458.).max(224.);
        let log_limit = (height - titlebar::HEIGHT - 340.).max(90.);
        let mut root = div()
            .id("relay-main")
            .relative()
            .size_full()
            .overflow_hidden()
            .flex()
            .flex_col()
            .bg(self.theme.chrome)
            .font_family(UI_FONT)
            .text_size(px(UI_FONT_SIZE))
            .text_color(self.theme.text)
            .track_focus(&self.input_focus)
            .on_key_down(cx.listener(Self::input_key))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|app, event: &gpui::MouseDownEvent, _, cx| {
                    if app.panel == Panel::Connections && event.position.y >= px(titlebar::HEIGHT) {
                        app.context_menu(Menu::Quick, event.position, cx);
                    }
                }),
            )
            .on_mouse_move(cx.listener(move |a, e: &gpui::MouseMoveEvent, _, cx| {
                a.update_list_drag(e, cx);
                if let Some(vertical) = a.desk.resize {
                    if e.pressed_button != Some(MouseButton::Left) {
                        a.desk.resize = None;
                        a.persist(cx);
                        return;
                    }
                    let layout = &mut a.state.settings.layout;
                    if vertical {
                        layout.side_width =
                            (width - f32::from(e.position.x) - 3.).clamp(224., side_limit);
                    } else {
                        layout.bottom_height =
                            (height - f32::from(e.position.y) - 26.).clamp(90., log_limit);
                    }
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|a, _, _, cx| {
                    a.end_list_drag(cx);
                    if a.desk.resize.take().is_some() {
                        a.persist(cx);
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|a, _, _, cx| a.end_list_drag(cx)),
            )
            .child(if cfg!(windows) {
                self.titlebar(w, cx)
            } else {
                self.menubar(0., 25., cx)
            })
            .child(self.toolbar(width, cx));
        let mut center = div().p(px(5.)).flex_1().min_h(px(0.)).flex().flex_col();
        if top {
            let mut upper = div().flex_1().min_h(px(0.)).flex();
            if l.connections {
                upper = upper.child(self.connection_table(cx));
            }
            if side {
                if l.connections {
                    upper = upper.child(self.splitter(true, cx));
                }
                let mut panes = div()
                    .flex()
                    .flex_col()
                    .gap(px(5.))
                    .min_h(px(0.))
                    .when(l.connections, |v| {
                        v.w(px(l.side_width.clamp(224., side_limit)))
                            .flex_shrink_0()
                    })
                    .when(!l.connections, |v| v.flex_1());
                if l.traffic {
                    panes = panes.child(self.graph(cx));
                }
                if l.statistics {
                    panes = panes.child(self.stats_pane(cx));
                }
                upper = upper.child(panes);
            }
            center = center.child(upper);
        }
        if l.output {
            if top {
                center = center.child(self.splitter(false, cx));
            }
            center = center.child(
                div()
                    .min_h(px(0.))
                    .when(top, |v| v.h(px(l.bottom_height.clamp(90., log_limit))))
                    .when(!top, |v| v.flex_1())
                    .child(self.output_view(cx)),
            );
        } else if !top {
            center = center.child(div().flex_1().flex().items_center().justify_center().child(
                self.action_chip(
                    self.tr("重置布局", "Reset layout").into(),
                    true,
                    cx,
                    |a, _, w, cx| a.execute(Action::ResetLayout, w, cx),
                ),
            ));
        }
        let m = &self.monitor;
        let zh = self.state.settings.locale == Locale::ZhCn;
        let status = self.desk.hint.or(m.failure.as_deref()).unwrap_or_else(|| {
            if m.paused {
                self.tr("已暂停显示", "Display paused")
            } else {
                self.rule_status_text(zh)
            }
        });
        let speeds = if m.trace || m.routed {
            format!("↓ {}/s     ↑ {}/s", bytes(m.rates[1]), bytes(m.rates[0]))
        } else {
            "↓ —     ↑ —".into()
        };
        let dns = if self.state.settings.resolve_hostnames_remotely {
            self.tr("DNS  代理", "DNS  Proxy")
        } else {
            self.tr("DNS  本地", "DNS  Local")
        };
        let segment = |s: String| {
            div()
                .border_l_1()
                .border_color(self.theme.border)
                .px(px(12.))
                .child(s)
        };
        root = root.child(center).child(
            div()
                .flex()
                .items_center()
                .pl(px(7.))
                .h(px(24.))
                .flex_shrink_0()
                .bg(self.theme.chrome)
                .text_size(px(12.))
                .text_color(self.theme.muted)
                .child(div().size(px(7.)).mr(px(7.)).rounded_full().bg(
                    if m.failure.is_some()
                        || matches!(
                            self.rule_engine.status(),
                            crate::rule_engine::Status::Failed(_)
                        )
                    {
                        self.theme.warning
                    } else if m.paused {
                        self.theme.folder
                    } else {
                        self.theme.success
                    },
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .truncate()
                        .child(status.to_owned()),
                )
                .child(segment(dns.to_owned()))
                .child(segment(speeds))
                .child(segment(format!(
                    "{}  {}",
                    self.tr("活动连接", "Active"),
                    m.active
                ))),
        );
        if self.panel != Panel::Connections {
            root = root.child(self.dialog(height - titlebar::HEIGHT, cx));
        }
        if let Some((menu, pos)) = self.desk.menu {
            root = root.child(self.popup(menu, pos, w, cx));
        }
        root
    }
}
