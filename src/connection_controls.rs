use super::*;
use crate::{
    connection_view::{Kind, Status},
    desktop::{Action, Menu},
    model::{ConnectionMode as Mode, ConnectionPrefs, ConnectionProtocol},
};
use gpui::{Div, MouseButton};

impl RelayApp {
    pub(super) fn filter_entries(&self, menu: Menu) -> Vec<(&'static str, Action, bool)> {
        use Action::*;
        let t = |zh, en| self.tr(zh, en);
        let f = &self.state.settings.layout.connection_view;
        let mode = f.mode;
        match menu {
            Menu::ModePicker => vec![
                (
                    t("智能", "Smart"),
                    SetMode(Mode::Smart),
                    mode == Mode::Smart,
                ),
                (
                    t("已分流", "Routed"),
                    SetMode(Mode::Routed),
                    mode == Mode::Routed,
                ),
                (t("全部", "All"), SetMode(Mode::All), mode == Mode::All),
            ],
            Menu::ProtocolPicker => [
                ConnectionProtocol::All,
                ConnectionProtocol::Tcp,
                ConnectionProtocol::Udp,
            ]
            .into_iter()
            .map(|v| {
                (
                    v.name().unwrap_or(t("全部协议", "Protocols")),
                    Protocol(v),
                    f.protocol == v,
                )
            })
            .collect(),
            Menu::KindPicker => [
                (t("全部动作", "Actions"), None),
                (t("代理", "Proxy"), Some(Kind::Proxy)),
                (t("直连", "Direct"), Some(Kind::Direct)),
                (t("阻止", "Blocked"), Some(Kind::Blocked)),
                (t("失败", "Failed"), Some(Kind::Failed)),
                (t("传输中断", "Interrupted"), Some(Kind::Interrupted)),
                (t("仅观察", "Observed"), Some(Kind::Observed)),
            ]
            .into_iter()
            .map(|(label, v)| (label, Decision(v), f.kind == v))
            .collect(),
            Menu::StatusPicker => [
                (t("近期", "Recent"), Status::Recent),
                (t("活动", "Active"), Status::Active),
                (t("已关闭", "Closed"), Status::Closed),
                (t("含历史", "History"), Status::History),
            ]
            .into_iter()
            .map(|(label, v)| (label, ShowStatus(v), f.status.effective(mode) == v))
            .collect(),
            _ => vec![],
        }
    }
    pub(super) fn clear_connection_filters(&mut self, cx: &mut Context<Self>) {
        self.blur_input(cx);
        self.connection_filter.clear();
        self.monitor.filters = Default::default();
    }

    pub(super) fn filter_bar(&self, cx: &mut Context<Self>) -> Div {
        let p = &self.state.settings.layout.connection_view;
        let f = &self.monitor.filters;
        let mut bar = div()
            .flex()
            .items_center()
            .h(px(30.))
            .flex_shrink_0()
            .px(px(5.))
            .gap(px(3.))
            .text_size(px(12.))
            .border_b_1()
            .border_color(self.theme.border);
        for menu in [
            Menu::ModePicker,
            Menu::ProtocolPicker,
            Menu::KindPicker,
            Menu::StatusPicker,
        ] {
            let Some((label, _, _)) = self.filter_entries(menu).into_iter().find(|x| x.2) else {
                continue;
            };
            let active = match menu {
                Menu::ModePicker => true,
                Menu::ProtocolPicker => p.protocol != ConnectionProtocol::All,
                Menu::KindPicker => p.kind.is_some(),
                _ => p.status != Status::Auto,
            };
            bar = bar.child(
                div()
                    .id(format!("filter-{menu:?}"))
                    .flex_shrink_0()
                    .rounded(px(4.))
                    .px(px(5.))
                    .h(px(22.))
                    .flex()
                    .items_center()
                    .cursor_pointer()
                    .when(active, |v| {
                        v.bg(self.theme.selected).text_color(self.theme.accent)
                    })
                    .hover(|s| s.bg(self.theme.hover))
                    .child(format!("{label} ▾"))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |a, e: &gpui::MouseDownEvent, _, cx| {
                            a.blur_input(cx);
                            a.context_menu(
                                menu,
                                gpui::point(e.position.x - px(10.), e.position.y + px(13.)),
                                cx,
                            );
                        }),
                    ),
            );
        }
        let scope = [
            f.process
                .as_ref()
                .map(|(name, pid)| monitor::process_label(name, *pid)),
            f.host.clone(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ");
        bar = bar.child(
            div()
                .flex_1()
                .min_w(px(0.))
                .truncate()
                .text_color(self.theme.accent)
                .child(scope),
        );
        for (label, cmd, active) in [
            (self.tr("分组", "Group"), Action::GroupProcesses, p.grouped),
            (self.tr("清除", "Clear"), Action::ClearFilters, false),
            (
                self.tr("设置", "Options"),
                Action::Open(Panel::ConnectionSettings),
                false,
            ),
        ] {
            bar = bar.child(
                div()
                    .id(format!("display-{cmd:?}"))
                    .flex_shrink_0()
                    .rounded(px(4.))
                    .px(px(4.))
                    .h(px(22.))
                    .flex()
                    .items_center()
                    .cursor_pointer()
                    .when(active, |v| {
                        v.bg(self.theme.selected).text_color(self.theme.accent)
                    })
                    .hover(|s| s.bg(self.theme.hover))
                    .child(label)
                    .on_click(cx.listener(move |a, _, w, cx| a.execute(cmd, w, cx))),
            );
        }
        bar
    }
    pub(super) fn edit_connection_settings(&mut self, p: ConnectionPrefs) {
        self.desk.retention =
            [p.closed_secs, p.udp_secs, p.blocked_secs, p.failed_secs].map(|s| s.to_string());
        self.desk.display = p;
        self.field_error = None;
    }
    pub(super) fn save_connection_settings(&mut self, cx: &mut Context<Self>) {
        let mut p = self.desk.display.clone();
        for (i, dest) in [
            &mut p.closed_secs,
            &mut p.udp_secs,
            &mut p.blocked_secs,
            &mut p.failed_secs,
        ]
        .into_iter()
        .enumerate()
        {
            let Some(n) = self.desk.retention[i]
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|n| *n <= 86400)
            else {
                self.invalid(
                    EditField::Retention(i),
                    self.tr("请输入 0 到 86400 的整数", "Enter 0 to 86400"),
                    cx,
                );
                return;
            };
            *dest = n;
        }
        for part in crate::core::policy::patterns(&p.exclude_hosts) {
            let valid = if let Some((ip, mask)) = part.split_once('/') {
                ip.parse::<std::net::IpAddr>().is_ok_and(|addr| {
                    mask.parse::<u32>()
                        .is_ok_and(|bits| bits <= if addr.is_ipv4() { 32 } else { 128 })
                })
            } else {
                part.parse::<std::net::IpAddr>().is_ok()
            };
            if !valid {
                self.invalid(
                    EditField::ExcludeTargets,
                    self.tr(
                        "请输入有效的 IP 或 CIDR 网段",
                        "Enter valid IP addresses or CIDR networks",
                    ),
                    cx,
                );
                return;
            }
        }
        p.exclude_hosts = p.exclude_hosts.trim().to_owned();
        p.exclude_processes = p.exclude_processes.trim().to_owned();
        self.state.settings.layout.connection_view = p;
        self.monitor
            .sort_rows(&self.state.settings.layout.connection_view);
        self.check_selection();
        self.persist(cx);
        self.open_panel(Panel::Connections, cx);
    }
    pub(super) fn connection_settings(&self, cx: &mut Context<Self>) -> Div {
        let t = |zh, en| self.tr(zh, en);
        let mut timers = div().flex().gap(px(10.)).h(px(60.)).flex_shrink_0();
        for (i, label) in [
            t("正常关闭", "Closed"),
            t("UDP 空闲", "Idle UDP"),
            t("阻止", "Blocked"),
            t("失败和中断", "Failed / interrupted"),
        ]
        .into_iter()
        .enumerate()
        {
            timers = timers.child(self.text_field(label, EditField::Retention(i), cx));
        }
        let udp = self.desk.display.show_udp;
        div().flex().flex_col().flex_shrink_0().gap(px(11.))
            .child(div().font_weight(gpui::FontWeight::SEMIBOLD).child(t("智能模式","Smart mode")))
            .child(div().text_color(self.theme.muted).child(t("规则分流运行时只显示已分流连接。其他时间隐藏本机、链路本地、组播和发现流量。以下排除条件仅影响观察记录，用分号分隔。","During rule routing, show managed flows only. Otherwise hide local and discovery traffic. Exclusions apply to observations only. Separate patterns with semicolons.")))
            .child(div().flex().h(px(51.)).child(self.text_field(t("排除进程名或 PID","Exclude process names or PIDs"),EditField::ExcludeProcesses,cx)))
            .child(div().flex().h(px(51.)).child(self.text_field(t("排除目标 IP 或网段","Exclude IPs or networks"),EditField::ExcludeTargets,cx)))
            .child(div().flex().child(self.choice_chip("show-udp",t("显示有发送数据的 UDP 观察记录","Include UDP observations with outbound data"),udp,cx,|a,_,_,cx|{a.desk.display.show_udp=!a.desk.display.show_udp;cx.notify();})))
            .child(div().font_weight(gpui::FontWeight::SEMIBOLD).child(t("近期记录显示时长（秒）","Recent view retention (seconds)")))
            .child(timers)
            .child(div().text_color(self.theme.muted).child(t("范围 0–86400 秒。UDP 空闲仅适用于 ETW 观察记录。“含历史”可查看缓冲区内的旧记录。","0–86400 seconds. Idle UDP applies to ETW observations only. History includes older records still in memory.")))
            .when_some(self.field_error.as_ref(),|v,(_,err)|v.child(div().text_color(self.theme.warning).child(err.clone())))
            .child(div().flex().items_center().gap(px(8.))
                .child(self.action_chip(t("恢复默认","Defaults").into(),false,cx,|a,_,_,cx|{
                    let current=&a.state.settings.layout.connection_view;
                    let p=ConnectionPrefs{mode:current.mode,protocol:current.protocol,kind:current.kind,status:current.status,grouped:current.grouped,..Default::default()};
                    a.blur_input(cx);
                    a.edit_connection_settings(p);
                    cx.notify();
                }))
                .child(div().flex_1())
                .child(self.action_chip(t("取消","Cancel").into(),false,cx,|a,_,_,cx|a.open_panel(Panel::Connections,cx)))
                .child(self.action_chip(t("保存","Save").into(),true,cx,|a,_,_,cx|a.save_connection_settings(cx))))
    }
}
