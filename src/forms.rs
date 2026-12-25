use super::*;
use gpui::{Animation, AnimationExt, AnyElement, Div};

fn protocol_name(protocol: ProxyProtocol) -> &'static str {
    match protocol {
        ProxyProtocol::Http => "HTTP",
        ProxyProtocol::Https => "HTTPS",
        ProxyProtocol::Socks4 => "SOCKS4",
        ProxyProtocol::Socks5 => "SOCKS5",
    }
}

pub(super) fn port_list(ports: &[PortRange]) -> String {
    ports
        .iter()
        .map(|port| {
            if port.start == port.end {
                port.start.to_string()
            } else {
                format!("{}-{}", port.start, port.end)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

impl RelayApp {
    pub fn list_action(&mut self, op: &str, cx: &mut Context<Self>) {
        let id = self.desk.picked.clone();
        if op == "add" {
            match self.panel {
                Panel::Rules => self.open_rule_editor(None, cx),
                Panel::Proxies => self.open_proxy_editor(None, cx),
                Panel::Chains => {
                    self.desk.chain = Default::default();
                    self.desk.editing_chain = true;
                    self.focus_pending = Some(EditField::ChainName);
                    cx.notify();
                }
                _ => {}
            }
            return;
        }
        let Some(id) = id else {
            return self.set_notice(self.tr("请先选择一行。", "Select a row first."), cx);
        };
        let default = self.panel == Panel::Rules && id == model::DEFAULT_RULE;
        if default && op != "edit" {
            return self.set_notice(
                self.tr(
                    "Default 规则只能修改动作。",
                    "Only the action of Default can be changed.",
                ),
                cx,
            );
        }
        match op {
            "remove" => self.delete_pending = Some(id),
            "confirm" if self.delete_pending.take().as_ref() == Some(&id) => {
                match self.panel {
                    Panel::Rules => self.delete_rule(id, cx),
                    Panel::Proxies => self.delete_proxy(id, cx),
                    Panel::Chains => {
                        if self
                            .state
                            .rules
                            .iter()
                            .any(|r| r.proxy_id.as_ref() == Some(&id))
                        {
                            return self.set_notice(
                                self.tr(
                                    "请先修改引用此链的规则。",
                                    "Update rules using this chain first.",
                                ),
                                cx,
                            );
                        }
                        self.state.chains.retain(|c| c.id != id);
                        self.persist(cx);
                    }
                    _ => {}
                }
                self.desk.picked = None;
            }
            "test" => self.test_proxy(id, cx),
            "up" => self.move_rule(id, -1, cx),
            "down" => self.move_rule(id, 1, cx),
            "toggle" if self.panel == Panel::Rules => self.toggle_rule(id, cx),
            "toggle" if self.panel == Panel::Proxies => self.toggle_proxy(id, cx),
            "edit" | "clone" => match self.panel {
                Panel::Rules => {
                    self.open_rule_editor(Some(id), cx);
                    if op == "clone" {
                        self.rule_editing = None;
                        self.rule_name.push_str(self.tr(" - 副本", " - Copy"));
                    }
                }
                Panel::Proxies => self.open_proxy_editor(Some(id), cx),
                Panel::Chains => {
                    if let Some(chain) = self.state.chains.iter().find(|c| c.id == id) {
                        self.desk.chain = chain.clone();
                        self.desk.editing_chain = true;
                        self.focus_pending = Some(EditField::ChainName);
                    }
                }
                _ => {}
            },
            _ => {}
        }
        cx.notify();
    }
    fn table(
        &self,
        headers: &[(&'static str, f32)],
        data: Vec<(String, Option<bool>, Vec<String>)>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let t = |z, e| self.tr(z, e);
        let line = || {
            div()
                .flex()
                .items_center()
                .h(px(25.))
                .w_full()
                .flex_shrink_0()
                .border_b_1()
                .border_color(self.theme.border)
        };
        let cell = |i: usize| {
            div()
                .w(gpui::relative(headers[i].1))
                .min_w(px(0.))
                .px(px(5.))
                .truncate()
        };
        const TABLE_RADIUS: f32 = 6.;
        let mut header = line()
            .rounded_t(px(TABLE_RADIUS - 1.))
            .bg(self.theme.elevated)
            .font_weight(gpui::FontWeight::SEMIBOLD);
        for (i, (title, _)) in headers.iter().enumerate() {
            header = header.child(
                cell(i)
                    .when(i + 1 < headers.len(), |cell| cell.border_r_1())
                    .border_color(self.theme.border)
                    .child(*title),
            );
        }
        let mut rows = div()
            .id(format!("rows-{:?}", self.panel))
            .overflow_y_scroll()
            .flex_1()
            .min_h(px(0.));
        if data.is_empty() {
            rows = rows.child(div().p(px(10.)).text_color(self.theme.muted).child(t(
                "列表为空。单击“添加”开始配置。",
                "The list is empty. Click Add to begin.",
            )));
        }
        for (i, (id, enabled, values)) in data.into_iter().enumerate() {
            let picked = self.desk.picked.as_ref() == Some(&id);
            let select = id.clone();
            let mut row = line()
                .id(("record", i))
                .when(picked, |v| v.bg(self.theme.selected))
                .when(!picked, |v| v.hover(|s| s.bg(self.theme.hover)))
                .when(enabled == Some(false), |v| v.text_color(self.theme.muted))
                .on_click(cx.listener(move |a, ev: &gpui::ClickEvent, _, cx| {
                    a.desk.picked = Some(select.clone());
                    a.delete_pending = None;
                    if ev.click_count() == 2 {
                        a.list_action("edit", cx);
                    }
                    cx.notify();
                }));
            let mut offset = 0;
            if self.panel != Panel::Chains {
                offset = 1;
                let mut check = cell(0)
                    .id("check")
                    .flex()
                    .justify_center()
                    .text_color(self.theme.accent);
                if let Some(on) = enabled {
                    check = check
                        .cursor_pointer()
                        .text_size(px(16.))
                        .child(if on { "☑" } else { "☐" })
                        .on_click(cx.listener(move |a, _, _, cx| {
                            a.desk.picked = Some(id.clone());
                            a.delete_pending = None;
                            a.list_action("toggle", cx);
                            cx.stop_propagation();
                        }));
                }
                row = row.child(check);
            }
            for (j, v) in values.into_iter().enumerate() {
                row = row.child(cell(j + offset).child(v));
            }
            rows = rows.child(row);
        }
        let mut actions = vec![
            ("add", t("添加…", "Add…")),
            ("edit", t("编辑…", "Edit…")),
            ("remove", t("移除", "Remove")),
        ];
        if self.panel == Panel::Rules {
            actions.extend([
                ("clone", t("复制…", "Clone…")),
                ("up", t("上移", "Move Up")),
                ("down", t("下移", "Move Down")),
            ]);
        }
        if self.panel == Panel::Proxies {
            actions.push(("test", t("检查", "Check")));
        }
        let mut buttons = div().flex().items_center().gap(px(6.)).flex_shrink_0();
        if self.delete_pending.is_some() {
            buttons = buttons
                .child(t("确定删除选中项？", "Remove the selected item?"))
                .child(
                    self.action_chip(t("删除", "Delete").into(), true, cx, |a, _, _, cx| {
                        a.list_action("confirm", cx)
                    }),
                )
                .child(
                    self.action_chip(t("取消", "Cancel").into(), false, cx, |a, _, _, cx| {
                        a.delete_pending = None;
                        cx.notify();
                    }),
                );
        } else {
            for (op, label) in actions {
                buttons = buttons.child(self.action_chip(
                    label.into(),
                    false,
                    cx,
                    move |a, _, _, cx| a.list_action(op, cx),
                ));
            }
            if self.panel == Panel::Proxies {
                buttons = buttons.child(self.action_chip(
                    t("代理链…", "Chains…").into(),
                    false,
                    cx,
                    |a, _, _, cx| a.open_panel(Panel::Chains, cx),
                ));
            }
            buttons = buttons.child(div().flex_1()).child(self.action_chip(
                t("确定", "OK").into(),
                true,
                cx,
                |a, _, _, cx| a.open_panel(Panel::Connections, cx),
            ));
        }
        div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .flex_shrink_0()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .h(px(307.))
                    .rounded(px(TABLE_RADIUS))
                    .pb(px(TABLE_RADIUS - 1.))
                    .overflow_hidden()
                    .border_1()
                    .border_color(self.theme.border)
                    .bg(self.theme.canvas)
                    .child(header)
                    .child(rows),
            )
            .child(buttons)
            .into_any_element()
    }
    pub fn proxies_view(&self, cx: &mut Context<Self>) -> AnyElement {
        if self.proxy_editor_open {
            return self.proxy_editor(cx).into_any_element();
        }
        let t = |z, e| self.tr(z, e);
        let rows = self
            .state
            .proxies
            .iter()
            .map(|p| {
                let status = match p.health {
                    Health::Unknown => "—",
                    Health::Checking => t("检查中…", "Checking…"),
                    Health::Offline => t("失败", "Failed"),
                    Health::Online => t("可用", "OK"),
                    Health::Degraded => t("较慢", "Slow"),
                };
                (
                    p.id.clone(),
                    Some(p.enabled),
                    vec![
                        p.host.clone(),
                        p.port.to_string(),
                        protocol_name(p.protocol).to_string(),
                        p.username.clone().unwrap_or_default(),
                        p.name.clone(),
                        p.latency_ms
                            .map_or(status.into(), |n| format!("{status} {n} ms")),
                    ],
                )
            })
            .collect();
        self.table(
            &[
                ("", 0.05),
                (t("地址", "Address"), 0.24),
                (t("端口", "Port"), 0.09),
                (t("协议", "Protocol"), 0.12),
                (t("用户", "User"), 0.15),
                (t("名称", "Name"), 0.19),
                (t("检查结果", "Check"), 0.16),
            ],
            rows,
            cx,
        )
    }
    pub fn rules_view(&self, cx: &mut Context<Self>) -> AnyElement {
        if self.rule_editor_open {
            return self.rule_editor(cx).into_any_element();
        }
        let t = |z, e| self.tr(z, e);
        let any = t("任意", "Any");
        let default = model::default_rule();
        let fallback =
            (!self.state.rules.iter().any(|r| r.id == model::DEFAULT_RULE)).then_some(&default);
        let rows = self
            .state
            .rules
            .iter()
            .chain(fallback)
            .map(|r| {
                let action = match r.action {
                    RouteAction::Block => t("阻止", "Block"),
                    RouteAction::Direct => t("直连", "Direct"),
                    RouteAction::Proxy => self
                        .state
                        .proxies
                        .iter()
                        .find(|p| Some(&p.id) == r.proxy_id.as_ref())
                        .map(|p| p.name.as_str())
                        .or_else(|| {
                            self.state
                                .chains
                                .iter()
                                .find(|c| Some(&c.id) == r.proxy_id.as_ref())
                                .map(|c| c.name.as_str())
                        })
                        .unwrap_or(t("不可用", "Unavailable")),
                };
                (
                    r.id.clone(),
                    (r.id != model::DEFAULT_RULE).then_some(r.enabled),
                    vec![
                        r.label(),
                        r.process_pattern.as_deref().unwrap_or(any).into(),
                        r.host_pattern.as_deref().unwrap_or(any).into(),
                        if r.ports.is_empty() {
                            any.into()
                        } else {
                            port_list(&r.ports)
                        },
                        action.into(),
                    ],
                )
            })
            .collect();
        self.table(
            &[
                ("", 0.045),
                (t("名称", "Name"), 0.155),
                (t("应用程序", "Applications"), 0.20),
                (t("目标主机", "Target Hosts"), 0.255),
                (t("目标端口", "Target Ports"), 0.135),
                (t("动作", "Action"), 0.21),
            ],
            rows,
            cx,
        )
    }

    pub fn save_chain(&mut self, cx: &mut Context<Self>) {
        let mut chain = self.desk.chain.clone();
        chain.name = chain.name.trim().to_string();
        if chain.name.is_empty() || chain.members.is_empty() {
            return self.set_notice(
                self.tr("请填写名称并选择代理。", "Enter a name and select a proxy."),
                cx,
            );
        }
        if chain.id.is_empty() {
            chain.id = next_id("chain");
        }
        let id = chain.id.clone();
        if let Some(c) = self.state.chains.iter_mut().find(|c| c.id == id) {
            *c = chain;
        } else {
            self.state.chains.push(chain);
        }
        self.record_event("CHAIN", "Proxy chain saved", &id);
        self.open_panel(Panel::Chains, cx);
        self.desk.picked = Some(id);
        self.persist(cx);
    }
    pub fn chains_view(&self, cx: &mut Context<Self>) -> AnyElement {
        use model::ChainKind::*;
        let t = |z, e| self.tr(z, e);
        let modes = [
            (Sequential, t("顺序连接", "Sequential")),
            (Failover, t("故障转移", "Failover")),
            (Balance, t("随机均衡", "Random balance")),
        ];
        let proxy = |id: &String| {
            self.state
                .proxies
                .iter()
                .find(|p| &p.id == id)
                .map(|p| p.name.as_str())
                .unwrap_or("?")
        };
        if !self.desk.editing_chain {
            let rows = self
                .state
                .chains
                .iter()
                .map(|c| {
                    (
                        c.id.clone(),
                        None,
                        vec![
                            c.name.clone(),
                            modes.iter().find(|(k, _)| *k == c.kind).unwrap().1.into(),
                            c.members.iter().map(proxy).collect::<Vec<_>>().join(" → "),
                        ],
                    )
                })
                .collect();
            return self.table(
                &[
                    (t("名称", "Name"), 0.24),
                    (t("类型", "Type"), 0.22),
                    (t("代理服务器", "Proxy Servers"), 0.54),
                ],
                rows,
                cx,
            );
        }
        let chain = &self.desk.chain;
        let mut kinds = div().flex().gap(px(8.));
        for (mode, label) in modes {
            kinds = kinds.child(self.choice_chip(
                label,
                label,
                mode == chain.kind,
                cx,
                move |a, _, _, cx| {
                    a.desk.chain.kind = mode;
                    cx.notify();
                },
            ));
        }
        let mut rows = div()
            .id("members")
            .max_h(px(218.))
            .overflow_y_scroll()
            .bg(self.theme.canvas)
            .rounded(px(6.))
            .border_1()
            .border_color(self.theme.border);
        for (i, id) in chain.members.iter().enumerate() {
            rows = rows.child(
                div()
                    .id(("member", i))
                    .px(px(6.))
                    .flex()
                    .items_center()
                    .gap(px(5.))
                    .h(px(32.))
                    .child(
                        div()
                            .flex_1()
                            .truncate()
                            .child(format!("{}.  {}", i + 1, proxy(id))),
                    )
                    .child(self.action_chip("↑".into(), false, cx, move |a, _, _, cx| {
                        if i > 0 {
                            a.desk.chain.members.swap(i - 1, i);
                            cx.notify();
                        }
                    }))
                    .child(self.action_chip("↓".into(), false, cx, move |a, _, _, cx| {
                        if i + 1 < a.desk.chain.members.len() {
                            a.desk.chain.members.swap(i + 1, i);
                            cx.notify();
                        }
                    }))
                    .child(self.action_chip("×".into(), false, cx, move |a, _, _, cx| {
                        a.desk.chain.members.remove(i);
                        cx.notify();
                    })),
            );
        }
        let mut available = div().flex().flex_wrap().gap(px(5.));
        for (i, p) in self
            .state
            .proxies
            .iter()
            .enumerate()
            .filter(|(_, p)| !chain.members.contains(&p.id))
        {
            let id = p.id.clone();
            available = available.child(self.choice_chip(
                ("attach", i),
                format!("+ {}", p.name),
                false,
                cx,
                move |a, _, _, cx| {
                    a.desk.chain.members.push(id.clone());
                    cx.notify();
                },
            ));
        }
        self.form(t("编辑代理链", "Edit Proxy Chain"))
            .child(
                div()
                    .flex()
                    .child(self.text_field(t("名称", "Name"), EditField::ChainName, cx)),
            )
            .child(kinds)
            .child(t(
                "按顺序添加代理。代理链仅支持 TCP。",
                "Add proxies in order. Proxy chains support TCP only.",
            ))
            .child(rows)
            .child(available)
            .child(
                div()
                    .flex()
                    .gap(px(8.))
                    .justify_end()
                    .child(self.action_chip(
                        t("取消", "Cancel").into(),
                        false,
                        cx,
                        |a, _, _, cx| a.open_panel(Panel::Chains, cx),
                    ))
                    .child(self.action_chip(
                        t("保存", "Save").into(),
                        true,
                        cx,
                        |a, _, _, cx| a.save_chain(cx),
                    )),
            )
            .into_any_element()
    }
    fn browse_app(&mut self, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some(self.tr("选择应用程序", "Select applications").into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let _ = this.update(cx, |a, cx| {
                if !a.rule_editor_open {
                    return;
                }
                a.blur_input(cx);
                for path in paths {
                    if !a.rule_process.is_empty() {
                        a.rule_process.push_str("; ");
                    }
                    a.rule_process.push_str(&path.to_string_lossy());
                    if a.rule_name.is_empty() {
                        a.rule_name = path
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned();
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
    fn form(&self, title: &'static str) -> Div {
        div()
            .w_full()
            .p(px(5.))
            .flex_shrink_0()
            .bg(self.theme.panel)
            .flex()
            .flex_col()
            .gap(px(11.))
            .text_size(px(13.))
            .text_color(self.theme.muted)
            .child(
                div()
                    .text_size(px(17.))
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(self.theme.text)
                    .child(title),
            )
    }

    fn form_footer(&self, cx: &mut Context<Self>) -> Div {
        let mut footer = div().w_full().flex().items_center().gap(px(10.));
        if let Some((_, error)) = &self.field_error {
            footer = footer.child(
                div()
                    .flex_1()
                    .text_color(self.theme.warning)
                    .child(error.clone()),
            );
        } else {
            footer = footer.child(div().flex_1());
        }
        footer
            .child(self.action_chip(
                self.tr("取消", "Cancel").into(),
                false,
                cx,
                |app, _, _, cx| app.cancel_editor(cx),
            ))
            .child(self.action_chip(
                self.tr("保存", "Save").into(),
                true,
                cx,
                |app, _, _, cx| {
                    if app.proxy_editor_open {
                        app.save_proxy(cx)
                    } else {
                        app.save_rule(cx)
                    }
                },
            ))
    }

    fn proxy_editor(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let title = if self.proxy_editing.is_some() {
            self.tr("编辑代理", "Edit proxy")
        } else {
            self.tr("添加代理", "Add proxy")
        };
        let mut protocols = div()
            .flex()
            .items_center()
            .gap(px(7.))
            .child(self.tr("协议", "Protocol"));
        for protocol in [
            ProxyProtocol::Socks5,
            ProxyProtocol::Socks4,
            ProxyProtocol::Http,
            ProxyProtocol::Https,
        ] {
            let label = protocol_name(protocol);
            protocols = protocols.child(self.choice_chip(
                label,
                label,
                self.proxy_protocol == protocol,
                cx,
                move |app, _, _, cx| {
                    app.proxy_protocol = protocol;
                    cx.notify();
                },
            ));
        }
        self.form(title)
            .child(protocols)
            .child(self.tr(
                "支持 SOCKS5、SOCKS4、HTTP CONNECT 与 TLS-HTTP 代理。",
                "Supports SOCKS5, SOCKS4, HTTP CONNECT, and TLS-to-proxy endpoints.",
            ))
            .child(
                div()
                    .flex()
                    .gap(px(12.))
                    .child(self.text_field(
                        self.tr("名称（可选）", "Name (optional)"),
                        EditField::ProxyName,
                        cx,
                    ))
                    .child(self.text_field(
                        self.tr("主机名或 IP", "Host or IP"),
                        EditField::ProxyHost,
                        cx,
                    ))
                    .child(div().w(px(126.)).child(self.text_field(
                        self.tr("端口", "Port"),
                        EditField::ProxyPort,
                        cx,
                    ))),
            )
            .child(
                div()
                    .flex()
                    .gap(px(12.))
                    .child(self.text_field(
                        self.tr("用户名（可选）", "Username (optional)"),
                        EditField::ProxyUsername,
                        cx,
                    ))
                    .child(self.text_field(
                        self.tr(
                            "密码（保存在 Windows 凭据管理器中）",
                            "Password (Windows Credential Manager)",
                        ),
                        EditField::ProxyPassword,
                        cx,
                    )),
            )
            .child(self.form_footer(cx))
            .with_animation(
                "proxy-form",
                Animation::new(Duration::from_millis(150)),
                |el, t| el.opacity(0.5 + t * 0.5),
            )
    }

    fn rule_editor(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let title = if self.rule_editing.is_some() {
            self.tr("编辑规则", "Edit rule")
        } else {
            self.tr("添加规则", "Add rule")
        };
        let mut actions = div()
            .flex()
            .items_center()
            .gap(px(7.))
            .child(self.tr("匹配后", "Action"));
        for (action, label) in [
            (RouteAction::Proxy, self.tr("代理", "Proxy")),
            (RouteAction::Direct, self.tr("直连", "Direct")),
            (RouteAction::Block, self.tr("拦截", "Block")),
        ] {
            actions = actions.child(self.choice_chip(
                label,
                label,
                self.rule_action == action,
                cx,
                move |app, _, _, cx| {
                    app.rule_action = action;
                    cx.notify();
                },
            ));
        }

        let mut form = self.form(title);
        if self.rule_editing.as_deref() != Some(model::DEFAULT_RULE) {
            form=form
                .child(div().flex().items_end().gap(px(10.))
                    .child(self.text_field(self.tr("名称","Name"),EditField::RuleName,cx))
                    .child(self.choice_chip("enabled",self.tr("启用","Enabled"),self.rule_enabled,cx,|a,_,_,cx|{a.rule_enabled=!a.rule_enabled;cx.notify();})))
                .child(div().flex().items_end().gap(px(10.))
                    .child(self.text_field(self.tr("应用程序（文件名、路径或 pid=123）","Applications (name, path or pid=123)"),EditField::RuleProcess,cx))
                    .child(self.action_chip(self.tr("浏览…","Browse…").into(),false,cx,|a,_,_,cx|a.browse_app(cx))))
                .child(div().flex().gap(px(10.))
                    .child(self.text_field(self.tr("目标主机（域名、IP、地址范围或 CIDR）","Target hosts (name, IP, range or CIDR)"),EditField::RuleHost,cx))
                    .child(self.text_field(self.tr("目标端口（如 80; 443; 8000-8080）","Target ports (e.g. 80; 443; 8000-8080)"),EditField::RulePort,cx)))
                .child(self.tr("多项用分号分隔，留空表示任意。应用程序和域名支持 * 和 ?。","Separate entries with semicolons. Blank matches any. Use * and ? in application and host names."));
        } else {
            form = form.child(self.tr(
                "Default 匹配所有未命中前面规则的连接。",
                "Default applies when no preceding rule matches.",
            ));
        }
        form = form.child(actions);
        if self.rule_action == RouteAction::Proxy {
            let mut nodes = div()
                .id("proxy-options")
                .max_h(px(148.))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(px(5.));
            if self.state.proxies.is_empty() {
                nodes = nodes.child(self.tr(
                    "请先在代理页添加节点。",
                    "Add a proxy on the Proxies page first.",
                ));
            }
            for proxy in &self.state.proxies {
                let id = proxy.id.clone();
                let selected = self.rule_proxy_id.as_ref() == Some(&id);
                nodes =
                    nodes.child(
                        div()
                            .id(id.clone())
                            .flex_shrink_0()
                            .h(px(30.))
                            .px(px(12.))
                            .rounded(px(7.))
                            .flex()
                            .items_center()
                            .gap(px(10.))
                            .cursor_pointer()
                            .border_1()
                            .bg(if selected {
                                self.theme.elevated
                            } else {
                                self.theme.canvas
                            })
                            .border_color(if selected {
                                self.theme.accent
                            } else {
                                self.theme.border
                            })
                            .hover(|s| s.border_color(self.theme.accent))
                            .active(|s| s.opacity(0.75))
                            .child(div().text_color(self.theme.accent).child(if selected {
                                "●"
                            } else {
                                "○"
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .text_color(self.theme.text)
                                    .child(proxy.name.clone()),
                            )
                            .child(div().flex_1().min_w(px(0.)).truncate().child(format!(
                                "{}   {}:{}",
                                protocol_name(proxy.protocol),
                                proxy.host,
                                proxy.port
                            )))
                            .when(!proxy.enabled, |row| {
                                row.child(div().text_color(self.theme.warning).child(
                                    self.tr("已停用，命中时拦截", "Disabled, blocks matches"),
                                ))
                            })
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.rule_proxy_id = Some(id.clone());
                                cx.notify();
                            })),
                    );
            }
            for (i, c) in self.state.chains.iter().enumerate() {
                let id = c.id.clone();
                nodes = nodes.child(self.choice_chip(
                    ("chain-option", i),
                    format!("{} · {}", self.tr("代理链", "Chain"), c.name),
                    self.rule_proxy_id.as_ref() == Some(&id),
                    cx,
                    move |a, _, _, cx| {
                        a.rule_proxy_id = Some(id.clone());
                        cx.notify();
                    },
                ));
            }
            form = form.child(nodes);
        }
        form.child(self.form_footer(cx)).with_animation(
            "rule-form",
            Animation::new(Duration::from_millis(150)),
            |el, t| el.opacity(0.5 + t * 0.5),
        )
    }
}
