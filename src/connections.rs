use super::*;
use crate::desktop::PANE_RADIUS;
use crate::rule_engine::Status;
impl RelayApp {
    pub(super) fn rule_status_text(&self, zh: bool) -> &'static str {
        match (self.rule_engine.status(), zh) {
            (Status::Starting, true) => "规则分流启动中",
            (Status::Running, true) => "规则分流中",
            (Status::Stopping, true) => "正在停止分流",
            (Status::Failed(_), true) => "规则分流启动失败",
            (Status::Off, true) => "正在监视本机连接",
            (Status::Starting, false) => "Starting rule routing",
            (Status::Running, false) => "Rule routing active",
            (Status::Stopping, false) => "Stopping rule routing",
            (Status::Failed(_), false) => "Rule routing failed",
            (Status::Off, false) => "Monitoring local connections",
        }
    }

    pub(super) fn toggle_rule_engine(&mut self, cx: &mut Context<Self>) {
        if self.rule_engine.active() {
            self.rule_engine.stop();
            self.state.settings.rule_routing_on_open = false;
            self.persist(cx);
        } else if self.state.running || self.tunnel.is_active() {
            self.set_notice(
                "请先停止系统代理或全局隧道 / Stop the system proxy or the global tunnel first.",
                cx,
            );
        } else {
            self.rule_engine.update(&self.state);
            self.cancel_editor(cx);
            self.monitor.paused = false;
            self.panel = Panel::Connections;
            if let Err(error) = self.rule_engine.start() {
                self.set_notice(error.to_string(), cx);
            }
        }
        cx.notify();
    }
}

use crate::connection_view::{Item, Kind};
use crate::desktop::{Action, Menu};
use crate::monitor::bytes;
use gpui::{fill, point, size, Bounds, Div, MouseButton};

fn cell(col: usize, columns: &[f32; 6]) -> Div {
    div()
        .w(gpui::relative(columns[col]))
        .min_w(px(0.))
        .h_full()
        .px(px(5.))
        .flex()
        .items_center()
        .overflow_hidden()
        .when(col >= 4, |v| v.justify_end())
}
impl RelayApp {
    fn application_icon(&self, row: &monitor::Row, large: bool) -> Div {
        let side = px(if large { 24. } else { 16. });
        let slot = div().size(side).flex_shrink_0().mr(px(5.));
        match self.app_icons.get(row.executable.as_ref()) {
            Some(icon) => slot.child(gpui::img(icon).size(side)),
            None => slot.child(
                gpui::svg()
                    .data(include_bytes!("icons/display.svg"))
                    .size(side)
                    .text_color(self.theme.muted),
            ),
        }
    }
    pub fn connection_table(&self, cx: &mut Context<Self>) -> Div {
        let m = &self.monitor;
        let config = &self.state.settings.layout;
        let columns = list_controls::widths(config.connection_columns);
        let verbose = config.verbose;
        let large = config.large;
        let now = m.now.unwrap_or_else(SystemTime::now);
        let view = self.connection_view();
        let visible = view.count;

        let mut header = div()
            .flex()
            .w_full()
            .h(px(25.))
            .flex_shrink_0()
            .bg(self.theme.panel)
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .border_b_1()
            .border_color(self.theme.border);
        for (i, title) in [
            self.tr("应用程序", "Application"),
            self.tr("目标", "Target"),
            self.tr("时间/状态", "Time/Status"),
            self.tr("规则 : 代理", "Rule : Proxy"),
            self.tr("发送", "Sent"),
            self.tr("接收", "Received"),
        ]
        .into_iter()
        .enumerate()
        {
            let arrow = if Some(i) == m.sort {
                if m.descending {
                    " ▼"
                } else {
                    " ▲"
                }
            } else {
                ""
            };
            header = header.child(
                cell(i, &columns)
                    .id(("column", i))
                    .tooltip(self.tip(self.tr(
                        "单击排序，再次反向，第三次恢复默认",
                        "Click to sort, reverse, then reset",
                    )))
                    .hover(|s| s.bg(self.theme.hover))
                    .child(
                        div()
                            .min_w(px(0.))
                            .truncate()
                            .child(format!("{title}{arrow}")),
                    )
                    .on_click(cx.listener(move |a, _, _, cx| {
                        let m = &mut a.monitor;
                        let reset = m.sort == Some(i) && m.descending;
                        m.descending = m.sort == Some(i) && !m.descending;
                        m.sort = (!reset).then_some(i);
                        m.sort_rows(&a.state.settings.layout.connection_view);
                        cx.notify();
                    })),
            );
        }
        let count = view.items.len();
        let entity = cx.entity().downgrade();
        let list = gpui::uniform_list("connection-list", count, move |range, _, cx| {
            let Some(owner) = entity.upgrade() else {
                return vec![];
            };
            let app = owner.read(cx);
            range
                .filter_map(|i| {
                    let prefs = &app.state.settings.layout.connection_view;
                    let index = match *view.items.get(i)? {
                        Item::Connection(index) => index,
                        Item::Group {
                            first,
                            count,
                            collapsed,
                        } => {
                            let representative = app.monitor.rows.get(first)?;
                            let process = &representative.process;
                            let key = process.to_lowercase();
                            let group = entity.clone();
                            return Some(
                                div()
                                    .id(format!("group-{key}"))
                                    .flex()
                                    .items_center()
                                    .pl(px(8.))
                                    .h(px(if large { 34. } else { 24. }))
                                    .w_full()
                                    .bg(app.theme.panel)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(app.theme.hover))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .child(div().w(px(13.)).child(if collapsed {
                                        "▸"
                                    } else {
                                        "▾"
                                    }))
                                    .child(app.application_icon(representative, large))
                                    .child(format!("{process}   ({count})"))
                                    .on_click(move |_, _, cx| {
                                        let _ = group.update(cx, |a, cx| {
                                            let set = &mut a.monitor.filters.collapsed;
                                            if !set.remove(&key) {
                                                set.insert(key.clone());
                                            }
                                            a.check_selection();
                                            cx.notify();
                                        });
                                    }),
                            );
                        }
                    };
                    let r = app.monitor.rows.get(index)?;
                    let ended = r.is_closed(now, prefs);
                    let selected = app.monitor.selected == Some(r.id);
                    let id = r.id;
                    let color = if r.failed() {
                        app.theme.warning
                    } else if r.kind == Kind::Interrupted {
                        app.theme.interruption
                    } else if ended || r.kind == Kind::Observed {
                        app.theme.muted
                    } else {
                        app.theme.text
                    };
                    let decision_color = match r.kind {
                        Kind::Direct if !ended => app.theme.accent,
                        Kind::Proxy if !ended => app.theme.success,
                        _ => color,
                    };
                    let repeats = view.repeats.get(&index).copied().unwrap_or(1);
                    let view = entity.clone();
                    let context = entity.clone();
                    let mut row = div()
                        .id(("connection", id))
                        .flex()
                        .items_center()
                        .h(px(if large { 34. } else { 24. }))
                        .w_full()
                        .text_color(color)
                        .when(selected, |v| v.bg(app.theme.selected))
                        .rounded(px(4.))
                        .when(!selected, |v| v.hover(|s| s.bg(app.theme.hover)))
                        .on_click(move |ev, window, cx| {
                            let _ = view.update(cx, |a, cx| {
                                a.monitor.selected = Some(id);
                                a.blur_input(cx);
                                if ev.click_count() == 2 {
                                    a.execute(Action::MakeRule, window, cx);
                                }
                                cx.notify();
                            });
                        })
                        .on_mouse_down(MouseButton::Right, move |ev, _, cx| {
                            let _ = context.update(cx, |a, cx| {
                                a.monitor.selected = Some(id);
                                a.context_menu(Menu::Connection, ev.position, cx);
                            });
                        });
                    for (j, mut value) in r
                        .display_columns(verbose, now, prefs)
                        .into_iter()
                        .enumerate()
                    {
                        if j == 2 && repeats > 1 {
                            value.push_str(&format!(" × {repeats}"));
                        }
                        let content = cell(j, &columns)
                            .when(j == 3, |v| v.text_color(decision_color))
                            .when(j == 0 && prefs.grouped, |v| v.pl(px(18.)))
                            .when(j == 0, |v| v.child(app.application_icon(r, large)))
                            .child(div().min_w(px(0.)).truncate().child(value));
                        row = if let (2, Some(detail)) = (j, &r.detail) {
                            let mut text = detail.clone();
                            if let Some(ms) = r.dns.as_ref().and_then(|d| d.elapsed_ms) {
                                text.push_str(app.tr("\n从写出查询到报错 ", "\nTime from query to error "));
                                text.push_str(&format!("{ms} ms"));
                            }
                            if repeats > 1 {
                                text.push_str(app.tr(
                                    "\n收发量和耗时仅对应本次记录，可在“含历史”中逐条查看。",
                                    "\nBytes and timing are for this attempt. See History for all attempts.",
                                ));
                            }
                            row.child(content.id(("error", id)).tooltip(app.tip(text)))
                        } else if j == 1 && r.dns.is_some() {
                            row.child(content.id(("dns-target", id)).tooltip(app.tip(r.target_label())))
                        } else {
                            row.child(content)
                        };
                    }
                    Some(row)
                })
                .collect()
        })
        .track_scroll(&m.connections_scroll)
        .min_h(px(0.))
        .flex_1();
        let rail = div()
            .w(px(31.))
            .h_full()
            .bg(self.theme.panel)
            .rounded_bl(px(PANE_RADIUS - 1.))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .items_center()
            .py(px(3.))
            .gap(px(2.))
            .child(
                self.tool(
                    gpui::svg()
                        .data(include_bytes!("icons/x.svg"))
                        .size(px(16.))
                        .text_color(self.theme.warning),
                    self.tr("断开已分流连接", "Disconnect routed flow"),
                    Action::Disconnect,
                    false,
                    cx,
                ),
            )
            .child(
                self.tool(
                    gpui::svg()
                        .data(include_bytes!("icons/plus.svg"))
                        .size(px(16.))
                        .text_color(self.theme.accent),
                    self.tr("为应用添加规则", "Create rule for application"),
                    Action::MakeRule,
                    false,
                    cx,
                ),
            )
            .child(
                self.tool(
                    gpui::svg()
                        .data(include_bytes!("icons/info.svg"))
                        .size(px(16.))
                        .text_color(self.theme.accent),
                    self.tr("详细信息", "Verbose"),
                    Action::Verbose,
                    verbose,
                    cx,
                ),
            )
            .child(
                self.tool(
                    gpui::svg()
                        .data(include_bytes!("icons/layout-dashboard.svg"))
                        .size(px(16.))
                        .text_color(self.theme.accent),
                    self.tr("大图标", "Large icons"),
                    Action::Large,
                    large,
                    cx,
                ),
            )
            .child(
                self.tool(
                    gpui::svg()
                        .data(include_bytes!("icons/copy.svg"))
                        .size(px(16.))
                        .text_color(self.theme.accent),
                    self.tr("复制连接", "Copy connection"),
                    Action::CopyRow,
                    false,
                    cx,
                ),
            );
        div()
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .flex()
            .flex_col()
            .border_1()
            .border_color(self.theme.border)
            .bg(self.theme.canvas)
            .rounded(px(PANE_RADIUS))
            .overflow_hidden()
            .child(self.caption_with_hidden(
                format!("{}  ({visible})", self.tr("连接", "Connections")),
                Action::Connections,
                m.rows.len() - visible,
                cx,
            ))
            .child(self.filter_bar(cx))
            .child(
                div().flex_1().min_h(px(0.)).flex().child(rail).child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .flex()
                        .flex_col()
                        .pb(px(PANE_RADIUS - 1.))
                        .child(self.resizable_header(header, columns, cx))
                        .when(count == 0, |v| {
                            v.child(
                                div()
                                    .p(px(10.))
                                    .text_color(self.theme.muted)
                                    .child(self.tr("暂无匹配连接", "No matching connections")),
                            )
                        })
                        .child(self.list_with_scrollbar(
                            list_controls::List::Connections,
                            list,
                            cx,
                        )),
                ),
            )
    }
    pub fn stats_lines(&self) -> Vec<(&'static str, String)> {
        let m = &self.monitor;
        let readable = |i: usize| {
            if m.trace || m.routed {
                bytes(m.totals[i])
            } else {
                "—".into()
            }
        };
        vec![
            (self.tr("活动连接", "Active"), m.active.to_string()),
            (
                self.tr("连接总数", "Processed"),
                m.counts.processed.to_string(),
            ),
            (
                self.tr("失败 / 阻止", "Failed / Blocked"),
                format!("{} / {}", m.counts.failed, m.counts.blocked),
            ),
            (
                self.tr("传输中断", "Interrupted"),
                m.counts.interrupted.to_string(),
            ),
            (self.tr("已发送", "Sent"), readable(0)),
            (self.tr("已接收", "Received"), readable(1)),
            (self.tr("运行时间", "Working time"), m.uptime()),
        ]
    }
    pub fn stats_pane(&self, cx: &mut Context<Self>) -> Div {
        let mut pane = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .bg(self.theme.canvas)
            .rounded(px(PANE_RADIUS))
            .overflow_hidden()
            .border_1()
            .border_color(self.theme.border)
            .child(self.caption(self.tr("统计", "Statistics").into(), Action::Statistics, cx));
        let mut values = div()
            .id("values")
            .flex_1()
            .min_h(px(0.))
            .overflow_y_scroll()
            .px(px(8.))
            .pt(px(3.));
        for (key, val) in self.stats_lines() {
            values = values.child(
                div()
                    .flex()
                    .h(px(21.))
                    .items_center()
                    .justify_between()
                    .child(div().text_color(self.theme.muted).child(key))
                    .child(
                        div()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(self.theme.text)
                            .child(val),
                    ),
            );
        }
        pane = pane.child(
            div()
                .flex()
                .flex_1()
                .min_h(px(0.))
                .child(
                    div()
                        .w(px(31.))
                        .h_full()
                        .bg(self.theme.panel)
                        .rounded_bl(px(PANE_RADIUS - 1.))
                        .flex()
                        .flex_col()
                        .items_center()
                        .py(px(3.))
                        .child(
                            self.tool(
                                gpui::svg()
                                    .data(include_bytes!("icons/copy.svg"))
                                    .size(px(16.))
                                    .text_color(self.theme.accent),
                                self.tr("复制统计", "Copy statistics"),
                                Action::CopyStats,
                                false,
                                cx,
                            ),
                        )
                        .child(
                            self.tool(
                                gpui::svg()
                                    .data(include_bytes!("icons/reset.svg"))
                                    .size(px(16.))
                                    .text_color(self.theme.accent),
                                self.tr("重置统计", "Reset statistics"),
                                Action::ResetStats,
                                false,
                                cx,
                            ),
                        ),
                )
                .child(values),
        );
        pane
    }
    pub fn graph(&self, cx: &mut Context<Self>) -> Div {
        let m = &self.monitor;
        let l = &self.state.settings.layout;
        let show = l.direction;
        let samples = m.samples.clone();
        let palette = self.theme;
        let graph = gpui::canvas(
            |_, _, _| (),
            move |b, _, w, _| {
                let width = f32::from(b.size.width);
                let height = f32::from(b.size.height);
                if width < 2. || height < 2. {
                    return;
                }
                let mut peak = 1024;
                let mut sum = 0.;
                for s in &samples {
                    let v = match show {
                        1 => s[1],
                        2 => s[0],
                        _ => s[0].max(s[1]),
                    };
                    peak = peak.max(v);
                    sum += v as f32;
                }
                let y = |n: f32| b.bottom() - px(n / (peak as f32) * height * 0.94);
                let horizontal = |w: &mut Window, pos, c| {
                    w.paint_quad(fill(
                        Bounds::new(point(b.left(), pos), size(b.size.width, px(1.))),
                        c,
                    ))
                };
                for i in 1..5 {
                    horizontal(w, b.top() + px(height * i as f32 / 5.), palette.border);
                }
                let step = width / 120.;
                for i in [1, 0] {
                    if (show == 1 && i == 0) || (show == 2 && i == 1) {
                        continue;
                    }
                    let mut path = gpui::PathBuilder::stroke(px(1.6));
                    path.move_to(point(b.left(), b.bottom() - px(1.)));
                    path.line_to(point(
                        b.right() - px(step * samples.len() as f32),
                        b.bottom() - px(1.),
                    ));
                    for (j, v) in samples.iter().rev().enumerate().rev() {
                        path.line_to(point(
                            b.right() - px(j as f32 * step),
                            y(v[i] as f32).min(b.bottom() - px(1.)),
                        ));
                    }
                    if let Ok(path) = path.build() {
                        w.paint_path(
                            path,
                            if i == 0 {
                                palette.upload
                            } else {
                                palette.download
                            },
                        );
                    }
                }
                if sum > 0. {
                    horizontal(
                        w,
                        y(sum / samples.len() as f32),
                        palette.muted.opacity(0.55),
                    );
                }
            },
        )
        .size_full();
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .bg(self.theme.canvas)
            .rounded(px(PANE_RADIUS))
            .overflow_hidden()
            .border_1()
            .border_color(self.theme.border)
            .child(self.caption(self.tr("流量", "Traffic").into(), Action::Traffic, cx))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h(px(0.))
                    .child(
                        div()
                            .w(px(31.))
                            .bg(self.theme.panel)
                            .flex()
                            .flex_col()
                            .items_center()
                            .py(px(3.))
                            .child(self.tool(
                                ["F", "N", "S"][l.speed.min(2) as usize],
                                self.tr("切换刷新速度", "Change refresh rate"),
                                Action::Speed,
                                false,
                                cx,
                            ))
                            .child(
                                self.tool(
                                    gpui::svg()
                                        .data(match show {
                                            1 => include_bytes!("icons/arrow-down.svg").as_slice(),
                                            2 => include_bytes!("icons/arrow-up.svg").as_slice(),
                                            _ => include_bytes!("icons/transfer.svg").as_slice(),
                                        })
                                        .size(px(16.))
                                        .text_color(self.theme.accent),
                                    self.tr("切换流量方向", "Change direction"),
                                    Action::Direction,
                                    false,
                                    cx,
                                ),
                            )
                            .child(
                                self.tool(
                                    gpui::svg()
                                        .data(include_bytes!("icons/reset.svg"))
                                        .size(px(16.))
                                        .text_color(self.theme.accent),
                                    self.tr("清空图表", "Clear graph"),
                                    Action::ClearGraph,
                                    false,
                                    cx,
                                ),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .p(px(6.))
                            .overflow_hidden()
                            .child(graph),
                    ),
            )
            .child(
                div()
                    .h(px(21.))
                    .flex()
                    .justify_around()
                    .items_center()
                    .text_size(px(12.))
                    .when(m.trace || m.routed, |v| {
                        v.child(
                            div()
                                .text_color(self.theme.download)
                                .child(format!("↓ {}/s", bytes(m.rates[1]))),
                        )
                        .child(
                            div()
                                .text_color(self.theme.upload)
                                .child(format!("↑ {}/s", bytes(m.rates[0]))),
                        )
                    })
                    .when(!m.trace && !m.routed, |v| {
                        v.child(self.tr(
                            "ETW 不可用，UDP 仅显示本地端点",
                            "ETW unavailable · local UDP endpoints only",
                        ))
                    }),
            )
    }
}
