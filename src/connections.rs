use super::*;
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

use crate::desktop::{Action, Menu};
use crate::monitor::bytes;
use gpui::{fill, point, size, Bounds, Div, MouseButton};

fn cell(col: usize) -> Div {
    div()
        .w(gpui::relative([0.20, 0.235, 0.145, 0.20, 0.11, 0.11][col]))
        .min_w(px(0.))
        .h_full()
        .px(px(5.))
        .flex()
        .items_center()
        .overflow_hidden()
        .when(col >= 4, |v| v.justify_end())
}
impl RelayApp {
    pub fn connection_table(&self, cx: &mut Context<Self>) -> Div {
        let m = &self.monitor;
        let config = &self.state.settings.layout;
        let verbose = config.verbose;
        let large = config.large;
        let now = m.now.unwrap_or_else(SystemTime::now);
        let filter = self.connection_filter.trim().to_lowercase();
        let indices = m
            .rows
            .iter()
            .enumerate()
            .filter_map(|(i, r)| {
                (filter.is_empty()
                    || format!(
                        "{} {} {} {} {} {} {}",
                        r.process,
                        r.pid.unwrap_or_default(),
                        r.target,
                        r.destination,
                        r.protocol,
                        r.decision,
                        r.state
                    )
                    .to_lowercase()
                    .contains(&filter))
                .then_some(i)
            })
            .collect::<Vec<_>>();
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
                cell(i)
                    .id(("column", i))
                    .tooltip(self.tip(self.tr(
                        "单击排序，再次单击反向排序",
                        "Click to sort, click again to reverse",
                    )))
                    .border_r_1()
                    .border_color(self.theme.border)
                    .hover(|s| s.bg(self.theme.hover))
                    .child(format!("{title}{arrow}"))
                    .on_click(cx.listener(move |a, _, _, cx| {
                        let m = &mut a.monitor;
                        m.descending = m.sort == Some(i) && !m.descending;
                        m.sort = Some(i);
                        m.sort_rows();
                        cx.notify();
                    })),
            );
        }
        let count = indices.len();
        let entity = cx.entity().downgrade();
        let list = gpui::uniform_list("connection-list", count, move |range, _, cx| {
            let Some(owner) = entity.upgrade() else {
                return vec![];
            };
            let app = owner.read(cx);
            range
                .filter_map(|i| app.monitor.rows.get(*indices.get(i)?))
                .map(|r| {
                    let selected = app.monitor.selected == Some(r.id);
                    let id = r.id;
                    let color = if r.failed {
                        app.theme.warning
                    } else if r.ended {
                        app.theme.muted
                    } else if r.state.starts_with("SYN") {
                        app.theme.accent
                    } else {
                        app.theme.text
                    };
                    let view = entity.clone();
                    let context = entity.clone();
                    let mut row = div()
                        .id(("connection", id))
                        .flex()
                        .items_center()
                        .h(px(if large { 34. } else { 24. }))
                        .w_full()
                        .text_color(color)
                        .bg(if selected {
                            app.theme.selected
                        } else {
                            app.theme.canvas
                        })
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
                    for (j, value) in r.columns(verbose, now).into_iter().enumerate() {
                        row = row.child(
                            cell(j)
                                .when(j == 0, |v| {
                                    v.child(
                                        gpui::svg()
                                            .data(include_bytes!("icons/layout-dashboard.svg"))
                                            .size(px(if large { 22. } else { 14. }))
                                            .flex_shrink_0()
                                            .mr(px(5.))
                                            .text_color(if r.ended {
                                                app.theme.muted
                                            } else {
                                                app.theme.accent
                                            }),
                                    )
                                })
                                .child(div().min_w(px(0.)).truncate().child(value)),
                        );
                    }
                    row
                })
                .collect()
        })
        .min_h(px(0.))
        .flex_1();
        let rail = div()
            .w(px(31.))
            .h_full()
            .bg(self.theme.panel)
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
            .rounded(px(8.))
            .overflow_hidden()
            .child(self.caption(
                format!("{}  ({count})", self.tr("连接", "Connections")),
                Action::Connections,
                cx,
            ))
            .child(
                div().flex_1().min_h(px(0.)).flex().child(rail).child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .flex()
                        .flex_col()
                        .child(header)
                        .when(count == 0, |v| {
                            v.child(
                                div()
                                    .p(px(10.))
                                    .text_color(self.theme.muted)
                                    .child(self.tr("暂无匹配连接", "No matching connections")),
                            )
                        })
                        .child(list),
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
            (self.tr("连接总数", "Processed"), m.processed.to_string()),
            (
                self.tr("失败 / 阻止", "Failed / Blocked"),
                format!("{} / {}", m.failed, m.blocked),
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
            .rounded(px(8.))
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
            .rounded(px(8.))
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
                            .bg(self.theme.canvas)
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
                        v.child(self.tr("流量统计需要管理员权限", "ETW requires elevation"))
                    }),
            )
    }
}
