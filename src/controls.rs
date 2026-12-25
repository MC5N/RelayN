use super::*;
use gpui::{
    Animation, AnimationExt, ClickEvent, Div, ElementId, RenderOnce, Rgba, SpringAnimation,
    SpringConfig, Stateful,
};

pub(super) fn icon_label(icon: &'static [u8], label: &'static str, color: Rgba) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(6.))
        .child(gpui::svg().data(icon).size(px(15.)).text_color(color))
        .child(label)
}

fn spring(value: f32) -> SpringAnimation<f32> {
    SpringAnimation::new(SpringConfig::new(680.0, 46.0, 1.0))
        .to(value)
        .with_epsilon(0.01)
}

// State lives under the button's parent row. Repainting the live table keeps
// an in-progress transition, while removing the row releases its hover state.
#[derive(IntoElement)]
pub(super) struct Button {
    pub id: ElementId,
    pub body: Stateful<Div>,
    pub rest: Rgba,
    pub hover: Rgba,
    pub pressed: Rgba,
}

impl RenderOnce for Button {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let hovered = window.use_keyed_state(self.id.clone(), cx, |_, _| false);
        let amount = if *hovered.read(cx) { 1.0 } else { 0.0 };
        self.body
            .cursor_pointer()
            .on_hover(move |over, _, cx| {
                hovered.update(cx, |value, cx| {
                    *value = *over;
                    cx.notify();
                })
            })
            .active(move |style| style.bg(self.pressed).opacity(0.88))
            .with_spring(self.id, spring(amount), move |body, progress| {
                body.bg(self.rest.blend(self.hover.alpha(progress)))
            })
    }
}

struct Tooltip {
    text: gpui::SharedString,
    theme: Theme,
}

impl Render for Tooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .font_family("Segoe UI")
            .max_w(px(440.))
            .text_size(px(12.))
            .text_color(self.theme.text)
            .px(px(10.))
            .py(px(6.))
            .rounded(px(5.))
            .bg(self.theme.panel)
            .border_1()
            .border_color(self.theme.control_border)
            .shadow_md()
            .child(self.text.clone())
    }
}

impl RelayApp {
    pub(super) fn tip(
        &self,
        text: impl Into<gpui::SharedString>,
    ) -> impl Fn(&mut Window, &mut App) -> gpui::AnyView + 'static {
        let theme = self.theme;
        let text = text.into();
        move |_, cx| {
            cx.new(|_| Tooltip {
                text: text.clone(),
                theme,
            })
            .into()
        }
    }

    pub(super) fn action_chip(
        &self,
        label: String,
        primary: bool,
        cx: &mut Context<Self>,
        action: impl Fn(&mut Self, &ClickEvent, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        let id = format!("action-{label}");
        self.choice_chip(id, label, primary, cx, action)
    }

    pub(super) fn choice_chip(
        &self,
        id: impl Into<ElementId>,
        label: impl IntoElement,
        selected: bool,
        cx: &mut Context<Self>,
        action: impl Fn(&mut Self, &ClickEvent, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        let theme = &self.theme;
        let body = div()
            .id("button")
            .h(px(27.))
            .min_w(px(27.))
            .flex_shrink_0()
            .px(px(12.))
            .rounded(px(4.))
            .flex()
            .justify_center()
            .items_center()
            .border_1()
            .border_color(if selected {
                theme.accent
            } else {
                theme.control_border
            })
            .text_size(px(13.))
            .font_weight(gpui::FontWeight::MEDIUM)
            .text_color(if selected {
                theme.on_accent
            } else {
                theme.text
            })
            .whitespace_nowrap()
            .hover(|style| style.border_color(theme.accent))
            .on_click(cx.listener(action))
            .child(label);
        Button {
            id: id.into(),
            body,
            rest: if selected { theme.accent } else { theme.canvas },
            hover: if selected {
                theme.accent_hover
            } else {
                theme.hover
            },
            pressed: if selected {
                theme.accent_pressed
            } else {
                theme.pressed
            },
        }
    }

    pub(super) fn inactive_chip(&self, label: &'static str, busy: bool) -> impl IntoElement {
        div()
            .id(label)
            .flex_shrink_0()
            .h(px(27.))
            .min_w(px(27.))
            .px(px(12.))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(4.))
            .border_1()
            .border_color(self.theme.border)
            .text_size(px(13.))
            .text_color(if busy {
                self.theme.accent
            } else {
                self.theme.muted
            })
            .when(busy, |el| {
                el.child(
                    div()
                        .size(px(7.))
                        .mr(px(6.))
                        .rounded_full()
                        .bg(self.theme.accent)
                        .with_animation(
                            "checking",
                            Animation::new(Duration::from_millis(960)).repeat_synced(),
                            |dot, phase| {
                                dot.opacity(0.3 + (phase * std::f32::consts::PI).sin() * 0.7)
                            },
                        ),
                )
            })
            .child(label)
    }

    pub(super) fn toggle_switch(
        &self,
        enabled: bool,
        cx: &mut Context<Self>,
        action: impl Fn(&mut Self, &ClickEvent, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        let theme = &self.theme;
        let off = theme.canvas;
        let outline = theme.muted;
        let on = theme.accent;
        let text = theme.muted;
        let canvas = theme.on_accent;
        div()
            .id("toggle")
            .tooltip(self.tip(if enabled {
                self.tr("单击停用", "Click to disable")
            } else {
                self.tr("单击启用", "Click to enable")
            }))
            .h(px(36.))
            .flex_shrink_0()
            .px(px(5.))
            .flex()
            .items_center()
            .gap(px(3.))
            .cursor_pointer()
            .rounded(px(4.))
            .hover(|s| s.bg(theme.hover))
            .active(|s| s.opacity(0.72))
            .text_size(px(12.))
            .text_color(if enabled { theme.accent } else { theme.muted })
            .child(match (self.state.settings.locale, enabled) {
                (Locale::ZhCn, true) => "已启用",
                (Locale::ZhCn, false) => "已停用",
                (_, true) => "Enabled",
                (_, false) => "Disabled",
            })
            .child(
                div()
                    .w(px(40.))
                    .h(px(20.))
                    .rounded_full()
                    .flex()
                    .items_center()
                    .with_spring(
                        "slide",
                        spring(if enabled { 1. } else { 0. }),
                        move |track, value| {
                            track
                                .border_1()
                                .border_color(outline.blend(on.alpha(value)))
                                .bg(off.blend(on.alpha(value)))
                                .child(
                                    div()
                                        .ml(px(3. + value * 20.))
                                        .size(px(12.))
                                        .rounded_full()
                                        .bg(text.blend(canvas.alpha(value))),
                                )
                        },
                    ),
            )
            .on_click(cx.listener(action))
    }
}
