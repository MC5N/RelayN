//! Windows caption with app controls next to the system hit-test regions.
use super::*;
use crate::desktop::Menu;
use gpui::{point, Div, WindowControlArea};
use std::sync::LazyLock;

pub(super) const TITLE: &str = "RelayN — Default";
pub(super) const HEIGHT: f32 = if cfg!(windows) { 34. } else { 0. };
const CAPTION_BUTTON: f32 = 46.;
const PICKER: f32 = 104.;
const DIVIDER: f32 = 13.;

static LOGO: LazyLock<Arc<gpui::Image>> = LazyLock::new(|| {
    Arc::new(gpui::Image::from_bytes(
        gpui::ImageFormat::SVG,
        include_bytes!("icons/relayn.svg").to_vec(),
    ))
});

pub(super) fn theme_icon(mode: ThemeMode) -> &'static [u8] {
    match mode {
        ThemeMode::System => include_bytes!("icons/display.svg"),
        ThemeMode::Light => include_bytes!("icons/sun.svg"),
        ThemeMode::Dark => include_bytes!("icons/moon.svg"),
    }
}

pub(super) fn language_name(locale: Locale) -> &'static str {
    match locale {
        Locale::ZhCn => "简体中文",
        Locale::En => "English",
    }
}

pub(super) fn button_right(width: f32, menu: Menu) -> f32 {
    width - CAPTION_BUTTON * 3. - DIVIDER - if menu == Menu::Appearance { PICKER } else { 0. }
}

pub(super) fn over_button(width: f32, menu: Menu, pos: gpui::Point<gpui::Pixels>) -> bool {
    let right = button_right(width, menu);
    pos.y < px(HEIGHT) && (px(right - PICKER)..px(right)).contains(&pos.x)
}

impl RelayApp {
    pub(super) fn theme_name(&self, mode: ThemeMode) -> &'static str {
        match mode {
            ThemeMode::System => self.tr("跟随系统", "System"),
            ThemeMode::Light => self.tr("浅色", "Light"),
            ThemeMode::Dark => self.tr("深色", "Dark"),
        }
    }

    pub(super) fn titlebar(&self, window: &Window, cx: &mut Context<Self>) -> Div {
        let settings = &self.state.settings;
        let mut bar = div()
            .flex()
            .items_center()
            .w_full()
            .h(px(HEIGHT))
            .flex_shrink_0()
            .bg(self.theme.chrome)
            .text_size(px(12.))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .items_center()
                    .h_full()
                    .pl(px(10.))
                    .gap(px(7.))
                    .window_control_area(WindowControlArea::Drag)
                    .child(gpui::img(LOGO.clone()).size(px(17.)))
                    .child(TITLE),
            );
        for (menu, label, icon, hint) in [
            (
                Menu::Appearance,
                self.theme_name(settings.theme),
                theme_icon(settings.theme),
                self.tr("切换主题", "Change theme"),
            ),
            (
                Menu::Languages,
                language_name(settings.locale),
                &include_bytes!("icons/globe.svg")[..],
                "切换语言 / Language",
            ),
        ] {
            let pos = point(px(0.), px(HEIGHT));
            let open = self.desk.menu.is_some_and(|(current, _)| current == menu);
            bar = bar.child(
                div()
                    .id(format!("title-{menu:?}"))
                    .w(px(PICKER))
                    .h_full()
                    .flex()
                    .items_center()
                    .cursor_pointer()
                    .child(
                        div()
                            .id("picker-face")
                            .w_full()
                            .h(px(27.))
                            .flex()
                            .gap(px(6.))
                            .items_center()
                            .justify_center()
                            .rounded(px(5.))
                            .when(open, |el| el.bg(self.theme.selected))
                            .hover(|s| s.bg(self.theme.hover))
                            .active(|s| s.bg(self.theme.pressed))
                            .child(
                                gpui::svg()
                                    .data(icon)
                                    .size(px(15.))
                                    .text_color(self.theme.text),
                            )
                            .child(label)
                            .child(
                                div()
                                    .font_family("Segoe MDL2 Assets")
                                    .text_size(px(9.))
                                    .text_color(self.theme.muted)
                                    .child("\u{e70d}"),
                            ),
                    )
                    .when(!open, |v| v.tooltip(self.tip(hint)))
                    .on_hover(cx.listener(move |app, over: &bool, _, cx| {
                        app.hover_menu(menu, pos, false, *over, cx);
                    }))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.dismiss_menus();
                        if !open {
                            app.desk.menu = Some((menu, pos));
                            app.desk.hovered_menu = Some((menu, false));
                        }
                        cx.notify();
                    })),
            );
        }
        bar = bar.child(
            div()
                .w(px(DIVIDER))
                .flex()
                .justify_center()
                .child(div().w(px(1.)).h(px(16.)).bg(self.theme.control_border)),
        );
        let maximized = window.is_maximized();
        // GPUI maps these areas to HTMINBUTTON, HTMAXBUTTON and HTCLOSE.
        // Let Windows handle the press, snap flyout, and WM_CLOSE (including tray policy).
        for (control, glyph, hint) in [
            (
                WindowControlArea::Min,
                "\u{e921}",
                self.tr("最小化", "Minimize"),
            ),
            if maximized {
                (
                    WindowControlArea::Max,
                    "\u{e923}",
                    self.tr("还原", "Restore"),
                )
            } else {
                (
                    WindowControlArea::Max,
                    "\u{e922}",
                    self.tr("最大化", "Maximize"),
                )
            },
            (
                WindowControlArea::Close,
                "\u{e8bb}",
                self.tr("关闭", "Close"),
            ),
        ] {
            let close = control == WindowControlArea::Close;
            bar = bar.child(
                div()
                    .id(glyph)
                    .window_control_area(control)
                    .w(px(CAPTION_BUTTON))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .font_family("Segoe MDL2 Assets")
                    .text_size(px(10.))
                    .hover(|s| {
                        if close {
                            s.bg(gpui::rgb(0xc42b1c)).text_color(gpui::rgb(0xffffff))
                        } else {
                            s.bg(self.theme.pressed)
                        }
                    })
                    .active(|s| s.opacity(0.75))
                    .tooltip(self.tip(hint))
                    .child(glyph),
            );
        }
        bar
    }
}
