use super::{
    editor::{self, Selection},
    EditField, Locale, RelayApp,
};
use gpui::{div, prelude::*, px, *};
use std::{
    collections::HashMap,
    ops::Range,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(super) struct Inputs {
    selection: Selection,
    frames: HashMap<EditField, Frame>,
    dragging: bool,
    wake: Option<Instant>,
    history: HashMap<EditField, History>,
    composition_start: Option<Snapshot>,
}

#[derive(Default)]
struct History {
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
    last_edit: Option<Instant>,
}

#[derive(Clone)]
struct Snapshot {
    value: String,
    selection: Selection,
}

struct Frame {
    line: ShapedLine,
    bounds: Bounds<Pixels>,
    scroll: Pixels,
    masked: bool,
}

impl Frame {
    fn offset(&self, text: &str, byte: usize) -> Pixels {
        let index = if self.masked {
            text[..text.floor_char_boundary(byte.min(text.len()))]
                .chars()
                .count()
                * '•'.len_utf8()
        } else {
            byte
        };
        self.line.x_for_index(index) - self.scroll
    }

    fn index(&self, text: &str, x: Pixels) -> usize {
        let local = x - self.bounds.left() + self.scroll;
        if local <= px(0.) {
            return 0;
        }
        if local >= self.line.width {
            return text.len();
        }
        let index = self.line.closest_index_for_x(local);
        if self.masked {
            text.char_indices()
                .nth(index / '•'.len_utf8())
                .map_or(text.len(), |(byte, _)| byte)
        } else {
            text.floor_char_boundary(index.min(text.len()))
        }
    }
}

impl RelayApp {
    fn field(&self, field: EditField) -> &str {
        use EditField::*;
        match field {
            ProxyName => &self.proxy_name,
            ProxyHost => &self.proxy_host,
            ProxyPort => &self.proxy_port,
            ProxyUsername => &self.proxy_username,
            ProxyPassword => &self.proxy_password,
            RuleName => &self.rule_name,
            DnsNames => &self.desk.dns_names,
            DnsServers => &self.desk.dns_servers,
            ChainName => &self.desk.chain.name,
            RuleProcess => &self.rule_process,
            RuleHost => &self.rule_host,
            RulePort => &self.rule_ports,
            ConnectionFilter => &self.connection_filter,
            ExcludeProcesses => &self.desk.display.exclude_processes,
            ExcludeTargets => &self.desk.display.exclude_hosts,
            Retention(i) => &self.desk.retention[i],
            LogFilter => &self.log_filter,
        }
    }

    fn wake_input(&mut self, window: &mut Window, cx: &mut Context<Self>, content: bool) {
        self.inputs.wake = Some(Instant::now());
        if content {
            window.notify_text_input_changed(&self.input_focus);
        } else {
            window.notify_text_selection_changed(&self.input_focus);
        }
        cx.notify();
    }

    pub(super) fn blink(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(500))
                .await;
            if this
                .update(cx, |this, cx| {
                    if this.active_field.is_some() && this.inputs.selection.range().is_empty() {
                        cx.notify();
                    }
                })
                .is_err()
            {
                break;
            }
        })
        .detach();
    }

    pub(super) fn blur_input(&mut self, cx: &mut Context<Self>) {
        self.active_field = None;
        self.inputs.selection = Selection::default();
        self.inputs.dragging = false;
        self.inputs.composition_start = None;
        cx.notify();
    }

    pub(super) fn focus_field(
        &mut self,
        field: EditField,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.active_field != Some(field) {
            self.inputs.selection.set(0..self.field(field).len());
            self.inputs.history.entry(field).or_default();
        }
        self.active_field = Some(field);
        window.focus(&self.input_focus, cx);
        self.wake_input(window, cx, false);
    }

    fn change(
        &mut self,
        range: Option<Range<usize>>,
        value: &str,
        mark: bool,
        selected: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(field) = self.active_field else {
            return;
        };
        let before = self
            .inputs
            .composition_start
            .take()
            .unwrap_or_else(|| Snapshot {
                value: self.field(field).to_owned(),
                selection: self.inputs.selection.clone(),
            });
        let mut selection = std::mem::take(&mut self.inputs.selection);
        self.mutate_field(field, |text| {
            selection.update(text, range, value, mark, selected)
        });
        self.inputs.selection = selection;
        if mark {
            self.inputs.composition_start = Some(before);
        } else if self.field(field) != before.value {
            let history = self.inputs.history.entry(field).or_default();
            let now = Instant::now();
            let typing = value.chars().count() == 1 && before.selection.range().is_empty();
            if !typing
                || history
                    .last_edit
                    .is_none_or(|last| now.duration_since(last) > Duration::from_millis(750))
            {
                history.undo.push(before);
                if history.undo.len() > 100 {
                    history.undo.remove(0);
                }
            }
            history.redo.clear();
            history.last_edit = typing.then_some(now);
        }
        self.wake_input(window, cx, true);
    }

    fn history_move(&mut self, undo: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(field) = self.active_field else {
            return;
        };
        let mut state = std::mem::take(&mut self.inputs.selection);
        let mut history = self.inputs.history.remove(&field).unwrap_or_default();
        let (source, destination) = if undo {
            (&mut history.undo, &mut history.redo)
        } else {
            (&mut history.redo, &mut history.undo)
        };
        if let Some(snapshot) = source.pop() {
            destination.push(Snapshot {
                value: self.field(field).to_owned(),
                selection: state.clone(),
            });
            self.mutate_field(field, |text| *text = snapshot.value);
            state = snapshot.selection;
        }
        self.inputs.selection = state;
        history.last_edit = None;
        self.inputs.history.insert(field, history);
        self.wake_input(window, cx, true);
    }

    fn switch_field(
        &mut self,
        field: EditField,
        backwards: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        use EditField::*;
        let fields: &[EditField] = match field {
            ProxyName | ProxyHost | ProxyPort | ProxyUsername | ProxyPassword => &[
                ProxyName,
                ProxyHost,
                ProxyPort,
                ProxyUsername,
                ProxyPassword,
            ],
            RuleName | RuleProcess | RuleHost | RulePort => {
                &[RuleName, RuleProcess, RuleHost, RulePort]
            }
            ExcludeProcesses | ExcludeTargets | Retention(_) => &[
                ExcludeProcesses,
                ExcludeTargets,
                Retention(0),
                Retention(1),
                Retention(2),
                Retention(3),
            ],
            ConnectionFilter | LogFilter | DnsNames | DnsServers | ChainName => {
                self.blur_input(cx);
                return;
            }
        };
        let index = fields
            .iter()
            .position(|&item| item == field)
            .unwrap_or_default();
        let next = fields[(index + if backwards { fields.len() - 1 } else { 1 }) % fields.len()];
        self.inputs.composition_start = None;
        self.active_field = Some(next);
        self.inputs.history.entry(next).or_default();
        self.inputs.selection.set(0..self.field(next).len());
        self.wake_input(window, cx, false);
    }

    pub(super) fn input_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        let modifiers = event.keystroke.modifiers;
        if self.inputs.selection.marked.is_some() {
            return;
        }
        if self.desktop_key(key, modifiers.control || modifiers.platform, window, cx) {
            cx.stop_propagation();
            return;
        }
        if (modifiers.control || modifiers.platform) && key == "f" {
            let field = match self.panel {
                super::Panel::Connections => EditField::ConnectionFilter,
                super::Panel::Logs => EditField::LogFilter,
                _ => return,
            };
            self.focus_field(field, window, cx);
            self.inputs.selection.set(0..self.field(field).len());
            cx.stop_propagation();
            return;
        }
        if key == "escape" && (self.proxy_editor_open || self.rule_editor_open) {
            self.cancel_editor(cx);
            cx.stop_propagation();
            return;
        }
        let Some(field) = self.active_field else {
            match key {
                "escape" => {
                    self.delete_pending = None;
                    self.tunnel_confirmation_open = false;
                    self.notice = None;
                    cx.notify();
                }
                "enter" if self.proxy_editor_open => self.save_proxy(cx),
                "enter" if self.rule_editor_open => self.save_rule(cx),
                "tab" if self.proxy_editor_open => {
                    self.focus_field(EditField::ProxyName, window, cx)
                }
                "tab"
                    if self.rule_editor_open
                        && self.rule_editing.as_deref() != Some(super::model::DEFAULT_RULE) =>
                {
                    self.focus_field(EditField::RuleProcess, window, cx)
                }
                _ => return,
            }
            cx.stop_propagation();
            return;
        };
        let control = modifiers.control || modifiers.platform;
        let selection = &self.inputs.selection;
        let head = selection.head;
        let selected = selection.range();
        let text = self.field(field);
        let length = text.len();

        match key {
            "escape" => {
                if length > 0 {
                    self.inputs.selection.set(0..length);
                    self.change(None, "", false, None, window, cx);
                } else {
                    self.blur_input(cx);
                }
            }
            "tab" => self.switch_field(field, modifiers.shift, window, cx),
            "enter" => match field {
                EditField::ProxyName
                | EditField::ProxyHost
                | EditField::ProxyPort
                | EditField::ProxyUsername
                | EditField::ProxyPassword => self.save_proxy(cx),
                EditField::RuleName
                | EditField::RuleProcess
                | EditField::RuleHost
                | EditField::RulePort => self.save_rule(cx),
                EditField::ExcludeProcesses
                | EditField::ExcludeTargets
                | EditField::Retention(_) => self.save_connection_settings(cx),
                EditField::ConnectionFilter | EditField::LogFilter => self.blur_input(cx),
                EditField::ChainName | EditField::DnsNames | EditField::DnsServers => {
                    self.blur_input(cx)
                }
            },
            "z" if control && modifiers.shift => self.history_move(false, window, cx),
            "z" if control => self.history_move(true, window, cx),
            "y" if control => self.history_move(false, window, cx),
            "a" if control => {
                self.inputs.selection.set(0..length);
                self.wake_input(window, cx, false);
            }
            "c" | "x" if control => {
                if !selected.is_empty() && field != EditField::ProxyPassword {
                    cx.write_to_clipboard(ClipboardItem::new_string(text[selected].to_owned()));
                    if key == "x" {
                        self.change(None, "", false, None, window, cx);
                    }
                }
            }
            "v" if control => {
                if let Some(value) = cx.read_from_clipboard().and_then(|item| item.text()) {
                    self.change(None, &value, false, None, window, cx);
                }
            }
            "home" | "end" | "left" | "right" => {
                let target = match key {
                    "home" => 0,
                    "end" => length,
                    "left" if !modifiers.shift && !selected.is_empty() => selected.start,
                    "right" if !modifiers.shift && !selected.is_empty() => selected.end,
                    "left" if control => editor::previous_word(text, head),
                    "right" if control => editor::next_word(text, head),
                    "left" => editor::previous(text, head),
                    _ => editor::next(text, head),
                };
                self.inputs.selection.go(target, modifiers.shift);
                self.wake_input(window, cx, false);
            }
            "delete" | "backspace" => {
                if selected.is_empty() {
                    let side = match (key, control) {
                        ("backspace", true) => editor::previous_word(text, head),
                        ("delete", true) => editor::next_word(text, head),
                        ("backspace", false) => editor::previous(text, head),
                        _ => editor::next(text, head),
                    };
                    self.inputs.selection.go(side, true);
                }
                self.change(None, "", false, None, window, cx);
            }
            _ => return,
        }
        cx.stop_propagation();
    }

    pub(super) fn text_field(
        &self,
        label: &'static str,
        field: EditField,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let active = self.active_field == Some(field);
        let filter = matches!(field, EditField::LogFilter | EditField::ConnectionFilter);
        let invalid = self.field_error.as_ref().is_some_and(|(f, _)| *f == field);
        let zh = self.state.settings.locale == Locale::ZhCn;
        let entity = cx.entity();
        let focus = self.input_focus.clone();
        let theme = &self.theme;
        let mut outer = div().flex_1().min_w(px(0.)).flex().flex_col().gap(px(5.));
        if !filter {
            outer = outer.child(
                div()
                    .text_size(px(12.))
                    .text_color(if invalid {
                        theme.warning
                    } else if active {
                        theme.accent
                    } else {
                        theme.muted
                    })
                    .child(label),
            );
        }
        let panel = theme.canvas;
        let mut inner = div()
            .w_full()
            .flex_shrink_0()
            .h(if filter { px(25.) } else { px(28.) })
            .px(px(11.))
            .rounded(px(4.))
            .flex()
            .items_center()
            .gap(px(8.))
            .border_1()
            .border_color(if invalid {
                theme.warning
            } else if active {
                theme.accent
            } else {
                theme.control_border
            })
            .bg(panel)
            .cursor(CursorStyle::IBeam)
            .when(!active && !invalid, |el| {
                el.hover(|style| style.border_color(theme.accent.opacity(0.65)))
            })
            .when(active, |element| element.border_b_2())
            .when(filter, |el| {
                el.child(
                    gpui::svg()
                        .data(include_bytes!("icons/search.svg"))
                        .size(px(16.))
                        .flex_shrink_0()
                        .text_color(if active { theme.accent } else { theme.muted }),
                )
            })
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| {
                        let input = entity.read(cx);
                        let text = input.field(field);
                        let masked = field == EditField::ProxyPassword;
                        let empty = text.is_empty();
                        let visible = if empty {
                            match field {
                                EditField::ProxyHost => "127.0.0.1",
                                EditField::ProxyName => input.tr("例如 本地代理", "Local proxy"),
                                EditField::ProxyPort => "1080",
                                EditField::ProxyPassword
                                    if input.proxy_editing.as_ref().is_some_and(|id| {
                                        input
                                            .state
                                            .proxies
                                            .iter()
                                            .any(|p| &p.id == id && p.password_ref.is_some())
                                    }) =>
                                {
                                    if input.proxy_username.trim().is_empty() {
                                        input.tr("保存后移除认证", "Save to remove authentication")
                                    } else {
                                        input.tr("留空保留原密码", "Leave empty to keep password")
                                    }
                                }
                                EditField::ProxyPassword | EditField::ProxyUsername => {
                                    if zh {
                                        "可选"
                                    } else {
                                        "Optional"
                                    }
                                }
                                EditField::RuleName => input.tr("规则名称", "Rule name"),
                                EditField::ChainName => input.tr("代理链名称", "Chain name"),
                                EditField::DnsNames => {
                                    "localhost; *.example.com; %SimpleHostnames%"
                                }
                                EditField::DnsServers => "1.1.1.1; 2606:4700:4700::1111",
                                EditField::ExcludeProcesses => "example.exe; helper*; pid=123",
                                EditField::ExcludeTargets => "192.168.0.0/16; 2001:db8::/32",
                                EditField::Retention(_) => "0–86400",
                                EditField::RuleProcess => "chrome.exe; firefox.exe",
                                EditField::RuleHost => "*.example.com",
                                EditField::RulePort => "80, 443, 8000-8080",
                                EditField::ConnectionFilter | EditField::LogFilter => label,
                            }
                            .to_owned()
                        } else if masked {
                            "•".repeat(text.chars().count())
                        } else {
                            text.to_owned()
                        };
                        let style = window.text_style();
                        let color = if empty {
                            input.theme.muted
                        } else {
                            input.theme.text
                        };
                        let run = TextRun {
                            len: visible.len(),
                            font: style.font(),
                            color: color.into(),
                            background_color: None,
                            underline: None,
                            strikethrough: None,
                        };
                        let line =
                            window
                                .text_system()
                                .shape_line(visible.into(), px(13.), &[run], None);
                        let mut frame = Frame {
                            line,
                            bounds,
                            scroll: px(0.),
                            masked,
                        };
                        let focused = active && focus.is_focused(window);
                        let selection = input.inputs.selection.clone();
                        let show_caret = input
                            .inputs
                            .wake
                            .is_none_or(|instant| instant.elapsed().as_millis() / 500 % 2 == 0);
                        if focused {
                            let caret = frame.offset(text, selection.head);
                            let previous_scroll = input
                                .inputs
                                .frames
                                .get(&field)
                                .map_or(px(0.), |frame| frame.scroll);
                            let width = (bounds.size.width - px(3.)).max(px(1.));
                            frame.scroll = previous_scroll
                                .min(caret)
                                .max(caret - width)
                                .min((frame.line.width - width).max(px(0.)));
                            window.handle_input(
                                &focus,
                                ElementInputHandler::new(bounds, entity.clone()),
                                cx,
                            );
                        }
                        let position = |index: usize| {
                            bounds.left() + frame.offset(text, index.min(text.len()))
                        };
                        let (selection_start, selection_end) = if focused {
                            (
                                position(selection.range().start),
                                position(selection.range().end),
                            )
                        } else {
                            (bounds.left(), bounds.left())
                        };
                        let marked = if focused {
                            selection
                                .marked
                                .map(|range| (position(range.start), position(range.end)))
                        } else {
                            None
                        };
                        let accent = input.theme.accent;
                        let selection_fill = input.theme.selection;
                        window.with_content_mask(Some(ContentMask { bounds }), |window| {
                            if focused && selection_start < selection_end {
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(selection_start, bounds.top()),
                                        size(selection_end - selection_start, bounds.size.height),
                                    ),
                                    selection_fill,
                                ));
                            }
                            let _ = frame.line.paint(
                                point(bounds.left() - frame.scroll, bounds.top()),
                                bounds.size.height,
                                TextAlign::Left,
                                None,
                                window,
                                cx,
                            );
                            if let Some((start, end)) = marked {
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(start, bounds.bottom() - px(1.)),
                                        size(end - start, px(1.)),
                                    ),
                                    color,
                                ));
                            }
                            if focused
                                && selection_start == selection_end
                                && (show_caret || marked.is_some())
                            {
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(selection_start, bounds.top() + px(1.)),
                                        size(px(1.5), bounds.size.height - px(2.)),
                                    ),
                                    accent,
                                ));
                            }
                        });
                        entity.update(cx, |app, _| {
                            app.inputs.frames.insert(field, frame);
                        });
                    },
                )
                .flex_1()
                .min_w(px(0.))
                .h(px(22.)),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                    let text = this.field(field);
                    let length = text.len();
                    let index = this
                        .inputs
                        .frames
                        .get(&field)
                        .map_or(length, |frame| frame.index(text, event.position.x));
                    let extend = this.active_field == Some(field) && event.modifiers.shift;
                    if this.active_field != Some(field) {
                        this.inputs.selection = Selection::default();
                    }
                    window.focus(&this.input_focus, cx);
                    this.active_field = Some(field);
                    this.inputs.history.entry(field).or_default();
                    if event.click_count > 1 {
                        this.inputs.selection.set(0..length);
                    } else {
                        this.inputs.selection.go(index, extend);
                    }
                    this.inputs.dragging = event.click_count == 1;
                    this.wake_input(window, cx, false);
                }),
            )
            .on_mouse_move(
                cx.listener(move |this, event: &MouseMoveEvent, window, cx| {
                    if this.inputs.dragging
                        && this.active_field == Some(field)
                        && event.pressed_button == Some(MouseButton::Left)
                    {
                        if let Some(frame) = this.inputs.frames.get(&field) {
                            let index = frame.index(this.field(field), event.position.x);
                            this.inputs.selection.go(index, true);
                            this.wake_input(window, cx, false);
                        }
                    }
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, _| this.inputs.dragging = false),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _, _| this.inputs.dragging = false),
            );
        if (filter || field == EditField::ProxyPassword) && !self.field(field).is_empty() {
            inner = inner.child(
                div()
                    .id(format!("clear-{field:?}"))
                    .size(px(24.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(6.))
                    .text_color(theme.muted)
                    .cursor_pointer()
                    .hover(|s| s.bg(theme.hover).text_color(theme.text))
                    .active(|s| s.bg(theme.accent).text_color(theme.on_accent))
                    .child(
                        gpui::svg()
                            .data(include_bytes!("icons/x.svg"))
                            .text_color(theme.muted)
                            .size(px(14.)),
                    )
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.focus_field(field, window, cx);
                        this.inputs.selection.set(0..this.field(field).len());
                        this.change(None, "", false, None, window, cx);
                        cx.stop_propagation();
                    })),
            );
        }
        if active {
            inner = inner.on_mouse_down_out(cx.listener(move |this, _, _, cx| {
                if this.active_field == Some(field) {
                    this.blur_input(cx);
                }
            }));
        }
        outer.child(inner)
    }
}

impl EntityInputHandler for RelayApp {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        adjusted: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let field = self.active_field?;
        let text = self.field(field);
        let range = editor::bytes(text, range);
        *adjusted = Some(editor::units(text, range.clone()));
        Some(if field == EditField::ProxyPassword {
            "•".repeat(text[range].encode_utf16().count())
        } else {
            text[range].to_owned()
        })
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let selection = &self.inputs.selection;
        Some(UTF16Selection {
            range: editor::units(self.field(self.active_field?), selection.range()),
            reversed: selection.head < selection.anchor,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        Some(editor::units(
            self.field(self.active_field?),
            self.inputs.selection.marked.clone()?,
        ))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.inputs.selection.marked = None;
        if let (Some(field), Some(before)) =
            (self.active_field, self.inputs.composition_start.take())
        {
            if self.field(field) != before.value {
                let history = self.inputs.history.entry(field).or_default();
                history.undo.push(before);
                if history.undo.len() > 100 {
                    history.undo.remove(0);
                }
                history.redo.clear();
                history.last_edit = None;
            }
        }
        self.wake_input(window, cx, false);
    }

    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.change(range, text, false, None, window, cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        selected: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.change(range, text, true, selected, window, cx);
    }

    fn bounds_for_range(
        &mut self,
        range: Range<usize>,
        _: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let field = self.active_field?;
        let frame = self.inputs.frames.get(&field)?;
        let text = self.field(field);
        let range = editor::bytes(text, range);
        let at = |index| {
            frame.bounds.left()
                + frame
                    .offset(text, index)
                    .max(px(0.))
                    .min(frame.bounds.size.width)
        };
        let left = at(range.start);
        Some(Bounds::new(
            point(left, frame.bounds.top()),
            size((at(range.end) - left).max(px(1.)), frame.bounds.size.height),
        ))
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        let field = self.active_field?;
        let frame = self.inputs.frames.get(&field)?;
        Some(editor::to_utf16(
            self.field(field),
            frame.index(self.field(field), point.x),
        ))
    }

    fn set_selected_text_range(
        &mut self,
        range: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(field) = self.active_field {
            self.inputs
                .selection
                .set(editor::bytes(self.field(field), range));
            self.wake_input(window, cx, false);
        }
    }

    fn text_length_utf16(&mut self, _: &mut Window, _: &mut Context<Self>) -> Option<usize> {
        Some(self.field(self.active_field?).encode_utf16().count())
    }

    fn accepts_text_input(&self, _: &mut Window, _: &mut Context<Self>) -> bool {
        self.active_field.is_some()
    }
}
