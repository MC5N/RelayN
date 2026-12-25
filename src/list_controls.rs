//! Shared vertical rails for virtualized lists, and connection column sizing.
use super::*;
use gpui::{div, point, px, size, Bounds, Div, MouseButton, UniformListScrollHandle};
use std::{cell::Cell, rc::Rc};

pub const RAIL: f32 = 12.;
#[derive(Clone, Copy)]
pub enum List {
    Connections,
    Output,
}

#[derive(Clone, Copy, Debug)]
struct Thumb {
    top: f32,
    length: f32,
    travel: f32,
    range: f32,
}
impl Thumb {
    fn new(height: f32, range: f32, offset: f32) -> Option<Self> {
        if height <= 1. || range <= 0. {
            return None;
        }
        let length = (height * height / (height + range))
            .max(24_f32.min(height / 2.))
            .min(height);
        let travel = height - length;
        if travel <= 0. {
            return None;
        }
        Some(Self {
            top: (-offset / range).clamp(0., 1.) * travel,
            length,
            travel,
            range,
        })
    }
    fn offset(self, top: f32) -> f32 {
        -(top / self.travel).clamp(0., 1.) * self.range
    }
}

#[derive(Clone, Copy)]
pub enum Drag {
    Column {
        index: usize,
        start: f32,
        width: f32,
        initial: [f32; 6],
    },
    Scroll {
        list: List,
        grab: f32,
    },
}

pub fn widths(values: [f32; 6]) -> [f32; 6] {
    let sum = values.iter().sum::<f32>();
    if !sum.is_finite() || (sum - 1.).abs() > 0.001 || values.iter().any(|&v| v < 0.0499) {
        return model::DEFAULT_COLUMNS;
    }
    values.map(|v| v / sum)
}

fn resized(mut initial: [f32; 6], i: usize, dx: f32, width: f32) -> [f32; 6] {
    let pair = initial[i] + initial[i + 1];
    let min = (48. / width.max(1.)).clamp(0.05, 0.12);
    let left_min = min.min(initial[i]);
    let right_min = min.min(initial[i + 1]);
    let left = (initial[i] + dx / width.max(1.)).clamp(left_min, (pair - right_min).max(left_min));
    initial[i] = left;
    initial[i + 1] = pair - left;
    initial
}

impl RelayApp {
    fn scroll_handle(&self, list: List) -> &UniformListScrollHandle {
        match list {
            List::Connections => &self.monitor.connections_scroll,
            List::Output => &self.monitor.scroll,
        }
    }

    pub(super) fn list_with_scrollbar(
        &self,
        list: List,
        content: impl IntoElement,
        cx: &mut Context<Self>,
    ) -> Div {
        let handle = self.scroll_handle(list).clone();
        let track = Rc::new(Cell::new((0_f32, 0_f32)));
        let area = track.clone();
        let theme = self.theme;
        let active = matches!(self.desk.list_drag,Some(Drag::Scroll{list:l,..}) if std::mem::discriminant(&l)==std::mem::discriminant(&list));
        let id = match list {
            List::Connections => "connections-scrollbar",
            List::Output => "output-scrollbar",
        };
        let paint = gpui::canvas(
            move |bounds, _, _| {
                track.set((f32::from(bounds.top()), f32::from(bounds.size.height)));
            },
            move |bounds, _, window, _| {
                let state = handle.0.borrow();
                let base = &state.base_handle;
                if let Some(thumb) = Thumb::new(
                    f32::from(bounds.size.height),
                    f32::from(base.max_offset().y),
                    f32::from(base.offset().y),
                ) {
                    let rect = Bounds::new(
                        point(bounds.left() + px(3.), bounds.top() + px(thumb.top + 1.)),
                        size(px(RAIL - 6.), px((thumb.length - 2.).max(1.))),
                    );
                    let mut quad =
                        gpui::fill(rect, if active { theme.accent } else { theme.muted });
                    quad.corner_radii = px(3.).into();
                    window.paint_quad(quad);
                }
            },
        )
        .size_full();
        let rail = div()
            .id(id)
            .h_full()
            .w(px(RAIL))
            .flex_shrink_0()
            .bg(theme.panel)
            .hover(|v| v.bg(theme.hover))
            .child(paint)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |a, e: &gpui::MouseDownEvent, _, cx| {
                    let (top, height) = area.get();
                    let local = f32::from(e.position.y) - top;
                    let base = a.scroll_handle(list).0.borrow().base_handle.clone();
                    let Some(thumb) = Thumb::new(
                        height,
                        f32::from(base.max_offset().y),
                        f32::from(base.offset().y),
                    ) else {
                        return;
                    };
                    let grab = if (thumb.top..=thumb.top + thumb.length).contains(&local) {
                        (local - thumb.top) / thumb.length
                    } else {
                        base.set_offset(point(px(0.), px(thumb.offset(local - thumb.length / 2.))));
                        0.5
                    };
                    a.desk.list_drag = Some(Drag::Scroll { list, grab });
                    cx.stop_propagation();
                    cx.notify();
                }),
            );
        div()
            .flex()
            .flex_1()
            .min_h(px(0.))
            .min_w(px(0.))
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .overflow_hidden()
                    .child(content),
            )
            .child(rail)
    }

    pub(super) fn resizable_header(
        &self,
        mut header: Div,
        columns: [f32; 6],
        cx: &mut Context<Self>,
    ) -> Div {
        let width = Rc::new(Cell::new(0_f32));
        let measured = width.clone();
        header = header.relative().child(
            gpui::canvas(
                move |b, _, _| measured.set(f32::from(b.size.width)),
                |_, _, _, _| {},
            )
            .absolute()
            .inset_0()
            .size_full(),
        );
        let mut edge = 0.;
        for (index, part) in columns.iter().take(5).enumerate() {
            edge += part;
            let measured = width.clone();
            let dragging = matches!(self.desk.list_drag,Some(Drag::Column{index:i,..}) if i==index);
            header =
                header.child(
                    div()
                        .id(("resize-column", index))
                        .absolute()
                        .left(gpui::relative(edge))
                        .ml(px(-4.))
                        .top(px(0.))
                        .h_full()
                        .w(px(8.))
                        .cursor(gpui::CursorStyle::ResizeColumn)
                        .occlude()
                        .when(dragging, |v| v.bg(self.theme.selected))
                        .hover(|v| v.bg(self.theme.selected))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(div().w(px(if dragging { 2. } else { 1. })).h(px(16.)).bg(
                            if dragging {
                                self.theme.accent
                            } else {
                                self.theme.control_border
                            },
                        ))
                        .tooltip(self.tip(self.tr(
                            "拖动调整列宽，双击恢复默认列宽",
                            "Drag to resize, double-click to reset widths",
                        )))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |a, e: &gpui::MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                if e.click_count == 2 {
                                    a.desk.list_drag = None;
                                    a.state.settings.layout.connection_columns =
                                        model::DEFAULT_COLUMNS;
                                    a.persist(cx);
                                } else if measured.get() > 0. {
                                    a.desk.list_drag = Some(Drag::Column {
                                        index,
                                        start: f32::from(e.position.x),
                                        width: measured.get(),
                                        initial: columns,
                                    });
                                }
                                cx.notify();
                            }),
                        ),
                );
        }
        div()
            .flex()
            .w_full()
            .flex_shrink_0()
            .bg(self.theme.panel)
            .pr(px(RAIL))
            .child(header.min_w(px(0.)).flex_1())
    }
    pub(super) fn update_list_drag(&mut self, e: &gpui::MouseMoveEvent, cx: &mut Context<Self>) {
        let Some(drag) = self.desk.list_drag else {
            return;
        };
        if e.pressed_button != Some(MouseButton::Left) {
            self.end_list_drag(cx);
            return;
        }
        match drag {
            Drag::Column {
                index,
                start,
                width,
                initial,
            } => {
                self.state.settings.layout.connection_columns =
                    resized(initial, index, f32::from(e.position.x) - start, width);
            }
            Drag::Scroll { list, grab } => {
                let state = self.scroll_handle(list).0.borrow();
                let base = &state.base_handle;
                let bounds = base.bounds();
                if let Some(thumb) = Thumb::new(
                    f32::from(bounds.size.height),
                    f32::from(base.max_offset().y),
                    f32::from(base.offset().y),
                ) {
                    let top = f32::from(e.position.y - bounds.top()) - thumb.length * grab;
                    base.set_offset(point(px(0.), px(thumb.offset(top))));
                }
            }
        }
        cx.notify();
    }
    pub(super) fn end_list_drag(&mut self, cx: &mut Context<Self>) {
        if let Some(drag) = self.desk.list_drag.take() {
            if let Drag::Column { initial, .. } = drag {
                if self.state.settings.layout.connection_columns != initial {
                    self.persist(cx);
                }
            }
            cx.notify();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn thumb_covers_exact_range_and_handles_tiny_panes() {
        assert!(Thumb::new(100., 0., 0.).is_none());
        for h in [10., 110., 500.] {
            let t = Thumb::new(h, 4000., -2000.).unwrap();
            assert_eq!(t.offset(t.top), -2000.);
            assert_eq!(t.offset(-30.), 0.);
            assert_eq!(t.offset(h + 30.), -4000.);
        }
    }
    #[test]
    fn widths_stay_bounded_and_legacy_layouts_load() {
        let layout: model::Layout = serde_json::from_str("{}").unwrap();
        assert_eq!(layout.connection_columns, model::DEFAULT_COLUMNS);
        assert_eq!(widths([0.; 6]), model::DEFAULT_COLUMNS);
        let mut w = layout.connection_columns;
        for i in 0..5 {
            for dx in [-3000., 3000., -17.] {
                w = resized(w, i, dx, 420.);
                assert!(w.iter().all(|&v| v >= 0.0499));
                assert!((w.iter().sum::<f32>() - 1.).abs() < 0.00001);
            }
        }
    }
}
