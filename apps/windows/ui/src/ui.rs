use nsh_base::{ButtonElement, button};
use nsh_core::prelude::*;
use segue_client::Phase;

/// The accent family a phase paints the window in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tint {
    Blue,
    Amber,
    Red,
    Grey,
}

impl Tint {
    pub fn of(phase: Phase) -> Self {
        match phase {
            Phase::Off | Phase::Preparing | Phase::Disarming => Tint::Grey,
            Phase::Connecting | Phase::ProtectedOffline => Tint::Amber,
            Phase::Failed => Tint::Red,
            _ => Tint::Blue,
        }
    }
}

/// `0xRRGGBBAA` in light appearance and in dark.
fn c(light: u32, dark: u32) -> AdaptiveColor {
    AdaptiveColor::new(rgba(light), rgba(dark))
}

fn same(both: u32) -> AdaptiveColor {
    c(both, both)
}

pub fn bg() -> AdaptiveColor {
    c(0xfffdf7ff, 0x142123ff)
}
pub fn cinnabar() -> AdaptiveColor {
    c(0xc53712ff, 0xff996fff)
}
pub fn porcelain() -> AdaptiveColor {
    c(0xfff6eaff, 0x332822ff)
}
pub fn solid_red() -> AdaptiveColor {
    same(0xc53712ff)
}
pub fn fg() -> AdaptiveColor {
    c(0x14242aff, 0xf3f4f6ff)
}
pub fn muted() -> AdaptiveColor {
    c(0x00000094, 0xffffffa8)
}
pub fn subtle() -> AdaptiveColor {
    c(0x00000099, 0xffffffaa)
}
pub fn surface() -> AdaptiveColor {
    c(0x00000009, 0xffffff0e)
}
pub fn hairline() -> AdaptiveColor {
    c(0x00000013, 0xffffff16)
}
pub fn danger() -> AdaptiveColor {
    c(0xc71a40ff, 0xfa7085ff)
}
pub fn warning() -> AdaptiveColor {
    c(0xb55905ff, 0xfabf24ff)
}
pub fn sel_bg() -> AdaptiveColor {
    same(0x2563eb1a)
}
pub fn sel_border() -> AdaptiveColor {
    same(0x2563eb4d)
}
pub fn danger_wash() -> AdaptiveColor {
    same(0xf5405e24)
}
pub fn danger_border() -> AdaptiveColor {
    same(0xf5405e52)
}
pub fn alert_danger_bg() -> AdaptiveColor {
    same(0xf5405e1a)
}
pub fn confirm_bg() -> AdaptiveColor {
    same(0xf5405e1f)
}
pub fn solid_danger() -> AdaptiveColor {
    same(0xf5405eff)
}
pub fn warn_wash() -> AdaptiveColor {
    same(0xf59e0a1f)
}
pub fn white() -> AdaptiveColor {
    same(0xffffffff)
}

pub fn accent(t: Tint) -> AdaptiveColor {
    match t {
        Tint::Blue => c(0x2663ebff, 0x94c4fcff),
        Tint::Amber => warning(),
        Tint::Red => danger(),
        Tint::Grey => muted(),
    }
}

/// The kinds of button the window uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Plain,
    Accent,
    Danger,
    SolidDanger,
    Link,
    LinkDanger,
}

/// A button with a text label, which is also what screen readers say.
pub fn btn(
    label: impl IntoReactive<SharedString>,
    kind: Kind,
    tint: Memo<Tint>,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let label_color = move || match kind {
        Kind::Accent => white(),
        Kind::Danger | Kind::LinkDanger => danger(),
        Kind::SolidDanger => white(),
        Kind::Link if tint.get() == Tint::Blue => accent(Tint::Blue),
        Kind::Link => fg(),
        Kind::Plain => fg(),
    };
    let b = button()
        .on_press(on_press)
        .flex_none()
        .items_center()
        .justify_center()
        .disabled_style(|s| s.opacity(0.5))
        .child(text(label).text_size(px(12.0)).text_color(label_color));
    match kind {
        Kind::Link | Kind::LinkDanger => b.py(px(3.0)).hover(|s| s.bg(surface)),
        _ => b
            .px(px(10.0))
            .py(px(5.0))
            .rounded(px(5.0))
            .border_1()
            .border_color(move || match kind {
                Kind::Accent => sel_border(),
                Kind::Danger => danger_border(),
                Kind::SolidDanger => AdaptiveColor::TRANSPARENT,
                _ => hairline(),
            })
            .bg(move || match kind {
                Kind::Accent => same(0x185bd4ff),
                Kind::Danger => danger_wash(),
                Kind::SolidDanger => solid_danger(),
                _ => surface(),
            })
            .active(|s| s.opacity(0.75)),
    }
}

/// A row of buttons.
pub fn actions() -> View {
    view().flex_row().flex_wrap().gap(px(6.0)).mt(px(2.0))
}

pub fn section() -> View {
    view().border_b_1().border_color(hairline).py(px(12.0))
}

/// A line of small text that is not drawn while empty.
pub fn line(
    s: impl Fn() -> Option<String> + Copy + 'static,
    size: f32,
    color: impl Fn() -> AdaptiveColor + 'static,
) -> impl IntoElement {
    text(move || SharedString::from(s().unwrap_or_default()))
        .text_size(px(size))
        .text_color(color)
        .style_when(move || s().is_none_or(|t| t.is_empty()), |st| st.hidden())
}
