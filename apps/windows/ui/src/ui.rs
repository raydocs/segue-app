//! The window's look: the macOS popover's Lumina Manta palette (light and
//! dark), tinted by the protection phase, and the few controls every
//! section uses. Colors are defined here and nowhere else.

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
            Phase::Off | Phase::Disarming => Tint::Grey,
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
    c(0xfbfcffff, 0x171c29ff)
}
pub fn fg() -> AdaptiveColor {
    c(0x111827ff, 0xf3f4f6ff)
}
pub fn muted() -> AdaptiveColor {
    c(0x00000094, 0xffffffa8)
}
pub fn subtle() -> AdaptiveColor {
    c(0x00000070, 0xffffff73)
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
pub fn accent2() -> AdaptiveColor {
    c(0x6366f2ff, 0xc4b5fdff)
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
        Tint::Amber => same(0xb55905ff),
        Tint::Red => same(0xe11c47ff),
        Tint::Grey => same(0x737f99ff),
    }
}

/// The switch's and the manta's two gradient colors.
pub fn wing(t: Tint) -> (AdaptiveColor, AdaptiveColor) {
    match t {
        Tint::Blue => (c(0x3b82f5ff, 0x61a6faff), c(0x6366f2ff, 0x828cf8ff)),
        Tint::Amber => (same(0xd97806ff), same(0xb55405ff)),
        Tint::Red => (same(0xe11c47ff), same(0xbf123dff)),
        Tint::Grey => (same(0x94a3b857), same(0x94a3b857)),
    }
}

pub fn hero(t: Tint) -> AdaptiveColor {
    match t {
        Tint::Blue => c(0x3b82f629, 0x60a5fa33),
        Tint::Amber => same(0xf5b03033),
        Tint::Red => same(0xf43f5e2e),
        Tint::Grey => same(0x94a3b81a),
    }
}

pub fn chip_bg(t: Tint) -> AdaptiveColor {
    match t {
        Tint::Blue => c(0x2563eb1f, 0x94c4fc29),
        Tint::Amber => same(0xf59e0b24),
        Tint::Red => same(0xf43f5e21),
        Tint::Grey => same(0x94a3b829),
    }
}

/// The kinds of button the window uses (the page's `.btn` classes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Plain,
    Accent,
    Danger,
    SolidDanger,
    /// Text only (`.link`).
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
        Kind::Accent => accent(tint.get()),
        Kind::Danger | Kind::LinkDanger => danger(),
        Kind::SolidDanger => white(),
        Kind::Link => muted(),
        Kind::Plain => fg(),
    };
    let b = button()
        .on_press(on_press)
        .flex_none()
        .items_center()
        .justify_center()
        .disabled_style(|s| s.opacity(0.5))
        .child(text(label).text_size(px(11.5)).text_color(label_color));
    match kind {
        Kind::Link | Kind::LinkDanger => b,
        _ => b
            .px(px(10.0))
            .py(px(4.0))
            .rounded(px(7.0))
            .border_1()
            .border_color(move || match kind {
                Kind::Accent => sel_border(),
                Kind::Danger => danger_border(),
                Kind::SolidDanger => AdaptiveColor::TRANSPARENT,
                _ => hairline(),
            })
            .bg(move || match kind {
                Kind::Accent => sel_bg(),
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

/// A rounded card (`.card`).
pub fn card() -> View {
    view()
        .rounded(px(12.0))
        .bg(surface)
        .border_1()
        .border_color(hairline)
        .px(px(11.0))
        .py(px(9.0))
}

/// A card's small grey header line with a value on the right.
pub fn card_head(label: &'static str, value: impl IntoElement) -> View {
    view()
        .flex_row()
        .justify_between()
        .child(text(label).text_size(px(11.0)).text_color(subtle))
        .child(value)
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
