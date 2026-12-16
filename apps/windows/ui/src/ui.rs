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
    pub fn for_view(v: &segue_app_core::model::View) -> Self {
        if v.dns_blocked || v.alert.as_ref().is_some_and(|a| a.danger) {
            Tint::Red
        } else if v.phase == Phase::Connected
            && (v.rules != "本机隧道规则已生效" || v.conflict.is_some())
        {
            // View exposes the rule verdict only as copy. Unknown verdicts fail closed.
            Tint::Amber
        } else {
            Self::of(v.phase)
        }
    }

    pub fn of(phase: Phase) -> Self {
        match phase {
            Phase::Off => Tint::Grey,
            Phase::Preparing | Phase::Disarming | Phase::Connecting | Phase::ProtectedOffline => {
                Tint::Amber
            }
            Phase::Failed => Tint::Red,
            _ => Tint::Blue,
        }
    }
}

/// A white status mark over waves on an opaque field stays legible on
/// either taskbar. The system scales this 2× source to the notification area.
pub fn tray_icon(tint: Tint) -> Vec<u8> {
    let field = match tint {
        Tint::Grey => [81, 94, 102, 255],
        Tint::Amber => [158, 81, 8, 255],
        Tint::Blue => [0, 107, 99, 255],
        Tint::Red => [188, 46, 23, 255],
    };
    let mut pixels = Vec::with_capacity(32 * 32 * 4);
    for y in 0..32 {
        for x in 0..32 {
            let (x, y) = (x as f32 + 0.5, y as f32 + 0.5);
            let edge = ((x - 16.).abs() - 9.)
                .max(0.)
                .hypot(((y - 16.).abs() - 9.).max(0.));
            let mark = match tint {
                Tint::Grey => (9.0..23.0).contains(&x) && (y - 11.).abs() < 2.,
                Tint::Amber => ((x - 16.).hypot(y - 11.) - 5.).abs() < 1.7,
                Tint::Blue => (7.0..25.0).contains(&x) && (y + (x - 14.).abs() - 16.).abs() < 2.6,
                Tint::Red => {
                    (x - 16.).abs() < 2. && ((4.0..13.0).contains(&y) || (15.0..19.0).contains(&y))
                }
            };
            let wave =
                (5.0..27.0).contains(&x) && (y - 24. - 1.6 * ((x - 16.) * 0.31).sin()).abs() < 1.6;
            pixels.extend(if edge > 7. {
                [0; 4]
            } else if mark || wave {
                [255; 4]
            } else {
                field
            });
        }
    }
    pixels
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
    c(0xffebddff, 0x422d25ff)
}
pub fn solid_red() -> AdaptiveColor {
    same(0xc53712ff)
}
pub fn fg() -> AdaptiveColor {
    c(0x14242aff, 0xf3f4f6ff)
}
pub fn muted() -> AdaptiveColor {
    c(0x4c595aff, 0xccd7d6ff)
}
pub fn subtle() -> AdaptiveColor {
    c(0x596464ff, 0xc1cecdff)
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
    c(0x8b4206ff, 0xfabf24ff)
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
    same(0xb1233aff)
}
pub fn warn_wash() -> AdaptiveColor {
    same(0xf59e0a1f)
}
pub fn white() -> AdaptiveColor {
    same(0xffffffff)
}

pub fn accent(t: Tint) -> AdaptiveColor {
    match t {
        Tint::Blue => c(0x006a62ff, 0x8eddd3ff),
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
    Quiet,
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
        Kind::Quiet => muted(),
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
        Kind::Link | Kind::LinkDanger | Kind::Quiet => b.py(px(3.0)).hover(|s| s.bg(surface)),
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
                Kind::Accent => solid_red(),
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
