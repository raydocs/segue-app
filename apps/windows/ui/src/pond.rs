//! Decoration only. The switch is a sibling, never an ancestor of the fish.

use std::f32::consts::{PI, TAU};
use std::time::{Duration, Instant};

use nsh_core::canvas::{Num::Const, PathOp};
use nsh_core::element::desktop::current_window;
use nsh_core::prelude::*;
use segue_client::Phase;

const LAP: f32 = TAU * 82.0;
const REST: [f32; 2] = [88., LAP * 0.47];

#[derive(Clone, Copy, PartialEq)]
struct Reaction {
    at: Instant,
    fish: usize,
    jump: bool,
}

#[derive(Clone, Copy, PartialEq)]
struct Scene {
    phase: Phase,
    start: Option<Instant>,
    origin: [f32; 2],
    offset: [f32; 2],
    reopened: Option<Instant>,
    surfaced: Option<Instant>,
    diving: usize,
    reaction: Option<Reaction>,
    ripple: Option<(Instant, f32, f32)>,
}

fn ease(t: f32) -> f32 {
    let u = t.clamp(0.0, 1.0);
    u * u * (3.0 - 2.0 * u)
}

fn age(now: Instant, start: Option<Instant>) -> f32 {
    start.map_or(10.0, |s| now.saturating_duration_since(s).as_secs_f32())
}

impl Scene {
    fn enter(previous: Option<Self>, phase: Phase, reduced: bool, now: Instant) -> Self {
        let mut scene = Self {
            phase,
            start: None,
            origin: REST,
            offset: [0.; 2],
            reopened: None,
            surfaced: None,
            diving: 0,
            reaction: None,
            ripple: None,
        };
        if reduced || matches!(phase, Phase::Failed | Phase::ProtectedOffline) {
            return scene;
        }
        // A window opened on an existing tunnel starts at rest.
        let Some(old) = previous else {
            if phase == Phase::Off {
                scene.start = Some(now);
            } else if phase == Phase::Connected {
                scene.reopened = Some(now);
            }
            return scene;
        };
        if old.phase == phase {
            return scene;
        }
        scene.start = Some(now);
        let emerging = matches!(
            old.phase,
            Phase::Off | Phase::Failed | Phase::ProtectedOffline
        );
        scene.surfaced = if emerging { Some(now) } else { old.surfaced };
        scene.origin[0] = if emerging { -36. } else { old.head(0, now) };
        if phase == Phase::Off && !emerging {
            scene.diving = if old.phase == Phase::Connected { 2 } else { 1 };
            scene.origin[1] = old.head(1, now);
        } else {
            scene.origin[1] -= 91.;
        }
        scene
    }

    fn active(self, now: Instant) -> bool {
        let seconds = if self.diving > 0 {
            1.2
        } else if self.phase == Phase::Off {
            3.1
        } else {
            4.4
        };
        age(now, self.start) < seconds
            || age(now, self.reopened) < 1.05
            || self
                .ripple
                .is_some_and(|(at, _, _)| age(now, Some(at)) < 0.85)
            || self
                .reaction
                .is_some_and(|r| age(now, Some(r.at)) < if r.jump { 2.1 } else { 1.45 })
    }

    fn head(self, i: usize, now: Instant) -> f32 {
        let t = age(now, self.start);
        if self.diving > 0 {
            return self.origin[i] + 34. * ease(t / 0.95);
        }
        let travel = if i == 0 {
            0.61 * ease(t / 1.45) + 0.39 * ease((t - 2.05) / 1.67)
        } else {
            ease((t - 0.48) / 3.92)
        };
        let mut s = self.origin[i] + (REST[i] - self.origin[i]) * travel + self.offset[i];
        if let Some(r) = self.reaction.filter(|r| r.fish == i) {
            let a = age(now, Some(r.at));
            s += if r.jump {
                -9.0 * ease(a / 0.25) + 95.0 * ease((a - 0.23) / 0.92)
            } else {
                -13.0 * ease(a / 0.2) + 66.0 * ease((a - 0.2) / 1.12)
            };
        }
        s
    }

    fn nearest(self, now: Instant, x: f32, y: f32) -> (usize, f32) {
        let mut hit = (0, f32::INFINITY);
        for i in 0..2 {
            let head = self.head(i, now);
            for k in 0..18 {
                let (u, v) = orbit(i, head - k as f32 * if i == 0 { 5.0 } else { 4.2 });
                let distance = (x - u).hypot(y - v);
                if distance < hit.1 {
                    hit = (i, distance);
                }
            }
        }
        hit
    }
}

pub fn water(phase: Memo<Option<Phase>>) -> impl IntoElement {
    let window = current_window();
    let visible = computed(move || {
        window
            .state()
            .is_some_and(|w| w.visible && !w.minimized)
            .then(|| phase.get())
            .flatten()
    });
    let scene = signal(None::<Scene>);
    let frame = signal(Instant::now());
    let ready = stored(true);
    effect(move || {
        let next = visible
            .get()
            .map(|p| Scene::enter(scene.get_untracked(), p, reduce_motion(), Instant::now()));
        ready.with(|v| *v = true);
        scene.set(next);
    });
    // One finite clock per transition. Hiding or enabling reduced motion
    // cancels even a sleeping tick. No polling of the service or pointer.
    let clock = stored(None::<Spawned<()>>);
    effect(move || {
        if let Some(task) = clock.with(Option::take) {
            task.cancel();
        }
        let Some(s) = scene.get() else { return };
        let now = Instant::now();
        frame.set(now);
        if s.active(now) {
            let task = spawn(async move {
                while s.active(Instant::now()) {
                    timer(Duration::from_millis(33)).await;
                    frame.set(Instant::now());
                }
            });
            clock.with(|c| *c = Some(task));
        }
    });
    let react = move |e: &MouseEvent, jump: bool| {
        let Some(mut s) = scene.get_untracked() else {
            return;
        };
        if reduce_motion() || !matches!(s.phase, Phase::Off | Phase::Connected) {
            return;
        }
        let now = Instant::now();
        let (x, y) = (e.position.x.0, e.position.y.0);
        if s.phase == Phase::Off {
            if ((x - 174.) / 147.).hypot((y - 72.) / 58.) > 1. {
                ready.with(|v| *v = true);
                return;
            }
            if !jump && !ready.with(|v| *v) {
                return;
            }
            ready.with(|v| *v = false);
            s.ripple = Some((now, x, y));
            scene.set(Some(s));
            return;
        }
        let (fish, d) = s.nearest(now, x, y);
        if d > 40.0 {
            ready.with(|v| *v = true);
        }
        let hit = if jump {
            d < 24.0
        } else {
            d < 17.0 && ready.with(|v| *v)
        };
        if !hit
            || s.reaction.is_some_and(|r| {
                let elapsed = age(now, Some(r.at));
                if r.jump {
                    elapsed < 2.1
                } else {
                    !jump && elapsed < 1.45
                }
            })
        {
            return;
        }
        ready.with(|v| *v = false);
        if let Some(previous) = s.reaction {
            let i = previous.fish;
            let head = s.head(i, now);
            s.reaction = None;
            s.offset[i] += head - s.head(i, now);
        }
        s.reaction = Some(Reaction {
            at: now,
            fish,
            jump,
        });
        s.ripple = Some((now, x, y));
        scene.set(Some(s));
    };
    view()
        .absolute()
        .inset_0()
        .accessibility_elements_hidden(true)
        .style_when(move || phase.get().is_none(), |s| s.hidden())
        .child(canvas(surface).absolute().inset_0())
        .child(
            canvas(move || match scene.get() {
                Some(s) => draw(s, frame.get(), dark()),
                None => Painter::new(),
            })
            .absolute()
            .inset_0()
            .on_mouse_leave(move |_: &MouseEvent| ready.with(|v| *v = true))
            .on_mouse_move(move |e: &MouseEvent| react(e, false))
            .on_mouse_up(move |e: &MouseEvent| {
                if e.button == Some(MouseButton::Left) {
                    react(e, true);
                }
            }),
        )
}

pub fn waves() -> impl IntoElement {
    let mut p = Painter::new()
        .stroke_color(rgba(0xe45c1aff))
        .line_width(1.25)
        .begin_path();
    for y in [4.0, 8.0, 12.0] {
        p = p.move_to(0.0, y);
        for k in 1..=32 {
            let x = k as f32 * 0.5;
            p = p.line_to(x, y - 1.2 * (x * PI / 4.0).sin());
        }
    }
    canvas(p.stroke())
        .size(px(16.0))
        .accessibility_elements_hidden(true)
}

fn orbit(i: usize, distance: f32) -> (f32, f32) {
    // Speed up the narrow ends of the oval so the tail keeps its length.
    let t = distance / 82.0;
    let a = t + 0.19 * (2.0 * t).sin() + 0.04 * (4.0 * t).sin();
    if i == 0 {
        (174.0 - 121.0 * a.cos(), 72.0 - 51.0 * a.sin())
    } else {
        (
            174.0 - 107.0 * a.cos(),
            72.0 + 45.0 * a.sin() + 9.0 * (2.0 * a).sin(),
        )
    }
}

fn wave(mut p: Painter, x: f32, y: f32, r: f32, h: f32, alpha: f32) -> Painter {
    p = p
        .stroke_color(rgba(0x47878dff))
        .global_alpha(alpha)
        .line_width(1.0)
        .begin_path();
    for i in 0..108 {
        let a = i as f32 * TAU / 108.0;
        if (a * 3.0 + r).sin() < -0.6 || i % 7 == 1 {
            continue;
        }
        let k = 1.0 + 0.07 * (4.0 * a).sin();
        let (u, v) = (x + k * r * a.cos(), y + k * h * a.sin());
        p = p
            .move_to(u, v)
            .line_to(u - a.sin() * 1.4, v + a.cos() * 0.7);
    }
    p.stroke().global_alpha(1.0)
}

fn surface() -> Painter {
    let mut p = Painter::new()
        .translate(18., 0.)
        .stroke_color(rgba(if dark() { 0x87cac87f } else { 0x47878d76 }))
        .line_width(0.9)
        .begin_path();
    for band in -3..=3 {
        let b = band as f32;
        for i in -50..=50 {
            let x = i as f32 * 2.85;
            let y = b * 14.0 + 4.6 * (x / 26.7 + b * 1.84).sin() + 2.0 * (x / 11.0 + b).sin();
            let z = (x / 147.0).hypot(y / 53.0);
            if z > 1.0
                || (x / 1.52).hypot(y) < 29.0
                || (x * 4.5 + b).sin() + (x * 0.061 + b * 3.5).cos() < 0.25
            {
                continue;
            }
            let (x, y) = (156.0 + x, 72.0 + y);
            p = p.move_to(x, y).line_to(x + 1.4 + (x * y).sin(), y + 0.35);
        }
    }
    p = wave(p.stroke(), 156.0, 72.0, 50.0, 29.0, 0.51);
    p = wave(p, 156.0, 72.0, 86.0, 37.0, 0.29);
    p = p.stroke_color(rgba(0xe8774199)).begin_path();
    for (x, y) in [(27.0, 69.0), (89.0, 112.0), (238.0, 35.0), (284.0, 82.0)] {
        p = p
            .move_to(x - 1.5, y)
            .line_to(x + 1.5, y)
            .move_to(x, y - 1.5)
            .line_to(x, y + 1.5);
    }
    p.stroke()
}

fn draw(s: Scene, now: Instant, night: bool) -> Painter {
    let mut p = Painter::new();
    let t = age(now, s.start);
    if let Some((at, x, y)) = s.ripple {
        let k = age(now, Some(at)) / 0.85;
        if k < 1.0 {
            for u in [k, k - 0.19] {
                if (0.0..0.81).contains(&u) {
                    let r = 4. + 35. * (1. - (1. - u / 0.81).powi(2));
                    p = p
                        .save()
                        .translate(x, y)
                        .scale(1., 0.64)
                        .stroke_color(rgba(if night { 0x99efebff } else { 0x227d81ff }))
                        .line_width(1.8)
                        .global_alpha(0.9 - u)
                        .begin_path()
                        .arc(0., 0., r, 0., TAU)
                        .stroke()
                        .restore();
                }
            }
        }
    }
    if s.phase == Phase::Off && (s.diving == 0 || t >= 0.94) {
        // Leave a few glints at rest, including with reduced motion. No
        // repeating animation or timer is needed to keep the pond alive.
        p = p.translate(18., 0.);
        for (x, y, r) in [
            (58., 61., 4.8),
            (70., 52., 2.5),
            (233., 82., 6.),
            (247., 69., 3.2),
            (252., 91., 1.8),
        ] {
            p = p
                .global_alpha(ease((t - if s.diving == 0 { 0. } else { 0.94 }) / 0.25))
                .fill_color(rgba(if night { 0x9cdedc25 } else { 0x97dada44 }))
                .stroke_color(rgba(if night { 0x91d7d7bd } else { 0x48888bb5 }))
                .line_width(0.9)
                .begin_path()
                .arc(x, y, r, 0., TAU)
                .fill()
                .stroke()
                .stroke_color(rgba(0xffffffff))
                .line_width(1.35)
                .begin_path()
                .arc(x, y, r * 0.63, 3.55, 4.8)
                .stroke();
        }
        if s.diving > 0 {
            return p;
        }
        for (x, y, r, delay) in [
            (67.0, 68.0, 7.0, 0.09),
            (84.0, 82.0, 4.0, 0.47),
            (236.0, 60.0, 5.8, 0.9),
        ] {
            let u = t - delay;
            if (0.0..1.1).contains(&u) {
                let k = u / 1.1;
                let x = x + 4.0 * (1.0 - k) * (k * 5.3).sin();
                let y = y + 23.0 * (1.0 - k * k);
                let r = r * (0.28 + 0.72 * k.sqrt());
                p = p
                    .global_alpha(ease(k * 4.0))
                    .fill_color(rgba(0x9cdedc5a))
                    .stroke_color(rgba(0x47878de0))
                    .begin_path()
                    .arc(x, y, r, 0.0, TAU)
                    .fill()
                    .stroke()
                    .stroke_color(rgba(0xffffffff))
                    .begin_path()
                    .arc(x, y, r * 0.7, 3.4, 4.6)
                    .stroke();
            } else if (1.1..2.2).contains(&u) {
                let k = 1.0 - (1.0 - (u - 1.1) / 1.1).powi(2);
                let w = r + 33.0 * k;
                p = wave(p, x, y, w, w * 0.43, 0.85 * (1.0 - k));
            }
        }
        return p;
    }
    let count = match s.phase {
        Phase::Failed | Phase::ProtectedOffline => 0,
        Phase::Connected => 2,
        Phase::Off => s.diving,
        _ => 1,
    };
    for i in 0..count {
        let head = s.head(i, now);
        let t = if i == 1 && s.diving == 0 {
            (t - 0.48).max(0.)
        } else {
            t
        };
        let fade = if s.diving > 0 {
            1.0 - ease(t / 0.94)
        } else if i == 0 {
            ease(age(now, s.surfaced) / 0.78)
        } else {
            ease(t / 0.78)
        };
        let reaction = s.reaction.filter(|r| r.fish == i);
        let touch = age(now, reaction.map(|r| r.at));
        let jump = reaction.is_some_and(|r| r.jump);
        let lift = if jump {
            (PI * ((touch - 0.26) / 0.72).clamp(0.0, 1.0)).sin()
        } else {
            0.0
        };
        let (x, y) = orbit(i, head - 35.0);
        if lift > 0.0 {
            p = p
                .save()
                .translate(x, y + 6.0 * lift)
                .scale(1.0, 0.18)
                .global_alpha(lift * 0.13)
                .fill_color(rgba(0x22383dff))
                .begin_path()
                .arc(0.0, 0.0, 28.0, 0.0, TAU)
                .fill()
                .restore();
        }
        let ripple = if i == 0 {
            t.min(age(now, s.reopened))
        } else {
            t
        };
        for u in [ripple, if jump { touch - 0.98 } else { 10.0 }] {
            if (0.0..1.05).contains(&u) {
                let k = 1.0 - (1.0 - u / 1.05).powi(2);
                p = wave(p, x, y, 5.0 + 45.0 * k, 3.0 + 18.0 * k, (1.0 - k) * 0.7);
            }
        }
        if jump {
            for u in [touch - 0.26, touch - 0.98] {
                if !(0.0..0.62).contains(&u) {
                    continue;
                }
                let k = u / 0.62;
                p = p.global_alpha(1.0 - k * k).fill_color(rgba(0x488189ed));
                for n in 0..7 {
                    let a = n as f32 * 2.4;
                    let r = 16.0 + (n * 7 % 27) as f32;
                    let v = y + k * a.sin() * r * 0.4 - 4.0 * k * (1.0 - k) * (12.0 + r * 0.45);
                    p = p
                        .begin_path()
                        .arc(x + a.cos() * k * r, v, 1.9 - 1.5 * k, 0.0, TAU)
                        .fill();
                }
            }
        }
        if fade <= 0.0 {
            continue;
        }
        let charge = if jump {
            ease(touch / 0.26) * (1.0 - ease((touch - 0.26) / 0.2))
        } else {
            0.0
        };
        let lean = if jump {
            -13.0 * charge + 7.0 * lift
        } else {
            17.0 * (TAU * (touch / 1.35).min(1.0)).sin() * (1. - ease(touch / 1.35))
        };
        let power = (1.0 - ease((t - 2.3) / 1.35)).max(1.0 - ease((touch - 0.6) / 0.85));
        let phase = (7.6 * t).min(10.0 * touch) + 2.0 * i as f32;
        let size = (if i == 0 { 1.0 } else { 0.83 }) * (0.7 + 0.3 * fade);
        if power > 0.01 {
            p = p
                .global_alpha(power * fade * 0.57)
                .stroke_color(rgba(0x488189ff))
                .line_width(1.0)
                .begin_path();
            for k in 0..21 {
                let tail = k as f32 / 20.0;
                let q = head - size * (92.0 + 56.0 * tail);
                let (x, y) = orbit(i, q);
                let (u, v) = orbit(i, q + 1.0);
                let angle = (v - y).atan2(u - x);
                for side in [-1.0, 1.0] {
                    let offset = side * (8.0 + 8.0 * tail) + 6.0 * (phase - 6.4 - 3.4 * tail).sin();
                    let (x, y) = (x - angle.sin() * offset, y + angle.cos() * offset);
                    p = p.move_to(x, y).line_to(x + 1.85 - 1.3 * tail, y + 0.35);
                }
            }
            p = p.stroke();
        }
        let red = if night { 0xff693bff } else { 0xed421bff };
        let ink = if night { 0xb6dcd9ff } else { 0x18353fff };
        let (main, accent) = if i == 0 { (red, ink) } else { (ink, red) };
        // Batch the tiny monospace strokes by ink. Rotating DirectWrite text
        // on every frame otherwise fills the glyph cache at every angle.
        let mut paths = [Vec::new(), Vec::new(), Vec::new()];
        let mut eyes = [(0.0, 0.0); 2];
        for (j, run) in SCALES.iter().enumerate() {
            let w = j as f32 / (SCALES.len() - 1) as f32;
            let q = head - w * 99.0 * size;
            let (mut x, mut y) = orbit(i, q);
            let (ax, ay) = orbit(i, q + 1.0);
            let angle = (ay - y).atan2(ax - x);
            let bend = 4.4 * (5.4 * w - 1.1).sin()
                + power * (1.0 + 9.6 * w * w) * (phase - 6.4 * w).sin()
                + lean * (w * 3.6).sin();
            x += -angle.sin() * bend + lift * 14.0;
            y += angle.cos() * bend + charge * 4.0 + 9.0 * (1.0 - fade);
            // Shorten the leap on the far bank before placing the scales,
            // leaving room for the fins instead of flattening the fish.
            y -= lift * (32.0 + 6.0 * (4.0 * w).sin()).min((y - 16.0).max(0.0));
            let cross = |v: f32| {
                let y = y + angle.cos() * v * size;
                let y = if y < 14.0 {
                    14.0 - 11.0 * ((14.0 - y) / 11.0).tanh()
                } else if y > 132. {
                    132. + 9. * ((y - 132.) / 9.).tanh()
                } else {
                    y
                };
                (x - angle.sin() * v * size, y)
            };
            if j == 4 {
                eyes = [cross(-9.0), cross(9.0)];
            }
            for (k, ch) in run.bytes().enumerate() {
                let (x, y) = cross((k as f32 - (run.len() - 1) as f32 * 0.5) * 2.72);
                let index = match ch {
                    b' ' => continue,
                    b'.' | b':' => 2,
                    b'X' => 1,
                    _ => 0,
                };
                let path = &mut paths[index];
                let mut line = |dx: f32, dy: f32| {
                    path.push(PathOp::MoveTo(Const(x - dx * size), Const(y - dy * size)));
                    path.push(PathOp::LineTo(Const(x + dx * size), Const(y + dy * size)));
                };
                match ch {
                    b'/' => line(0.83, -1.1),
                    b'\\' => line(0.83, 1.1),
                    b'.' => line(0.47, 0.0),
                    b':' => line(0.0, 0.87),
                    b'+' => {
                        line(1.10, 0.0);
                        line(0.0, 1.1);
                    }
                    _ => {
                        line(0.87, 0.94);
                        line(0.87, -0.94);
                    }
                }
            }
        }
        p = p
            .global_alpha(if i == 0 { fade } else { fade * 0.79 })
            .line_width(1.2);
        for (path, hue) in paths
            .into_iter()
            .zip([main, accent, (ink & 0xffffff00) | 0x8c])
        {
            p = p.stroke_color(rgba(hue)).stroke_path(&path.into());
        }
        for (x, y) in eyes {
            p = p
                .fill_color(rgba(0xfffdf7ff))
                .begin_path()
                .arc(x, y, 1.8, 0.0, TAU)
                .fill()
                .fill_color(rgba(0x132e34ff))
                .begin_path()
                .arc(x, y, 1.2, 0.0, TAU)
                .fill();
        }
    }
    p
}

#[rustfmt::skip]
const SCALES: &[&str] = &[
    "+x", "/xx\\", ":xxxx:", "/xxxxx\\", "+xxxxxx+", "+xxxxx+x", "x+xxx+:x", ":X+xx:..X",
    "/XX.:+:.X", "x/::++:.\\x", "/x/:+xxx+:\\x\\", "//+:xxxx+x\\\\", "/+:xxxx.:+\\", "+/:.xxxX:+/",
    "x:+xxXX+", "+:xxXX+", ":.xXX:", "x.:+:x", "+x:x+", ":xxx:", "xxx+", "+:x+", "x+X", "+xX",
    "+:+", "xx", "+x", "xx", "/xx", "/xx\\", "//xx\\", "+/xx+\\", "/+xx+x\\", "x/+x x+\\x", "/+x: :X+\\",
    "/x+   +x\\", "x+/   \\+x", "/+     +x\\", "x:      +x", "/        +",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_new_connection_starts_the_staggered_swim() {
        let now = Instant::now();
        let off = Scene::enter(None, Phase::Off, false, now);
        let connected = Scene::enter(Some(off), Phase::Connected, false, now);
        let early = now + Duration::from_millis(350);
        assert!(connected.head(0, early) > connected.head(0, now));
        assert_eq!(connected.head(1, early), connected.head(1, now));
        let settled = now + Duration::from_secs(5);
        assert!(!connected.active(settled));
        let reopened = Scene::enter(None, Phase::Connected, false, now);
        assert!(reopened.active(now));
        assert!(!reopened.active(now + Duration::from_millis(1100)));
        for i in 0..2 {
            assert_eq!(reopened.head(i, now), connected.head(i, settled));
        }
        assert!(!Scene::enter(Some(off), Phase::Connected, true, now).active(now));
        let paused = Scene::enter(Some(connected), Phase::ProtectedOffline, false, settled);
        assert!(!paused.active(settled));
        let stopped = Scene::enter(Some(paused), Phase::Off, false, settled);
        assert_eq!(stopped.diving, 0);
    }
}
