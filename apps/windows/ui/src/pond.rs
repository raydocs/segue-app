//! Decoration only. The switch is a sibling, never an ancestor of the fish.

use std::f32::consts::{PI, TAU};
use std::time::{Duration, Instant};

use nsh_core::canvas::{Num::Const, PathOp};
use nsh_core::element::desktop::current_window;
use nsh_core::prelude::*;
use segue_client::Phase;

#[derive(Clone, Copy, PartialEq)]
struct Reaction {
    at: Instant,
    fish: usize,
    toward: (f32, f32),
    jump: Option<Instant>,
}

#[derive(Clone, Copy, PartialEq)]
struct Scene {
    phase: Phase,
    start: Option<Instant>,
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
        // Reopening a confirmed connection shows the resting pair immediately.
        let animate = match phase {
            Phase::Connected => previous.is_some_and(|old| old.phase != phase),
            Phase::Off | Phase::Connecting | Phase::ProtectedOffline => true,
            _ => false,
        };
        Self {
            phase,
            start: (animate && !reduced).then_some(now),
            reaction: None,
            ripple: None,
        }
    }

    fn active(self, now: Instant) -> bool {
        self.start.is_some_and(|start| {
            let t = age(now, Some(start));
            match self.phase {
                Phase::Connecting | Phase::ProtectedOffline => true,
                Phase::Off => t < 3.1,
                _ => t < 2.2,
            }
        }) || self
            .ripple
            .is_some_and(|(at, _, _)| age(now, Some(at)) < 0.9)
            || self
                .reaction
                .is_some_and(|r| age(now, Some(r.jump.unwrap_or(r.at))) < 1.8)
    }

    fn nearest(self, now: Instant, x: f32, y: f32) -> (usize, f32) {
        let mut hit = (0, f32::INFINITY);
        for i in 0..2 {
            let pose = self.pose(i, now);
            for k in 0..=18 {
                let (u, v) = pose.spine(k as f32 / 18.);
                let distance = (x - u).hypot(y - v);
                if distance < hit.1 {
                    hit = (i, distance);
                }
            }
        }
        hit
    }

    fn pose(self, fish: usize, now: Instant) -> Pose {
        let r = self.reaction.filter(|r| r.fish == fish);
        Pose {
            fish,
            swim: age(now, self.start) - fish as f32 * 0.42,
            turn: age(now, r.map(|r| r.at)),
            toward: r.map_or((0., 0.), |r| r.toward),
            leap: age(now, r.and_then(|r| r.jump)),
        }
    }
}

struct Pose {
    fish: usize,
    swim: f32,
    turn: f32,
    toward: (f32, f32),
    leap: f32,
}

impl Pose {
    fn lift(&self) -> f32 {
        (PI * ((self.leap - 0.2) / 0.68).clamp(0., 1.))
            .sin()
            .max(0.)
    }

    // w runs from nose to tail. A bend travels down the spine; it never
    // changes the resting path, even after repeated clicks on the same fish.
    fn spine(&self, w: f32) -> (f32, f32) {
        let (mut x, mut y) = if self.fish == 0 {
            (
                128. - 91. * w - 5. * (PI * w).sin(),
                39. + 60. * w - 10. * (TAU * w).sin(),
            )
        } else {
            (
                264. - 80. * w + 5. * (PI * w).sin(),
                101. - 48. * w + 10. * (TAU * w + 0.65).sin(),
            )
        };
        let swim = self.swim.max(0.);
        let arrive = 1. - ease(swim / 1.65);
        x -= 26. * arrive;
        y += arrive * (5. + 8. * w * (8. * swim - 5. * w).sin());

        let a = self.turn - 0.32 * w;
        let look = ease(a / 0.23) * (1. - ease((a - 0.42) / 0.65));
        x += self.toward.0 * look * (1. - w);
        y += self.toward.1 * look * (1. - w);
        y += 9. * w * look * (6. * a - 2. * w).sin();

        let b = self.leap - 0.18 * w;
        let flick = ease(b / 0.2) * (1. - ease((b - 0.55) / 0.93));
        x += 18. * flick;
        y += (4. + 10. * w * (10. * b - 3. * w).sin()) * flick;
        y -= self.lift() * (21. + 12. * (PI * w).sin());
        (x, y)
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
    let hover = stored(None::<Spawned<()>>);
    let cancel_hover = move || {
        if let Some(task) = hover.with(Option::take) {
            task.cancel();
        }
    };
    effect(move || {
        let next = visible
            .get()
            .map(|p| Scene::enter(scene.get_untracked(), p, reduce_motion(), Instant::now()));
        cancel_hover();
        ready.with(|v| *v = true);
        scene.set(next);
    });
    // Only the submerged shadow loops. Hiding or reducing
    // motion cancels even a sleeping tick.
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
                let interval = match s.phase {
                    Phase::Connecting | Phase::ProtectedOffline => 83,
                    _ => 33,
                };
                while s.active(Instant::now()) {
                    timer(Duration::from_millis(interval)).await;
                    frame.set(Instant::now());
                }
            });
            clock.with(|c| *c = Some(task));
        }
    });
    let react = move |x: f32, y: f32, jump: bool| {
        let Some(mut s) = scene.get_untracked() else {
            return;
        };
        if reduce_motion() || !matches!(s.phase, Phase::Off | Phase::Connected) {
            return;
        }
        let now = Instant::now();
        if ((x - 174.) / 152.).hypot((y - 72.) / 68.) > 1. {
            ready.with(|v| *v = true);
            return;
        }
        if s.phase == Phase::Connected {
            let (fish, distance) = s.nearest(now, x, y);
            if !jump && distance > 18. {
                return;
            }
            if s.reaction.is_some_and(|r| age(now, r.jump) < 1.8) {
                return;
            }
            if distance <= 18. {
                let (u, v) = s.pose(fish, now).spine(0.);
                let len = (x - u).hypot(y - v).max(12.);
                let mut reaction = s
                    .reaction
                    .filter(|r| r.fish == fish && age(now, Some(r.at)) < 1.4)
                    .unwrap_or(Reaction {
                        at: now,
                        fish,
                        toward: (10. * (x - u) / len, 10. * (y - v) / len),
                        jump: None,
                    });
                if jump && distance <= 13. {
                    reaction.jump = Some(now);
                }
                s.reaction = Some(reaction);
            }
        }
        ready.with(|v| *v = false);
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
            .on_mouse_leave(move |_: &MouseEvent| {
                cancel_hover();
                ready.with(|v| *v = true);
            })
            .on_mouse_move(move |e: &MouseEvent| {
                cancel_hover();
                let Some(s) = scene.get_untracked() else {
                    return;
                };
                if reduce_motion() || s.phase != Phase::Connected {
                    return;
                }
                let (x, y) = (e.position.x.0, e.position.y.0);
                let (_, distance) = s.nearest(Instant::now(), x, y);
                if distance > 32. {
                    ready.with(|v| *v = true);
                } else if distance <= 18. && ready.with(|v| *v) {
                    // Passing through on the way to a control does not start a turn.
                    let task = spawn(async move {
                        timer(Duration::from_millis(150)).await;
                        react(x, y, false);
                    });
                    hover.with(|h| *h = Some(task));
                }
            })
            .on_mouse_up(move |e: &MouseEvent| {
                if e.button == Some(MouseButton::Left) {
                    cancel_hover();
                    react(e.position.x.0, e.position.y.0, true);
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

// A single muted silhouette passes under the ripples while the service
// is connecting. It has no eyes, markings, or interaction of its own.
fn submerged(mut p: Painter, t: f32, night: bool) -> Painter {
    p = p
        .stroke_color(rgba(if night { 0x9edcd959 } else { 0x34747c50 }))
        .line_width(1.6)
        .begin_path();
    for j in 0..36 {
        let w = j as f32 / 35.;
        let a = t * 0.65 - 0.85 * w;
        let x = 174. - 101. * a.cos();
        let y = 72. - 39. * a.sin() + w * w * 6. * (t * 4. - 6. * w).sin();
        let angle = (-39. * a.cos()).atan2(101. * a.sin());
        let radius = 1. + 8. * (PI * (w / 0.7).min(1.)).sin() + 7. * ease((w - 0.76) / 0.24);
        let (u, v) = (-radius * angle.sin(), radius * angle.cos());
        p = p.move_to(x - u, y - v).line_to(x + u, y + v);
    }
    p.stroke()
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
            if z > 1.0 || (x * 4.5 + b).sin() + (x * 0.061 + b * 3.5).cos() < 0.25 {
                continue;
            }
            let (x, y) = (156.0 + x, 72.0 + y);
            p = p.move_to(x, y).line_to(x + 1.4 + (x * y).sin(), y + 0.35);
        }
    }
    p = wave(p.stroke(), 160.0, 72.0, 84.0, 38.0, 0.32);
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
    if matches!(s.phase, Phase::Connecting | Phase::ProtectedOffline) {
        return submerged(p, t, night);
    }
    if let Some((at, x, y)) = s.ripple {
        let elapsed = age(now, Some(at));
        for u in [elapsed, elapsed - 0.16] {
            if (0.0..0.72).contains(&u) {
                let k = u / 0.72;
                let r = 3. + 36. * (1. - (1. - k).powi(2));
                p = p
                    .save()
                    .translate(x, y)
                    .scale(1., 0.51)
                    .stroke_color(rgba(if night { 0x99efebff } else { 0x227d81ff }))
                    .line_width(1.35)
                    .global_alpha(0.78 * (1. - k))
                    .begin_path()
                    .arc(0., 0., r, 0.2, 2.8)
                    .stroke()
                    .begin_path()
                    .arc(0., 0., r, 3.2, 6.1)
                    .stroke()
                    .restore();
            }
        }
    }
    if s.phase == Phase::Off {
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
                .global_alpha(ease(t / 0.25))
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
    if s.phase != Phase::Connected {
        return p;
    }
    for i in 0..2 {
        let pose = s.pose(i, now);
        let fade = ease(pose.swim / 0.62);
        if fade <= 0. {
            continue;
        }
        let lift = pose.lift();
        let size = if i == 0 { 1.0 } else { 0.83 };
        let (x, y) = pose.spine(0.34);
        if lift > 0. {
            p = p
                .save()
                .translate(x - 4. * lift, y + 45. * lift)
                .rotate(if i == 0 { -0.36 } else { 0.46 })
                .scale(1., 0.28)
                .global_alpha(lift * 0.24)
                .fill_color(rgba(if night { 0x030c10ff } else { 0x24444bff }))
                .begin_path()
                .arc(0., 0., 29. * size, 0., TAU)
                .fill()
                .restore();
        }
        for u in [pose.swim, pose.leap - 0.88] {
            if (0.0..0.9).contains(&u) {
                let k = 1. - (1. - u / 0.9).powi(2);
                p = wave(p, x, y, 7. + 43. * k, 3. + 17. * k, (1. - k) * 0.85);
            }
        }
        let red = if night { 0xff693bff } else { 0xed421bff };
        let ink = if night { 0xb6dcd9ff } else { 0x18353fff };
        let (main, accent) = if i == 0 { (red, ink) } else { (ink, red) };
        // Batch the tiny monospace strokes by ink. Rotating DirectWrite text
        // on every frame otherwise fills the glyph cache at every angle.
        let mut paths = [Vec::new(), Vec::new(), Vec::new()];
        let mut eyes = [(0.0, 0.0); 2];
        for (j, run) in SCALES.iter().enumerate() {
            let t = j as f32 / (SCALES.len() - 1) as f32;
            // Place more scales on the long, sloping middle of the S.
            let w = t + 0.038 * (TAU * t).sin();
            let (x, y) = pose.spine(w);
            let (ax, ay) = pose.spine(w - 0.01);
            let angle = (ay - y).atan2(ax - x);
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
    fn only_verified_connections_surface_the_pair() {
        let now = Instant::now();
        let off = Scene::enter(None, Phase::Off, false, now);
        let connected = Scene::enter(Some(off), Phase::Connected, false, now);
        let early = now + Duration::from_millis(350);
        assert!(connected.pose(0, early).swim > 0.);
        assert!(connected.pose(1, early).swim < 0.);
        let settled = now + Duration::from_secs(5);
        assert!(!connected.active(settled));
        let reopened = Scene::enter(None, Phase::Connected, false, now);
        assert!(!reopened.active(now));
        let pair = draw(reopened, now, false).finish();
        assert_eq!(pair, draw(connected, settled, false).finish());
        for phase in Phase::ALL {
            let reduced = Scene::enter(Some(connected), phase, true, now);
            assert!(!reduced.active(now));
            let drawing = draw(reduced, now, false).finish();
            assert_eq!(drawing == pair, phase == Phase::Connected);
            let next = Scene::enter(Some(connected), phase, false, now);
            let retrying = matches!(phase, Phase::Connecting | Phase::ProtectedOffline);
            assert_eq!(next.active(settled), retrying);
            if retrying {
                assert_ne!(
                    draw(next, now, false).finish(),
                    draw(next, settled, false).finish()
                );
            } else if !matches!(phase, Phase::Off | Phase::Connected) {
                assert_eq!(draw(next, now, false).finish(), Painter::new().finish());
            }
        }
    }

    #[test]
    fn the_head_leads_the_tail_and_both_fish_return_to_rest() {
        let now = Instant::now();
        let pond = Scene::enter(None, Phase::Connected, false, now);
        for fish in 0..2 {
            let mut touched = pond;
            touched.reaction = Some(Reaction {
                at: now,
                fish,
                toward: (3., 8.),
                jump: Some(now + Duration::from_millis(400)),
            });
            let before = pond.pose(fish, now);
            let turning = touched.pose(fish, now + Duration::from_millis(100));
            assert_ne!(before.spine(0.), turning.spine(0.));
            assert_eq!(before.spine(1.), turning.spine(1.));
            let settled = now + Duration::from_secs(3);
            assert!(!touched.active(settled));
            assert_eq!(
                draw(pond, now, false).finish(),
                draw(touched, settled, false).finish()
            );
        }
    }
}
