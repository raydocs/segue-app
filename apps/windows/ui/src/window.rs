//! Tray panel. The core owns protection and account state; only form input,
//! disclosures and confirmations live in the window.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nsh_base::{checkbox, input, switch};
use nsh_core::Checked;
use nsh_core::desktop::WindowFrame;
use nsh_core::element::Composition;
use nsh_core::element::desktop::{current_window, displays};
use nsh_core::prelude::*;
use segue_app_core::account::{DeviceView, Entitlement};
use segue_app_core::app::{App, Screen};
use segue_app_core::model::{Tone, View as CoreView, node_name};
use segue_client::Phase;

use crate::ui::{self, Kind, Tint};
use crate::{backend, pond};

/// Runs a core action off the engine thread and shows the screen it ends on.
fn act<Fut>(screen: Signal<Screen>, f: impl FnOnce(Arc<App>) -> Fut)
where
    Fut: Future<Output = CoreView> + Send + 'static,
{
    let core = backend::core();
    let work = f(Arc::clone(&core));
    backend::run(async move { core.screen(work.await) }, move |s| {
        screen.set(s)
    });
}

/// A sync core action (no pipe call): its screen at once.
fn now(screen: Signal<Screen>, f: impl FnOnce(&App) -> CoreView) {
    let core = backend::core();
    screen.set(core.screen(f(&core)));
}

/// Quits the tray app only. Protection stays as the service holds it.
pub fn quit_app() {
    backend::core().telemetry().clear_running_marker();
    nsh_core::element::desktop::quit();
}

pub fn panel(
    screen: Signal<Screen>,
    anchor: Signal<Option<Bounds<Points>>>,
    control: Control,
) -> impl IntoElement {
    let tint = computed(move || screen.with(|s| Tint::for_view(&s.view)));
    let pending = signal(None::<u64>);
    let quitting = signal(false);
    let confirming = move || {
        pending.get_untracked().is_some()
            || quitting.get_untracked()
            || screen.with_untracked(|s| s.view.restore_confirm)
    };
    let popup = current_window();
    on_key("escape", move |_| {
        if quitting.get_untracked() {
            quitting.set(false);
        } else if pending.get_untracked().is_some() {
            pending.set(None);
        } else if screen.with_untracked(|s| s.view.restore_confirm) {
            now(screen, App::cancel_restore);
        } else {
            popup.hide();
        }
    });
    let win = current_window();
    let popup = win.clone();
    win.on_focus_change(move |focused| {
        if focused || confirming() {
            return;
        }
        // Let tray clicks and native menus finish transferring focus first.
        let popup = popup.clone();
        spawn(async move {
            timer(Duration::from_millis(180)).await;
            if !confirming()
                && popup.state().is_some_and(|s| s.visible && !s.focused)
                && !own_popup()
            {
                popup.hide();
            }
        });
    });
    let content_height = signal(0.0_f32);
    effect(move || {
        let Some(state) = win.state() else { return };
        let content = content_height.get();
        if !state.visible || state.minimized || content == 0.0 {
            return;
        }
        let icon = anchor.get();
        let monitors = displays();
        let Some(d) = monitors
            .iter()
            .find(|d| icon.is_some_and(|i| d.bounds.contains(&i.origin)))
            .or_else(|| monitors.iter().find(|d| Some(d.id) == state.display))
            .or_else(|| monitors.first())
        else {
            return;
        };
        let target = placement(d.visible_bounds, icon, content);
        let b = state.bounds;
        if (b.size.height.0 - target.size.height.0).abs() >= 1.0
            || (b.size.width.0 - target.size.width.0).abs() >= 1.0
            || (b.origin.x.0 - target.origin.x.0).abs() >= 1.0
            || (b.origin.y.0 - target.origin.y.0).abs() >= 1.0
        {
            win.set_bounds(WindowFrame {
                x: Some(target.origin.x),
                y: Some(target.origin.y),
                width: Some(target.size.width),
                height: Some(target.size.height),
                ..Default::default()
            });
        }
    });
    scroll().flex_1().bg(ui::bg).child(
        view()
            .on_layout(move |b: &Bounds<Points>| content_height.set(b.size.height.0.ceil()))
            .text_color(ui::fg)
            .child(hero(screen, tint, control))
            .child(confirm(screen, tint))
            .child(alert(screen, tint, control))
            .child(conflict(screen, tint))
            .child(dead_proxy(screen, tint))
            .child(update(screen, tint))
            .child(
                view()
                    .px(px(18.0))
                    .style_when(
                        move || screen.with(|s| s.view.restore_confirm),
                        |st| st.hidden(),
                    )
                    .child(exits(screen))
                    .child(account(screen, tint, pending))
                    .child(diagnostics(screen, tint)),
            )
            .child(footer(screen, tint, quitting)),
    )
}

// NSH supplies both rectangles in logical points, including on mixed-DPI desktops.
fn placement(area: Bounds<Points>, icon: Option<Bounds<Points>>, content: f32) -> Bounds<Points> {
    let left = area.origin.x.0 + 8.;
    let top = area.origin.y.0 + 8.;
    let w = (area.size.width.0 - 16.).clamp(1., 348.);
    let h = (area.size.height.0 - 16.).clamp(1., content.min(560.));
    let right = (left + area.size.width.0 - 16. - w).max(left);
    let bottom = (top + area.size.height.0 - 16. - h).max(top);
    let x = icon.map_or(right, |i| {
        (i.origin.x.0 + (i.size.width.0 - w) / 2.).clamp(left, right)
    });
    let y = if icon.is_some_and(|i| i.origin.y.0 < top) {
        top
    } else {
        bottom
    };
    Bounds {
        origin: point(px(x.round()), px(y)),
        size: size(px(w), px(h)),
    }
}

fn own_popup() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetForegroundWindow, GetWindowThreadProcessId,
        };
        let mut pid = 0;
        // SAFETY: the OS writes one DWORD to this stack slot; no handles are retained.
        unsafe {
            GetWindowThreadProcessId(GetForegroundWindow(), &mut pid);
        }
        pid == std::process::id()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn needs_login(s: &Screen) -> bool {
    s.account.configured && !s.account.signed_in && !s.view.switch_on
}

#[derive(Clone, Copy, PartialEq)]
enum Request {
    Idle,
    Connecting,
    Cancelling,
    Disconnecting,
}

fn hero(screen: Signal<Screen>, tint: Memo<Tint>, control: Control) -> impl IntoElement {
    let request = control.request;
    let phase = computed(move || {
        screen.with(|s| {
            if needs_login(s)
                || s.view.restore_confirm
                || s.view.phase == Phase::Preparing
                || (s.view.phase == Phase::Failed && s.view.switch_disabled && !s.view.busy)
            {
                None
            } else if matches!(request.get(), Request::Connecting | Request::Cancelling) {
                Some(Phase::Connecting)
            } else if tint.get() == Tint::Red {
                Some(Phase::Failed)
            } else {
                Some(s.view.phase)
            }
        })
    });
    let expanded = move || phase.get().is_some();
    let offline = move || phase.get() == Some(Phase::ProtectedOffline);
    let status_color = move || {
        ui::accent(if control.pending() {
            Tint::Amber
        } else {
            tint.get()
        })
    };
    view()
        .px(px(18.0))
        .py(px(12.0))
        .gap(px(12.0))
        .style_when(expanded, |s| s.gap(px(0.0)))
        .border_b_1()
        .border_color(ui::hairline)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(6.0))
                .h(px(22.0))
                .child(pond::waves())
                .child(
                    text("Segue")
                        .flex_1()
                        .font_weight(FontWeight::BOLD)
                        .text_size(px(16.0)),
                )
                .child(
                    view()
                        .size(px(7.0))
                        .rounded_full()
                        .bg(status_color)
                        .accessibility_elements_hidden(true),
                )
                .child(
                    text(move || control.chip())
                        .style_when(
                            move || {
                                !screen.with(|s| s.view.ai_unconfirmed || s.view.route_blocked)
                                    && (offline()
                                        || phase.get() == Some(Phase::Connected)
                                        || phase.get() == Some(Phase::Off))
                            },
                            |s| s.hidden(),
                        )
                        .text_size(px(12.0))
                        .text_color(status_color),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(10.0))
                .style_when(expanded, |s| s.flex_col_reverse().gap(px(0.0)))
                .child(
                    view()
                        .style_when(move || !expanded(), |s| s.flex_1())
                        .style_when(expanded, |s| s.items_center().w_full())
                        .min_w(px(0.0))
                        .gap(px(4.0))
                        .child(
                            text(move || match request.get() {
                                Request::Connecting if expanded() => {
                                    SharedString::from("正在连接…")
                                }
                                Request::Cancelling if expanded() => {
                                    SharedString::from("正在取消…")
                                }
                                Request::Disconnecting => SharedString::from("正在断开…"),
                                _ => SharedString::from(screen.with(|s| s.view.title.clone())),
                            })
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(21.0)),
                        )
                        .child(
                            text(move || {
                                SharedString::from(screen.with(|s| match request.get() {
                                    Request::Connecting if expanded() => "等待保护服务确认".into(),
                                    Request::Cancelling | Request::Disconnecting if expanded() => {
                                        "正在等待保护服务确认断开".into()
                                    }
                                    _ if needs_login(s) && s.view.phase == Phase::Off => {
                                        "登录后即可开启保护".into()
                                    }
                                    _ => s.view.subtitle.clone(),
                                }))
                            })
                            .style_when(expanded, |s| s.text_center())
                            .text_size(px(14.0))
                            .text_color(ui::muted),
                        ),
                )
                .child(
                    view()
                        .items_center()
                        .justify_center()
                        .style_when(expanded, |s| s.w(px(348.0)).h(px(144.0)))
                        .child(pond::water(phase))
                        .child(master_switch(screen, tint, phase, control))
                        .child(
                            ui::btn("重新检测", Kind::Accent, tint, move || {
                                control.recheck()
                            })
                            .w(px(96.))
                            .h(px(40.))
                            .rounded_full()
                            .disabled(move || control.pending() || control.disabled())
                            .style_when(
                                move || !screen.with(|s| s.view.route_blocked && !s.view.switch_on),
                                |s| s.hidden(),
                            ),
                        )
                        // Neither target overlaps the switch that returns on recovery.
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(68.0))
                                .style_when(move || !offline(), |s| s.hidden())
                                .child(
                                    ui::btn(
                                        move || {
                                            if screen.with(|s| s.view.route_blocked) {
                                                "重新检测"
                                            } else {
                                                "立即重试"
                                            }
                                        },
                                        Kind::Accent,
                                        tint,
                                        move || {
                                            if offline()
                                                && !control.pending()
                                                && !control.disabled()
                                            {
                                                if screen.with(|s| s.view.route_blocked) {
                                                    control.recheck();
                                                } else {
                                                    control.connect();
                                                }
                                            }
                                        },
                                    )
                                    .w(px(96.))
                                    .h(px(40.))
                                    .rounded_full()
                                    .disabled(move || control.pending() || control.disabled()),
                                )
                                .child(
                                    ui::btn("停止重试", Kind::Quiet, tint, move || {
                                        if offline() && !control.pending() {
                                            control.toggle();
                                        }
                                    })
                                    .w(px(96.))
                                    .h(px(40.))
                                    .rounded_full()
                                    .disabled(move || control.pending() || control.disabled()),
                                ),
                        ),
                ),
        )
}

fn disconnect(screen: Signal<Screen>, request: Signal<Request>) {
    let core = backend::core();
    backend::run(
        async move { core.screen(core.disconnect().await) },
        move |s| {
            screen.set(s);
            request.set(Request::Idle);
        },
    );
}

#[derive(Clone, Copy)]
pub struct Control {
    screen: Signal<Screen>,
    request: Signal<Request>,
    cancelled: Stored<Arc<AtomicBool>>,
}

impl Control {
    pub fn new(screen: Signal<Screen>) -> Self {
        Self {
            screen,
            request: signal(Request::Idle),
            cancelled: stored(Arc::new(AtomicBool::new(false))),
        }
    }

    pub fn pending(self) -> bool {
        self.request.get() != Request::Idle
    }

    pub fn chip(self) -> &'static str {
        match self.request.get() {
            Request::Connecting => "正在请求连接",
            Request::Cancelling => "正在取消",
            Request::Disconnecting => "正在断开",
            Request::Idle => self.screen.with(|s| s.view.chip),
        }
    }

    pub fn disabled(self) -> bool {
        match self.request.get() {
            Request::Connecting => self.screen.with(|s| s.view.restore_confirm),
            Request::Cancelling | Request::Disconnecting => true,
            Request::Idle => self
                .screen
                .with(|s| s.view.switch_disabled || needs_login(s) || s.account.working),
        }
    }

    pub fn action(self) -> &'static str {
        match self.request.get() {
            Request::Cancelling | Request::Disconnecting => "等待",
            Request::Connecting => "取消",
            Request::Idle => self.screen.with(|s| match s.view.phase {
                Phase::Connecting => "取消",
                Phase::ProtectedOffline => "停止重试",
                _ if s.view.switch_on => "断开",
                _ if s.view.route_blocked => "重新检测",
                _ => "连接",
            }),
        }
    }

    pub fn toggle(self) {
        if self.disabled() {
            return;
        }
        let Self {
            screen,
            request,
            cancelled,
        } = self;
        if request.get() == Request::Connecting {
            // A disarm must follow the arm reply, with its new generation.
            cancelled.with(|c| c.store(true, Ordering::Release));
            request.set(Request::Cancelling);
        } else if screen.with(|s| s.view.switch_on) {
            request.set(if screen.with(|s| s.view.phase == Phase::Connecting) {
                Request::Cancelling
            } else {
                Request::Disconnecting
            });
            disconnect(screen, request);
        } else if screen.with(|s| s.view.route_blocked) {
            self.recheck();
        } else {
            self.connect();
        }
    }

    fn recheck(self) {
        act(self.screen, |c| async move { c.recheck().await });
    }

    fn connect(self) {
        let Self {
            screen,
            request,
            cancelled,
        } = self;
        request.set(Request::Connecting);
        let cancelled = cancelled.with(|c| Arc::clone(c));
        cancelled.store(false, Ordering::Release);
        let core = backend::core();
        backend::run(
            async move {
                let view = core.connect_if(|| !cancelled.load(Ordering::Acquire)).await;
                core.screen(view)
            },
            move |s| {
                if request.get() == Request::Cancelling && s.view.phase != Phase::Off {
                    disconnect(screen, request);
                } else {
                    screen.set(s);
                    request.set(Request::Idle);
                }
            },
        );
    }
}

fn master_switch(
    screen: Signal<Screen>,
    tint: Memo<Tint>,
    phase: Memo<Option<Phase>>,
    control: Control,
) -> impl IntoElement {
    let expanded = move || phase.get().is_some();
    let primary = move || !screen.with(|s| s.view.switch_on) && phase.get() == Some(Phase::Off);
    let action = move || control.action();
    switch()
        .style_when(
            move || {
                phase.get() == Some(Phase::ProtectedOffline)
                    || screen.with(|s| s.view.route_blocked && !s.view.switch_on)
            },
            |s| s.hidden(),
        )
        .checked(move || screen.with(|s| s.view.switch_on))
        .disabled(move || control.disabled())
        .accessibility_label("AI 保护总开关")
        .accessibility_hint(move || SharedString::from(action()))
        .on_change(move |_: &bool| control.toggle())
        .flex_none()
        .style_when(expanded, |s| {
            s.size(px(52.0))
                .rounded_full()
                .border_1()
                .border_color(ui::cinnabar)
                .bg(move || {
                    if primary() {
                        ui::solid_red()
                    } else {
                        ui::porcelain()
                    }
                })
                .items_center()
                .justify_center()
        })
        .hover(|s| s.shadow_sm())
        .active(|s| s.opacity(0.78))
        .focus_visible(|s| {
            s.outline(px(2.0))
                .outline_offset(px(3.0))
                .outline_color(ui::fg)
        })
        .disabled_style(|s| s.opacity(0.5))
        .track_style(move |s| {
            s.w(px(46.0))
                .h(px(26.0))
                .p(px(2.0))
                .rounded_full()
                .border_1()
                .border_color(ui::muted)
                .bg(ui::surface)
                .style_when(expanded, |s| s.hidden())
                .checked(move |s| s.bg(move || ui::accent(tint.get())))
        })
        .thumb_style(|s| {
            s.size(px(20.0))
                .rounded_full()
                .bg(ui::white)
                .shadow_sm()
                .transition_transform()
                .checked(|s| s.translate_x(px(20.0)))
        })
        .child(
            text(action)
                .text_size(px(14.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || {
                    if primary() {
                        ui::white()
                    } else {
                        ui::cinnabar()
                    }
                })
                .style_when(move || !expanded(), |s| s.hidden()),
        )
}

// --- Banners ---------------------------------------------------------------

/// A band under the hero (`.alert`, `.update`, …).
fn band() -> View {
    view()
        .px(px(18.0))
        .py(px(9.0))
        .gap(px(6.0))
        .border_b_1()
        .border_color(ui::hairline)
        .bg(ui::surface)
}

fn conflict(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    band()
        .flex_row()
        .items_center()
        .min_h(px(61.))
        .style_when(
            move || {
                screen.with(|s| {
                    s.view.conflict.is_none()
                        || s.view.restore_confirm
                        || s.view.alert.as_ref().is_some_and(|a| a.danger)
                })
            },
            |st| st.hidden(),
        )
        .child(
            text(move || screen.with(|s| s.view.conflict.unwrap_or_default()))
                .flex_1()
                .min_w(px(0.))
                .text_size(px(13.))
                .text_color(ui::warning),
        )
        .child(
            ui::btn("重新检测", Kind::Plain, tint, move || {
                act(screen, |c| async move { c.recheck().await })
            })
            .disabled(move || screen.with(|s| s.view.busy))
            .style_when(
                move || screen.with(|s| !s.view.ai_unconfirmed),
                |s| s.hidden(),
            ),
        )
}

fn alert(screen: Signal<Screen>, tint: Memo<Tint>, control: Control) -> impl IntoElement {
    let a = move |f: fn(&segue_app_core::model::Alert) -> Option<String>| {
        move || screen.with(|s| s.view.alert.as_ref().and_then(f))
    };
    let offer = move |f: fn(&segue_app_core::model::Alert) -> bool| {
        move || !screen.with(|s| s.view.alert.as_ref().is_some_and(f))
    };
    let busy = move || control.pending() || screen.with(|s| s.view.busy || s.account.working);
    band()
        .style_when(
            move || {
                screen.with(|s| {
                    s.view.restore_confirm
                        || ((s.view.ai_unconfirmed || s.view.phase == Phase::ProtectedOffline)
                            && s.view
                                .alert
                                .as_ref()
                                .is_none_or(|a| !a.danger && a.notice.is_none()))
                        || s.view.alert.as_ref().is_none_or(|a| {
                            a.notice.is_none()
                                && a.warning.is_none()
                                && !a.offer_recheck
                                && !a.offer_reconnect
                                && !a.offer_restore
                        })
                })
            },
            |st| st.hidden(),
        )
        .style_when(
            move || screen.with(|s| s.view.alert.as_ref().is_some_and(|a| a.danger)),
            |st| st.bg(ui::alert_danger_bg),
        )
        .child(ui::line(a(|a| a.notice.clone()), 12.0, move || {
            ui::accent(tint.get())
        }))
        .child(ui::line(a(|a| a.warning.clone()), 12.0, ui::warning))
        .child(ui::line(
            a(|a| {
                a.error.as_deref().map(|message| {
                    message
                        .strip_suffix('）')
                        .and_then(|m| m.rsplit_once('（'))
                        .map_or(message, |(text, _)| text)
                        .to_owned()
                })
            }),
            13.,
            ui::danger,
        ))
        .child(
            ui::actions()
                .child(
                    ui::btn("重新连接", Kind::Accent, tint, move || {
                        control.connect()
                    })
                    .disabled(busy)
                    .style_when(offer(|a| a.offer_reconnect), |s| s.hidden()),
                )
                .child(
                    ui::btn("重新检测", Kind::Accent, tint, move || {
                        act(screen, |c| async move { c.recheck().await })
                    })
                    .disabled(busy)
                    .style_when(offer(|a| a.offer_recheck), |s| s.hidden()),
                )
                .child(
                    ui::btn("导出诊断包", Kind::Plain, tint, move || export(screen))
                        .disabled(busy)
                        .style_when(offer(|a| a.offer_export && !a.danger), |s| s.hidden()),
                )
                .child(
                    ui::btn("急救恢复网络", Kind::Danger, tint, move || {
                        now(screen, App::request_restore)
                    })
                    .disabled(busy)
                    .style_when(offer(|a| a.offer_restore), |s| s.hidden()),
                ),
        )
}

fn export(screen: Signal<Screen>) {
    act(screen, |c| async move { c.export_diagnostics().await });
}

fn dead_proxy(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let s = move || screen.with(|s| s.view.dead_proxy.clone());
    band()
        .flex_row()
        .items_center()
        .justify_between()
        .gap(px(10.0))
        .style_when(move || s().is_none(), |st| st.hidden())
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .child(ui::line(s, 12.0, ui::muted)),
        )
        .child(
            ui::btn("关闭失效代理", Kind::Accent, tint, move || {
                act(screen, |c| async move { c.clear_dead_proxy().await })
            })
            .disabled(move || screen.with(|s| s.view.busy)),
        )
}

/// A newer build from the release feed; it installs only on this click.
fn update(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let forced = move || screen.with(|s| s.update.as_ref().is_some_and(|u| u.forced));
    let title = move || {
        screen.with(|s| {
            s.update.as_ref().map(|u| {
                if u.forced {
                    format!("当前版本已停止支持，请更新到 Segue {}。", u.version)
                } else {
                    format!("Segue {} 可以更新了。", u.version)
                }
            })
        })
    };
    let installing = move || screen.with(|s| s.update.as_ref().is_some_and(|u| u.installing));
    band()
        .style_when(
            move || screen.with(|s| s.update.is_none()),
            |st| st.hidden(),
        )
        .child(
            text(move || SharedString::from(title().unwrap_or_default()))
                .text_size(px(12.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || {
                    if forced() {
                        ui::warning()
                    } else {
                        ui::accent(tint.get())
                    }
                }),
        )
        .child(ui::line(
            move || screen.with(|s| s.update.as_ref().and_then(|u| u.error.clone())),
            12.0,
            ui::danger,
        ))
        .child(
            ui::actions().child(
                ui::btn(
                    move || {
                        SharedString::from(if installing() {
                            "正在更新…"
                        } else {
                            "更新并重启"
                        })
                    },
                    Kind::Accent,
                    tint,
                    move || {
                        let core = backend::core();
                        backend::run(
                            async move { core.install_update().await },
                            move |relaunched| {
                                if relaunched {
                                    quit_app();
                                } else {
                                    let core = backend::core();
                                    screen.set(core.screen(core.view()));
                                }
                            },
                        );
                    },
                )
                .disabled(move || installing() || screen.with(|s| s.view.busy))
                .accessibility_hint(
                    "下载并校验签名后运行 Segue 安装程序，装好后自动重启 Segue；连接状态不变",
                ),
            ),
        )
}

fn confirm(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let busy = move || screen.with(|s| s.view.busy);
    band()
        .bg(ui::confirm_bg)
        .style_when(
            move || !screen.with(|s| s.view.restore_confirm),
            |st| st.hidden(),
        )
        .child(
            text(move || {
                if busy() {
                    "正在解除保护并恢复网络…"
                } else {
                    "恢复后将断开保护，AI 流量可能直连。"
                }
            })
            .text_size(px(13.0)),
        )
        .child(
            ui::actions()
                .child(
                    ui::btn("确认恢复网络", Kind::SolidDanger, tint, move || {
                        screen.update(|s| s.view.busy = true);
                        act(screen, |c| async move { c.confirm_restore().await })
                    })
                    .disabled(busy),
                )
                .child(
                    ui::btn("取消", Kind::Plain, tint, move || {
                        now(screen, App::cancel_restore)
                    })
                    .disabled(busy),
                ),
        )
}

/// A drawer's header: a button that says whether it is open.
fn drawer_head(
    open: Signal<bool>,
    content: impl IntoElement,
    label: impl Fn() -> SharedString + 'static,
) -> impl IntoElement {
    view()
        .role(AccessibilityRole::Button)
        .focusable(true)
        .on_press(move || open.update(|o| *o = !*o))
        .label(label)
        .accessibility_state(move || AccessibilityState {
            expanded: Some(open.get()),
            ..Default::default()
        })
        .flex_row()
        .items_center()
        .justify_between()
        .child(content)
        .child(
            text(move || if open.get() { "\u{e70e}" } else { "\u{e70d}" })
                .font_family("Segoe MDL2 Assets")
                .text_size(px(12.0))
                .accessibility_elements_hidden(true)
                .text_color(ui::subtle),
        )
}

/// The picker: `auto` first, then the kernel's exits, as on the Mac.
fn exits(screen: Signal<Screen>) -> impl IntoElement {
    let open = signal(false);
    let exit = move || SharedString::from(screen.with(|s| s.view.exit.clone()));
    ui::section()
        .style_when(move || screen.with(needs_login), |s| s.hidden())
        .child(drawer_head(
            open,
            view()
                .flex_row()
                .flex_1()
                .min_w(px(0.0))
                .items_center()
                .gap(px(12.0))
                .mr(px(10.0))
                .child(text("节点").text_size(px(13.0)).text_color(ui::muted))
                .child(
                    text(exit)
                        .flex_1()
                        .min_w(px(0.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(14.0))
                        .number_of_lines(1),
                ),
            move || SharedString::from(format!("节点 {}", exit())),
        ))
        .child(when(open, move || {
            let list = computed(move || {
                screen.with(|s| {
                    (
                        s.view.exits.clone(),
                        s.view.exit_choice.clone(),
                        s.view.exit_switchable,
                    )
                })
            });
            view()
                .gap(px(3.0))
                .mt(px(8.0))
                .role(AccessibilityRole::Radiogroup)
                .label("节点")
                .child(dynamic(move || {
                    let (names, choice, switchable) = list.get();
                    let mut rows = vec![exit_row(screen, open, "auto".into(), &choice, switchable)];
                    rows.extend(
                        names
                            .into_iter()
                            .map(|n| exit_row(screen, open, n, &choice, switchable)),
                    );
                    view().gap(px(3.0)).children(rows)
                }))
                .child(ui::line(
                    move || {
                        screen.with(|s| {
                            (!s.view.exit_switchable).then(|| "连接后可切换节点".to_owned())
                        })
                    },
                    12.0,
                    ui::subtle,
                ))
        }))
}

fn exit_row(
    screen: Signal<Screen>,
    open: Signal<bool>,
    id: String,
    choice: &str,
    switchable: bool,
) -> AnyElement {
    let chosen = choice == id;
    let automatic = id == "auto";
    let title = if automatic {
        "自动优选".to_owned()
    } else {
        node_name(&id).to_owned()
    };
    view()
        .focusable(switchable)
        .on_press(move || {
            if !switchable {
                return;
            }
            if chosen {
                open.set(false);
                return;
            }
            let id = id.clone();
            let core = backend::core();
            backend::run(
                async move {
                    let view = core.select_exit(&id).await;
                    (core.screen(view), id)
                },
                move |(s, id)| {
                    if s.view.exit_choice == id {
                        open.set(false);
                    }
                    screen.set(s);
                },
            );
        })
        .role(AccessibilityRole::Radio)
        .label(title.clone())
        .accessibility_state(AccessibilityState {
            checked: Some(if chosen {
                Checked::True
            } else {
                Checked::False
            }),
            disabled: !switchable,
            ..Default::default()
        })
        .flex_row()
        .justify_between()
        .items_center()
        .px(px(9.0))
        .py(px(6.0))
        .rounded(px(8.0))
        .border_1()
        .border_color(if chosen {
            ui::sel_border()
        } else {
            AdaptiveColor::TRANSPARENT
        })
        .bg(if chosen {
            ui::sel_bg()
        } else {
            AdaptiveColor::TRANSPARENT
        })
        .child(
            text(title)
                .text_size(px(12.0))
                .text_color(move || if switchable { ui::fg() } else { ui::subtle() }),
        )
        .child(automatic.then(|| text("推荐").text_size(px(12.0)).text_color(ui::muted)))
        .into_element()
}

// --- Account ---------------------------------------------------------------

/// A text field whose composition, when the focus leaves mid-composition,
/// is dropped as Notepad drops it, not committed as raw pinyin (`ce'shi`).
fn field(value: Signal<String>, placeholder: &'static str) -> nsh_core::element::Input {
    let composing = stored(false);
    let before = stored(String::new());
    // The composition that just ended, until the next turn: a blur in the
    // same turn means the focus move committed it.
    let just_ended = stored(None::<String>);
    input()
        .value(move || value.get())
        .on_change(move |t: &str| value.set(t.to_owned()))
        .on_composition_change(move |c: &Composition| {
            let was = composing.replace(c.composing);
            if c.composing && !was {
                before.replace(value.get_untracked());
            } else if !c.composing && was {
                just_ended.replace(Some(before.with(|b| b.clone())));
                set_timeout(Duration::ZERO, move || {
                    just_ended.replace(None);
                });
            }
        })
        .on_focus(crate::ime::field_focused)
        .on_blur(move || {
            if composing.replace(false) {
                value.set(before.with(|b| b.clone()));
            } else if let Some(b) = just_ended.replace(None) {
                value.set(b);
            }
        })
        .placeholder(placeholder)
        .label(placeholder)
        .submit_behavior(nsh_core::SubmitBehavior::Submit)
        .placeholder_color(|| color(ui::subtle()))
        .flex_1()
        .min_w(px(0.0))
        .text_size(px(12.0))
        .px(px(8.0))
        .py(px(4.0))
        .rounded(px(7.0))
        .border_1()
        .border_color(ui::hairline)
        .focus(|s| s.border_color(|| ui::accent(Tint::Blue)))
        .bg(ui::bg)
        .text_color(ui::fg)
}

// The core only sends the result when the request finishes. Lock the form
// immediately so an in-flight request cannot be edited or sent twice.
fn account_act<Fut>(screen: Signal<Screen>, f: impl FnOnce(Arc<App>) -> Fut)
where
    Fut: Future<Output = CoreView> + Send + 'static,
{
    if screen.with(|s| s.account.working) {
        return;
    }
    screen.update(|s| {
        s.account.working = true;
        s.account.error = None;
    });
    act(screen, f);
}

fn account(
    screen: Signal<Screen>,
    tint: Memo<Tint>,
    pending: Signal<Option<u64>>,
) -> impl IntoElement {
    let a = move |f: fn(&segue_app_core::account::AccountView) -> bool| {
        move || screen.with(|s| f(&s.account))
    };
    let signed_in = a(|a| a.signed_in);
    let working = a(|a| a.working);
    let locked = move || working() || (signed_in() && screen.with(|s| s.view.busy));
    let email = signal(String::new());
    let code = signal(String::new());
    let devices_open = signal(false);
    // Signing out closes the device list.
    effect(move || {
        if !signed_in() {
            devices_open.set(false);
            pending.set(None);
        }
    });
    let send_code = move || {
        let e = email.get_untracked();
        code.set(String::new());
        account_act(screen, |c| async move { c.start_sign_in(e).await });
    };
    let verify = move || {
        let v = code.get_untracked();
        code.set(String::new());
        account_act(screen, |c| async move { c.verify_code(v).await });
    };
    let plan = move || {
        screen.with(|s| {
            SharedString::from(match s.account.entitlement {
                Entitlement::PlanExpired => "套餐已过期".to_owned(),
                Entitlement::QuotaExhausted => "配额已用尽".to_owned(),
                Entitlement::Active => s.account.plan.clone().unwrap_or_default(),
            })
        })
    };
    let load = move || {
        pending.set(None);
        account_act(screen, |c| async move { c.load_devices().await });
    };
    let error_line = move || {
        ui::line(
            move || screen.with(|s| s.account.error.clone()),
            12.0,
            ui::danger,
        )
    };
    ui::section()
        .style_when(
            move || !screen.with(|s| s.account.configured),
            |s| s.hidden(),
        )
        .gap(px(7.0))
        .child(when(signed_in, move || {
            view()
                .child(
                    view()
                        .flex_row()
                        .gap(px(8.0))
                        .items_center()
                        .child(
                            text(move || {
                                SharedString::from(screen.with(|s| {
                                    s.account.email.clone().unwrap_or_else(|| "已登录".into())
                                }))
                            })
                            .flex_1()
                            .min_w(px(0.0))
                            .number_of_lines(1)
                            .text_size(px(13.0)),
                        )
                        .child(text(plan).text_size(px(12.0)).text_color(move || {
                            if screen.with(|s| s.account.entitlement == Entitlement::Active) {
                                ui::muted()
                            } else {
                                ui::warning()
                            }
                        }))
                        .child(
                            ui::btn(
                                move || {
                                    if devices_open.get() {
                                        "收起设备"
                                    } else {
                                        "我的设备"
                                    }
                                },
                                Kind::Link,
                                tint,
                                move || {
                                    devices_open.update(|o| *o = !*o);
                                    if devices_open.get_untracked() {
                                        load();
                                    }
                                },
                            )
                            .disabled(locked),
                        ),
                )
                // Keep failures above the scrollable list so stale rows never hide them.
                .child(error_line())
                .child(when(devices_open, move || devices(screen, tint, pending)))
                .child(when(
                    move || {
                        devices_open.get()
                            || screen.with(|s| {
                                s.account.error.is_some() || s.view.phase == Phase::Failed
                            })
                    },
                    move || {
                        ui::actions()
                            .mt(px(8.0))
                            .justify_between()
                            .child(
                                ui::btn("同步配置", Kind::Plain, tint, move || {
                                    account_act(screen, |c| async move {
                                        c.sync().await;
                                        c.view()
                                    });
                                })
                                .disabled(locked),
                            )
                            .child(
                                ui::btn("退出登录", Kind::Plain, tint, move || {
                                    account_act(screen, |c| async move { c.sign_out().await })
                                })
                                .disabled(locked),
                            )
                    },
                ))
        }))
        .child(when(
            move || !signed_in() && !screen.with(|s| s.account.awaiting_code),
            move || {
                view()
                    .gap(px(8.0))
                    .child(
                        text("邮箱登录")
                            .text_size(px(13.0))
                            .font_weight(FontWeight::MEDIUM),
                    )
                    .child(
                        view()
                            .flex_row()
                            .gap(px(8.0))
                            .child(
                                field(email, "邮箱地址")
                                    .auto_focus(true)
                                    .readonly(locked)
                                    .on_submit(move |_: &str| send_code()),
                            )
                            .child(
                                ui::btn(
                                    move || {
                                        if working() {
                                            "发送中…"
                                        } else {
                                            "发送验证码"
                                        }
                                    },
                                    Kind::Accent,
                                    tint,
                                    send_code,
                                )
                                .disabled(move || locked() || email.with(|e| e.trim().is_empty())),
                            ),
                    )
            },
        ))
        .child(when(
            move || !signed_in() && screen.with(|s| s.account.awaiting_code),
            move || {
                view()
                    .gap(px(8.0))
                    .child(
                        text(move || {
                            SharedString::from(format!("验证码已发送至 {}", email.get().trim()))
                        })
                        .text_size(px(13.0)),
                    )
                    .child(
                        view()
                            .flex_row()
                            .gap(px(6.0))
                            .child(
                                field(code, "6 位验证码")
                                    .max_length(6)
                                    .readonly(locked)
                                    .auto_focus(true)
                                    .on_submit(move |_: &str| verify()),
                            )
                            .child(
                                ui::btn("验证登录", Kind::Accent, tint, verify)
                                    .disabled(move || locked() || code.with(|v| v.len() != 6)),
                            ),
                    )
                    .child(
                        view()
                            .flex_row()
                            .justify_between()
                            .child(
                                ui::btn("更换邮箱", Kind::Link, tint, move || {
                                    code.set(String::new());
                                    now(screen, App::cancel_sign_in)
                                })
                                .disabled(locked),
                            )
                            .child(
                                ui::btn("重新发送", Kind::Link, tint, send_code).disabled(locked),
                            ),
                    )
            },
        ))
        .child(ui::line(
            move || {
                screen.with(|s| {
                    s.account.status.clone().filter(|_| {
                        !s.account.awaiting_code && (!s.account.signed_in || devices_open.get())
                    })
                })
            },
            12.0,
            ui::subtle,
        ))
        .child(when(move || !signed_in(), error_line))
}

fn last_used(seconds: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mins = now.saturating_sub(seconds) / 60;
    match mins {
        0 => "刚刚".to_owned(),
        1..60 => format!("{mins} 分钟前"),
        60..1440 => format!("{} 小时前", mins / 60),
        _ => format!("{} 天前", mins / 60 / 24),
    }
}

/// The device list, filled by `load_devices`.
fn devices(
    screen: Signal<Screen>,
    tint: Memo<Tint>,
    pending: Signal<Option<u64>>,
) -> impl IntoElement {
    let data = computed(move || {
        screen.with(|s| {
            (
                s.account.devices.clone(),
                s.account.device_limit,
                s.account.working,
            )
        })
    });
    let full =
        move || data.with(|(d, l, _)| matches!((d, l), (Some(d), Some(l)) if d.len() as u64 >= *l));
    view()
        .mt(px(8.0))
        .pt(px(8.0))
        .border_t_1()
        .border_color(ui::hairline)
        .child(
            view()
                .flex_row()
                .justify_between()
                .items_center()
                .child(
                    text(move || {
                        SharedString::from(data.with(|(d, l, _)| match (d, l) {
                            (Some(d), Some(l)) => format!("已用 {}/{l}", d.len()),
                            _ => String::new(),
                        }))
                    })
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(move || if full() { ui::warning() } else { ui::muted() }),
                )
                .child(
                    ui::btn("刷新", Kind::Link, tint, move || {
                        pending.set(None);
                        account_act(screen, |c| async move { c.load_devices().await });
                    })
                    .disabled(move || data.with(|(_, _, w)| *w)),
                ),
        )
        .child(dynamic(move || {
            let (list, _, working) = data.get();
            let waiting = pending.get();
            view().children(
                list.unwrap_or_default()
                    .into_iter()
                    .map(|d| device_row(screen, tint, pending, d, waiting, working)),
            )
        }))
        .child(ui::line(
            move || {
                data.with(|(d, _, working)| match d {
                    None if *working => Some("正在读取设备…".to_owned()),
                    None => None,
                    Some(d) if d.is_empty() => Some("暂无已登录设备".to_owned()),
                    Some(_) if full() => Some(
                        "名额已满。移除一台设备，或直接在新设备登录：会自动移除最久没用的那台。"
                            .to_owned(),
                    ),
                    Some(d) if d.len() > 1 => Some("移除后，那台设备会退出登录。".to_owned()),
                    Some(_) => None,
                })
            },
            12.0,
            ui::subtle,
        ))
}

fn device_row(
    screen: Signal<Screen>,
    tint: Memo<Tint>,
    pending: Signal<Option<u64>>,
    d: DeviceView,
    waiting: Option<u64>,
    working: bool,
) -> AnyElement {
    let platform = match d.platform.as_str() {
        "windows" => "Windows".to_owned(),
        "macos" => "Mac".to_owned(),
        other => other.to_owned(),
    };
    let detail = if d.current {
        format!("{platform} · 正在使用")
    } else if let Some(at) = d.last_seen_at {
        format!("{platform} · 最近使用 {}", last_used(at))
    } else {
        platform
    };
    let id = d.id;
    let buttons = (!d.current).then(|| {
        if waiting == Some(id) {
            view()
                .flex_row()
                .gap(px(10.0))
                .child(
                    ui::btn("取消", Kind::Link, tint, move || pending.set(None)).disabled(working),
                )
                .child(
                    ui::btn("确认移除", Kind::LinkDanger, tint, move || {
                        pending.set(None);
                        account_act(screen, move |c| async move { c.remove_device(id).await });
                    })
                    .disabled(working),
                )
        } else {
            view().child(
                ui::btn("移除", Kind::LinkDanger, tint, move || {
                    pending.set(Some(id))
                })
                .disabled(working),
            )
        }
    });
    view()
        .flex_row()
        .items_center()
        .gap(px(8.0))
        .py(px(5.0))
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(5.0))
                        .child(
                            text(d.name)
                                .min_w(px(0.0))
                                .flex_shrink(1.0)
                                .text_size(px(12.0))
                                .font_weight(FontWeight::MEDIUM)
                                .number_of_lines(1),
                        )
                        .child(d.current.then(|| {
                            view()
                                .px(px(5.0))
                                .rounded(px(4.0))
                                .bg(ui::surface)
                                .child(text("本机").text_size(px(12.0)).text_color(ui::muted))
                        })),
                )
                .child(text(detail).text_size(px(12.0)).text_color(ui::subtle)),
        )
        .child(buttons)
        .into_element()
}

// --- Diagnostics -------------------------------------------------------------

fn connection_details(v: &CoreView, diagnostic: bool) -> View {
    let path = v.path.as_ref();
    let carrier = path.and_then(|p| p.carrier.as_ref());
    let rtt = path.and_then(|p| p.srtt_ms);
    let loss = path.and_then(|p| p.loss);
    let stalls = path.and_then(|p| p.stalls);
    let measured = rtt.is_some() || loss.is_some_and(|n| n > 0.0) || stalls.is_some_and(|n| n > 0);
    let row = |label: &'static str, value: String| {
        view()
            .flex_row()
            .justify_between()
            .gap(px(8.0))
            .child(text(label).text_color(ui::muted))
            .child(
                text(value)
                    .font_weight(FontWeight::MEDIUM)
                    .min_w(px(0.))
                    .number_of_lines(1),
            )
    };
    let mut details = view().mt(px(12.0)).gap(px(6.0)).text_size(px(13.0));
    if diagnostic || v.rules != "本机隧道规则已生效" {
        details = details.child(row("AI 保护", v.rules.into()));
    }
    if !diagnostic {
        if let Some(detail) = &v.conflict_detail {
            details = details.child(text(detail.clone()).text_color(ui::muted));
        }
        if let Some(node) = &v.current_node {
            let role = match carrier.and_then(|c| c.rung) {
                Some(0) => "主线路",
                Some(_) => "备用线路",
                None => "暂无数据",
            };
            details = details
                .child(row("当前节点", node_name(node).into()))
                .child(row(
                    "延迟",
                    rtt.map_or_else(|| "暂无数据".into(), |n| format!("{n} ms")),
                ))
                .child(row("新连接线路", role.into()));
        }
        return details;
    }
    if let Some(a) = &v.alert {
        for reason in [&a.error, &a.reason, &a.detail].into_iter().flatten() {
            details = details.child(text(reason.clone()).text_color(ui::danger));
        }
    }
    if let Some(node) = &v.current_node {
        details = details.child(row("节点标识", node.clone()));
    }
    if measured {
        let delay = rtt.map_or_else(|| "暂无数据".into(), |n| format!("{n} ms"));
        let replay = match loss {
            Some(n) if n > 0.0 && n < 0.001 => "<0.1%".into(),
            Some(n) => format!("{:.1}%", n * 100.0),
            None => "暂无数据".into(),
        };
        let interruptions = stalls.map_or_else(|| "暂无数据".into(), |n| format!("{n} 次"));
        details = details
            .child(row("平滑往返 / 字节重放", format!("{delay} / {replay}")))
            .child(row("传输中断累计", interruptions));
    } else {
        details = details.child(row("节点质量", "暂无数据".into()));
    }
    if let Some(c) = carrier {
        let kind = match c.kind.as_str() {
            "reality" => "REALITY",
            "hy2" => "HY2",
            "xhttp_reality" => "XHTTP REALITY",
            "other" => "其他",
            _ => "未知",
        };
        let role = match c.rung {
            Some(0) => "主线路",
            Some(_) => "备用线路",
            None => "线路未知",
        };
        details = details
            .child(row("新连接传输方式", format!("{kind} · {role}")))
            .child(row(
                "回退 / 恢复累计",
                format!("{} / {} 次", c.fallbacks, c.recoveries),
            ));
    } else if measured {
        details = details.child(row("新连接传输方式", "暂无数据".into()));
    }
    details.child(
        text("上次获取的本机状态，未验证 AI 服务看到的出口。")
            .text_color(ui::muted)
            .text_size(px(12.0)),
    )
}

fn diagnostics(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let open = signal(false);
    let details = signal(false);
    let win = current_window();
    effect(move || {
        if win.state().is_some_and(|w| !w.visible || w.minimized)
            || screen.with(|s| s.view.restore_confirm)
        {
            details.set(false);
        }
    });
    let telemetry = signal(backend::core().telemetry().enabled());
    let heading = |expanded: Signal<bool>, title: &'static str| {
        drawer_head(
            expanded,
            text(title)
                .mr(px(6.0))
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(12.0))
                .text_color(ui::muted),
            move || SharedString::from(title),
        )
    };
    ui::section()
        .child(view().flex_row().justify_between()
            .child(heading(details, "连接详情"))
            .child(heading(open, "设置与诊断")))
        .child(when(details, move || {
            dynamic(move || screen.with(|s| connection_details(&s.view,false)))
        }))
        .child(when(open, move || {
            view()
                .mt(px(8.0))
                .child(dynamic(move ||screen.with(|s|connection_details(&s.view,true).mb(px(10.)))))
                .child(dynamic(move || {
                    let rows = screen.with(|s| s.view.health.clone());
                    view().children(rows.into_iter().map(|row| {
                        let tone = row.tone;
                        view()
                            .flex_row()
                            .justify_between()
                            .gap(px(8.0))
                            .mb(px(8.0))
                            .child(text(row.label).text_size(px(12.0)).text_color(ui::muted))
                            .child(
                                text(row.value)
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(move || match tone {
                                        Tone::Ok => ui::accent(tint.get()),
                                        Tone::Warning => ui::warning(),
                                        Tone::Danger => ui::danger(),
                                        Tone::Muted => ui::subtle(),
                                    }),
                            )
                    }))
                }))
                .child(
                    ui::actions()
                        .child(
                            ui::btn("导出诊断包", Kind::Plain, tint, move || export(screen))
                                .disabled(move || screen.with(|s| s.view.export_disabled)),
                        )
                        .child(
                            ui::btn("网络急救", Kind::Danger, tint, move || now(screen, App::request_restore))
                                .disabled(move || screen.with(|s| s.view.restore_disabled)),
                        ),
                )
                .child(
                    checkbox()
                        .checked(telemetry)
                        .on_change(move |on: &bool| {
                            let core = backend::core();
                            core.set_telemetry(*on);
                            telemetry.set(core.telemetry().enabled());
                        })
                        .accessibility_label("自动发送错误报告")
                        .accessibility_hint("只发送错误代码、版本号与连接状态，不含访问的网站、IP、邮箱或文件路径")
                        .flex_row()
                        .items_start()
                        .gap(px(10.0))
                        .mt(px(12.0))
                        .indicator_style(move |s| {
                            s.size(px(14.0))
                                .mt(px(2.0))
                                .items_center()
                                .justify_center()
                                .rounded(px(3.0))
                                .border_1()
                                .border_color(ui::subtle)
                                .checked(move |s| {
                                    s.bg(move || ui::accent(tint.get())).border_color(move || ui::accent(tint.get()))
                                })
                        })
                        .indicator(text(move || if telemetry.get() { "✓" } else { "" }).text_size(px(12.0)).text_color(ui::white))
                        .child(
                            view()
                                .flex_1()
                                .gap(px(2.0))
                                .child(text("自动发送错误报告").text_size(px(12.0)).font_weight(FontWeight::SEMIBOLD))
                                .child(
                                    text("只发送错误代码、版本号与连接状态，不含访问的网站、IP、邮箱或文件路径")
                                        .text_size(px(12.0))
                                        .text_color(ui::muted),
                                ),
                        ),
                )
        }))
}

// --- Footer ------------------------------------------------------------------

fn footer(screen: Signal<Screen>, tint: Memo<Tint>, armed: Signal<bool>) -> impl IntoElement {
    let on = move || screen.with(|s| s.view.switch_on);
    view()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(7.0))
                .px(px(18.0))
                .pt(px(4.0))
                .pb(px(3.0))
                .justify_end()
                .child(ui::btn(
                    move || {
                        SharedString::from(if armed.get() {
                            "确认退出"
                        } else {
                            "退出托盘图标"
                        })
                    },
                    Kind::Quiet,
                    tint,
                    move || {
                        if armed.get_untracked() {
                            quit_app();
                        } else {
                            armed.set(true);
                        }
                    },
                )),
        )
        .child(when(armed, move || {
            view()
                .flex_row()
                .gap(px(6.0))
                .items_center()
                .px(px(18.0))
                .py(px(8.0))
                .bg(move || if on() { ui::warn_wash() } else { ui::surface() })
                .child(
                    text(move || {
                        if on() {
                            "退出图标不会断开连接或解除 AI 保护。"
                        } else {
                            "确认退出托盘图标？随时可从开始菜单重新打开 Segue。"
                        }
                    })
                    .flex_1()
                    .text_size(px(12.0))
                    .text_color(move || if on() { ui::warning() } else { ui::muted() }),
                )
                .child(ui::btn("取消", Kind::Link, tint, move || {
                    armed.set(false)
                }))
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panel_stays_inside_the_work_area_in_logical_points() {
        let area = |x, y, w, h| Bounds {
            origin: point(px(x), px(y)),
            size: size(px(w), px(h)),
        };
        let primary = area(0., 0., 1280., 752.);
        assert_eq!(placement(primary, None, 379.), area(924., 365., 348., 379.));
        let tray = area(1018., 758., 24., 24.);
        assert_eq!(
            placement(primary, Some(tray), 800.),
            area(856., 184., 348., 560.)
        );
        // A scaled secondary monitor to the left with a top taskbar.
        let compact = area(-800., 32., 800., 418.);
        assert_eq!(
            placement(compact, Some(area(-37., 2., 20., 20.)), 500.),
            area(-356., 40., 348., 402.)
        );
    }
}
