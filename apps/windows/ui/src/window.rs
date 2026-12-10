//! The window: the macOS popover's sections, top to bottom, drawn from the
//! one `Screen` the core derives. It keeps no state of its own besides what
//! the page kept: the quit confirmation, the open drawers, and the device
//! row waiting for its removal to be confirmed.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use nsh_base::{checkbox, input, switch};
use nsh_core::Checked;
use nsh_core::canvas::CanvasGradient;
use nsh_core::element::Composition;
use nsh_core::prelude::*;
use segue_app_core::account::{DeviceView, Entitlement};
use segue_app_core::app::{App, Screen};
use segue_app_core::model::{Tone, View as CoreView};
use segue_client::Phase;

use crate::backend;
use crate::ui::{self, Kind, Tint};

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

pub fn panel(screen: Signal<Screen>) -> impl IntoElement {
    let tint = computed(move || Tint::of(screen.with(|s| s.view.phase)));
    scroll().flex_1().bg(ui::bg).child(
        view()
            .text_color(ui::fg)
            .child(hero(screen, tint))
            .child(alert(screen, tint))
            .child(banner(
                move || screen.with(|s| s.view.conflict.clone()),
                ui::warning,
            ))
            .child(dead_proxy(screen, tint))
            .child(update(screen, tint))
            .child(confirm(screen, tint))
            .child(
                view()
                    .gap(px(10.0))
                    .p(px(12.0))
                    .child(cards(screen, tint))
                    .child(exits(screen, tint))
                    .child(account(screen, tint))
                    .child(diagnostics(screen, tint)),
            )
            .child(footer(screen, tint)),
    )
}

// --- Hero ------------------------------------------------------------------

fn hero(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let v =
        move |f: fn(&CoreView) -> String| move || SharedString::from(screen.with(|s| f(&s.view)));
    view()
        .bg(move || ui::hero(tint.get()))
        .border_b_1()
        .border_color(ui::hairline)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .px(px(14.0))
                .pt(px(12.0))
                .child(
                    text("Segue")
                        .text_size(px(13.0))
                        .font_weight(FontWeight::SEMIBOLD),
                )
                .child(
                    view()
                        .rounded(px(6.0))
                        .px(px(7.0))
                        .py(px(2.0))
                        .bg(move || ui::chip_bg(tint.get()))
                        .child(
                            text(v(|v| v.chip.to_owned()))
                                .text_size(px(11.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(move || ui::accent(tint.get())),
                        ),
                ),
        )
        .child(
            view()
                .items_center()
                .pt(px(8.0))
                .pb(px(4.0))
                .child(manta(tint)),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(12.0))
                .px(px(14.0))
                .pb(px(14.0))
                .pt(px(2.0))
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap(px(7.0))
                                .child(
                                    view()
                                        .size(px(8.0))
                                        .rounded_full()
                                        .bg(move || ui::accent(tint.get())),
                                )
                                .child(
                                    text(v(|v| v.title.clone()))
                                        .text_size(px(15.0))
                                        .font_weight(FontWeight::SEMIBOLD),
                                ),
                        )
                        .child(
                            text(v(|v| v.subtitle.clone()))
                                .text_size(px(12.0))
                                .text_color(ui::muted),
                        ),
                )
                .child(master_switch(screen, tint)),
        )
}

/// The manta of the popover, in the phase's colors.
fn manta(tint: Memo<Tint>) -> impl IntoElement {
    fn p(x: f32, y: f32) -> Point<Points> {
        point(Points(x), Points(y))
    }
    canvas(move || {
        let (a, b) = ui::wing(tint.get());
        let gradient = CanvasGradient::linear(p(14.0, 18.0), p(186.0, 86.0))
            .add_color_stop(percentage(0.0), color(a))
            .add_color_stop(percentage(1.0), color(b));
        Painter::new()
            .fill_style(gradient)
            .begin_path()
            .move_to(100.0, 18.0)
            .bezier_curve_to(p(82.0, 20.0), p(62.0, 34.0), p(14.0, 44.0))
            .bezier_curve_to(p(52.0, 50.0), p(76.0, 60.0), p(92.0, 72.0))
            .line_to(100.0, 86.0)
            .line_to(108.0, 72.0)
            .bezier_curve_to(p(124.0, 60.0), p(148.0, 50.0), p(186.0, 44.0))
            .bezier_curve_to(p(138.0, 34.0), p(118.0, 20.0), p(100.0, 18.0))
            .close_path()
            .fill()
            .fill_color(rgba(0xffffff8c))
            .begin_path()
            .move_to(100.0, 30.0)
            .bezier_curve_to(p(96.0, 44.0), p(96.0, 58.0), p(100.0, 70.0))
            .bezier_curve_to(p(104.0, 58.0), p(104.0, 44.0), p(100.0, 30.0))
            .close_path()
            .fill()
    })
    .w(px(200.0))
    .h(px(90.0))
}

fn master_switch(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    switch()
        .checked(move || screen.with(|s| s.view.switch_on))
        .disabled(move || screen.with(|s| s.view.switch_disabled))
        .accessibility_label("AI 保护总开关")
        .on_change(move |_: &bool| {
            let (on, disabled) = screen.with(|s| (s.view.switch_on, s.view.switch_disabled));
            if disabled {
                return;
            }
            if on {
                act(screen, |c| async move { c.disconnect().await });
            } else {
                act(screen, |c| async move { c.connect().await });
            }
        })
        .flex_none()
        .disabled_style(|s| s.opacity(0.5))
        .track_style(move |s| {
            s.w(px(46.0))
                .h(px(26.0))
                .p(px(2.0))
                .rounded_full()
                .border_1()
                .border_color(ui::hairline)
                .bg(ui::surface)
                .checked(move |s| s.bg(move || ui::wing(tint.get()).0))
        })
        .thumb_style(|s| {
            s.size(px(20.0))
                .rounded_full()
                .bg(ui::white)
                .shadow_sm()
                .transition_transform()
                .checked(|s| s.translate_x(px(20.0)))
        })
}

// --- Banners ---------------------------------------------------------------

/// A band under the hero (`.alert`, `.update`, …).
fn band() -> View {
    view()
        .px(px(14.0))
        .py(px(9.0))
        .gap(px(6.0))
        .border_b_1()
        .border_color(ui::hairline)
        .bg(ui::surface)
}

/// A one-line band that shows while `s` has text.
fn banner(
    s: impl Fn() -> Option<String> + Copy + 'static,
    color: fn() -> AdaptiveColor,
) -> impl IntoElement {
    band()
        .style_when(move || s().is_none(), |st| st.hidden())
        .child(ui::line(s, 11.5, color))
}

fn alert(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let a = move |f: fn(&segue_app_core::model::Alert) -> Option<String>| {
        move || screen.with(|s| s.view.alert.as_ref().and_then(f))
    };
    let offer = move |f: fn(&segue_app_core::model::Alert) -> bool| {
        move || !screen.with(|s| s.view.alert.as_ref().is_some_and(f))
    };
    let busy = move || screen.with(|s| s.view.busy);
    band()
        .style_when(
            move || screen.with(|s| s.view.alert.is_none()),
            |st| st.hidden(),
        )
        .style_when(
            move || screen.with(|s| s.view.alert.as_ref().is_some_and(|a| a.danger)),
            |st| st.bg(ui::alert_danger_bg),
        )
        .child(ui::line(a(|a| a.notice.clone()), 11.5, move || {
            ui::accent(tint.get())
        }))
        .child(ui::line(a(|a| a.warning.clone()), 11.5, ui::warning))
        .child(ui::line(a(|a| a.error.clone()), 11.5, ui::danger))
        .child(ui::line(
            a(|a| {
                if a.error.is_some() {
                    None
                } else {
                    a.reason.clone()
                }
            }),
            11.5,
            ui::muted,
        ))
        .child(ui::line(a(|a| a.detail.clone()), 11.0, ui::danger))
        .child(
            ui::actions()
                .child(
                    ui::btn("重新连接", Kind::Accent, tint, move || {
                        act(screen, |c| async move { c.connect().await })
                    })
                    .disabled(busy)
                    .style_when(offer(|a| a.offer_reconnect), |s| s.hidden()),
                )
                .child(
                    ui::btn("重新检测", Kind::Plain, tint, move || {
                        act(screen, |c| async move { c.refresh().await })
                    })
                    .disabled(busy)
                    .style_when(offer(|a| a.offer_recheck), |s| s.hidden()),
                )
                .child(
                    ui::btn("导出诊断包", Kind::Plain, tint, move || export(screen))
                        .disabled(busy)
                        .style_when(offer(|a| a.offer_export), |s| s.hidden()),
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
                .child(ui::line(s, 11.5, ui::muted)),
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
                .text_size(px(11.5))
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
            11.5,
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
        .style_when(move || !screen.with(|s| s.view.restore_confirm), |st| st.hidden())
        .child(
            text(
                "恢复系统网络将立即断开隧道并解除 AI 锁（保护服务无响应时，由独立的 SegueRelease 服务清理 WFP 过滤器与 NRPT 规则）。确认前不会修改系统状态。",
            )
            .text_size(px(11.5)),
        )
        .child(
            ui::actions()
                .child(
                    ui::btn("确认恢复网络", Kind::SolidDanger, tint, move || {
                        act(screen, |c| async move { c.confirm_restore().await })
                    })
                    .disabled(busy),
                )
                .child(
                    ui::btn("取消", Kind::Plain, tint, move || now(screen, App::cancel_restore))
                        .disabled(busy),
                ),
        )
}

// --- Cards -----------------------------------------------------------------

fn cards(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let off = move || screen.with(|s| s.view.phase == Phase::Off);
    let badge = move |f: fn(&CoreView) -> &'static str, color: fn(Tint) -> AdaptiveColor| {
        text(move || screen.with(|s| f(&s.view)))
            .text_size(px(11.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(move || {
                if off() {
                    ui::subtle()
                } else {
                    color(tint.get())
                }
            })
    };
    let detail = move |f: fn(&CoreView) -> String| {
        text(move || SharedString::from(screen.with(|s| f(&s.view))))
            .text_size(px(12.0))
            .font_weight(FontWeight::MEDIUM)
            .mt(px(4.0))
    };
    view()
        .flex_row()
        .gap(px(8.0))
        .child(
            ui::card()
                .flex_1()
                .min_w(px(0.0))
                .child(ui::card_head(
                    "AI 专属锁",
                    badge(|v| v.ai_badge, ui::accent),
                ))
                .child(detail(|v| v.ai_detail.clone())),
        )
        .child(
            ui::card()
                .flex_1()
                .min_w(px(0.0))
                .child(ui::card_head(
                    "普通流量",
                    badge(|v| v.ordinary_badge, |_| ui::accent2()),
                ))
                .child(detail(|v| v.ordinary_detail.to_owned())),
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
            text(move || if open.get() { "⌃" } else { "⌄" })
                .text_size(px(11.0))
                .text_color(ui::subtle),
        )
}

/// The picker: `auto` first, then the kernel's exits, as on the Mac.
fn exits(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let open = signal(false);
    let connected = move || screen.with(|s| s.view.phase == Phase::Connected);
    let exit = move || SharedString::from(screen.with(|s| s.view.exit.clone()));
    ui::card()
        .child(drawer_head(
            open,
            view()
                .gap(px(2.0))
                .child(text("出口路线").text_size(px(11.0)).text_color(ui::subtle))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(6.0))
                        .child(view().size(px(6.0)).rounded_full().bg(move || {
                            if connected() {
                                ui::accent(tint.get())
                            } else {
                                ui::subtle()
                            }
                        }))
                        .child(
                            text(exit)
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM),
                        ),
                ),
            move || SharedString::from(format!("出口路线 {}", exit())),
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
                .label("出口路线")
                .child(dynamic(move || {
                    let (names, choice, switchable) = list.get();
                    let mut rows = vec![exit_row(
                        screen,
                        "auto".into(),
                        "自动优选".into(),
                        Some("推荐"),
                        &choice,
                        switchable,
                    )];
                    rows.extend(
                        names
                            .into_iter()
                            .map(|n| exit_row(screen, n.clone(), n, None, &choice, switchable)),
                    );
                    view().gap(px(3.0)).children(rows)
                }))
                .child(ui::line(
                    move || {
                        screen.with(|s| {
                            Some(if s.view.exits.is_empty() {
                                "连接内核后将自动载入可用出口列表".to_owned()
                            } else if s.view.exit_switchable {
                                String::new()
                            } else {
                                "连接后可切换出口".to_owned()
                            })
                        })
                    },
                    11.0,
                    ui::subtle,
                ))
        }))
}

fn exit_row(
    screen: Signal<Screen>,
    id: String,
    title: String,
    tag: Option<&'static str>,
    choice: &str,
    switchable: bool,
) -> AnyElement {
    let chosen = choice == id;
    view()
        .focusable(switchable)
        .on_press(move || {
            if switchable && !chosen {
                let id = id.clone();
                act(screen, |c| async move { c.select_exit(&id).await });
            }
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
        .child(tag.map(|t| text(t).text_size(px(10.0)).text_color(ui::muted)))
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
    // Tab while composing stays in the field, as in Windows' own dialogs:
    // NSH would move the focus, and the IME then commits the raw pinyin.
    let held = signal(false);
    effect(move || {
        if held.get() {
            let always = KeyOptions {
                when: nsh_core::keymap::When::Always,
                ..KeyOptions::default()
            };
            on_key_with("tab", always, |_| {});
            on_key_with("shift+tab", always, |_| {});
        }
    });
    input()
        .value(move || value.get())
        .on_change(move |t: &str| value.set(t.to_owned()))
        .on_composition_change(move |c: &Composition| {
            let was = composing.replace(c.composing);
            if held.get_untracked() != c.composing {
                held.set(c.composing);
            }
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
            held.set(false);
            if composing.replace(false) {
                value.set(before.with(|b| b.clone()));
            } else if let Some(b) = just_ended.replace(None) {
                value.set(b);
            }
        })
        .placeholder(placeholder)
        .label(placeholder)
        .placeholder_color(|| color(ui::subtle()))
        .flex_1()
        .min_w(px(0.0))
        .text_size(px(12.0))
        .px(px(8.0))
        .py(px(4.0))
        .rounded(px(7.0))
        .border_1()
        .border_color(ui::hairline)
        .bg(ui::bg)
        .text_color(ui::fg)
}

fn account(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let a = move |f: fn(&segue_app_core::account::AccountView) -> bool| {
        move || screen.with(|s| f(&s.account))
    };
    let signed_in = a(|a| a.signed_in);
    let working = a(|a| a.working);
    let locked = move || working() || (signed_in() && screen.with(|s| s.view.busy));
    let email = signal(String::new());
    let code = signal(String::new());
    let devices_open = signal(false);
    let pending = signal(None::<u64>);
    // Signing out closes the device list.
    effect(move || {
        if !signed_in() {
            devices_open.set(false);
            pending.set(None);
        }
    });
    let send_code = move || {
        let e = email.get_untracked();
        act(screen, |c| async move { c.start_sign_in(e).await });
    };
    let verify = move || {
        let v = code.get_untracked();
        code.set(String::new());
        act(screen, |c| async move { c.verify_code(v).await });
    };
    let plan = move || {
        screen.with(|s| {
            let a = &s.account;
            SharedString::from(if !a.signed_in {
                "未登录".to_owned()
            } else {
                match a.entitlement {
                    Entitlement::PlanExpired => "套餐已过期".to_owned(),
                    Entitlement::QuotaExhausted => "配额已用尽".to_owned(),
                    Entitlement::Active => a.plan.clone().unwrap_or_default(),
                }
            })
        })
    };
    ui::card()
        .style_when(
            move || !screen.with(|s| s.account.configured),
            |s| s.hidden(),
        )
        .child(ui::card_head(
            "账号",
            text(plan)
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || ui::accent(tint.get())),
        ))
        .child(when(signed_in, move || {
            view()
                .child(
                    text(move || {
                        SharedString::from(
                            screen.with(|s| s.account.email.clone().unwrap_or_default()),
                        )
                    })
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .mt(px(4.0)),
                )
                .child(
                    text(move || {
                        SharedString::from(screen.with(|s| {
                            match (s.account.catalog_revision, s.account.policy_version) {
                                (Some(c), Some(p)) => format!("节点目录 v{c} · 策略 v{p}"),
                                (None, Some(p)) => format!("节点目录 v? · 策略 v{p}"),
                                _ => "尚未同步配置".to_owned(),
                            }
                        }))
                    })
                    .text_size(px(11.0))
                    .text_color(ui::subtle)
                    .mt(px(4.0)),
                )
                .child(
                    ui::actions()
                        .mt(px(6.0))
                        .child(
                            ui::btn("同步配置", Kind::Plain, tint, move || {
                                let core = backend::core();
                                backend::run(
                                    async move {
                                        core.sync().await;
                                        core.screen(core.view())
                                    },
                                    move |s| screen.set(s),
                                );
                            })
                            .disabled(locked),
                        )
                        .child(
                            ui::btn(
                                move || {
                                    SharedString::from(if devices_open.get() {
                                        "收起设备"
                                    } else {
                                        "我的设备"
                                    })
                                },
                                Kind::Plain,
                                tint,
                                move || {
                                    let open = !devices_open.get_untracked();
                                    devices_open.set(open);
                                    pending.set(None);
                                    if open {
                                        act(screen, |c| async move { c.load_devices().await });
                                    }
                                },
                            )
                            .disabled(locked),
                        )
                        .child(
                            ui::btn("退出登录", Kind::Plain, tint, move || {
                                act(screen, |c| async move { c.sign_out().await })
                            })
                            .disabled(locked),
                        ),
                )
                .child(when(devices_open, move || devices(screen, tint, pending)))
        }))
        .child(when(
            move || !signed_in() && !screen.with(|s| s.account.awaiting_code),
            move || {
                view()
                    .flex_row()
                    .gap(px(6.0))
                    .mt(px(6.0))
                    .child(
                        field(email, "邮箱地址")
                            .readonly(locked)
                            .on_submit(move |_: &str| send_code()),
                    )
                    .child(ui::btn("发送验证码", Kind::Accent, tint, send_code).disabled(locked))
            },
        ))
        .child(when(
            move || !signed_in() && screen.with(|s| s.account.awaiting_code),
            move || {
                view()
                    .flex_row()
                    .gap(px(6.0))
                    .mt(px(6.0))
                    .child(
                        field(code, "6 位验证码")
                            .max_length(6)
                            .readonly(locked)
                            .auto_focus(true)
                            .on_submit(move |_: &str| verify()),
                    )
                    .child(ui::btn("验证登录", Kind::Accent, tint, verify).disabled(locked))
                    .child(
                        ui::btn("取消", Kind::Plain, tint, move || {
                            now(screen, App::cancel_sign_in)
                        })
                        .disabled(locked),
                    )
            },
        ))
        .child(ui::line(
            move || screen.with(|s| s.account.status.clone()),
            11.0,
            ui::subtle,
        ))
        .child(ui::line(
            move || screen.with(|s| s.account.error.clone()),
            11.0,
            ui::danger,
        ))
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
        .child(ui::card_head(
            "我的设备",
            text(move || {
                SharedString::from(data.with(|(d, l, _)| match (d, l) {
                    (Some(d), Some(l)) => format!("已用 {}/{l}", d.len()),
                    _ => String::new(),
                }))
            })
            .text_size(px(11.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(move || if full() { ui::warning() } else { ui::muted() }),
        ))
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
                    Some(_) if full() => Some(
                        "名额已满。移除一台设备，或直接在新设备登录：会自动移除最久没用的那台。"
                            .to_owned(),
                    ),
                    Some(_) => Some("移除后，那台设备会退出登录，再用需要重新登录。".to_owned()),
                })
            },
            11.0,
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
                        act(screen, move |c| async move { c.remove_device(id).await });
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
                                .text_size(px(12.0))
                                .font_weight(FontWeight::MEDIUM)
                                .number_of_lines(1),
                        )
                        .child(d.current.then(|| {
                            view()
                                .px(px(5.0))
                                .rounded(px(4.0))
                                .bg(ui::surface)
                                .child(text("本机").text_size(px(10.0)).text_color(ui::muted))
                        })),
                )
                .child(text(detail).text_size(px(10.5)).text_color(ui::subtle)),
        )
        .child(buttons)
        .into_element()
}

// --- Diagnostics -------------------------------------------------------------

fn diagnostics(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let open = signal(false);
    let telemetry = signal(backend::core().telemetry().enabled());
    ui::card()
        .child(drawer_head(
            open,
            text("保护自检与故障工具")
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(12.0))
                .text_color(ui::muted),
            || SharedString::from("保护自检与故障工具"),
        ))
        .child(when(open, move || {
            view()
                .mt(px(8.0))
                .child(dynamic(move || {
                    let rows = screen.with(|s| s.view.health.clone());
                    view().children(rows.into_iter().map(|row| {
                        let tone = row.tone;
                        view()
                            .flex_row()
                            .justify_between()
                            .gap(px(8.0))
                            .mb(px(8.0))
                            .child(text(row.label).text_size(px(11.5)).text_color(ui::muted))
                            .child(
                                text(row.value)
                                    .text_size(px(11.5))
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
                        .indicator(text(move || if telemetry.get() { "✓" } else { "" }).text_size(px(10.0)).text_color(ui::white))
                        .child(
                            view()
                                .flex_1()
                                .gap(px(2.0))
                                .child(text("自动发送错误报告").text_size(px(12.0)).font_weight(FontWeight::SEMIBOLD))
                                .child(
                                    text("只发送错误代码、版本号与连接状态，不含访问的网站、IP、邮箱或文件路径")
                                        .text_size(px(11.0))
                                        .text_color(ui::muted),
                                ),
                        ),
                )
        }))
}

// --- Footer ------------------------------------------------------------------

fn footer(screen: Signal<Screen>, tint: Memo<Tint>) -> impl IntoElement {
    let armed = signal(false);
    let on = move || screen.with(|s| s.view.switch_on);
    view()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(7.0))
                .px(px(14.0))
                .py(px(10.0))
                .border_t_1()
                .border_color(ui::hairline)
                .child(
                    view()
                        .size(px(18.0))
                        .rounded_full()
                        .items_center()
                        .justify_center()
                        .bg(move || ui::wing(tint.get()).0)
                        .child(
                            text("S")
                                .text_size(px(10.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(ui::white),
                        ),
                )
                .child(
                    text(move || SharedString::from(screen.with(|s| s.view.footer.clone())))
                        .flex_1()
                        .number_of_lines(1)
                        .text_size(px(11.5))
                        .text_color(ui::muted),
                )
                .child(ui::btn(
                    move || {
                        SharedString::from(if armed.get() {
                            "确认退出"
                        } else {
                            "退出托盘图标"
                        })
                    },
                    Kind::Link,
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
                .px(px(14.0))
                .py(px(8.0))
                .bg(move || if on() { ui::warn_wash() } else { ui::surface() })
                .child(
                    text(move || {
                        if on() {
                            "退出托盘图标不会解除 AI 保护锁，如需彻底关闭请先拨动上方总开关。"
                        } else {
                            "确认退出托盘图标？随时可从开始菜单重新打开 Segue。"
                        }
                    })
                    .flex_1()
                    .text_size(px(11.0))
                    .text_color(move || if on() { ui::warning() } else { ui::muted() }),
                )
                .child(ui::btn("取消", Kind::Link, tint, move || {
                    armed.set(false)
                }))
        }))
}
