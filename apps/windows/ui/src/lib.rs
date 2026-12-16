//! Segue for Windows: the tray app's window and tray, in Native Shell. All
//! protection, account and update logic is `segue-app-core`'s; this crate
//! only draws its `Screen` and calls its `App`.

pub mod backend;
mod ime;
mod pond;
pub mod ui;
mod window;

use nsh_core::desktop::{QuitMode, WindowAttributes, WindowFrameStyle};
use nsh_core::element::ImageSrc;
use nsh_core::element::desktop::{
    MenuItem, current_window, set_quit_mode, set_tray, tray, window as app_window,
};
use nsh_core::prelude::*;
use ui::Tint;

#[native_module("segue/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

#[component]
pub fn App() -> impl IntoElement {
    // A tray app: closing the window hides it; only the tray menu or the
    // footer's 退出托盘图标 quits, and quitting never disarms.
    set_quit_mode(QuitMode::Explicit);
    let mut attributes = WindowAttributes::default();
    attributes.close_on_press = Some(false);
    attributes.frame = Some(WindowFrameStyle::None);
    attributes.taskbar = Some(false);
    attributes.minimizable = Some(false);
    attributes.resizable = Some(false);
    attributes.maximizable = Some(false);
    app_window()
        .id("main")
        .title("Segue")
        .default_size(size(px(348.0), px(300.0)))
        .attributes(attributes)
        .content(content)
}

fn content() -> impl IntoElement {
    let core = backend::core();
    // The first pipe read can take seconds. Don't show a disconnected pond
    // (or offer Connect) before the service has answered.
    let mut initial = core.view();
    initial.phase = segue_client::Phase::Preparing;
    initial.chip = "检测中";
    initial.title = "正在检测保护状态…".into();
    initial.subtitle.clear();
    initial.switch_disabled = true;
    let screen = signal(core.screen(initial));
    let win = current_window();
    {
        let w = win.clone();
        win.on_close_press(move |_| w.hide());
    }

    // Read the current state on delivery: a queued push may predate a click.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    backend::start_loops(tx);
    spawn(async move {
        while rx.recv().await.is_some() {
            screen.set(core.screen(core.view()));
        }
    });
    let refresh = move || {
        let core = backend::core();
        backend::run(async move { core.screen(core.refresh().await) }, move |s| {
            screen.set(s)
        });
    };
    refresh();

    let anchor = signal(None);
    let control = window::Control::new(screen);
    let status = computed(move || {
        screen.with(|s| {
            (
                if control.pending() {
                    Tint::Amber
                } else {
                    Tint::for_view(&s.view)
                },
                control.chip(),
                control.action(),
                control.disabled(),
                s.view.restore_disabled,
            )
        })
    });
    effect(move || {
        let (tint, chip, action, disabled, restore_disabled) = status.get();
        let win = win.clone();
        let w2 = win.clone();
        let open = move || {
            anchor.set(None);
            ime::window_shown();
            w2.show();
            w2.focus();
            refresh();
        };
        set_tray(
            tray()
                .icon(ImageSrc::rgba(32, 32, ui::tray_icon(tint)))
                .tooltip(format!("Segue · {chip}"))
                .on_click(move |event| {
                    if win.state().is_some_and(|s| s.visible) {
                        win.hide();
                    } else {
                        anchor.set(event.bounds);
                        ime::window_shown();
                        win.show();
                        win.focus();
                        refresh();
                    }
                })
                .menu([
                    MenuItem::new("打开 Segue").on_select(open.clone()),
                    MenuItem::separator(),
                    MenuItem::new(if action == "停止重试" {
                        "停止重试（解除保护）"
                    } else {
                        action
                    })
                    .disabled(disabled)
                    .on_select(move || {
                        // Never turn a menu opened on Connect into a Disconnect.
                        if control.action() == action {
                            control.toggle();
                        }
                    }),
                    MenuItem::new("网络急救…")
                        .disabled(restore_disabled || control.pending())
                        .on_select(move || {
                            if !control.pending()
                                && !screen.with_untracked(|s| s.view.restore_disabled)
                            {
                                let core = backend::core();
                                screen.set(core.screen(core.request_restore()));
                                open();
                            }
                        }),
                    MenuItem::separator(),
                    MenuItem::new("退出托盘图标").on_select(window::quit_app),
                ]),
        );
    });
    window::panel(screen, anchor, control)
}
