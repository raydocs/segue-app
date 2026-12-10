//! A Segue-like tray app in Native Shell: a tray icon that shows the
//! protection state, and a small window with a status line, an email field,
//! a 6-digit code field and a button. Closing the window hides it; the tray
//! shows it again. `SEGUE_PROBE_FLIP_MS` flips the state on a timer, so tray
//! updates can be watched without clicking.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(target_os = "macos")]
use nsh_platform_macos as platform;
#[cfg(target_os = "windows")]
use nsh_platform_windows as platform;

use nsh_base::{button, input, theme};
use nsh_core::desktop::{QuitMode, WindowAttributes};
use nsh_core::element::desktop::{
    current_window, quit, set_quit_mode, set_tray, tray, window as app_window, MenuItem,
};
use nsh_core::element::ImageSrc;
use nsh_core::prelude::*;

/// A 32×32 RGBA disc: blue when protected, grey when not.
fn disc(on: bool) -> ImageSrc {
    let (r, g, b) = if on { (0x3b, 0x6c, 0xf5) } else { (0x8a, 0x8f, 0x98) };
    let mut px = Vec::with_capacity(32 * 32 * 4);
    for y in 0..32 {
        for x in 0..32 {
            let (dx, dy) = (x as f32 - 15.5, y as f32 - 15.5);
            let a = if dx * dx + dy * dy <= 14.0 * 14.0 { 255 } else { 0 };
            px.extend_from_slice(&[r, g, b, a]);
        }
    }
    ImageSrc::rgba(32, 32, px)
}

#[native_module("segue-nsh-probe/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

#[component]
pub fn App() -> impl IntoElement {
    // A tray app: closing hides the window, only the tray's 退出 quits.
    set_quit_mode(QuitMode::Explicit);
    app_window()
        .id("main")
        .title("Segue")
        .attributes({
            let mut a = WindowAttributes::default();
            a.close_on_press = Some(false);
            a
        })
        .content(panel)
}

fn panel() -> impl IntoElement {
    let win = current_window();
    {
        let w = win.clone();
        win.on_close_press(move |_| w.hide());
    }
    let on = signal(false);
    let email = signal(String::new());
    let code = signal(String::new());
    let note = signal(String::from("未登录"));

    // The tray follows the state: icon, tooltip and menu.
    effect(move || {
        let protected = on.get();
        let w = win.clone();
        let w2 = win.clone();
        set_tray(
            tray()
                .icon(disc(protected))
                .tooltip(if protected { "Segue · 已保护" } else { "Segue · 未开启" })
                .on_click(move |_| {
                    if w.state().is_some_and(|s| s.visible) {
                        w.hide();
                    } else {
                        w.show();
                        w.focus();
                    }
                })
                .menu([
                    MenuItem::new(if protected { "关闭保护" } else { "开启保护" })
                        .on_select(move || on.update(|v| *v = !*v)),
                    MenuItem::new("打开 Segue").on_select(move || {
                        w2.show();
                        w2.focus();
                    }),
                    MenuItem::separator(),
                    MenuItem::new("退出").on_select(quit),
                ]),
        );
    });

    if let Some(ms) = std::env::var("SEGUE_PROBE_FLIP_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        spawn(async move {
            loop {
                timer(std::time::Duration::from_millis(ms)).await;
                on.update(|v| *v = !*v);
            }
        });
    }

    // Measurement hooks: SEGUE_PROBE_HIDE_MS hides the window that long after
    // start; SEGUE_PROBE_SHOW_MS shows it again that long after start.
    let env_ms = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok());
    if let Some(hide) = env_ms("SEGUE_PROBE_HIDE_MS") {
        let show = env_ms("SEGUE_PROBE_SHOW_MS");
        let w = current_window();
        spawn(async move {
            timer(std::time::Duration::from_millis(hide)).await;
            w.hide();
            if let Some(show) = show.filter(|s| *s > hide) {
                timer(std::time::Duration::from_millis(show - hide)).await;
                eprintln!("probe: show at {:?}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis());
                w.show();
                w.focus();
            }
        });
    }

    let sign_in = move || {
        let ok = email.with(|e| e.contains('@')) && code.with(|c| c.len() == 6);
        note.set(if ok { "已提交".into() } else { "请填写邮箱和 6 位验证码".into() });
        if ok {
            on.set(true);
        }
    };

    view()
        .flex_1()
        .gap_3()
        .p_4()
        .bg(move || theme().background)
        .child(
            text(move || if on.get() { "已保护连接" } else { "保护已关闭" })
                .text_lg()
                .text_color(move || theme().foreground)
                .label(move || {
                    SharedString::from(if on.get() { "状态：已保护连接" } else { "状态：保护已关闭" })
                }),
        )
        .child(text(move || note.get()).text_color(move || theme().muted_foreground))
        .child(
            input()
                .value(move || email.get())
                .on_change(move |v: &str| email.set(v.to_owned()))
                .placeholder("邮箱地址")
                .label("邮箱地址")
                .px_3()
                .py_2()
                .border_1()
                .border_color(move || theme().input)
                .rounded(move || theme().radius)
                .text_color(move || theme().foreground),
        )
        .child(
            input()
                .value(move || code.get())
                .on_change(move |v: &str| code.set(v.to_owned()))
                .placeholder("6 位验证码")
                .max_length(6)
                .label("验证码")
                .px_3()
                .py_2()
                .border_1()
                .border_color(move || theme().input)
                .rounded(move || theme().radius)
                .text_color(move || theme().foreground),
        )
        .child(
            button()
                .on_press(sign_in)
                .px_4()
                .py_2()
                .rounded(move || theme().radius)
                .bg(move || theme().primary)
                .active(|s| s.opacity(0.6))
                .child(text("登录").text_color(move || theme().primary_foreground)),
        )
}

fn main() -> impl std::process::Termination {
    platform::run_app(
        platform::AppSource::Rust(platform::Root::of::<App>()),
        platform::AppOptions {
            title: "Segue".to_owned(),
            #[cfg(target_os = "windows")]
            app_id: "com.raydocs.segue.nshprobe".to_owned(),
            size: (348, 420),
            ..Default::default()
        },
    )
}
