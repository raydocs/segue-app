//! Scratch probe, not for merge: a tray icon plus a 348×640 window shaped like
//! the Segue popover (apps/windows/ui), drawn with GPUI 0.3, so CI can measure
//! its private memory next to the Tauri app.
//!
//! `--script <log>` runs timed phases (tray only, window open, window closed,
//! reopened, closed) and appends this process's private bytes to `<log>` at
//! the end of each. `--open` opens the window at launch.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use futures::channel::mpsc;
use gpui::{
    AnyWindowHandle, App, AsyncApp, Bounds, Context, FontWeight, IntoElement, QuitMode,
    SharedString, TitlebarOptions, Window, WindowBounds, WindowOptions, div, prelude::*, px, rgb,
    size,
};
use gpui_platform::application;

const EXITS: [&str; 5] = [
    "自动 Auto",
    "东京 Tokyo",
    "新加坡 Singapore",
    "法兰克福 Frankfurt",
    "硅谷 San Jose",
];

struct Popover {
    connected: bool,
    exit: usize,
}

fn card(title: &'static str, body: impl Into<SharedString>) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .p_3()
        .rounded_lg()
        .bg(rgb(0xffffff))
        .border_1()
        .border_color(rgb(0xe3e3e8))
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title),
        )
        .child(div().text_xs().text_color(rgb(0x6b6b75)).child(body.into()))
}

impl Render for Popover {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(at) = OPENED_AT.take() {
            OPEN_MS.with_borrow_mut(|v| v.push(at.elapsed().as_millis()));
        }
        let status = if self.connected {
            "已连接 · 保护中 Connected"
        } else {
            "未连接 Not connected"
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_2()
            .p_4()
            .bg(rgb(0xf4f4f7))
            .text_color(rgb(0x1c1c22))
            .font_family("Segoe UI")
            .child(div().text_xl().font_weight(FontWeight::BOLD).child("Segue"))
            .child(div().text_sm().child(status))
            .child(
                div()
                    .id("switch")
                    .px_3()
                    .py_2()
                    .rounded_lg()
                    .bg(if self.connected {
                        rgb(0x2f7d4f)
                    } else {
                        rgb(0x3b5bdb)
                    })
                    .text_color(rgb(0xffffff))
                    .child(if self.connected {
                        "断开 Disconnect"
                    } else {
                        "连接 Connect"
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.connected = !this.connected;
                        cx.notify();
                    })),
            )
            .child(card(
                "AI 锁 AI lock",
                "ChatGPT、Claude、Gemini 走专用出口 · dedicated exit",
            ))
            .child(card(
                "普通流量 Ordinary traffic",
                "直连 Direct · 不经过 Segue",
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .children(EXITS.iter().enumerate().map(|(i, name)| {
                        div()
                            .id(i)
                            .px_3()
                            .py_1()
                            .rounded_md()
                            .when(i == self.exit, |d| d.bg(rgb(0xdfe5ff)))
                            .text_sm()
                            .child(*name)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.exit = i;
                                cx.notify();
                            }))
                    })),
            )
            .child(card("账户 Account", "user@example.com · 专业版 Pro"))
            .child(card(
                "诊断 Diagnostics",
                "服务 Service 正常 · 内核 Kernel 0.9.3 · 延迟 42 ms",
            ))
    }
}

type Slot = Rc<RefCell<Option<AnyWindowHandle>>>;

thread_local! {
    // Set when a window is asked to open; the first render after it records
    // the open-to-first-frame time.
    static OPENED_AT: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    static OPEN_MS: RefCell<Vec<u128>> = const { RefCell::new(Vec::new()) };
}

fn open(cx: &mut App, slot: &Slot) {
    if slot.borrow().is_some() {
        return;
    }
    OPENED_AT.set(Some(Instant::now()));
    let bounds = Bounds::centered(None, size(px(348.0), px(640.0)), cx);
    let task = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("Segue GPUI probe".into()),
                ..Default::default()
            }),
            is_resizable: false,
            ..Default::default()
        },
        |_, cx| {
            cx.new(|_| Popover {
                connected: true,
                exit: 0,
            })
        },
    );
    let slot = slot.clone();
    cx.spawn(async move |_| {
        if let Ok(handle) = task.await {
            *slot.borrow_mut() = Some(handle.into());
        }
    })
    .detach();
}

fn close(cx: &mut App, slot: &Slot) {
    if let Some(handle) = slot.borrow_mut().take() {
        let _ = handle.update(cx, |_, window, _| window.remove_window());
    }
}

fn toggle(cx: &mut App, slot: &Slot) {
    // A window closed with its title-bar button is gone; forget its handle.
    let open_now = slot
        .borrow()
        .is_some_and(|h| cx.windows().iter().any(|w| w.window_id() == h.window_id()));
    if open_now {
        close(cx, slot);
    } else {
        slot.borrow_mut().take();
        open(cx, slot);
    }
}

#[cfg(windows)]
fn private_bytes() -> usize {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let mut c: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
        c.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        GetProcessMemoryInfo(GetCurrentProcess(), &mut c as *mut _ as *mut _, c.cb);
        c.PrivateUsage
    }
}

#[cfg(not(windows))]
fn private_bytes() -> usize {
    0
}

enum Event {
    Toggle,
    Quit,
}

#[cfg(windows)]
fn tray(tx: mpsc::UnboundedSender<Event>) -> tray_icon::TrayIcon {
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    let quit = MenuItem::new("退出 Quit", true, None);
    let quit_id = quit.id().clone();
    let menu = Menu::new();
    menu.append(&quit).expect("menu");
    let rgba: Vec<u8> = (0..32 * 32)
        .flat_map(|_| [0x3b, 0x5b, 0xdb, 0xff])
        .collect();
    let t = tx.clone();
    TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = e
        {
            let _ = t.unbounded_send(Event::Toggle);
        }
    }));
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
        if e.id == quit_id {
            let _ = tx.unbounded_send(Event::Quit);
        }
    })));
    TrayIconBuilder::new()
        .with_icon(Icon::from_rgba(rgba, 32, 32).expect("icon"))
        .with_tooltip("Segue GPUI probe")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()
        .expect("tray icon")
}

async fn script(cx: &mut AsyncApp, slot: Slot, log: String, start: Instant) {
    let phases: [(&str, Option<bool>); 5] = [
        ("tray_only", None),
        ("window_open", Some(true)),
        ("window_closed", Some(false)),
        ("window_reopened", Some(true)),
        ("window_closed_again", Some(false)),
    ];
    let mut lines = String::new();
    for (name, action) in phases {
        match action {
            Some(true) => cx.update(|cx| open(cx, &slot)),
            Some(false) => cx.update(|cx| close(cx, &slot)),
            None => {}
        }
        cx.background_executor()
            .timer(Duration::from_secs(10))
            .await;
        let open_ms = OPEN_MS.with_borrow_mut(std::mem::take);
        let open_ms: Vec<String> = open_ms.iter().map(|ms| ms.to_string()).collect();
        lines.push_str(&format!(
            "{name},{},{},{}\n",
            start.elapsed().as_millis(),
            private_bytes(),
            open_ms.join("+")
        ));
        let _ = std::fs::write(&log, &lines);
    }
    cx.update(|cx| cx.quit());
}

fn main() {
    let start = Instant::now();
    let args: Vec<String> = std::env::args().collect();
    let log = args
        .iter()
        .position(|a| a == "--script")
        .and_then(|i| args.get(i + 1).cloned());
    let open_at_launch = args.iter().any(|a| a == "--open");

    application()
        .with_quit_mode(QuitMode::Explicit)
        .run(move |cx: &mut App| {
            let slot: Slot = Rc::new(RefCell::new(None));
            let (tx, mut rx) = mpsc::unbounded();
            #[cfg(windows)]
            let icon = tray(tx);
            #[cfg(not(windows))]
            drop(tx);

            let s = slot.clone();
            cx.spawn(async move |cx| {
                #[cfg(windows)]
                let _icon = icon;
                while let Some(event) = rx.next().await {
                    match event {
                        Event::Toggle => cx.update(|cx| toggle(cx, &s)),
                        Event::Quit => cx.update(|cx| cx.quit()),
                    }
                }
            })
            .detach();

            if open_at_launch {
                open(cx, &slot);
            }
            if let Some(log) = log.clone() {
                let s = slot.clone();
                cx.spawn(async move |cx| script(cx, s, log, start).await)
                    .detach();
            }
        });
}
