//! Segue for Windows: a tray app for the logged-in user. It never touches the
//! network itself; SegueService (LocalSystem) does, and this app talks to it
//! over `\\.\pipe\segue-service` with the macOS helper's JSON envelopes.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod account;
mod app;
mod cloud;
mod diagnostics;
mod fake;
mod icon;
mod model;
mod pipe;
mod protocol;
mod telemetry;
mod tono;
mod update;

use std::sync::{Arc, Mutex};

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

use account::Account;
use app::{App, Screen};
use cloud::{CloudConfig, CloudTransport};

type Shared<'a> = State<'a, Arc<App>>;

#[tauri::command]
fn view(app: Shared<'_>) -> Screen {
    app.screen(app.view())
}

#[tauri::command]
async fn refresh(app: Shared<'_>) -> Result<Screen, ()> {
    Ok(app.screen(app.refresh().await))
}

#[tauri::command]
async fn connect(app: Shared<'_>) -> Result<Screen, ()> {
    Ok(app.screen(app.connect().await))
}

#[tauri::command]
async fn disconnect(app: Shared<'_>) -> Result<Screen, ()> {
    Ok(app.screen(app.disconnect().await))
}

#[tauri::command]
fn request_restore(app: Shared<'_>) -> Screen {
    app.screen(app.request_restore())
}

#[tauri::command]
fn cancel_restore(app: Shared<'_>) -> Screen {
    app.screen(app.cancel_restore())
}

#[tauri::command]
async fn confirm_restore(app: Shared<'_>) -> Result<Screen, ()> {
    Ok(app.screen(app.confirm_restore().await))
}

#[tauri::command]
async fn export_diagnostics(app: Shared<'_>) -> Result<Screen, ()> {
    Ok(app.screen(app.export_diagnostics().await))
}

#[tauri::command]
async fn select_exit(app: Shared<'_>, exit: String) -> Result<Screen, ()> {
    Ok(app.screen(app.select_exit(&exit).await))
}

#[tauri::command]
async fn sign_in_start(app: Shared<'_>, email: String) -> Result<Screen, ()> {
    Ok(app.screen(app.start_sign_in(email).await))
}

#[tauri::command]
async fn sign_in_verify(app: Shared<'_>, code: String) -> Result<Screen, ()> {
    Ok(app.screen(app.verify_code(code).await))
}

#[tauri::command]
fn sign_in_cancel(app: Shared<'_>) -> Screen {
    app.screen(app.cancel_sign_in())
}

#[tauri::command]
async fn sync(app: Shared<'_>) -> Result<Screen, ()> {
    app.sync().await;
    Ok(app.screen(app.view()))
}

#[tauri::command]
async fn sign_out(app: Shared<'_>) -> Result<Screen, ()> {
    Ok(app.screen(app.sign_out().await))
}

#[tauri::command]
async fn devices_load(app: Shared<'_>) -> Result<Screen, ()> {
    Ok(app.screen(app.load_devices().await))
}

#[tauri::command]
async fn device_remove(app: Shared<'_>, id: u64) -> Result<Screen, ()> {
    Ok(app.screen(app.remove_device(id).await))
}

/// The account for this build's `cloud.json`; without one, no account
/// section and no sign-in gate. The refresh token lives in Credential
/// Manager, the sync floors in `%LOCALAPPDATA%\Segue\account.json`.
fn account() -> Account {
    let Some(config) = CloudConfig::load() else {
        return Account::unconfigured();
    };
    let Ok(cloud) = CloudTransport::new(&config) else {
        return Account::unconfigured();
    };
    #[cfg(windows)]
    let credentials: Box<dyn account::Credentials> =
        Box::new(account::WindowsCredentials::new(&config.account_key()));
    #[cfg(not(windows))]
    let credentials: Box<dyn account::Credentials> =
        Box::new(account::MemoryCredentials::default());
    let state_file = std::env::var_os("LOCALAPPDATA").map(|dir| {
        std::path::PathBuf::from(dir)
            .join("Segue")
            .join("account.json")
    });
    let device = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|name| !name.trim().is_empty())
        .map_or_else(
            || "Windows PC".to_owned(),
            |name| name.chars().take(64).collect(),
        );
    Account::new(
        Some(config),
        Some(Box::new(cloud)),
        credentials,
        state_file,
        account::unix_now,
        device,
    )
}

#[tauri::command]
async fn clear_dead_proxy(app: Shared<'_>) -> Result<Screen, ()> {
    Ok(app.screen(app.clear_dead_proxy().await))
}

#[tauri::command]
async fn uninstall_tono(app: Shared<'_>) -> Result<Screen, ()> {
    Ok(app.screen(app.uninstall_tono().await))
}

/// 更新并重启: on success the new build is already running, so this one
/// quits.
#[tauri::command]
async fn install_update(app: Shared<'_>, handle: AppHandle) -> Result<Screen, ()> {
    if app.install_update().await {
        handle.exit(0);
    }
    Ok(app.screen(app.view()))
}

/// The release feed reader for this build's `cloud.json`, verified with its
/// policy keys. Its own transport, so the feed request never carries the
/// account's session, as on the Mac.
fn updater() -> Option<update::Updater> {
    let config = CloudConfig::load()?;
    let feed = CloudTransport::new(&config).ok()?;
    update::Updater::for_running_app(Box::new(feed), cloud::trusted(&config.policy_public_keys))
        .map(|updater| updater.with_entries(config.base_urls().unwrap_or_default()))
}

#[tauri::command]
fn telemetry_enabled(app: Shared<'_>) -> bool {
    app.telemetry().enabled()
}

/// The settings switch: 自动发送错误报告.
#[tauri::command]
fn set_telemetry(app: Shared<'_>, on: bool) -> bool {
    app.set_telemetry(on);
    app.telemetry().enabled()
}

/// Quits the tray app only. Protection stays as the service holds it.
#[tauri::command]
fn quit(app: Shared<'_>, handle: AppHandle) {
    app.telemetry().clear_running_marker();
    handle.exit(0);
}

fn app_icon() -> Image<'static> {
    Image::new_owned(icon::rgba(32), 32, 32)
}

/// Whether the window shows, and the newest screen from the status feed.
/// A hidden window's WebView2 is suspended and any script call would wake
/// it, so while hidden the feed only keeps the newest screen, which the
/// page gets the moment the window shows again.
struct WindowState(Mutex<(bool, Option<serde_json::Value>)>);

/// Sends `screen` to the page now if the window shows, else keeps it.
fn publish_screen(handle: &AppHandle, screen: serde_json::Value) {
    let state = handle.state::<WindowState>();
    let mut guard = state.0.lock().unwrap_or_else(|e| e.into_inner());
    if guard.0 {
        let _ = handle.emit("screen", &screen);
    }
    guard.1 = Some(screen);
}

fn show_window(handle: &AppHandle) {
    if let Some(window) = handle.get_webview_window("main") {
        // Visible again resumes the suspended WebView2 and restores its
        // normal memory target.
        #[cfg(windows)]
        let _ = window.with_webview(|webview| set_webview_active(&webview, true));
        {
            let state = handle.state::<WindowState>();
            let mut guard = state.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.0 = true;
            if let Some(screen) = &guard.1 {
                let _ = handle.emit("screen", screen);
            }
        }
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Hides the window and suspends its WebView2: the page keeps its DOM, so
/// it shows again at once, but its renderer stops running and trims memory.
fn hide_window(window: &tauri::WebviewWindow) {
    {
        let state = window.state::<WindowState>();
        state.0.lock().unwrap_or_else(|e| e.into_inner()).0 = false;
    }
    let _ = window.hide();
    #[cfg(windows)]
    let _ = window.with_webview(|webview| set_webview_active(&webview, false));
}

/// WebView2 suspends only a webview whose controller is not visible, so the
/// order is: hide the window, `IsVisible` false, then `TrySuspend`.
#[cfg(windows)]
fn set_webview_active(webview: &tauri::webview::PlatformWebview, active: bool) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, ICoreWebView2_3, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
    };
    use windows_core::Interface;
    let controller = webview.controller();
    // SAFETY: COM calls on the WebView2 controller and webview Tauri hands
    // to `with_webview`, made on the thread that owns them.
    unsafe {
        let _ = controller.SetIsVisible(active);
        let Ok(core) = controller.CoreWebView2() else {
            return;
        };
        if let Ok(core) = core.cast::<ICoreWebView2_19>() {
            let _ = core.SetMemoryUsageTargetLevel(if active {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
            } else {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
            });
        }
        if !active {
            if let Ok(core) = core.cast::<ICoreWebView2_3>() {
                let done =
                    webview2_com::TrySuspendCompletedHandler::create(Box::new(|_, _| Ok(())));
                let _ = core.TrySuspend(&done);
            }
        }
    }
}

fn toggle_window(handle: &AppHandle) {
    match handle.get_webview_window("main") {
        Some(window) if window.is_visible().unwrap_or(false) => hide_window(&window),
        _ => show_window(handle),
    }
}

fn main() {
    tauri::Builder::default()
        // tauri.conf.json opens the window at launch.
        .manage(WindowState(Mutex::new((true, None))))
        .manage(Arc::new(
            App::with_env(pipe::Transport::from_env(), tono::from_env(), account())
                .with_updater(updater())
                .with_telemetry(telemetry::Telemetry::new(telemetry::default_dir())),
        ))
        .invoke_handler(tauri::generate_handler![
            view,
            refresh,
            connect,
            disconnect,
            request_restore,
            cancel_restore,
            confirm_restore,
            export_diagnostics,
            select_exit,
            sign_in_start,
            sign_in_verify,
            sign_in_cancel,
            sync,
            sign_out,
            devices_load,
            device_remove,
            clear_dead_proxy,
            uninstall_tono,
            install_update,
            telemetry_enabled,
            set_telemetry,
            quit
        ])
        .setup(|app| {
            let shared = Arc::clone(app.state::<Arc<App>>().inner());
            // Status is pushed, not polled: one `status_wait` stays open and
            // the page re-renders only when the service's status changes.
            let status = Arc::clone(&shared);
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut since = String::new();
                loop {
                    let (view, digest) = status.wait_status(&since).await;
                    if let Ok(screen) = serde_json::to_value(status.screen(view)) {
                        publish_screen(&handle, screen);
                    }
                    match digest {
                        Some(digest) if digest != since => since = digest,
                        // Unchanged after a full wait, or the service is
                        // down or too old for `status_wait`: try again soon.
                        _ => tokio::time::sleep(std::time::Duration::from_secs(2)).await,
                    }
                }
            });
            let updates = Arc::clone(&shared);
            tauri::async_runtime::spawn(async move {
                loop {
                    updates.check_update().await;
                    tokio::time::sleep(update::CHECK_INTERVAL).await;
                }
            });
            // Telemetry: health now and every 30 minutes, a send every
            // minute. Never on the path of a protection action.
            tauri::async_runtime::spawn(async move {
                if let Some(event) = shared.telemetry().take_unclean_exit() {
                    shared.telemetry().record(event);
                }
                let mut since_health = telemetry::HEALTH_INTERVAL;
                loop {
                    let health = since_health >= telemetry::HEALTH_INTERVAL;
                    if health {
                        since_health = std::time::Duration::ZERO;
                    }
                    shared.telemetry_tick(health).await;
                    tokio::time::sleep(telemetry::FLUSH_INTERVAL).await;
                    since_health += telemetry::FLUSH_INTERVAL;
                }
            });
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_icon(app_icon());
            }
            let open = MenuItem::with_id(app, "open", "打开 Segue", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "退出托盘图标", true, None::<&str>)?;
            TrayIconBuilder::with_id("segue")
                .icon(app_icon())
                .tooltip("Segue")
                .menu(&Menu::with_items(app, &[&open, &quit])?)
                .show_menu_on_left_click(false)
                .on_menu_event(|handle, event| match event.id().as_ref() {
                    "open" => show_window(handle),
                    "quit" => {
                        handle
                            .state::<Arc<App>>()
                            .telemetry()
                            .clear_running_marker();
                        handle.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        toggle_window(tray.app_handle());
                    }
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window keeps the tray app running.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                if let Some(window) = window.app_handle().get_webview_window(window.label()) {
                    hide_window(&window);
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("Segue failed to start");
}
