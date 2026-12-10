//! Segue for Windows: a tray app for the logged-in user. It never touches the
//! network itself; SegueService (LocalSystem) does, and this app talks to it
//! over `\\.\pipe\segue-service` with the macOS helper's JSON envelopes.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod fake;
mod icon;
mod model;
mod pipe;
mod protocol;
mod tono;

use std::sync::Arc;

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent};

use app::App;
use model::View;

type Shared<'a> = State<'a, Arc<App>>;

#[tauri::command]
fn view(app: Shared<'_>) -> View {
    app.view()
}

#[tauri::command]
async fn refresh(app: Shared<'_>) -> Result<View, ()> {
    Ok(app.refresh().await)
}

#[tauri::command]
async fn connect(app: Shared<'_>) -> Result<View, ()> {
    Ok(app.connect().await)
}

#[tauri::command]
async fn disconnect(app: Shared<'_>) -> Result<View, ()> {
    Ok(app.disconnect().await)
}

#[tauri::command]
fn request_restore(app: Shared<'_>) -> View {
    app.request_restore()
}

#[tauri::command]
fn cancel_restore(app: Shared<'_>) -> View {
    app.cancel_restore()
}

#[tauri::command]
async fn confirm_restore(app: Shared<'_>) -> Result<View, ()> {
    Ok(app.confirm_restore().await)
}

#[tauri::command]
async fn clear_dead_proxy(app: Shared<'_>) -> Result<View, ()> {
    Ok(app.clear_dead_proxy().await)
}

#[tauri::command]
async fn uninstall_tono(app: Shared<'_>) -> Result<View, ()> {
    Ok(app.uninstall_tono().await)
}

/// Quits the tray app only. Protection stays as the service holds it.
#[tauri::command]
fn quit(handle: AppHandle) {
    handle.exit(0);
}

fn app_icon() -> Image<'static> {
    Image::new_owned(icon::rgba(32), 32, 32)
}

fn show_window(handle: &AppHandle) {
    if let Some(window) = handle.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn toggle_window(handle: &AppHandle) {
    match handle.get_webview_window("main") {
        Some(window) if window.is_visible().unwrap_or(false) => {
            let _ = window.hide();
        }
        _ => show_window(handle),
    }
}

fn main() {
    tauri::Builder::default()
        .manage(Arc::new(App::with_env(
            pipe::Transport::from_env(),
            tono::from_env(),
        )))
        .invoke_handler(tauri::generate_handler![
            view,
            refresh,
            connect,
            disconnect,
            request_restore,
            cancel_restore,
            confirm_restore,
            clear_dead_proxy,
            uninstall_tono,
            quit
        ])
        .setup(|app| {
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
                    "quit" => handle.exit(0),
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
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("Segue failed to start");
}
