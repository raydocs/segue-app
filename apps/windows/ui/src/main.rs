//! Segue for Windows: a tray app for the logged-in user. It never touches the
//! network itself; SegueService (LocalSystem) does, and this app talks to it
//! over `\\.\pipe\segue-service` with the macOS helper's JSON envelopes.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use segue_windows_ui::backend;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use nsh_platform_windows as platform;
    if let Some(code) = backend::survey_mode() {
        std::process::exit(code);
    }
    backend::install();
    platform::run_app(
        platform::AppSource::Rust(platform::Root::of::<segue_windows_ui::App>()),
        platform::AppOptions {
            title: "Segue".to_owned(),
            app_id: "com.raydocs.segue".to_owned(),
            size: (348, 300),
            ..Default::default()
        },
    )
}

/// The window runs on Windows only; elsewhere this checks the survey mode
/// and builds the core, which `cargo test` covers headless.
#[cfg(not(windows))]
fn main() {
    if let Some(code) = backend::survey_mode() {
        std::process::exit(code);
    }
    backend::install();
}
