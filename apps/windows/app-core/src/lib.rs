//! Segue for Windows without its UI: the pipe protocol and client for
//! SegueService and SegueRelease, the window's view model, the account and
//! cloud client, the updater, diagnostics export, and telemetry. The tray
//! app's UI layer (`apps/windows/ui`, Native Shell) only draws `app::Screen` and
//! calls `app::App`; another toolkit can do the same.

// The modules moved here unchanged from the Tauri binary, where these
// public-API lints did not apply.
#![allow(clippy::result_unit_err, clippy::new_without_default)]

pub mod account;
pub mod app;
pub mod cloud;
pub mod conflict;
pub mod diagnostics;
pub mod fake;
pub mod icon;
pub mod loopback_proxy;
pub mod model;
pub mod pipe;
pub mod protocol;
pub mod telemetry;
pub mod update;
