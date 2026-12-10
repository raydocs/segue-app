//! `segue-update.exe`: installs, updates, repairs at boot, and uninstalls
//! Segue's versioned Windows binaries and services (`docs/design/windows.md` §4).

#[cfg(windows)]
fn main() {
    std::process::exit(segue_service::win::updater::updater_main_entry());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("segue-update runs only on Windows");
    std::process::exit(2);
}
