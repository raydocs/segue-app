//! `SegueRelease.exe`, the Restore network service.

#[cfg(windows)]
fn main() {
    std::process::exit(segue_service::win::host::release_main_entry());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("SegueRelease runs only on Windows");
    std::process::exit(2);
}
