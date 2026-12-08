//! `SegueService.exe`. On Windows it runs under the SCM; elsewhere it only
//! says so, so the workspace builds on the Linux CI.

#[cfg(windows)]
fn main() {
    std::process::exit(segue_service::win::host::service_main_entry());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("SegueService runs only on Windows");
    std::process::exit(2);
}
