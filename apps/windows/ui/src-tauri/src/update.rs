//! In-app updates from the signed Windows release feed
//! (`GET /api/v1/release/windows`, `docs/design/windows.md` §4.4), the same
//! flow as the Mac's `AppUpdateModel`:
//!
//! - At launch and every 6 hours the app reads the feed and admits it with
//!   `segue-client`'s `admit_release` under the policy keys from
//!   `cloud.json`. A newer `build` than the running one shows 更新并重启,
//!   with a stronger notice below `minimumBuild`. A failed or forged feed
//!   changes nothing; the next check retries.
//! - Right after, in the background, [`Updater::prepare`] downloads
//!   `SegueSetup` into `%LOCALAPPDATA%\Segue\updates\<build>\`. A feed URL on
//!   the cloud's `/downloads/` path is fetched from each `cloud.json` entry in
//!   turn, 6 s per entry like API calls, until one serves the signed sha256.
//!   The file is reopened so nothing can write it, and stays open: its
//!   sha256 and Authenticode publisher (the running `Segue.exe`'s) are
//!   checked once, and the click runs those same bytes. Other build folders
//!   are removed. A failed download shows nothing; the click tries again.
//! - Nothing installs until the user clicks. A Tono update in flight blocks
//!   the click, as on the Mac. The click hands the open file and the signed
//!   release to `SegueService` (`update_run`), which checks both again on its
//!   own copy and runs the setup as SYSTEM, so there is no UAC prompt. Only
//!   a service too old for `update_run` falls back to running it elevated.
//!   Setup swaps the build, waits 60 s for health and rolls back on its own.
//!   Only when `%ProgramData%\Segue\current` then names the new build does
//!   the app start it and quit.
//!
//! The running app updates only from `%ProgramFiles%\Segue\app\<build>\`
//! and only when its own `Segue.exe` carries a valid signature, so a
//! `cargo run` build never offers an update.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use segue_client::{admit_release, ApiRequest, HttpTransport, Method, Release, TrustedKey};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
pub const FEED_PATH: &str = "/api/v1/release/windows";
pub const MAX_DOWNLOAD_BYTES: u64 = 512 << 20;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);

pub const TONO_UPDATING: &str = "Tono 正在完成更新，完成后再更新 Segue。";
pub const REJECTED: &str = "下载的更新未通过校验，已丢弃，当前版本未改动。";
pub const DOWNLOAD_FAILED: &str = "下载更新失败，请稍后重试。";
pub const CANCELLED: &str = "已取消更新，当前版本未改动。";
pub const SETUP_FAILED: &str = "安装程序没有完成更新，当前版本未改动。请导出诊断包并反馈。";

/// The closed-set telemetry code for a message this module shows.
pub fn error_code(message: &str) -> &'static str {
    match message {
        TONO_UPDATING => "tono_update_running",
        REJECTED => "rejected",
        DOWNLOAD_FAILED => "download_failed",
        CANCELLED => "cancelled",
        SETUP_FAILED => "setup_failed",
        _ => "unknown",
    }
}

/// What the window shows while a newer build exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateView {
    pub version: String,
    /// The running build is below the feed's `minimumBuild`.
    pub forced: bool,
    pub installing: bool,
    pub error: Option<String>,
}

/// How [`Updater::install`] ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Installed {
    /// The new build is running; this process should quit.
    Relaunched,
    /// Nothing to restart into: no update, a refusal, or a failure, which
    /// [`Updater::view`] now shows.
    Stayed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunError {
    /// The user declined the UAC prompt of the elevated fallback.
    Cancelled,
    /// `SegueService` refused the setup or the release.
    Rejected,
    Failed,
}

/// The machine side, faked in tests.
pub trait System: Send + Sync {
    /// The Authenticode publisher once `WinVerifyTrust` accepts the file.
    fn publisher(&self, file: &Path) -> Option<String>;
    /// Runs the verified setup, open as `file` at `path`, for the signed
    /// `release` envelope, and waits for its exit code.
    fn run_setup(&self, path: &Path, file: &File, release: &str) -> Result<u32, RunError>;
    /// The build `%ProgramData%\Segue\current` names.
    fn current_build(&self) -> Option<u64>;
    /// Starts the given `Segue.exe` as this user.
    fn launch(&self, exe: &Path) -> bool;
}

/// A downloaded setup whose sha256 and publisher checked out. The handle
/// stays open, shared for reading only, until it runs or is dropped.
struct Prepared {
    build: u64,
    path: PathBuf,
    file: File,
}

#[derive(Default)]
struct State {
    available: Option<Release>,
    /// The signed envelope `available` came from, for `update_run`.
    envelope: Option<String>,
    prepared: Option<Prepared>,
    preparing: bool,
    installing: bool,
    error: Option<String>,
}

/// How a background download ended, for telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepare {
    pub build: u64,
    pub result: Result<(), &'static str>,
    pub elapsed: Duration,
}

pub struct Updater {
    installed_build: u64,
    /// The running `Segue.exe`'s publisher; a setup must carry the same.
    publisher: String,
    /// `%ProgramFiles%\Segue\app`, holding one folder per build.
    app_root: PathBuf,
    /// `%LOCALAPPDATA%\Segue\updates`.
    work_dir: PathBuf,
    feed: Box<dyn HttpTransport + Send + Sync>,
    keys: Vec<TrustedKey>,
    system: Box<dyn System>,
    /// The cloud entries (`CloudConfig::base_urls`, in order).
    entries: Vec<String>,
    state: Mutex<State>,
}

impl Updater {
    pub fn new(
        installed_build: u64,
        publisher: String,
        app_root: PathBuf,
        work_dir: PathBuf,
        feed: Box<dyn HttpTransport + Send + Sync>,
        keys: Vec<TrustedKey>,
        system: Box<dyn System>,
    ) -> Self {
        Self {
            installed_build,
            publisher,
            app_root,
            work_dir,
            feed,
            keys,
            system,
            entries: Vec::new(),
            state: Mutex::default(),
        }
    }

    /// Fetch `/downloads/` URLs from these cloud entries, in order.
    pub fn with_entries(mut self, entries: Vec<String>) -> Self {
        self.entries = entries;
        self
    }

    /// Where to fetch `release.url`: the same path on every entry when it is
    /// a cloud download, then the URL itself; otherwise the URL alone. The
    /// signed sha256 decides which bytes are accepted, so the host only
    /// picks a route.
    pub fn download_urls(&self, release: &Release) -> Vec<String> {
        let Ok(url) = reqwest::Url::parse(&release.url) else {
            return vec![release.url.clone()];
        };
        if !url.path().starts_with("/downloads/") {
            return vec![release.url.clone()];
        }
        let mut out: Vec<String> = Vec::new();
        for entry in &self.entries {
            let candidate = format!("{}{}", entry.trim_end_matches('/'), url.path());
            if !out.contains(&candidate) {
                out.push(candidate);
            }
        }
        if !out.contains(&release.url) {
            out.push(release.url.clone());
        }
        out
    }

    /// An updater for the installed `Segue.exe` at
    /// `%ProgramFiles%\Segue\app\<build>\`, or `None` for any other copy, an
    /// unsigned one, or a non-Windows build.
    pub fn for_running_app(
        feed: Box<dyn HttpTransport + Send + Sync>,
        keys: Vec<TrustedKey>,
    ) -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let (build, app_root) = installed_location(&exe)?;
        let system = platform()?;
        let publisher = system.publisher(&exe)?;
        let work_dir = PathBuf::from(std::env::var_os("LOCALAPPDATA")?)
            .join("Segue")
            .join("updates");
        Some(Self::new(
            build, publisher, app_root, work_dir, feed, keys, system,
        ))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("update lock")
    }

    pub fn view(&self) -> Option<UpdateView> {
        let state = self.state();
        let release = state.available.as_ref()?;
        Some(UpdateView {
            version: release.version.clone(),
            forced: release.forced(self.installed_build),
            installing: state.installing,
            error: state.error.clone(),
        })
    }

    /// Reads and admits the feed. Blocks; run it on the blocking pool.
    pub fn check(&self) {
        let request = ApiRequest {
            method: Method::Get,
            path: FEED_PATH.into(),
            body: None,
        };
        let Ok(reply) = self.feed.send(&request) else {
            return;
        };
        if reply.status != 200 {
            return;
        }
        let Ok(release) = admit_release(&reply.body, &self.keys) else {
            return;
        };
        let Ok(envelope) = String::from_utf8(reply.body) else {
            return;
        };
        let mut state = self.state();
        if state.installing {
            return;
        }
        let newer = release.update_available(self.installed_build);
        if state.available.as_ref() != Some(&release) {
            state.error = None;
        }
        if newer {
            state.available = Some(release);
            state.envelope = Some(envelope);
        } else {
            state.available = None;
            state.envelope = None;
        }
        if !state.preparing {
            let keep = state.available.as_ref().map(|r| r.build);
            if state.prepared.as_ref().map(|p| p.build) != keep {
                state.prepared = None;
            }
            self.remove_stale(keep);
        }
    }

    /// Downloads and verifies the offered build in the background, unless it
    /// is ready, on its way, or being installed. Blocks; run it on the
    /// blocking pool after [`Updater::check`]. `None` when there was nothing
    /// to do.
    pub fn prepare(&self) -> Option<Prepare> {
        let release = {
            let mut state = self.state();
            let release = state.available.clone()?;
            if state.preparing
                || state.installing
                || state
                    .prepared
                    .as_ref()
                    .is_some_and(|p| p.build == release.build)
            {
                return None;
            }
            state.preparing = true;
            state.prepared = None;
            release
        };
        let started = std::time::Instant::now();
        let result = self.download_and_verify(&release);
        let mut state = self.state();
        state.preparing = false;
        let result = match result {
            // The feed moved on while this one downloaded.
            Ok(_) if state.available.as_ref().map(|r| r.build) != Some(release.build) => {
                self.remove_stale(state.available.as_ref().map(|r| r.build));
                return None;
            }
            Ok(prepared) => {
                state.prepared = Some(prepared);
                Ok(())
            }
            Err(message) => Err(message),
        };
        Some(Prepare {
            build: release.build,
            result,
            elapsed: started.elapsed(),
        })
    }

    /// Removes every download folder but `keep`'s.
    fn remove_stale(&self, keep: Option<u64>) {
        let Ok(entries) = std::fs::read_dir(&self.work_dir) else {
            return;
        };
        let keep = keep.map(|b| b.to_string());
        for entry in entries.flatten() {
            if keep.as_deref() != entry.file_name().to_str() {
                let path = entry.path();
                if path.is_dir() {
                    let _ = std::fs::remove_dir_all(&path);
                } else {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }

    /// The user's click. Swaps in the build [`Updater::prepare`] verified;
    /// downloads it first only when the background download did not finish.
    /// Blocks for the whole setup run; run it on the blocking pool.
    pub fn install(&self, tono_update_running: bool) -> Installed {
        let (release, envelope) = {
            let mut state = self.state();
            let (Some(release), Some(envelope)) = (state.available.clone(), state.envelope.clone())
            else {
                return Installed::Stayed;
            };
            if state.installing {
                return Installed::Stayed;
            }
            if tono_update_running {
                state.error = Some(TONO_UPDATING.into());
                return Installed::Stayed;
            }
            state.installing = true;
            state.error = None;
            (release, envelope)
        };
        // A background download under way finishes rather than racing a
        // second one into the same folder.
        let prepared = loop {
            let mut state = self.state();
            if !state.preparing {
                break state.prepared.take().filter(|p| p.build == release.build);
            }
            drop(state);
            std::thread::sleep(Duration::from_millis(200));
        };
        let outcome = self.apply(&release, &envelope, prepared);
        let mut state = self.state();
        state.installing = false;
        match outcome {
            Ok(()) => Installed::Relaunched,
            Err(message) => {
                state.error = Some(message.into());
                Installed::Stayed
            }
        }
    }

    fn apply(
        &self,
        release: &Release,
        envelope: &str,
        prepared: Option<Prepared>,
    ) -> Result<(), &'static str> {
        let prepared = match prepared {
            Some(prepared) => prepared,
            None => self.download_and_verify(release)?,
        };
        let exit = self
            .system
            .run_setup(&prepared.path, &prepared.file, envelope);
        drop(prepared);
        let _ = std::fs::remove_dir_all(self.work_dir.join(release.build.to_string()));
        match exit {
            Ok(0) => {}
            Ok(_) | Err(RunError::Failed) => return Err(SETUP_FAILED),
            Err(RunError::Cancelled) => return Err(CANCELLED),
            Err(RunError::Rejected) => return Err(REJECTED),
        }
        // Setup rolled back on its own when the new build did not come up.
        if self.system.current_build() != Some(release.build) {
            return Err(SETUP_FAILED);
        }
        let exe = self
            .app_root
            .join(release.build.to_string())
            .join("Segue.exe");
        if !self.system.launch(&exe) {
            return Err(SETUP_FAILED);
        }
        Ok(())
    }

    /// Downloads `release` into its own folder and checks it. On failure the
    /// folder is removed.
    fn download_and_verify(&self, release: &Release) -> Result<Prepared, &'static str> {
        let dir = self.work_dir.join(release.build.to_string());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|_| DOWNLOAD_FAILED)?;
        let setup = dir.join(format!("SegueSetup-{}.exe", release.build));
        let result = self.fetch_verified(release, &setup);
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        result
    }

    fn fetch_verified(&self, release: &Release, setup: &Path) -> Result<Prepared, &'static str> {
        // An entry that fails, stalls or serves other bytes hands over to
        // the next; only when none matches does the update fail.
        let mut failure = DOWNLOAD_FAILED;
        let mut verified = None;
        for url in self.download_urls(release) {
            if download(&url, setup).is_err() {
                continue;
            }
            // From here on nobody can rewrite the file: the checks and the
            // run see the same bytes.
            let Ok(mut locked) = open_locked(setup) else {
                continue;
            };
            match sha256_hex(&mut locked) {
                Ok(digest) if digest == release.sha256 => {
                    verified = Some(locked);
                    break;
                }
                Ok(_) => failure = REJECTED,
                Err(_) => {}
            }
        }
        let Some(file) = verified else {
            return Err(failure);
        };
        if self.system.publisher(setup).as_deref() != Some(self.publisher.as_str()) {
            return Err(REJECTED);
        }
        Ok(Prepared {
            build: release.build,
            path: setup.to_owned(),
            file,
        })
    }
}

/// `(build, %ProgramFiles%\Segue\app)` when `exe` is
/// `...\app\<build>\Segue.exe` with a numeric build.
pub fn installed_location(exe: &Path) -> Option<(u64, PathBuf)> {
    let build_dir = exe.parent()?;
    let app_root = build_dir.parent()?;
    if !app_root.file_name()?.to_str()?.eq_ignore_ascii_case("app") {
        return None;
    }
    let name = build_dir.file_name()?.to_str()?;
    if name.starts_with('0') || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((name.parse().ok()?, app_root.to_owned()))
}

/// Streams `url` into `path`, up to [`MAX_DOWNLOAD_BYTES`]. Follows https
/// redirects (GitHub release assets redirect to their storage host); the
/// signed sha256 pins the bytes wherever they come from.
fn download(url: &str, path: &Path) -> Result<(), ()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 || attempt.url().scheme() != "https" {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .connect_timeout(crate::cloud::CONNECT_TIMEOUT)
        // A silently dropped entry hands over after 6 s, as API calls do.
        .read_timeout(crate::cloud::CONNECT_TIMEOUT)
        .timeout(DOWNLOAD_TIMEOUT)
        .build()
        .map_err(|_| ())?;
    let mut file = File::create(path).map_err(|_| ())?;
    runtime.block_on(async {
        let mut response = client.get(url).send().await.map_err(|_| ())?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(());
        }
        let mut written = 0u64;
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            written += chunk.len() as u64;
            if written > MAX_DOWNLOAD_BYTES {
                return Err(());
            }
            file.write_all(&chunk).map_err(|_| ())?;
        }
        file.sync_all().map_err(|_| ())
    })
}

fn sha256_hex(file: &mut File) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Read-only, shared for reading only: while the handle is open nobody can
/// write, rename or delete the file, but setup can still run from it.
#[cfg(windows)]
fn open_locked(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

#[cfg(not(windows))]
fn open_locked(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

#[cfg(windows)]
fn platform() -> Option<Box<dyn System>> {
    Some(Box::new(windows::WindowsSystem))
}

#[cfg(not(windows))]
fn platform() -> Option<Box<dyn System>> {
    None
}

#[cfg(windows)]
mod windows {
    use std::fs::{File, OpenOptions};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use super::{RunError, System};

    const SERVICE_PIPE: &str = r"\\.\pipe\segue-service";
    const ERROR_PIPE_BUSY: i32 = 231;

    pub struct WindowsSystem;

    fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        text.as_ref().encode_wide().chain(Some(0)).collect()
    }

    /// What `SegueService` said to `update_run`.
    enum ServiceRun {
        /// It started the setup; a wait-only handle to it in this process.
        Started(HANDLE),
        /// It checked and refused the setup or the release.
        Rejected,
        /// Another setup still runs, or the service failed to start it.
        Failed,
        /// No service, or one too old for `update_run` or that does not
        /// take this app: run it elevated as before.
        Unavailable,
    }

    fn ask_service(file: &File, release: &str) -> ServiceRun {
        let request = serde_json::json!({
            "version": 1,
            "kind": "update_run",
            "update_run": {
                "schemaVersion": 1,
                "release": release,
                "setup_handle": file.as_raw_handle() as usize as u64,
            },
        });
        let mut pipe = None;
        for _ in 0..50 {
            match OpenOptions::new().read(true).write(true).open(SERVICE_PIPE) {
                Ok(p) => {
                    pipe = Some(p);
                    break;
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(_) => return ServiceRun::Unavailable,
            }
        }
        let Some(mut pipe) = pipe else {
            return ServiceRun::Unavailable;
        };
        let mut line = serde_json::to_vec(&request).expect("request serializes");
        line.push(b'\n');
        if pipe.write_all(&line).and_then(|()| pipe.flush()).is_err() {
            return ServiceRun::Unavailable;
        }
        let mut reply = Vec::new();
        if BufReader::new(&mut pipe)
            .take(1 << 20)
            .read_until(b'\n', &mut reply)
            .is_err()
        {
            return ServiceRun::Failed;
        }
        let Ok(reply) = serde_json::from_slice::<serde_json::Value>(&reply) else {
            return ServiceRun::Failed;
        };
        match reply["kind"].as_str() {
            Some("update_started") => match reply["update_started"]["process_handle"].as_u64() {
                Some(handle) if handle != 0 => ServiceRun::Started(handle as usize as HANDLE),
                _ => ServiceRun::Failed,
            },
            _ => match reply["error"]["code"].as_str() {
                Some("setup_rejected") => ServiceRun::Rejected,
                Some("malformed" | "unsupported_version" | "unauthorized") => {
                    ServiceRun::Unavailable
                }
                _ => ServiceRun::Failed,
            },
        }
    }

    /// Waits for `process` and closes it.
    fn exit_code(process: HANDLE) -> Result<u32, RunError> {
        let mut code = 0u32;
        let ok = unsafe {
            WaitForSingleObject(process, INFINITE) == WAIT_OBJECT_0
                && GetExitCodeProcess(process, &mut code) != 0
        };
        unsafe { CloseHandle(process) };
        if ok {
            Ok(code)
        } else {
            Err(RunError::Failed)
        }
    }

    fn run_elevated(setup: &Path) -> Result<u32, RunError> {
        let verb = wide("runas");
        let file = wide(setup);
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            nShow: SW_SHOWNORMAL,
            ..Default::default()
        };
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            return Err(if unsafe { GetLastError() } == ERROR_CANCELLED {
                RunError::Cancelled
            } else {
                RunError::Failed
            });
        }
        if info.hProcess.is_null() {
            return Err(RunError::Failed);
        }
        exit_code(info.hProcess)
    }

    impl System for WindowsSystem {
        fn publisher(&self, file: &Path) -> Option<String> {
            segue_service::win::trust::publisher(file)
        }

        fn run_setup(&self, path: &Path, file: &File, release: &str) -> Result<u32, RunError> {
            match ask_service(file, release) {
                ServiceRun::Started(process) => exit_code(process),
                ServiceRun::Rejected => Err(RunError::Rejected),
                ServiceRun::Failed => Err(RunError::Failed),
                ServiceRun::Unavailable => run_elevated(path),
            }
        }

        fn current_build(&self) -> Option<u64> {
            let text =
                std::fs::read_to_string(crate::diagnostics::default_state_dir().join("current"))
                    .ok()?;
            text.trim().parse().ok()
        }

        fn launch(&self, exe: &Path) -> bool {
            std::process::Command::new(exe).spawn().is_ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use segue_client::{ApiResponse, TransportError};
    use serde::Deserialize;

    use super::*;

    const PUBLISHER: &str = "CN=Segue Test";
    const VECTORS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../crates/segue-client/vectors/cloud"
    );

    /// The cloud contract vector: build 42, `minimumBuild` 40, signed with
    /// the policy key in `keys.json`.
    fn feed_bytes() -> Vec<u8> {
        std::fs::read(format!("{VECTORS}/release.envelope.json")).unwrap()
    }

    fn policy_keys() -> Vec<TrustedKey> {
        #[derive(Deserialize)]
        struct Keys {
            policy_public_keys: Vec<crate::cloud::KeyJson>,
        }
        let keys: Keys =
            serde_json::from_str(&std::fs::read_to_string(format!("{VECTORS}/keys.json")).unwrap())
                .unwrap();
        crate::cloud::trusted(&keys.policy_public_keys)
    }

    struct Feed(u16, Vec<u8>);

    impl HttpTransport for Feed {
        fn send(&self, req: &ApiRequest) -> Result<ApiResponse, TransportError> {
            assert_eq!(req.path, FEED_PATH);
            Ok(ApiResponse {
                status: self.0,
                body: self.1.clone(),
            })
        }
    }

    #[derive(Default)]
    struct Machine {
        setup_publisher: Option<String>,
        exit: Option<Result<u32, RunError>>,
        /// `current` after setup ran.
        current_after: Option<u64>,
        ran: Mutex<Vec<Vec<u8>>>,
        /// The release envelope each run was handed.
        releases: Mutex<Vec<String>>,
        launched: Mutex<Vec<PathBuf>>,
    }

    struct System(Arc<Machine>);

    impl super::System for System {
        fn publisher(&self, _: &Path) -> Option<String> {
            self.0.setup_publisher.clone()
        }
        fn run_setup(&self, setup: &Path, file: &File, release: &str) -> Result<u32, RunError> {
            use std::io::{Seek, SeekFrom};
            // What the service reads: the open handle, from the start.
            let mut handle = file.try_clone().unwrap();
            handle.seek(SeekFrom::Start(0)).unwrap();
            let mut bytes = Vec::new();
            handle.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, std::fs::read(setup).unwrap());
            self.0.ran.lock().unwrap().push(bytes);
            self.0.releases.lock().unwrap().push(release.to_owned());
            self.0.exit.unwrap()
        }
        fn current_build(&self) -> Option<u64> {
            if self.0.ran.lock().unwrap().is_empty() {
                Some(41)
            } else {
                self.0.current_after
            }
        }
        fn launch(&self, exe: &Path) -> bool {
            self.0.launched.lock().unwrap().push(exe.to_owned());
            true
        }
    }

    fn updater(installed: u64, feed: Feed, machine: &Arc<Machine>, tag: &str) -> Updater {
        let root = std::env::temp_dir().join(format!("segue-update-{tag}-{}", std::process::id()));
        Updater::new(
            installed,
            PUBLISHER.into(),
            root.join("app"),
            root.join("updates"),
            Box::new(feed),
            policy_keys(),
            Box::new(System(Arc::clone(machine))),
        )
    }

    /// Serves `body` once per connection over plain loopback HTTP; returns
    /// the base URL.
    fn serve_at(body: &'static [u8]) -> String {
        serve_counting(body).0
    }

    /// [`serve_at`], also counting the requests.
    fn serve_counting(body: &'static [u8]) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() > 2 {
                    line.clear();
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(body);
            }
        });
        (format!("http://127.0.0.1:{port}"), hits)
    }

    fn serve(body: &'static [u8]) -> String {
        format!("{}/SegueSetup.exe", serve_at(body))
    }

    /// Points the admitted release at a loopback copy of `body`.
    fn offer(updater: &Updater, body: &'static [u8], sha256: String) {
        updater.check();
        let mut state = updater.state();
        let release = state.available.as_mut().expect("offered");
        release.url = serve(body);
        release.sha256 = sha256;
    }

    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn offers_only_a_newer_signed_build_and_flags_one_below_the_minimum() {
        let machine = Arc::default();
        let current = updater(42, Feed(200, feed_bytes()), &machine, "same");
        current.check();
        assert_eq!(current.view(), None);

        let behind = updater(41, Feed(200, feed_bytes()), &machine, "behind");
        behind.check();
        let view = behind.view().unwrap();
        assert_eq!((view.version.as_str(), view.forced), ("0.2.0", false));

        let unsupported = updater(39, Feed(200, feed_bytes()), &machine, "old");
        unsupported.check();
        assert!(unsupported.view().unwrap().forced);

        let mut forged: serde_json::Value = serde_json::from_slice(&feed_bytes()).unwrap();
        forged["sig"] = serde_json::Value::from("A".repeat(86) + "==");
        for feed in [
            Feed(200, serde_json::to_vec(&forged).unwrap()),
            Feed(404, feed_bytes()),
        ] {
            let quiet = updater(1, feed, &machine, "forged");
            quiet.check();
            assert_eq!(quiet.view(), None);
        }
    }

    #[test]
    fn a_verified_setup_runs_and_the_new_build_starts() {
        const SETUP: &[u8] = b"MZ signed setup bytes";
        let machine = Arc::new(Machine {
            setup_publisher: Some(PUBLISHER.into()),
            exit: Some(Ok(0)),
            current_after: Some(42),
            ..Default::default()
        });
        let updater = updater(41, Feed(200, feed_bytes()), &machine, "ok");
        offer(&updater, SETUP, digest(SETUP));

        // A Tono update in flight blocks the click.
        assert_eq!(updater.install(true), Installed::Stayed);
        assert_eq!(
            updater.view().unwrap().error.as_deref(),
            Some(TONO_UPDATING)
        );
        assert!(machine.ran.lock().unwrap().is_empty());

        assert_eq!(updater.install(false), Installed::Relaunched);
        assert_eq!(*machine.ran.lock().unwrap(), [SETUP.to_vec()]);
        assert_eq!(
            *machine.launched.lock().unwrap(),
            [updater.app_root.join("42").join("Segue.exe")]
        );
        assert!(
            !updater.work_dir.join("42").exists(),
            "the download is removed"
        );
    }

    #[test]
    fn a_bad_digest_or_publisher_never_runs_setup() {
        const SETUP: &[u8] = b"MZ tampered";
        for (tag, sha, publisher) in [
            ("digest", digest(b"something else"), Some(PUBLISHER)),
            ("publisher", digest(SETUP), Some("CN=Someone Else")),
            ("unsigned", digest(SETUP), None),
        ] {
            let machine = Arc::new(Machine {
                setup_publisher: publisher.map(String::from),
                exit: Some(Ok(0)),
                current_after: Some(42),
                ..Default::default()
            });
            let updater = updater(41, Feed(200, feed_bytes()), &machine, tag);
            offer(&updater, SETUP, sha);
            assert_eq!(updater.install(false), Installed::Stayed, "{tag}");
            let view = updater.view().unwrap();
            assert_eq!(view.error.as_deref(), Some(REJECTED), "{tag}");
            assert!(!view.installing);
            assert!(machine.ran.lock().unwrap().is_empty(), "{tag}");
        }
    }

    #[test]
    fn a_refusal_declined_prompt_failed_setup_or_rollback_keeps_this_build() {
        const SETUP: &[u8] = b"MZ signed setup bytes";
        for (tag, exit, current_after, message) in [
            ("service", Err(RunError::Rejected), Some(41), REJECTED),
            ("uac", Err(RunError::Cancelled), Some(41), CANCELLED),
            ("exit", Ok(3), Some(41), SETUP_FAILED),
            ("rollback", Ok(0), Some(41), SETUP_FAILED),
        ] {
            let machine = Arc::new(Machine {
                setup_publisher: Some(PUBLISHER.into()),
                exit: Some(exit),
                current_after,
                ..Default::default()
            });
            let updater = updater(41, Feed(200, feed_bytes()), &machine, tag);
            offer(&updater, SETUP, digest(SETUP));
            assert_eq!(updater.install(false), Installed::Stayed, "{tag}");
            assert_eq!(updater.view().unwrap().error.as_deref(), Some(message));
            assert!(machine.launched.lock().unwrap().is_empty(), "{tag}");
        }
    }

    #[test]
    fn the_background_download_is_what_the_click_runs_without_fetching_again() {
        const SETUP: &[u8] = b"MZ signed setup bytes";
        let machine = Arc::new(Machine {
            setup_publisher: Some(PUBLISHER.into()),
            exit: Some(Ok(0)),
            current_after: Some(42),
            ..Default::default()
        });
        let updater = updater(41, Feed(200, feed_bytes()), &machine, "background");
        // Leftovers of an older offer and an interrupted download.
        for stale in ["40", "41", "junk"] {
            std::fs::create_dir_all(updater.work_dir.join(stale)).unwrap();
        }
        let (base, hits) = serve_counting(SETUP);
        updater.check();
        {
            let mut state = updater.state();
            let release = state.available.as_mut().unwrap();
            release.url = format!("{base}/SegueSetup.exe");
            release.sha256 = digest(SETUP);
        }
        let ready = updater.prepare().expect("a download ran");
        assert_eq!((ready.build, ready.result), (42, Ok(())));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(
            updater.prepare().is_none(),
            "a ready build is not fetched again"
        );
        updater.check();
        let mut left: Vec<String> = std::fs::read_dir(&updater.work_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["42"], "only the offered build's folder stays");
        assert!(
            machine.ran.lock().unwrap().is_empty(),
            "nothing runs before the click"
        );

        assert_eq!(updater.install(false), Installed::Relaunched);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "the click does not download"
        );
        assert_eq!(*machine.ran.lock().unwrap(), [SETUP.to_vec()]);
        assert_eq!(
            *machine.releases.lock().unwrap(),
            [String::from_utf8(feed_bytes()).unwrap()],
            "the service gets the signed envelope as served"
        );
        assert!(
            !updater.work_dir.join("42").exists(),
            "the download is removed"
        );
    }

    #[test]
    fn a_failed_background_download_stays_quiet_and_the_click_retries() {
        const SETUP: &[u8] = b"MZ signed setup bytes";
        let machine = Arc::new(Machine {
            setup_publisher: Some(PUBLISHER.into()),
            exit: Some(Ok(0)),
            current_after: Some(42),
            ..Default::default()
        });
        let updater = updater(41, Feed(200, feed_bytes()), &machine, "quiet");
        offer(&updater, b"MZ tampered", digest(SETUP));
        let failed = updater.prepare().expect("a download ran");
        assert_eq!(failed.result, Err(REJECTED));
        assert_eq!(updater.view().unwrap().error, None, "nothing shows");
        assert!(!updater.work_dir.join("42").exists());

        // The click downloads again; this time the entry serves the build.
        updater.state().available.as_mut().unwrap().url = serve(SETUP);
        assert_eq!(updater.install(false), Installed::Relaunched);
        assert_eq!(*machine.ran.lock().unwrap(), [SETUP.to_vec()]);
    }

    #[test]
    fn the_download_fails_over_across_cloud_entries_until_the_digest_matches() {
        const SETUP: &[u8] = b"MZ signed setup bytes";
        let refused = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port())
        };
        let tampered = serve_at(b"MZ tampered");
        let good = serve_at(SETUP);
        let path = "/downloads/windows/0.2.0-42/SegueSetup-0.2.0-42.exe";

        let machine = Arc::new(Machine {
            setup_publisher: Some(PUBLISHER.into()),
            exit: Some(Ok(0)),
            current_after: Some(42),
            ..Default::default()
        });
        let failover = updater(41, Feed(200, feed_bytes()), &machine, "entries")
            .with_entries(vec![refused.clone(), format!("{tampered}/"), good.clone()]);
        failover.check();
        {
            let mut state = failover.state();
            let release = state.available.as_mut().unwrap();
            release.url = format!("https://a.example.test{path}");
            release.sha256 = digest(SETUP);
        }
        let release = failover.state().available.clone().unwrap();
        assert_eq!(
            failover.download_urls(&release),
            [
                format!("{refused}{path}"),
                format!("{tampered}{path}"),
                format!("{good}{path}"),
                release.url.clone(),
            ]
        );
        assert_eq!(failover.install(false), Installed::Relaunched);
        assert_eq!(*machine.ran.lock().unwrap(), [SETUP.to_vec()]);

        // No entry serves the signed bytes: setup never runs.
        let machine = Arc::new(Machine {
            setup_publisher: Some(PUBLISHER.into()),
            exit: Some(Ok(0)),
            current_after: Some(42),
            ..Default::default()
        });
        let blocked = updater(41, Feed(200, feed_bytes()), &machine, "entries-bad")
            .with_entries(vec![refused, tampered]);
        blocked.check();
        {
            let mut state = blocked.state();
            let release = state.available.as_mut().unwrap();
            release.url = format!("https://a.example.test{path}");
            release.sha256 = digest(SETUP);
        }
        assert_eq!(blocked.install(false), Installed::Stayed);
        assert_eq!(blocked.view().unwrap().error.as_deref(), Some(REJECTED));
        assert!(machine.ran.lock().unwrap().is_empty());

        // A URL off the cloud's download path is fetched as is.
        let mut plain = release;
        plain.url = "https://github.example.test/SegueSetup.exe".into();
        assert_eq!(blocked.download_urls(&plain), [plain.url.clone()]);
    }

    #[test]
    fn only_a_numbered_folder_under_app_updates() {
        let root = std::env::temp_dir().join("Segue");
        let exe = |dir: &str, build: &str| root.join(dir).join(build).join("Segue.exe");
        assert_eq!(
            installed_location(&exe("app", "42")),
            Some((42, root.join("app")))
        );
        for (dir, build) in [
            ("app", "dev"),
            ("app", "042"),
            ("bin", "42"),
            ("target", "release"),
        ] {
            assert_eq!(installed_location(&exe(dir, build)), None, "{dir}/{build}");
        }
    }
}
