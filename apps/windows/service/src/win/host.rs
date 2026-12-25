//! The SCM entry points of both executables.
//!
//! `SegueService.exe`:
//! - no arguments (or `--dev`): run under the SCM. `--dev` in the
//!   `ImagePath` allows the `kernel_pause` verb.
//! - `install [--dev] [--sid S-1-…]`: register both services from this
//!   build's folder, protect `%ProgramData%\Segue`, and write `allowed-sid`
//!   (default: the user running the command). For the test machine until
//!   `segue-update` (lane W4) owns installs.
//! - `uninstall`: stop and delete both services. WFP and NRPT stay; Restore
//!   network or a disarm removes them.
//!
//! `SegueRelease.exe` only runs under the SCM.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::IntoRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MibDeleteInstance, NotifyRouteChange2, MIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
use windows_sys::Win32::System::Services::*;

use segue_helper::last_failure::{FailureReason, FailureStage};
use segue_helper::{LastFailureStore, RefusalCode};

use super::job::JobLauncher;
use super::machine::WinMachine;
use super::pipe::{current_user_sid, PipeServer};
use super::scm::{self, WinServiceControl};
use super::{trust, wide};
use crate::caller::{
    authorize, authorize_role, image_text, parse_allowed_sids, CallerPolicy, CallerRole,
};
use crate::kernel::HttpControl;
use crate::machine::Machine;
use crate::paths::{Paths, PIPE_RELEASE, PIPE_SERVICE};
use crate::protocol::{
    decode_release_request, decode_request, diagnostics_reply, error_reply, report_reply,
    status_reply, Request, MAX_LINE_BYTES,
};
use crate::release::Restorer;
use crate::service::{Service, TICK_MS};
use crate::spec::{SEGUE_RELEASE, SEGUE_SERVICE};
use crate::status_feed::StatusFeed;

static STOP: AtomicBool = AtomicBool::new(false);
/// Set when a physical default route appears or changes; the service loop
/// reads and clears it.
static ROUTE_CHANGED: AtomicBool = AtomicBool::new(false);
/// How much later than `TICK_MS` a tick may arrive before it counts as a
/// wake from sleep.
const WAKE_GAP: Duration = Duration::from_secs(5);

/// Watch for a default route (`0.0.0.0/0`, `::/0`) being added or changed:
/// another Wi-Fi, a cable plugged in, the network back after sleep. The
/// kernel's own split defaults are /1 and its exclusions /32 and /128, so
/// the tunnel never triggers it. The registration lives as long as the
/// process. A failure leaves the wake check as the only trigger.
fn watch_default_route() {
    unsafe extern "system" fn changed(
        _: *const core::ffi::c_void,
        row: *const MIB_IPFORWARD_ROW2,
        kind: MIB_NOTIFICATION_TYPE,
    ) {
        if kind != MibDeleteInstance && !row.is_null() && (*row).DestinationPrefix.PrefixLength == 0
        {
            ROUTE_CHANGED.store(true, Ordering::SeqCst);
        }
    }
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: `changed` only reads the row the OS passes for the call's
    // duration and touches a static.
    let _ =
        unsafe { NotifyRouteChange2(AF_UNSPEC, Some(changed), std::ptr::null(), 0, &mut handle) };
}

/// The thread that waits for `STOP`; the control handler unparks it.
static MAIN: std::sync::OnceLock<std::thread::Thread> = std::sync::OnceLock::new();
static STATUS: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());

fn report(state: u32, exit_code: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_RUNNING { 0 } else { 30_000 },
    };
    let handle = STATUS.load(Ordering::SeqCst);
    if !handle.is_null() {
        unsafe { SetServiceStatus(handle, &status) };
    }
}

unsafe extern "system" fn control(
    code: u32,
    _: u32,
    _: *mut core::ffi::c_void,
    _: *mut core::ffi::c_void,
) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOP.store(true, Ordering::SeqCst);
            if let Some(main) = MAIN.get() {
                main.unpark();
            }
            report(SERVICE_STOP_PENDING, NO_ERROR);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

fn dispatch(name: &str, main: unsafe extern "system" fn(u32, *mut PWSTR)) -> i32 {
    let mut name = wide(name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        eprintln!(
            "{}: not started by the service control manager ({})",
            String::from_utf16_lossy(&name[..name.len() - 1]),
            std::io::Error::last_os_error()
        );
        return 1;
    }
    0
}

/// Redirects standard output and standard error to
/// `<state>\logs\<daemon>.{stdout,stderr}.log` (rule 5). Both file
/// handles remain open for the lifetime of the service process; a failed open
/// is ignored so logging never prevents protection or Restore from starting.
pub fn redirect_daemon_stdio(paths: &Paths, daemon: &str) {
    if let Ok(stdout) = crate::diagnostics::open_log_append(&paths.daemon_stdout_log(daemon)) {
        unsafe { SetStdHandle(STD_OUTPUT_HANDLE, stdout.into_raw_handle()) };
    }
    if let Ok(stderr) = crate::diagnostics::open_log_append(&paths.daemon_stderr_log(daemon)) {
        unsafe { SetStdHandle(STD_ERROR_HANDLE, stderr.into_raw_handle()) };
    }
}

/// Runs `body` as the service named `name`, reporting state to the SCM. An
/// error stops the service with a failure code, so SCM recovery restarts it.
fn run_service(name: &str, body: fn() -> std::io::Result<()>) {
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(wide(name).as_ptr(), Some(control), std::ptr::null())
    };
    STATUS.store(handle, Ordering::SeqCst);
    report(SERVICE_START_PENDING, NO_ERROR);
    let exit = match body() {
        Ok(()) => NO_ERROR,
        Err(error) => {
            eprintln!("{name}: {error}");
            error.raw_os_error().map_or(1, |c| c as u32).max(1)
        }
    };
    report(SERVICE_STOPPED, exit);
}

fn paths() -> std::io::Result<Paths> {
    let data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    let exe = std::env::current_exe()?;
    let bin = exe
        .parent()
        .ok_or_else(|| std::io::Error::other("no bin dir"))?
        .to_path_buf();
    Ok(Paths::new(Path::new(&data).join("Segue"), bin))
}

fn segue_app_image(paths: &Paths) -> Option<PathBuf> {
    paths.app_image(&program_files())
}

fn program_files() -> PathBuf {
    let pf = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    Path::new(&pf).join("Segue")
}

/// The Authenticode publisher of the running executable.
pub fn own_publisher() -> Option<String> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| trust::publisher(&exe))
}

/// Answers one request line with one reply line for the caller's role and
/// the client process the caller check read.
pub type LineHandler = dyn Fn(CallerRole, Option<&super::Handle>, &[u8]) -> Vec<u8> + Send + Sync;

/// Accepts connections on `pipe` forever, one thread each. Every caller is
/// checked before a byte is read, against the image `app_image` names at that
/// moment; each line is answered by `handle`.
pub fn listen(
    pipe: &'static str,
    paths: Paths,
    app_image: fn(&Paths) -> Option<PathBuf>,
    failures: Arc<LastFailureStore>,
    allow_status_reader: bool,
    handle: Arc<LineHandler>,
) {
    let publisher = own_publisher();
    let app_publisher = Arc::new(trust::AppPublisher::default());
    std::thread::spawn(move || {
        let mut server = PipeServer::new(pipe, paths.allowed_sid());
        loop {
            let connection = match server.accept() {
                Ok(c) => c,
                Err(_) => {
                    failures.record(FailureStage::Startup, FailureReason::PipeCreateFailed);
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
            };
            let policy = CallerPolicy {
                allowed_sids: std::fs::read_to_string(paths.allowed_sid())
                    .map(|t| parse_allowed_sids(&t))
                    .unwrap_or_default(),
                app_image: app_image(&paths).map(|p| image_text(&p)),
                publisher: publisher.clone(),
            };
            let handle = handle.clone();
            let app_publisher = app_publisher.clone();
            std::thread::spawn(move || {
                let mut connection = connection;
                let verdict = connection
                    .caller(|image| app_publisher.publisher(image, policy.app_image.as_deref()))
                    .map_err(|_| "caller unreadable")
                    .and_then(|facts| {
                        if allow_status_reader {
                            authorize_role(&facts, &policy).map_err(|d| d.as_str())
                        } else {
                            authorize(&facts, &policy)
                                .map(|()| CallerRole::App)
                                .map_err(|d| d.as_str())
                        }
                    });
                let (mut file, process) = connection.into_parts();
                let role = match verdict {
                    Ok(role) => role,
                    Err(why) => {
                        let _ = file.write_all(&error_reply(RefusalCode::Unauthorized, why));
                        return;
                    }
                };
                let mut reader = BufReader::new(file.try_clone().expect("pipe handle clones"));
                loop {
                    let mut line = Vec::new();
                    let read = (&mut reader)
                        .take(MAX_LINE_BYTES as u64 + 1)
                        .read_until(b'\n', &mut line);
                    match read {
                        Ok(0) | Err(_) => return,
                        Ok(_) if line.len() > MAX_LINE_BYTES => {
                            let _ =
                                file.write_all(&error_reply(RefusalCode::Malformed, "too long"));
                            return;
                        }
                        Ok(_) => {}
                    }
                    if file
                        .write_all(&handle(role, process.as_ref(), &line))
                        .is_err()
                        || file.flush().is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
}

fn service_body() -> std::io::Result<()> {
    let paths = paths()?;
    let failures = Arc::new(paths.failures(LastFailureStore::SERVICE_DAEMON));
    std::fs::create_dir_all(paths.logs_dir())?;
    let dev = std::env::args().any(|a| a == "--dev");
    let machine = WinMachine::open().inspect_err(|_| {
        failures.record(FailureStage::Startup, FailureReason::WfpInstallFailed);
    })?;
    let launcher = JobLauncher::create(own_publisher())?;
    let control = HttpControl::new(paths.control_token());
    let service = Arc::new(Mutex::new(Service::start(
        paths.clone(),
        machine,
        Box::new(launcher),
        Box::new(control),
        dev,
    )));
    let feed = Arc::new(StatusFeed::default());
    let setups = Arc::new(super::setup::Setups::default());
    {
        // Long after any setup that restarted this service has finished.
        let (paths, setups) = (paths.clone(), setups.clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(15 * 60));
            super::setup::clean(&paths, &setups);
        });
    }
    let handler = {
        let service = service.clone();
        let feed = feed.clone();
        let paths = paths.clone();
        Arc::new(
            move |role: CallerRole, caller: Option<&super::Handle>, line: &[u8]| {
                match decode_request(line) {
                    Ok(request)
                        if role == CallerRole::StatusReader
                            && !matches!(request, Request::StatusRead) =>
                    {
                        error_reply(RefusalCode::Unauthorized, "status_read only")
                    }
                    // Outside the service lock: it copies and verifies a large
                    // file, and the setup it starts stops this service.
                    Ok(Request::UpdateRun(run)) => {
                        super::setup::serve(&paths, &setups, caller, &run)
                    }
                    // The dump bytes it may send depend on the client's token.
                    Ok(Request::DiagnosticsRead { dumps: true }) => {
                        let reader = caller.and_then(super::pipe::dump_reader);
                        diagnostics_reply(&crate::diagnostics::collect(&paths, reader.as_ref()))
                    }
                    // Held without the service lock; the loop below publishes.
                    Ok(Request::StatusWait(wait)) => {
                        feed.wait(&wait.since, wait.timeout_ms).unwrap_or_else(|| {
                            service
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .handle(Request::StatusRead)
                        })
                    }
                    Ok(request) => service
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .handle(request),
                    Err(code) => error_reply(code, "request refused"),
                }
            },
        )
    };
    listen(
        PIPE_SERVICE,
        paths,
        segue_app_image,
        failures,
        true,
        handler,
    );
    crate::diagnostics::event(&format!(
        "SegueService {} started{}",
        env!("CARGO_PKG_VERSION"),
        if dev { " (dev)" } else { "" }
    ));
    supervise(&service, &feed);
    crate::diagnostics::event("SegueService stopping");
    Ok(())
}

/// Reports the service as running, then converges from intent and ticks
/// until the SCM asks it to stop; the kernel ends with it and the lock
/// stays. Call it once the pipe listens. Started outside the SCM it runs
/// until the process ends.
pub fn supervise<M: Machine>(service: &Mutex<Service<M>>, feed: &StatusFeed) {
    report(SERVICE_RUNNING, NO_ERROR);
    // Converge from intent once the pipe listens (rule 2), then every tick.
    let started = Instant::now();
    feed.publish(status_reply(
        &service.lock().unwrap_or_else(|p| p.into_inner()).converge(),
    ));
    let _ = MAIN.set(std::thread::current());
    watch_default_route();
    // Wall clock, which runs through sleep: a tick this late means the
    // machine slept.
    let mut last_tick = SystemTime::now();
    while !STOP.load(Ordering::SeqCst) {
        std::thread::park_timeout(Duration::from_millis(TICK_MS));
        if STOP.load(Ordering::SeqCst) {
            break;
        }
        let tick = SystemTime::now();
        let slept = tick
            .duration_since(last_tick)
            .is_ok_and(|gap| gap > Duration::from_millis(TICK_MS) + WAKE_GAP);
        last_tick = tick;
        let route_changed = ROUTE_CHANGED.swap(false, Ordering::SeqCst);
        let now = started.elapsed().as_millis() as u64;
        let mut service = service.lock().unwrap_or_else(|p| p.into_inner());
        if slept {
            service.system_woke();
        } else if route_changed {
            service.network_may_have_recovered();
        }
        let status = service.tick(now);
        drop(service);
        feed.publish(status_reply(&status));
    }
    service.lock().unwrap_or_else(|p| p.into_inner()).shutdown();
}

fn release_body() -> std::io::Result<()> {
    let paths = paths()?;
    let failures = Arc::new(paths.failures(LastFailureStore::RELEASE_DAEMON));
    let restorer = Arc::new(Mutex::new(Restorer::new(
        paths.clone(),
        WinMachine::open()?,
        WinServiceControl,
    )));
    let handler = Arc::new(
        move |_: CallerRole, _: Option<&super::Handle>, line: &[u8]| match decode_release_request(
            line,
        ) {
            Ok(()) => {
                let report = restorer.lock().unwrap_or_else(|p| p.into_inner()).restore();
                crate::diagnostics::event(&format!(
                    "restore {}{}",
                    report.outcome,
                    if report.failures.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", report.failures.join(", "))
                    }
                ));
                report_reply(&report)
            }
            Err(code) => error_reply(code, "request refused"),
        },
    );
    listen(
        PIPE_RELEASE,
        paths,
        segue_app_image,
        failures,
        false,
        handler,
    );
    report(SERVICE_RUNNING, NO_ERROR);
    crate::diagnostics::event(&format!(
        "SegueRelease {} started",
        env!("CARGO_PKG_VERSION")
    ));
    // Nothing to do until the SCM stops it: sleep until the handler wakes us.
    let _ = MAIN.set(std::thread::current());
    while !STOP.load(Ordering::SeqCst) {
        std::thread::park();
    }
    Ok(())
}

unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
    if let Ok(paths) = paths() {
        redirect_daemon_stdio(&paths, LastFailureStore::SERVICE_DAEMON);
    }
    run_service(SEGUE_SERVICE.name, service_body);
}

unsafe extern "system" fn release_main(_: u32, _: *mut PWSTR) {
    if let Ok(paths) = paths() {
        redirect_daemon_stdio(&paths, LastFailureStore::RELEASE_DAEMON);
    }
    run_service(SEGUE_RELEASE.name, release_body);
}

fn install(args: &[String]) -> std::io::Result<()> {
    let paths = paths()?;
    let dev = args.iter().any(|a| a == "--dev");
    let sid = match args.iter().position(|a| a == "--sid") {
        Some(i) => args
            .get(i + 1)
            .cloned()
            .ok_or_else(|| std::io::Error::other("--sid needs a value"))?,
        None => current_user_sid()?,
    };
    if parse_allowed_sids(&sid).is_empty() {
        return Err(std::io::Error::other("not a SID"));
    }
    scm::protect_state_dir(paths.state_dir())?;
    std::fs::write(paths.allowed_sid(), format!("{sid}\n"))?;
    scm::install_both(paths.bin_dir(), if dev { &["--dev"] } else { &[] })
}

pub fn service_main_entry() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("install") => install(&args[1..]),
        Some("uninstall") => {
            scm::uninstall(&SEGUE_RELEASE).and_then(|()| scm::uninstall(&SEGUE_SERVICE))
        }
        _ => return dispatch(SEGUE_SERVICE.name, service_main),
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("SegueService: {error}");
            1
        }
    }
}

/// The service of another product that shares this crate: its SCM name, and
/// what runs under it.
static PRODUCT: std::sync::OnceLock<(&'static str, Body)> = std::sync::OnceLock::new();
type Body = fn() -> std::io::Result<()>;

unsafe extern "system" fn product_main(_: u32, _: *mut PWSTR) {
    if let Some((name, body)) = PRODUCT.get() {
        run_service(name, *body);
    }
}

/// Runs `body` under the SCM as the service `name`; the exit code. `body`
/// ends in [`supervise`], or returns an error, after which the SCM restarts
/// the service.
pub fn run_product_service(name: &'static str, body: Body) -> i32 {
    let _ = PRODUCT.set((name, body));
    dispatch(name, product_main)
}

pub fn release_main_entry() -> i32 {
    dispatch(SEGUE_RELEASE.name, release_main)
}
