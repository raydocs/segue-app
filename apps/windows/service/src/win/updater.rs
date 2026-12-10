//! Windows implementation of [`crate::updater::UpdateHost`], clean uninstall,
//! detached updater spawn, and `segue-update.exe`'s CLI entry point.

use std::any::Any;
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::Storage::FileSystem::{
    LockFileEx, MoveFileExW, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::Registry::{RegDeleteTreeW, HKEY_LOCAL_MACHINE};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, TerminateProcess, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW,
    DETACHED_PROCESS,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

use segue_helper::nrpt::is_segue_key;
use segue_helper::wfp;

use super::machine::WinMachine;
use super::{check, from_wide, job, pipe, scm, trust, wide};
use crate::machine::Machine;
use crate::paths::{valid_build_name, Paths, PIPE_SERVICE};
use crate::protocol::StatusBody;
use crate::spec::{ServiceSpec, SEGUE_RELEASE, SEGUE_SERVICE};
use crate::updater::{
    sha256_file, ApplyOutcome, ApplyRequest, KillPoint, RepairOutcome, UpdateError, UpdateHost,
    Updater, UpdaterLayout, HEALTH_POLL_INTERVAL, WINTUN_0_14_1_AMD64_SHA256,
};

pub const BOOT_REPAIR_TASK_NAME: &str = r"\Segue\BootRepair";
pub const UNINSTALL_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue";

pub fn default_layout() -> UpdaterLayout {
    let pf = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    let data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    let data_path = Path::new(&data);
    UpdaterLayout {
        program_files: Path::new(&pf).join("Segue"),
        state_dir: data_path.join("Segue"),
        shortcut_path: data_path
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Segue.lnk"),
    }
}

pub struct WinUpdateHost {
    own_pub: Option<String>,
}

impl Default for WinUpdateHost {
    fn default() -> Self {
        Self::new()
    }
}

impl WinUpdateHost {
    pub fn new() -> Self {
        let own_pub = std::env::current_exe()
            .ok()
            .and_then(|exe| trust::publisher(&exe));
        Self { own_pub }
    }
}

impl UpdateHost for WinUpdateHost {
    fn acquire_lock(&mut self, lock_path: &Path) -> io::Result<Box<dyn Any>> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let mut overlapped = OVERLAPPED::default();
            let ok = unsafe {
                LockFileEx(
                    file.as_raw_handle(),
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    1,
                    0,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                return Ok(Box::new(file));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "another segue-update holds update.lock",
                ));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    fn own_publisher(&self) -> Option<String> {
        self.own_pub.clone()
    }

    fn file_publisher(&self, path: &Path) -> Option<String> {
        trust::publisher(path)
    }

    fn verify_wintun(&self, path: &Path) -> bool {
        trust::publisher(path).is_some()
            && sha256_file(path).is_ok_and(|hex| hex == WINTUN_0_14_1_AMD64_SHA256)
    }

    fn current_user_sid(&self) -> io::Result<String> {
        pipe::current_user_sid()
    }

    fn protect_state_dir(&mut self, state_dir: &Path) -> io::Result<()> {
        scm::protect_state_dir(state_dir)
    }

    fn write_current_atomic(&mut self, current_path: &Path, build: &str) -> io::Result<()> {
        write_pointer_movefile_ex(current_path, build)
    }

    fn install_services(&mut self, bin_dir: &Path, extra: &[&str]) -> io::Result<()> {
        scm::install_both(bin_dir, extra)
    }

    fn read_service_image(&self, spec: &ServiceSpec) -> io::Result<Option<String>> {
        scm::read_image_path(spec)
    }

    fn stop_services(&mut self) -> io::Result<()> {
        let grace = Duration::from_secs(10);
        let rel_ok = scm::stop_spec(&SEGUE_RELEASE, grace);
        let svc_ok = scm::stop_spec(&SEGUE_SERVICE, grace);
        let job_ok = job::terminate_kernel_job();
        if !rel_ok || !svc_ok || !job_ok {
            return Err(io::Error::other(format!(
                "services did not stop cleanly (release={rel_ok}, service={svc_ok}, job={job_ok})"
            )));
        }
        Ok(())
    }

    fn start_services(&mut self) -> io::Result<()> {
        scm::start_spec(&SEGUE_RELEASE)?;
        scm::start_spec(&SEGUE_SERVICE)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if scm::is_running(&SEGUE_RELEASE) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    fn service_running(&self, spec: &ServiceSpec) -> bool {
        scm::is_running(spec)
    }

    fn write_shortcut(&mut self, shortcut_path: &Path, target_exe: &Path) -> io::Result<()> {
        write_shell_link(shortcut_path, target_exe)
    }

    fn read_shortcut(&self, shortcut_path: &Path) -> io::Result<Option<PathBuf>> {
        read_shell_link(shortcut_path)
    }

    fn install_boot_repair(&mut self, boot_exe: &Path) -> io::Result<()> {
        install_boot_task(BOOT_REPAIR_TASK_NAME, boot_exe)
    }

    fn read_boot_repair(&self) -> io::Result<Option<PathBuf>> {
        read_boot_task(BOOT_REPAIR_TASK_NAME)
    }

    fn wait_for_healthy_status(
        &mut self,
        timeout: Duration,
        accept: &dyn Fn(&StatusBody) -> bool,
    ) -> Result<StatusBody, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let last_note = match pipe::query_status(PIPE_SERVICE) {
                Ok(status) if accept(&status) => return Ok(status),
                Ok(status) => format!(
                    "build={:?} armed={} held={} layer={:?} err={:?}",
                    status.build, status.armed, status.held, status.ai_layer, status.last_error
                ),
                Err(e) => e.to_string(),
            };
            if Instant::now() >= deadline {
                return Err(format!(
                    "timed out after {}s ({last_note})",
                    timeout.as_secs()
                ));
            }
            std::thread::sleep(HEALTH_POLL_INTERVAL);
        }
    }
}

/// Writes one-line `build` to a sibling temp file, flushes buffers, and
/// atomically swaps with `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
pub fn write_pointer_movefile_ex(current_path: &Path, build: &str) -> io::Result<()> {
    if let Some(parent) = current_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = current_path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut f = File::create(&tmp)?;
        use std::io::Write;
        writeln!(f, "{build}")?;
        f.sync_all()?;
    }
    let src = wide(&tmp);
    let dst = wide(current_path);
    let ok = unsafe {
        MoveFileExW(
            src.as_ptr(),
            dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

// ---- Start-menu .lnk (IShellLinkW + IPersistFile) -------------------------

const CLSID_SHELL_LINK: GUID = GUID::from_u128(0x00021401_0000_0000_c000_000000000046);
const IID_ISHELL_LINK_W: GUID = GUID::from_u128(0x000214f9_0000_0000_c000_000000000046);
const IID_IPERSIST_FILE: GUID = GUID::from_u128(0x0000010b_0000_0000_c000_000000000046);
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;

#[repr(C)]
struct IShellLinkW {
    vtbl: *const IShellLinkWVtbl,
}

#[repr(C)]
struct IShellLinkWVtbl {
    query_interface:
        unsafe extern "system" fn(*mut IShellLinkW, *const GUID, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut IShellLinkW) -> u32,
    release: unsafe extern "system" fn(*mut IShellLinkW) -> u32,
    get_path: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32, *mut c_void, u32) -> i32,
    get_id_list: unsafe extern "system" fn(*mut IShellLinkW, *mut *mut c_void) -> i32,
    set_id_list: unsafe extern "system" fn(*mut IShellLinkW, *const c_void) -> i32,
    get_description: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32) -> i32,
    set_description: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> i32,
    get_working_directory: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32) -> i32,
    set_working_directory: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> i32,
    get_arguments: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32) -> i32,
    set_arguments: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> i32,
    get_hotkey: unsafe extern "system" fn(*mut IShellLinkW, *mut u16) -> i32,
    set_hotkey: unsafe extern "system" fn(*mut IShellLinkW, u16) -> i32,
    get_show_cmd: unsafe extern "system" fn(*mut IShellLinkW, *mut i32) -> i32,
    set_show_cmd: unsafe extern "system" fn(*mut IShellLinkW, i32) -> i32,
    get_icon_location: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32, *mut i32) -> i32,
    set_icon_location: unsafe extern "system" fn(*mut IShellLinkW, *const u16, i32) -> i32,
    set_relative_path: unsafe extern "system" fn(*mut IShellLinkW, *const u16, u32) -> i32,
    resolve: unsafe extern "system" fn(*mut IShellLinkW, *mut c_void, u32) -> i32,
    set_path: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> i32,
}

#[repr(C)]
struct IPersistFile {
    vtbl: *const IPersistFileVtbl,
}

#[repr(C)]
struct IPersistFileVtbl {
    query_interface:
        unsafe extern "system" fn(*mut IPersistFile, *const GUID, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut IPersistFile) -> u32,
    release: unsafe extern "system" fn(*mut IPersistFile) -> u32,
    get_class_id: unsafe extern "system" fn(*mut IPersistFile, *mut GUID) -> i32,
    is_dirty: unsafe extern "system" fn(*mut IPersistFile) -> i32,
    load: unsafe extern "system" fn(*mut IPersistFile, *const u16, u32) -> i32,
    save: unsafe extern "system" fn(*mut IPersistFile, *const u16, i32) -> i32,
    save_completed: unsafe extern "system" fn(*mut IPersistFile, *const u16) -> i32,
    get_cur_file: unsafe extern "system" fn(*mut IPersistFile, *mut *mut u16) -> i32,
}

struct ComGuard {
    uninit: bool,
}

impl ComGuard {
    fn init() -> io::Result<Self> {
        let hr = unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) };
        if hr == 0 || hr == 1 {
            Ok(Self { uninit: true })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self { uninit: false })
        } else {
            Err(io::Error::from_raw_os_error(hr))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.uninit {
            unsafe { CoUninitialize() };
        }
    }
}

fn hr_ok(hr: i32) -> io::Result<()> {
    if hr >= 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(hr))
    }
}

pub fn write_shell_link(shortcut_path: &Path, target_exe: &Path) -> io::Result<()> {
    if let Some(parent) = shortcut_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _com = ComGuard::init()?;
    let mut sl_raw: *mut c_void = null_mut();
    hr_ok(unsafe {
        CoCreateInstance(
            &CLSID_SHELL_LINK,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISHELL_LINK_W,
            &mut sl_raw,
        )
    })?;
    let sl = sl_raw.cast::<IShellLinkW>();
    let target_w = wide(target_exe);
    let desc_w = wide("Segue");
    let res = unsafe {
        let set_p = hr_ok(((*(*sl).vtbl).set_path)(sl, target_w.as_ptr()));
        let set_d = hr_ok(((*(*sl).vtbl).set_description)(sl, desc_w.as_ptr()));
        let set_w = if let Some(dir) = target_exe.parent() {
            let dir_w = wide(dir);
            hr_ok(((*(*sl).vtbl).set_working_directory)(sl, dir_w.as_ptr()))
        } else {
            Ok(())
        };
        set_p.and(set_d).and(set_w).and_then(|()| {
            let mut pf_raw: *mut c_void = null_mut();
            hr_ok(((*(*sl).vtbl).query_interface)(
                sl,
                &IID_IPERSIST_FILE,
                &mut pf_raw,
            ))?;
            let pf = pf_raw.cast::<IPersistFile>();
            let lnk_w = wide(shortcut_path);
            let save_res = hr_ok(((*(*pf).vtbl).save)(pf, lnk_w.as_ptr(), 1));
            ((*(*pf).vtbl).release)(pf);
            save_res
        })
    };
    unsafe { ((*(*sl).vtbl).release)(sl) };
    res
}

pub fn read_shell_link(shortcut_path: &Path) -> io::Result<Option<PathBuf>> {
    if !shortcut_path.is_file() {
        return Ok(None);
    }
    let _com = ComGuard::init()?;
    let mut sl_raw: *mut c_void = null_mut();
    hr_ok(unsafe {
        CoCreateInstance(
            &CLSID_SHELL_LINK,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISHELL_LINK_W,
            &mut sl_raw,
        )
    })?;
    let sl = sl_raw.cast::<IShellLinkW>();
    let res = unsafe {
        let mut pf_raw: *mut c_void = null_mut();
        hr_ok(((*(*sl).vtbl).query_interface)(
            sl,
            &IID_IPERSIST_FILE,
            &mut pf_raw,
        ))?;
        let pf = pf_raw.cast::<IPersistFile>();
        let lnk_w = wide(shortcut_path);
        let load_res = hr_ok(((*(*pf).vtbl).load)(pf, lnk_w.as_ptr(), 0));
        ((*(*pf).vtbl).release)(pf);
        load_res?;
        let mut buf = [0u16; 1024];
        hr_ok(((*(*sl).vtbl).get_path)(
            sl,
            buf.as_mut_ptr(),
            buf.len() as i32,
            null_mut(),
            0,
        ))?;
        let text = from_wide(&buf);
        Ok((!text.is_empty()).then(|| PathBuf::from(text)))
    };
    unsafe { ((*(*sl).vtbl).release)(sl) };
    res
}

// ---- Boot repair scheduled task (\Segue\BootRepair) -----------------------

pub fn boot_task_xml(boot_exe: &Path) -> String {
    let escaped = xml_escape(&boot_exe.display().to_string());
    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n",
            "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n",
            "  <Triggers>\r\n",
            "    <BootTrigger>\r\n",
            "      <Enabled>true</Enabled>\r\n",
            "    </BootTrigger>\r\n",
            "  </Triggers>\r\n",
            "  <Principals>\r\n",
            "    <Principal id=\"Author\">\r\n",
            "      <UserId>S-1-5-18</UserId>\r\n",
            "      <RunLevel>HighestAvailable</RunLevel>\r\n",
            "    </Principal>\r\n",
            "  </Principals>\r\n",
            "  <Settings>\r\n",
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n",
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n",
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n",
            "    <StartWhenAvailable>true</StartWhenAvailable>\r\n",
            "    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>\r\n",
            "    <Enabled>true</Enabled>\r\n",
            "  </Settings>\r\n",
            "  <Actions Context=\"Author\">\r\n",
            "    <Exec>\r\n",
            "      <Command>{}</Command>\r\n",
            "      <Arguments>repair</Arguments>\r\n",
            "    </Exec>\r\n",
            "  </Actions>\r\n",
            "</Task>\r\n",
        ),
        escaped
    )
}

pub fn parse_boot_task_command(xml: &str) -> Option<PathBuf> {
    let args = xml_tag(xml, "Arguments")?;
    if args.trim() != "repair" {
        return None;
    }
    let cmd = xml_unescape(xml_tag(xml, "Command")?.trim());
    (!cmd.is_empty()).then(|| PathBuf::from(cmd))
}

fn xml_tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(&xml[start..end])
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_unescape(text: &str) -> String {
    text.replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

fn install_boot_task(task_name: &str, boot_exe: &Path) -> io::Result<()> {
    let xml = boot_task_xml(boot_exe);
    let mut utf16le = Vec::with_capacity(2 + xml.len() * 2);
    utf16le.extend_from_slice(&0xFEFFu16.to_le_bytes());
    for u in xml.encode_utf16() {
        utf16le.extend_from_slice(&u.to_le_bytes());
    }
    let tmp = std::env::temp_dir().join(format!("segue-boot-task-{}.xml", std::process::id()));
    fs::write(&tmp, utf16le)?;
    let out = Command::new("schtasks.exe")
        .args(["/Create", "/TN", task_name, "/XML"])
        .arg(&tmp)
        .arg("/F")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = fs::remove_file(&tmp);
    let out = out?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "schtasks /Create failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn read_boot_task(task_name: &str) -> io::Result<Option<PathBuf>> {
    let out = Command::new("schtasks.exe")
        .args(["/Query", "/TN", task_name, "/XML"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let text = decode_xml_bytes(&out.stdout);
    Ok(parse_boot_task_command(&text))
}

fn remove_boot_task(task_name: &str) {
    let _ = Command::new("schtasks.exe")
        .args(["/Delete", "/TN", task_name, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

fn decode_xml_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len().is_multiple_of(2) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

// ---- Detached spawn from SegueService ------------------------------------

/// Spawns the installed `%ProgramFiles%\Segue\bin\<current>\segue-update.exe`
/// outside `Global\SegueKernel`, appending output to `logs\update.log`.
pub fn spawn_installed_updater(
    paths: &Paths,
    program_files: &Path,
    source_dir: &Path,
    build: &str,
) -> io::Result<()> {
    let current = fs::read_to_string(paths.current_pointer())?;
    let current = current.trim();
    if !valid_build_name(current) || !valid_build_name(build) {
        return Err(io::Error::other("invalid current or target build name"));
    }
    let updater_exe = program_files
        .join("bin")
        .join(current)
        .join("segue-update.exe");
    let ours = std::env::current_exe()
        .ok()
        .and_then(|e| trust::publisher(&e));
    let theirs = trust::publisher(&updater_exe);
    match (&ours, &theirs) {
        (Some(a), Some(b)) if !a.trim().is_empty() && a == b => {}
        _ => {
            return Err(io::Error::other(
                "installed segue-update.exe publisher mismatch",
            ))
        }
    }
    fs::create_dir_all(paths.logs_dir())?;
    let log_path = paths.logs_dir().join("update.log");
    let stdout = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    let stderr = stdout.try_clone()?;
    Command::new(&updater_exe)
        .args(["apply", "--source"])
        .arg(source_dir)
        .args(["--build", build])
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)
        .spawn()?;
    Ok(())
}

// ---- Clean uninstall ------------------------------------------------------

pub fn uninstall(layout: &UpdaterLayout) -> io::Result<()> {
    let mut host = WinUpdateHost::new();
    let _lock = if layout.state_dir.exists() {
        Some(host.acquire_lock(&layout.lock_file())?)
    } else {
        None
    };

    remove_boot_task(BOOT_REPAIR_TASK_NAME);
    let _ = scm::uninstall(&SEGUE_RELEASE);
    let _ = scm::uninstall(&SEGUE_SERVICE);
    let _ = job::terminate_kernel_job();

    // Release Segue's WFP and NRPT rules so uninstalling while armed never
    // strands armed names on a closed loopback address. Foreign rules stay.
    if let Ok(mut machine) = WinMachine::open() {
        if let Ok(state) = machine.nrpt_read() {
            for rule in state.local.iter().filter(|r| is_segue_key(&r.key)) {
                let _ = machine.nrpt_delete(&rule.key);
            }
        }
        if let Ok(state) = machine.wfp_read() {
            let mut plan = wfp::plan(&[], &state.filters);
            plan.remove_provider = state.provider;
            if !plan.is_empty() {
                let _ = machine.wfp_apply(&plan);
            }
        }
        let _ = machine.flush_resolver_cache();
    }

    let _ = fs::remove_file(&layout.shortcut_path);
    delete_uninstall_registry();

    // Runtime state goes; logs\ and *.last-failure.json stay (rule 5).
    for file in [
        "current",
        "allowed-sid",
        "ai-lock.intent",
        "ai-lock.extra.txt",
    ] {
        let _ = fs::remove_file(layout.state_dir.join(file));
    }
    for dir in ["boot", "config", "kernel", "update"] {
        remove_tree_or_delay(&layout.state_dir.join(dir));
    }
    remove_tree_or_delay(&layout.app_root());
    remove_tree_or_delay(&layout.bin_root());
    Ok(())
}

fn delete_uninstall_registry() {
    let subkey = wide(UNINSTALL_REG_SUBKEY);
    let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey.as_ptr()) };
    if rc != 0 && rc != ERROR_FILE_NOT_FOUND {
        let _ = check(rc);
    }
}

fn remove_tree_or_delay(path: &Path) {
    if !path.exists() {
        return;
    }
    if fs::remove_dir_all(path).is_ok() {
        return;
    }
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let child = entry.path();
            if child.is_dir() {
                remove_tree_or_delay(&child);
            } else if fs::remove_file(&child).is_err() {
                let w = wide(&child);
                unsafe { MoveFileExW(w.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
            }
        }
    }
    if fs::remove_dir(path).is_err() {
        let w = wide(path);
        unsafe { MoveFileExW(w.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    }
}

// ---- CLI entry point (`segue-update.exe`) ---------------------------------

fn usage() {
    eprintln!(
        "usage:\n  \
         segue-update apply --source <dir> --build <build> [--sid <S-1-...>] [--dev] [--kill-at <stage>[:before|:after]]\n  \
         segue-update repair\n  \
         segue-update uninstall"
    );
}

pub fn updater_main_entry() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
        return 2;
    };
    let layout = layout_from_env_or_default();
    match cmd {
        "apply" | "install" => run_apply_cli(&layout, &args[1..]),
        "repair" => {
            let mut host = WinUpdateHost::new();
            match Updater::new(layout, &mut host).repair() {
                Ok(RepairOutcome::NotInstalled) => 0,
                Ok(RepairOutcome::Clean { build }) => {
                    println!("Segue build {build}: clean");
                    0
                }
                Ok(RepairOutcome::Repaired { build }) => {
                    println!("Segue build {build}: repaired");
                    0
                }
                Ok(RepairOutcome::RolledBack { from, to }) => {
                    eprintln!("Segue build {from} unhealthy at boot; rolled back to {to}");
                    0
                }
                Err(err) => {
                    eprintln!("segue-update repair: {err}");
                    err.exit_code()
                }
            }
        }
        "uninstall" => match uninstall(&layout) {
            Ok(()) => {
                println!("Uninstalled Segue services, WFP/NRPT rules, and versioned binaries.");
                0
            }
            Err(err) => {
                eprintln!("segue-update uninstall: {err}");
                1
            }
        },
        "-h" | "--help" => {
            usage();
            0
        }
        _ => {
            usage();
            2
        }
    }
}

fn layout_from_env_or_default() -> UpdaterLayout {
    default_layout()
}

fn run_apply_cli(layout: &UpdaterLayout, args: &[String]) -> i32 {
    let mut source_dir: Option<PathBuf> = None;
    let mut build: Option<String> = None;
    let mut sid: Option<String> = None;
    let mut dev = false;
    let mut kill_at: Option<KillPoint> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--source" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("segue-update: --source needs a directory");
                    return 2;
                };
                source_dir = Some(PathBuf::from(val));
                i += 2;
            }
            "--build" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("segue-update: --build needs a value");
                    return 2;
                };
                build = Some(val.clone());
                i += 2;
            }
            "--sid" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("segue-update: --sid needs a value");
                    return 2;
                };
                sid = Some(val.clone());
                i += 2;
            }
            "--dev" => {
                dev = true;
                i += 1;
            }
            "--kill-at" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("segue-update: --kill-at needs <stage>[:before|:after]");
                    return 2;
                };
                let Some(parsed) = KillPoint::parse(val) else {
                    eprintln!("segue-update: invalid --kill-at value {val:?}");
                    return 2;
                };
                kill_at = Some(parsed);
                i += 2;
            }
            other => {
                eprintln!("segue-update: unknown flag {other:?}");
                usage();
                return 2;
            }
        }
    }

    if kill_at.is_some() && !dev {
        eprintln!("segue-update: --kill-at is only available with --dev");
        return 2;
    }
    let (Some(source_dir), Some(build)) = (source_dir, build) else {
        eprintln!("segue-update: --source and --build are required");
        usage();
        return 2;
    };

    let req = ApplyRequest {
        source_dir,
        build,
        sid,
        dev,
        kill_at,
    };
    let mut host = WinUpdateHost::new();
    match Updater::new(layout.clone(), &mut host).apply(&req) {
        Ok(ApplyOutcome::Installed {
            build,
            previous_build,
        }) => {
            println!(
                "Installed Segue build {build} (previous: {})",
                previous_build.as_deref().unwrap_or("none")
            );
            0
        }
        Ok(ApplyOutcome::NoOp { build }) => {
            println!("Segue build {build} is already installed and healthy; nothing to do.");
            0
        }
        Err(UpdateError::Killed { .. }) => {
            unsafe { TerminateProcess(GetCurrentProcess(), 99) };
            99
        }
        Err(err) => {
            eprintln!("segue-update: {err}");
            err.exit_code()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

    fn read_file_sddl(path: &Path) -> String {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide(path).as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, 0, "GetNamedSecurityInfoW failed: {rc}");
        let mut text = null_mut();
        let mut text_len = 0u32;
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut text_len,
            )
        };
        assert_ne!(
            ok, 0,
            "ConvertSecurityDescriptorToStringSecurityDescriptorW"
        );
        let mut n = 0usize;
        while unsafe { *text.add(n) } != 0 {
            n += 1;
        }
        let sddl = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, n) });
        unsafe {
            LocalFree(text.cast());
            LocalFree(sd);
        }
        sddl
    }

    #[test]
    fn state_dir_protects_secrets_while_last_failure_files_allow_users_read() {
        let dir = std::env::temp_dir().join(format!("segue-win-dacl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        scm::protect_state_dir(&dir).unwrap();

        // Secret control token inherits state_dir's DACL (no BU read).
        let secret = dir.join("control.json");
        fs::write(&secret, r#"{"token":"secret"}"#).unwrap();

        // Failure file goes through Paths::failures, which attaches allow_users_read.
        let paths = Paths::new(&dir, dir.join("bin").join("42"));
        paths.failures("service").record(
            segue_helper::FailureStage::Startup,
            segue_helper::FailureReason::IoFailed,
        );
        let lf = dir.join("service.last-failure.json");
        assert!(lf.is_file());

        // Re-running protect_state_dir keeps Users read on *.last-failure.json.
        scm::protect_state_dir(&dir).unwrap();

        let dir_sddl = read_file_sddl(&dir);
        let secret_sddl = read_file_sddl(&secret);
        let lf_sddl = read_file_sddl(&lf);

        assert!(
            !secret_sddl.contains(";;;BU)"),
            "control.json must not grant Built-in Users access: {secret_sddl}"
        );
        assert!(
            lf_sddl.contains("(A;;FR;;;BU)"),
            "service.last-failure.json must grant Built-in Users read: {lf_sddl}"
        );
        assert!(
            !lf_sddl.contains("FA;;;BU") && !lf_sddl.contains("GW;;;BU"),
            "Users must not get write access to last-failure files: {lf_sddl}"
        );
        assert!(
            dir_sddl.contains(";;;BU)") && !dir_sddl.contains("OICI;FR;;;BU"),
            "state_dir grants non-inherited traverse only to BU: {dir_sddl}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn movefile_ex_atomic_pointer_and_shell_link_round_trip_on_windows() {
        let dir = std::env::temp_dir().join(format!("segue-win-ptr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let current = dir.join("current");
        write_pointer_movefile_ex(&current, "41").unwrap();
        assert_eq!(fs::read_to_string(&current).unwrap().trim(), "41");
        write_pointer_movefile_ex(&current, "42").unwrap();
        assert_eq!(fs::read_to_string(&current).unwrap().trim(), "42");

        let app = dir.join("app").join("42").join("Segue.exe");
        fs::create_dir_all(app.parent().unwrap()).unwrap();
        fs::write(&app, b"stub").unwrap();
        let lnk = dir.join("Segue.lnk");
        write_shell_link(&lnk, &app).unwrap();
        let read_back = read_shell_link(&lnk).unwrap().unwrap();
        let canon_got = fs::canonicalize(&read_back).unwrap().display().to_string();
        let canon_want = fs::canonicalize(&app).unwrap().display().to_string();
        assert!(
            crate::caller::same_image(&canon_got, &canon_want),
            "read_back={canon_got:?} expected={canon_want:?}"
        );

        let boot_exe = dir.join("boot").join("segue-update.exe");
        let xml = boot_task_xml(&boot_exe);
        assert_eq!(parse_boot_task_command(&xml), Some(boot_exe));

        let _ = fs::remove_dir_all(&dir);
    }
}
