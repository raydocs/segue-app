//! Windows OS side of Tono migration (`crate::migration::Host`).
//!
//! Surveys Tono's SCM services, `%ProgramData%\Tono\updates-v1\state.json`,
//! running update executors, WFP objects under Tono's provider key, Tono NRPT
//! keys, Tono's binaries and uninstaller, captured DNS/DoH files, and the
//! installing user's WinINet proxy. Runs Tono's own recovery tools when
//! handing off, and deletes Tono WFP/NRPT objects by key only when Tono's
//! binaries are gone. Never writes into `%ProgramData%\Tono` and never writes
//! WinINet proxy settings.

use std::fs::{self, File};
use std::io::{self, Read};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
    FILETIME, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx, StartServiceW, QUERY_SERVICE_CONFIGW,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CHANGE_CONFIG,
    SERVICE_CONTROL_STOP, SERVICE_DISABLED, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOPPED,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject, CREATE_NO_WINDOW, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE,
};

use super::{check, from_wide, nrpt, wfp::Wfp, wide, Handle};
use crate::caller::parse_allowed_sids;
use crate::migration::{
    is_tono_nrpt_key, split_uninstall_command, CommandOutput, Host, LoopbackEndpoint, LoopbackHost,
    ScmState, TonoBinaries, TonoWfpState, TONO_CAPTURED_DNS_FILES, TONO_SERVICE_NAME,
    TONO_UNINSTALL_KEY, WININET_SETTINGS_KEY,
};

const MAX_UPDATE_STATE_BYTES: u64 = 256 * 1024;
const MAX_COMMAND_OUTPUT_BYTES: usize = 16 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const LOOPBACK_PROBE_TIMEOUT: Duration = Duration::from_millis(100);

pub struct WinTonoHost<'a> {
    wfp: &'a Wfp,
    allowed_sid_path: Option<&'a Path>,
}

impl<'a> WinTonoHost<'a> {
    pub fn new(wfp: &'a Wfp, allowed_sid_path: Option<&'a Path>) -> Self {
        Self {
            wfp,
            allowed_sid_path,
        }
    }
}

struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

fn scm(access: u32) -> io::Result<Sc> {
    let raw = unsafe { OpenSCManagerW(null(), null(), access) };
    if raw.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(Sc(raw))
    }
}

fn open_service(manager: &Sc, name: &str, access: u32) -> io::Result<Option<Sc>> {
    let wide_name = wide(name);
    let raw = unsafe { OpenServiceW(manager.0, wide_name.as_ptr(), access) };
    if !raw.is_null() {
        return Ok(Some(Sc(raw)));
    }
    if unsafe { GetLastError() } == ERROR_SERVICE_DOES_NOT_EXIST {
        Ok(None)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn query_status(service: &Sc) -> io::Result<SERVICE_STATUS_PROCESS> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(status)
    }
}

fn query_config_buf(service: &Sc) -> io::Result<Vec<u8>> {
    let mut needed = 0u32;
    let first = unsafe { QueryServiceConfigW(service.0, null_mut(), 0, &mut needed) };
    if first == 0 && unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; (needed as usize).max(size_of::<QUERY_SERVICE_CONFIGW>())];
    if unsafe {
        QueryServiceConfigW(
            service.0,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

fn query_start_type_and_binary(service: &Sc) -> io::Result<(u32, Option<PathBuf>)> {
    let buf = query_config_buf(service)?;
    let cfg = unsafe { &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
    let binary = if cfg.lpBinaryPathName.is_null() {
        None
    } else {
        let mut len = 0usize;
        while unsafe { *cfg.lpBinaryPathName.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(cfg.lpBinaryPathName, len) };
        let raw = String::from_utf16_lossy(slice);
        split_uninstall_command(&raw).map(|(exe, _)| exe)
    };
    Ok((cfg.dwStartType, binary))
}

fn tono_data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    Path::new(&base).join("Tono")
}

fn tono_default_install_dir() -> PathBuf {
    let pf = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    Path::new(&pf).join("Tono")
}

fn regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.file_type().is_file() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
    })
}

fn open_reg(root: HKEY, subkey: &str, access: u32) -> Option<RegKey> {
    let mut key: HKEY = null_mut();
    let code = unsafe { RegOpenKeyExW(root, wide(subkey).as_ptr(), 0, access, &mut key) };
    (code == 0 && !key.is_null()).then_some(RegKey(key))
}

fn reg_sz(key: &RegKey, name: &str) -> Option<String> {
    let name = wide(name);
    let mut size = 0u32;
    if unsafe {
        RegGetValueW(
            key.0,
            null(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            null_mut(),
            &mut size,
        )
    } != 0
    {
        return None;
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
    let code = unsafe {
        RegGetValueW(
            key.0,
            null(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    (code == 0).then(|| {
        buf.truncate(size as usize / 2);
        from_wide(&buf)
    })
}

fn reg_dword(key: &RegKey, name: &str) -> Option<u32> {
    let name = wide(name);
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    let code = unsafe {
        RegGetValueW(
            key.0,
            null(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    (code == 0).then_some(value)
}

fn read_tono_uninstall_reg() -> (Option<PathBuf>, Option<String>) {
    for (root, extra) in [
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
        (HKEY_CURRENT_USER, 0),
    ] {
        if let Some(key) = open_reg(root, TONO_UNINSTALL_KEY, KEY_READ | extra) {
            let location = reg_sz(&key, "InstallLocation").and_then(|raw| {
                let unquoted = raw.trim().trim_matches('"').trim();
                (!unquoted.is_empty()).then(|| PathBuf::from(unquoted))
            });
            let uninstall = reg_sz(&key, "UninstallString");
            if location.is_some() || uninstall.is_some() {
                return (location, uninstall);
            }
        }
    }
    (None, None)
}

fn read_bounded_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_file() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "update state is not a regular file",
        ));
    }
    let mut buf = Vec::new();
    File::open(path)?
        .take(MAX_UPDATE_STATE_BYTES + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_UPDATE_STATE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "update state exceeds size limit",
        ));
    }
    Ok(Some(buf))
}

fn process_image_path(handle: &Handle) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut len) };
    (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

fn run_bounded_command(exe: &Path, args: &[&str]) -> io::Result<CommandOutput> {
    if !regular_file(exe) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Tono binary is missing or a reparse point",
        ));
    }
    let mut child = Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;

    let out_reader = child.stdout.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut s)
                .take(MAX_COMMAND_OUTPUT_BYTES as u64)
                .read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        })
    });
    let err_reader = child.stderr.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut s)
                .take(MAX_COMMAND_OUTPUT_BYTES as u64)
                .read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        })
    });

    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Tono command timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    };

    let stdout = out_reader.and_then(|j| j.join().ok()).unwrap_or_default();
    let stderr = err_reader.and_then(|j| j.join().ok()).unwrap_or_default();
    Ok(CommandOutput {
        code: status.code(),
        stdout,
        stderr,
    })
}

fn stop_scm_service(name: &str, grace: Duration) -> io::Result<()> {
    let manager = scm(SC_MANAGER_CONNECT)?;
    let Some(service) = open_service(&manager, name, SERVICE_STOP | SERVICE_QUERY_STATUS)? else {
        return Ok(());
    };
    if query_status(&service)?.dwCurrentState == SERVICE_STOPPED {
        return Ok(());
    }
    let owned_name = name.to_owned();
    std::thread::spawn(move || {
        let Ok(m) = scm(SC_MANAGER_CONNECT) else {
            return;
        };
        if let Ok(Some(s)) = open_service(&m, &owned_name, SERVICE_STOP) {
            let mut st = SERVICE_STATUS::default();
            unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut st) };
        }
    });
    let deadline = Instant::now() + grace;
    loop {
        let st = query_status(&service)?;
        if st.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }
        if Instant::now() >= deadline {
            if st.dwProcessId != 0 {
                if let Some(proc) =
                    Handle::new(unsafe { OpenProcess(PROCESS_TERMINATE, 0, st.dwProcessId) })
                {
                    unsafe { TerminateProcess(proc.0, 1) };
                    let tail = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < tail {
                        if query_status(&service).is_ok_and(|s| s.dwCurrentState == SERVICE_STOPPED)
                        {
                            return Ok(());
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{name} did not stop"),
            ));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

impl Host for WinTonoHost<'_> {
    fn service_state(&mut self, name: &str) -> io::Result<ScmState> {
        let manager = scm(SC_MANAGER_CONNECT)?;
        let Some(service) =
            open_service(&manager, name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)?
        else {
            return Ok(ScmState::Absent);
        };
        let status = query_status(&service)?;
        if status.dwCurrentState != SERVICE_STOPPED {
            return Ok(ScmState::Running);
        }
        let (start_type, _) = query_start_type_and_binary(&service)?;
        if start_type == SERVICE_DISABLED {
            Ok(ScmState::Disabled)
        } else {
            Ok(ScmState::Stopped)
        }
    }

    fn read_update_state_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        let dir = tono_data_dir();
        let primary = dir.join("updates-v1").join("state.json");
        match read_bounded_file(&primary)? {
            Some(bytes) => Ok(Some(bytes)),
            None => read_bounded_file(&dir.join("state.json")),
        }
    }

    fn process_alive(&mut self, pid: u32, started_at: u64) -> bool {
        if pid == 0 {
            return false;
        }
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        let Some(handle) = Handle::new(raw) else {
            // Only ERROR_INVALID_PARAMETER proves no process has this PID.
            return unsafe { GetLastError() } != ERROR_INVALID_PARAMETER;
        };
        if unsafe { WaitForSingleObject(handle.0, 0) } != WAIT_TIMEOUT {
            return false;
        }
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        if unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) }
            == 0
        {
            return true;
        }
        let actual = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
        actual == started_at
    }

    fn executor_process_running(&mut self) -> bool {
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        let Some(snap) = Handle::new(raw) else {
            return false;
        };
        let updates_dir = tono_data_dir()
            .join("updates-v1")
            .to_string_lossy()
            .to_ascii_lowercase();
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Process32FirstW(snap.0, &mut entry) } == 0 {
            return false;
        }
        loop {
            let name = from_wide(&entry.szExeFile);
            if name.eq_ignore_ascii_case("tono-service-install.exe")
                || name.eq_ignore_ascii_case("tono-update-executor.exe")
            {
                return true;
            }
            if entry.th32ProcessID != 0 {
                let raw_proc = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        0,
                        entry.th32ProcessID,
                    )
                };
                if let Some(proc) = Handle::new(raw_proc) {
                    if unsafe { WaitForSingleObject(proc.0, 0) } == WAIT_TIMEOUT {
                        if let Some(full) = process_image_path(&proc) {
                            if full.to_ascii_lowercase().starts_with(&updates_dir) {
                                return true;
                            }
                        }
                    }
                }
            }
            if unsafe { Process32NextW(snap.0, &mut entry) } == 0 {
                break;
            }
        }
        false
    }

    fn tono_wfp(&mut self) -> io::Result<TonoWfpState> {
        self.wfp.read_tono()
    }

    fn tono_nrpt_keys(&mut self) -> io::Result<Vec<String>> {
        Ok(nrpt::read()?
            .local
            .into_iter()
            .map(|r| r.key)
            .filter(|k| is_tono_nrpt_key(k))
            .collect())
    }

    fn binaries(&mut self) -> TonoBinaries {
        let (reg_dir, reg_uninstall) = read_tono_uninstall_reg();
        let default_dir = tono_default_install_dir();
        let install_dir = reg_dir.as_deref().unwrap_or(&default_dir);

        let service_uninstaller = [
            install_dir
                .join("resources")
                .join("tono-service-uninstall.exe"),
            default_dir
                .join("resources")
                .join("tono-service-uninstall.exe"),
        ]
        .into_iter()
        .find(|p| regular_file(p));

        let scm_bin = scm(SC_MANAGER_CONNECT)
            .ok()
            .and_then(|m| open_service(&m, TONO_SERVICE_NAME, SERVICE_QUERY_CONFIG).ok())
            .flatten()
            .and_then(|s| query_start_type_and_binary(&s).ok())
            .and_then(|(_, bin)| bin);

        let mut service_candidates = vec![tono_data_dir().join("bin").join("tono-service.exe")];
        if let Some(bin) = scm_bin {
            service_candidates.push(bin);
        }
        service_candidates.push(install_dir.join("resources").join("tono-service.exe"));
        service_candidates.push(default_dir.join("resources").join("tono-service.exe"));
        let service_binary = service_candidates.into_iter().find(|p| regular_file(p));

        let app_uninstallable = reg_uninstall
            .as_deref()
            .and_then(split_uninstall_command)
            .is_some_and(|(exe, _)| regular_file(&exe));

        TonoBinaries {
            service_uninstaller,
            service_binary,
            app_uninstallable,
        }
    }

    fn state_files(&mut self) -> (bool, Vec<String>) {
        let dir = tono_data_dir();
        let present = fs::symlink_metadata(&dir).is_ok();
        let mut captured = Vec::new();
        if present {
            for name in TONO_CAPTURED_DNS_FILES {
                if fs::symlink_metadata(dir.join(name)).is_ok() {
                    captured.push(name.to_owned());
                }
            }
        }
        (present, captured)
    }

    fn wininet_proxy(&mut self) -> Option<(bool, String)> {
        let sids = self
            .allowed_sid_path
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|t| parse_allowed_sids(&t))
            .unwrap_or_default();
        for sid in &sids {
            let path = format!(r"{sid}\{WININET_SETTINGS_KEY}");
            if let Some(key) = open_reg(HKEY_USERS, &path, KEY_READ) {
                let enabled = reg_dword(&key, "ProxyEnable").unwrap_or(0) != 0;
                let server = reg_sz(&key, "ProxyServer").unwrap_or_default();
                return Some((enabled, server));
            }
        }
        let key = open_reg(HKEY_CURRENT_USER, WININET_SETTINGS_KEY, KEY_READ)?;
        let enabled = reg_dword(&key, "ProxyEnable").unwrap_or(0) != 0;
        let server = reg_sz(&key, "ProxyServer").unwrap_or_default();
        Some((enabled, server))
    }

    fn loopback_listening(&mut self, endpoint: &LoopbackEndpoint) -> bool {
        let probe =
            |addr: SocketAddr| TcpStream::connect_timeout(&addr, LOOPBACK_PROBE_TIMEOUT).is_ok();
        match endpoint.host {
            LoopbackHost::Ipv4(ip) => probe(SocketAddr::from((ip, endpoint.port))),
            LoopbackHost::Ipv6(ip) => probe(SocketAddr::from((ip, endpoint.port))),
            LoopbackHost::Localhost => {
                probe(SocketAddr::from((Ipv4Addr::LOCALHOST, endpoint.port)))
                    || probe(SocketAddr::from((Ipv6Addr::LOCALHOST, endpoint.port)))
            }
        }
    }

    fn run_service_uninstaller(&mut self, path: &Path) -> io::Result<CommandOutput> {
        run_bounded_command(path, &[])
    }

    fn run_emergency_disarm(&mut self, path: &Path) -> io::Result<CommandOutput> {
        run_bounded_command(path, &["--emergency-disarm"])
    }

    fn stop_service(&mut self, name: &str) -> io::Result<()> {
        stop_scm_service(name, Duration::from_secs(15))
    }

    fn start_service(&mut self, name: &str) -> io::Result<()> {
        let manager = scm(SC_MANAGER_CONNECT)?;
        let Some(service) = open_service(&manager, name, SERVICE_START)? else {
            return Ok(());
        };
        if unsafe { StartServiceW(service.0, 0, null()) } == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_SERVICE_ALREADY_RUNNING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
        Ok(())
    }

    fn disable_service(&mut self, name: &str) -> io::Result<()> {
        let manager = scm(SC_MANAGER_CONNECT)?;
        let Some(service) = open_service(&manager, name, SERVICE_CHANGE_CONFIG)? else {
            return Ok(());
        };
        if unsafe {
            ChangeServiceConfigW(
                service.0,
                SERVICE_NO_CHANGE,
                SERVICE_DISABLED,
                SERVICE_NO_CHANGE,
                null(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
                null(),
            )
        } == 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn delete_service(&mut self, name: &str) -> io::Result<()> {
        let _ = stop_scm_service(name, Duration::from_secs(10));
        let manager = scm(SC_MANAGER_CONNECT)?;
        let Some(service) = open_service(&manager, name, DELETE)? else {
            return Ok(());
        };
        if unsafe { DeleteService(service.0) } == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_SERVICE_MARKED_FOR_DELETE && err != ERROR_SERVICE_DOES_NOT_EXIST {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
        Ok(())
    }

    fn delete_tono_wfp_by_key(&mut self, state: &TonoWfpState) -> io::Result<()> {
        self.wfp.delete_tono(state)
    }

    fn delete_tono_nrpt_key(&mut self, key: &str) -> io::Result<()> {
        nrpt::delete_tono(key)
    }

    fn flush_resolver_cache(&mut self) -> io::Result<()> {
        let system = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let status = Command::new(Path::new(&system).join(r"System32\ipconfig.exe"))
            .arg("/flushdns")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()?;
        check(if status.success() { 0 } else { 1 })
    }
}

// Keep `CloseHandle` import warning-free when `Handle` owns closures.
const _: unsafe extern "system" fn(*mut core::ffi::c_void) -> i32 = CloseHandle;
