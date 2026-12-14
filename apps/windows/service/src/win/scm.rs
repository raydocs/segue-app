//! The service control manager: registering both services with their
//! recovery actions, and the stop/start `SegueRelease` needs.

use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_ALREADY_RUNNING,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
};
use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

use super::pipe::SecurityDescriptor;
use super::{job, wide, Handle};
use crate::release::ServiceControl;
use crate::spec::{ServiceSpec, SEGUE_RELEASE, SEGUE_SERVICE};

struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(access: u32) -> io::Result<Sc> {
    let raw = unsafe { OpenSCManagerW(null(), null(), access) };
    if raw.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(Sc(raw))
    }
}

fn open(scm: &Sc, name: &str, access: u32) -> io::Result<Option<Sc>> {
    let wide_name = wide(name);
    let raw = unsafe { OpenServiceW(scm.0, wide_name.as_ptr(), access) };
    if !raw.is_null() {
        return Ok(Some(Sc(raw)));
    }
    if unsafe { GetLastError() } == ERROR_SERVICE_DOES_NOT_EXIST {
        Ok(None)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Creates or updates one service: LocalSystem, auto-start, BFE
/// dependency, description, and restart after 5, 10 and 30 s, also when the
/// service stops itself with an error.
pub fn install(spec: &ServiceSpec, bin_dir: &Path, extra: &[&str]) -> io::Result<()> {
    let scm = manager(SC_MANAGER_ALL_ACCESS)?;
    let name = wide(spec.name);
    let display = wide(spec.display_name);
    let image = wide(spec.image_path(bin_dir, extra));
    let deps = spec.dependencies_multi_sz();
    let raw = unsafe {
        CreateServiceW(
            scm.0,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            image.as_ptr(),
            null(),
            null_mut(),
            deps.as_ptr(),
            null(),
            null(),
        )
    };
    let service = if !raw.is_null() {
        Sc(raw)
    } else if unsafe { GetLastError() } == ERROR_SERVICE_EXISTS {
        let service = open(&scm, spec.name, SERVICE_ALL_ACCESS)?
            .ok_or_else(|| io::Error::other("service vanished"))?;
        if unsafe {
            ChangeServiceConfigW(
                service.0,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                image.as_ptr(),
                null(),
                null_mut(),
                deps.as_ptr(),
                null(),
                null(),
                display.as_ptr(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        service
    } else {
        return Err(io::Error::last_os_error());
    };

    let mut description = wide(spec.description);
    let info = SERVICE_DESCRIPTIONW {
        lpDescription: description.as_mut_ptr(),
    };
    config2(&service, SERVICE_CONFIG_DESCRIPTION, &info)?;
    let mut actions = spec.restart_delays_ms.map(|delay| SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: delay,
    });
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: spec.reset_period_s,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    config2(&service, SERVICE_CONFIG_FAILURE_ACTIONS, &failure)?;
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: 1,
    };
    config2(&service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag)
}

fn config2<T>(service: &Sc, level: SERVICE_CONFIG, info: &T) -> io::Result<()> {
    if unsafe { ChangeServiceConfig2W(service.0, level, (info as *const T).cast()) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn uninstall(spec: &ServiceSpec) -> io::Result<()> {
    let scm = manager(SC_MANAGER_ALL_ACCESS)?;
    let Some(service) = open(&scm, spec.name, SERVICE_ALL_ACCESS)? else {
        return Ok(());
    };
    stop(&service, spec.name, Duration::from_secs(10));
    if unsafe { DeleteService(service.0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Registers both services pointing at `bin_dir`.
pub fn install_both(bin_dir: &Path, extra: &[&str]) -> io::Result<()> {
    install(&SEGUE_SERVICE, bin_dir, extra)?;
    install(&SEGUE_RELEASE, bin_dir, &[])
}

/// `%ProgramData%\Segue` DACL: SYSTEM and Administrators full access inherited
/// by everything inside; Built-in Users get traverse-only (`FX`, not inherited,
/// no `FILE_LIST_DIRECTORY`) on the folder itself so they can open
/// `current` and `*.last-failure.json` by path without listing or reading other files.
pub const STATE_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FX;;;BU)";

/// Explicit protected DACL for `current` and `*.last-failure.json`: SYSTEM and Administrators
/// full access, Built-in Users read-only (`FR`).
const USER_READABLE_FILE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";

/// `%ProgramData%\Segue\dumps`, where Windows Error Reporting writes
/// minidumps as the crashing process's own account. `Segue.exe` runs as the
/// user, so Built-in Users may list the folder and add files to it
/// (`0x1200ab`: list, add file, read EA and attributes, traverse, read
/// control, synchronize; not inherited). Each file belongs to whoever wrote
/// it (`CREATOR OWNER`), so a user never reads a service or kernel dump.
pub const DUMPS_DIR_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200ab;;;BU)(A;OICIIO;FA;;;CO)";

fn apply_sddl(path: &Path, sddl: &str) -> io::Result<()> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl: *mut ACL = null_mut();
    if unsafe { GetSecurityDescriptorDacl(sd.raw(), &mut present, &mut dacl, &mut defaulted) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    super::check(unsafe {
        SetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    })
}

/// Grants Built-in Users read-only access to one file,
/// keeping write/delete restricted to SYSTEM and Administrators.
pub fn allow_users_read(path: &Path) -> io::Result<()> {
    apply_sddl(path, USER_READABLE_FILE_SDDL)
}

/// `%ProgramData%\Segue`: SYSTEM and Administrators only (inherited by
/// everything inside), while keeping `*.last-failure.json` readable by Users
/// and `dumps\` writable by them.
pub fn protect_state_dir(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)?;
    apply_sddl(path, STATE_DIR_SDDL)?;
    let dumps = path.join("dumps");
    std::fs::create_dir_all(&dumps)?;
    apply_sddl(&dumps, DUMPS_DIR_SDDL)?;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.ends_with(".last-failure.json"))
            {
                allow_users_read(&p)?;
            }
        }
    }
    Ok(())
}

/// Reads back the registered `ImagePath` (`lpBinaryPathName`) from the SCM;
/// `Ok(None)` when the service does not exist.
pub fn read_image_path(spec: &ServiceSpec) -> io::Result<Option<String>> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let Some(service) = open(&scm, spec.name, SERVICE_QUERY_CONFIG)? else {
        return Ok(None);
    };
    let mut needed = 0u32;
    let ok = unsafe { QueryServiceConfigW(service.0, null_mut(), 0, &mut needed) };
    if ok == 0 && unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::last_os_error());
    }
    let words = (needed as usize).div_ceil(size_of::<u64>()).max(16);
    let mut buf = vec![0u64; words];
    let cfg_ptr: *mut QUERY_SERVICE_CONFIGW = buf.as_mut_ptr().cast();
    if unsafe {
        QueryServiceConfigW(
            service.0,
            cfg_ptr,
            (buf.len() * size_of::<u64>()) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let raw = unsafe { (*cfg_ptr).lpBinaryPathName };
    if raw.is_null() {
        return Ok(Some(String::new()));
    }
    let mut len = 0usize;
    while unsafe { *raw.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(raw, len) };
    Ok(Some(String::from_utf16_lossy(slice)))
}

pub fn is_running(spec: &ServiceSpec) -> bool {
    let Ok(scm) = manager(SC_MANAGER_CONNECT) else {
        return false;
    };
    let Ok(Some(service)) = open(&scm, spec.name, SERVICE_QUERY_STATUS) else {
        return false;
    };
    query(&service).is_some_and(|s| s.dwCurrentState == SERVICE_RUNNING)
}

pub fn stop_spec(spec: &ServiceSpec, grace: Duration) -> bool {
    let Ok(scm) = manager(SC_MANAGER_CONNECT) else {
        return false;
    };
    match open(&scm, spec.name, SERVICE_STOP | SERVICE_QUERY_STATUS) {
        Ok(Some(service)) => stop(&service, spec.name, grace),
        Ok(None) => true,
        Err(_) => false,
    }
}

pub fn start_spec(spec: &ServiceSpec) -> io::Result<()> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let service = open(&scm, spec.name, SERVICE_START | SERVICE_QUERY_STATUS)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, spec.name))?;
    if query(&service).is_some_and(|s| s.dwCurrentState == SERVICE_RUNNING) {
        return Ok(());
    }
    if unsafe { StartServiceW(service.0, 0, null()) } != 0 {
        return Ok(());
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_SERVICE_ALREADY_RUNNING {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(err as i32))
    }
}

fn query(service: &Sc) -> Option<SERVICE_STATUS_PROCESS> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    let ok = unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    } != 0;
    ok.then_some(status)
}

/// SCM stop, then wait; a service still running after `grace` (wedged) has
/// its process terminated. true when it is not running afterwards.
///
/// The stop request goes from its own thread and handles: `ControlService`
/// on a wedged service blocks until the SCM gives up on it (60 s on the
/// test machine), long past `grace`.
fn stop(service: &Sc, name: &'static str, grace: Duration) -> bool {
    std::thread::spawn(move || {
        let Ok(scm) = manager(SC_MANAGER_CONNECT) else {
            return;
        };
        if let Ok(Some(service)) = open(&scm, name, SERVICE_STOP) {
            let mut status = SERVICE_STATUS::default();
            unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
        }
    });
    let deadline = Instant::now() + grace;
    loop {
        match query(service) {
            Some(s) if s.dwCurrentState == SERVICE_STOPPED => return true,
            None => return false,
            Some(s) if Instant::now() >= deadline => {
                let process =
                    Handle::new(unsafe { OpenProcess(PROCESS_TERMINATE, 0, s.dwProcessId) });
                let Some(process) = process else {
                    return false;
                };
                unsafe { TerminateProcess(process.0, 1) };
                let end = Instant::now() + Duration::from_secs(5);
                while Instant::now() < end {
                    if query(service).is_some_and(|s| s.dwCurrentState == SERVICE_STOPPED) {
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                return false;
            }
            Some(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// What `SegueRelease` does to the main service and the kernel.
pub struct WinServiceControl;

impl ServiceControl for WinServiceControl {
    fn stop_service(&mut self) -> bool {
        let Ok(scm) = manager(SC_MANAGER_CONNECT) else {
            return false;
        };
        match open(
            &scm,
            SEGUE_SERVICE.name,
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        ) {
            Ok(Some(service)) => stop(&service, SEGUE_SERVICE.name, Duration::from_secs(10)),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    fn stop_kernel(&mut self) -> bool {
        job::terminate_kernel_job()
    }

    fn start_service(&mut self) {
        let Ok(scm) = manager(SC_MANAGER_CONNECT) else {
            return;
        };
        if let Ok(Some(service)) = open(&scm, SEGUE_SERVICE.name, SERVICE_START) {
            unsafe { StartServiceW(service.0, 0, null()) };
        }
    }
}
