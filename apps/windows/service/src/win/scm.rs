//! The service control manager: registering both services with their
//! recovery actions, and the stop/start `SegueRelease` needs.

use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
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

/// `%ProgramData%\Segue`: SYSTEM and Administrators only, inherited by
/// everything inside.
pub fn protect_state_dir(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)?;
    let sd = SecurityDescriptor::from_sddl("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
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
