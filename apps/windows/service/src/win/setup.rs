//! The Windows side of `update_run` (`crate::setup_run`): the setup's file
//! handle taken out of the caller, the setup started as SYSTEM, and the
//! process handle handed back with wait-only rights.

use std::fs::File;
use std::io::{self, Seek, SeekFrom};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::ptr::null_mut;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_DISK};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, CREATE_NO_WINDOW, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

use super::{trust, Handle};
use crate::bundle;
use crate::paths::Paths;
use crate::protocol::{error_reply, update_started_reply, UpdateRun};
use crate::setup_run::{SetupHost, SetupRunner, MAX_SETUP_BYTES, SETUP_ARGS};
use segue_helper::RefusalCode;

/// The setup a previous `update_run` started, if any.
#[derive(Default)]
pub struct Setups {
    child: Mutex<Option<Child>>,
}

struct WinHost<'a> {
    child: &'a mut Option<Child>,
    caller: &'a Handle,
    args: &'a str,
}

impl SetupHost for WinHost<'_> {
    fn publisher(&self, file: &Path) -> Option<String> {
        trust::publisher(file)
    }

    fn start(&mut self, setup: &Path, temp: &Path) -> io::Result<u64> {
        let child = Command::new(setup)
            .raw_arg(self.args)
            .env("TMP", temp)
            .env("TEMP", temp)
            .current_dir(temp)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        let mut theirs: HANDLE = null_mut();
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                child.as_raw_handle(),
                self.caller.0,
                &mut theirs,
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                0,
            )
        };
        let error = io::Error::last_os_error();
        *self.child = Some(child);
        if ok == 0 {
            // It runs anyway; the app sees `current` move or not.
            return Err(error);
        }
        Ok(theirs as u64)
    }

    fn busy(&mut self) -> bool {
        match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }
}

/// The caller's file handle, duplicated into this process with exactly the
/// access the caller's handle has (`DUPLICATE_SAME_ACCESS`, so SYSTEM never
/// gains access the user lacked), and refused unless it is a file on disk:
/// no pipe or console that could hold the read open.
fn caller_file(caller: &Handle, value: u64) -> io::Result<File> {
    let mut ours: HANDLE = null_mut();
    if unsafe {
        DuplicateHandle(
            caller.0,
            value as usize as HANDLE,
            GetCurrentProcess(),
            &mut ours,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_handle(ours) };
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(io::Error::other("not a file"));
    }
    // The handle shares the caller's file position.
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

/// Serves one `update_run` from the installed app.
pub fn serve(paths: &Paths, setups: &Setups, caller: Option<&Handle>, run: &UpdateRun) -> Vec<u8> {
    let runner = SetupRunner {
        dir: paths.state_dir().join("setup"),
        keys: bundle::policy_keys(paths).unwrap_or_default(),
        own_build: paths.build_name().and_then(|b| b.parse().ok()),
        publisher: std::env::current_exe()
            .ok()
            .and_then(|exe| trust::publisher(&exe)),
        max_bytes: MAX_SETUP_BYTES,
        file_name: ("SegueSetup-", ".exe"),
    };
    serve_product(&runner, SETUP_ARGS, setups, caller, run)
}

/// The same for another product: its keys, build and publisher are in
/// `runner`, and `args` is the setup's whole command line.
pub fn serve_product(
    runner: &SetupRunner,
    args: &str,
    setups: &Setups,
    caller: Option<&Handle>,
    run: &UpdateRun,
) -> Vec<u8> {
    let Some(caller) = caller else {
        return error_reply(RefusalCode::Internal, "caller process unavailable");
    };
    let mut child = setups.child.lock().unwrap_or_else(|p| p.into_inner());
    let mut host = WinHost {
        child: &mut child,
        caller,
        args,
    };
    // Only duplicated here; `run` reads it once the release verified.
    let mut source = match caller_file(caller, run.setup_handle) {
        Ok(file) => file,
        Err(_) => return error_reply(RefusalCode::SetupRejected, "the setup handle is not a file"),
    };
    match runner.run(&mut host, &run.release, &mut source) {
        Ok(started) => {
            crate::diagnostics::event(&format!(
                "update_run started setup for build {}",
                started.build
            ));
            update_started_reply(&started)
        }
        Err(refused) => {
            crate::diagnostics::event(&format!(
                "update_run refused: {} ({})",
                refused.code.as_str(),
                refused.message
            ));
            error_reply(refused.code, refused.message)
        }
    }
}

/// Removes the last setup's copy once nothing this service started runs
/// it. A setup that restarted the service runs on, so the service calls this
/// only well after it starts.
pub fn clean(paths: &Paths, setups: &Setups) {
    let mut child = setups.child.lock().unwrap_or_else(|p| p.into_inner());
    if matches!(child.as_mut().map(|c| c.try_wait()), Some(Ok(None))) {
        return;
    }
    *child = None;
    let _ = std::fs::remove_dir_all(paths.state_dir().join("setup"));
}
