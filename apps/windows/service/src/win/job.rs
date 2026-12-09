//! `segue-kernel.exe` in a job object.
//!
//! The job is created with `KILL_ON_JOB_CLOSE`: when the service dies, its
//! handle closes and the kernel dies with it, so a dead service never leaves
//! a tunnel running unsupervised. The job is named so `SegueRelease` can end
//! it on Restore network. A job left by a previous service is taken over:
//! whatever still runs in it is ended first.
//!
//! Before every spawn the kernel image must carry the service's own
//! Authenticode publisher.

use std::fs::OpenOptions;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};

use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, OpenJobObjectW,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use super::{trust, wide, Handle};
use crate::kernel::{KernelChild, KernelLauncher, LaunchRequest};
use crate::paths::KERNEL_JOB_NAME;

/// `JOB_OBJECT_TERMINATE` access right.
const JOB_OBJECT_TERMINATE: u32 = 0x0008;

pub struct JobLauncher {
    job: Handle,
    publisher: Option<String>,
}

impl JobLauncher {
    /// `publisher` is the service's own; `None` refuses every spawn.
    pub fn create(publisher: Option<String>) -> io::Result<Self> {
        // The name outlives the call: freeing it in between can overwrite
        // the last error read next.
        let name = wide(KERNEL_JOB_NAME);
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), name.as_ptr()) };
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let job = Handle::new(raw).ok_or_else(io::Error::last_os_error)?;
        if existed {
            unsafe { TerminateJobObject(job.0, 1) };
        }
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { job, publisher })
    }
}

fn append(path: &std::path::Path) -> io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    OpenOptions::new().create(true).append(true).open(path)
}

impl KernelLauncher for JobLauncher {
    fn launch(&mut self, request: &LaunchRequest) -> io::Result<Box<dyn KernelChild>> {
        let theirs = trust::publisher(&request.program);
        match (&self.publisher, &theirs) {
            (Some(ours), Some(theirs)) if ours == theirs => {}
            _ => return Err(io::Error::other("segue-kernel.exe publisher mismatch")),
        }
        let mut child = Command::new(&request.program)
            .args(&request.args)
            .stdin(Stdio::null())
            .stdout(append(&request.stdout)?)
            .stderr(append(&request.stderr)?)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        if unsafe { AssignProcessToJobObject(self.job.0, child.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok(Box::new(JobChild(child)))
    }
}

struct JobChild(Child);

impl KernelChild for JobChild {
    fn pid(&self) -> u32 {
        self.0.id()
    }

    fn try_exit(&mut self) -> Option<i64> {
        self.0
            .try_wait()
            .ok()
            .flatten()
            .map(|status| i64::from(status.code().unwrap_or(-1)))
    }

    fn terminate(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// For `SegueRelease`: end every process in the kernel's job. true when no
/// job exists or it was ended.
pub fn terminate_kernel_job() -> bool {
    let name = wide(KERNEL_JOB_NAME);
    let raw = unsafe { OpenJobObjectW(JOB_OBJECT_TERMINATE, 0, name.as_ptr()) };
    let error = unsafe { GetLastError() };
    match Handle::new(raw) {
        Some(job) => (unsafe { TerminateJobObject(job.0, 1) }) != 0,
        None => error == ERROR_FILE_NOT_FOUND,
    }
}
