//! The named pipes and the facts the caller check reads.
//!
//! Each pipe instance is created with a protected DACL (SYSTEM and
//! Administrators full, the installing user read/write) and
//! `PIPE_REJECT_REMOTE_CLIENTS`. The first instance uses
//! `FILE_FLAG_FIRST_PIPE_INSTANCE`, so if another process created the name
//! first the service fails to start instead of sharing it.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TokenUser, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_DUP_HANDLE,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::{from_wide, wide, Handle};
use crate::caller::{parse_allowed_sids, CallerFacts};
use crate::diagnostics::DumpReader;

/// SDDL for the pipe: SYSTEM and Administrators full, each allowed SID
/// read and write.
pub fn pipe_sddl(allowed_sids: &[String]) -> String {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for sid in allowed_sids {
        sddl.push_str(&format!("(A;;GRGW;;;{sid})"));
    }
    sddl
}

pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }

    pub fn raw(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// Listens on one pipe name.
pub struct PipeServer {
    name: Vec<u16>,
    allowed_sid_file: std::path::PathBuf,
    first: bool,
}

impl PipeServer {
    pub fn new(name: &str, allowed_sid_file: std::path::PathBuf) -> Self {
        Self {
            name: wide(name),
            allowed_sid_file,
            first: true,
        }
    }

    /// Blocks until a client connects; returns the connected instance.
    pub fn accept(&mut self) -> io::Result<Connection> {
        let sids = std::fs::read_to_string(&self.allowed_sid_file)
            .map(|text| parse_allowed_sids(&text))
            .unwrap_or_default();
        let sd = SecurityDescriptor::from_sddl(&pipe_sddl(&sids))?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.raw(),
            bInheritHandle: 0,
        };
        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if self.first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let raw = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &attributes,
            )
        };
        let Some(pipe) = Handle::new(raw) else {
            return Err(io::Error::last_os_error());
        };
        self.first = false;
        let connected = unsafe { ConnectNamedPipe(pipe.0, null_mut()) } != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        if !connected {
            return Err(io::Error::last_os_error());
        }
        Ok(Connection {
            pipe,
            process: None,
        })
    }
}

pub struct Connection {
    pipe: Handle,
    /// The client process [`Connection::caller`] checked, kept open so a
    /// later `update_run` reaches the same process and not a reused PID.
    process: Option<Handle>,
}

impl Connection {
    /// What the caller check needs, read while holding a handle to the
    /// client process so its PID cannot be reused under the check.
    /// `publisher` verifies the image's Authenticode signature.
    pub fn caller(
        &mut self,
        publisher: impl Fn(&str) -> Option<String>,
    ) -> io::Result<CallerFacts> {
        let mut pid = 0u32;
        if unsafe { GetNamedPipeClientProcessId(self.pipe.0, &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // PROCESS_DUP_HANDLE lets `update_run` take the setup's file handle
        // out of the caller and hand it the setup process handle.
        let process = Handle::new(unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE,
                0,
                pid,
            )
        })
        .or_else(|| Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }))
        .ok_or_else(io::Error::last_os_error)?;
        let sid = token_sid(process.0)?;
        let elevated = token_elevated(process.0);
        let image = image_path(process.0)?;
        let publisher = publisher(&image);
        self.process = Some(process);
        Ok(CallerFacts {
            sid,
            image,
            publisher,
            elevated,
        })
    }

    /// The pipe as a file for line I/O, closing it ends the instance, and
    /// the checked client process.
    pub fn into_parts(self) -> (File, Option<Handle>) {
        let raw = self.pipe.0;
        std::mem::forget(self.pipe);
        (unsafe { File::from_raw_handle(raw) }, self.process)
    }
}

fn token_sid(process: HANDLE) -> io::Result<String> {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Handle(token);
    // TOKEN_USER plus the SID it points into; u64 keeps the buffer aligned.
    let mut buf = [0u64; 64];
    let mut len = 0u32;
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    sid_text(user.User.Sid)
}

fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut len = 0;
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe { LocalFree(text.cast()) };
    Ok(sid)
}

/// The checked client process as a [`DumpReader`].
pub fn dump_reader(process: &Handle) -> Option<DumpReader> {
    Some(DumpReader {
        sid: token_sid(process.0).ok()?,
        admin: token_elevated(process.0),
    })
}

/// The owner SID of the file at `path`.
pub fn file_owner_sid(path: &Path) -> Option<String> {
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 || sd.is_null() {
        return None;
    }
    let text = sid_text(owner).ok();
    unsafe { LocalFree(sd.cast()) };
    text
}

/// The SID of this process's user, for `install` to write `allowed-sid`.
pub fn current_user_sid() -> io::Result<String> {
    token_sid(unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() })
}

fn token_elevated(process: HANDLE) -> bool {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let token = Handle(token);
    let mut elev = TOKEN_ELEVATION::default();
    let mut len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    ok != 0 && elev.TokenIsElevated != 0
}

/// Sends one `status_read` request on `pipe_name` and decodes the reply.
pub fn query_status(pipe_name: &str) -> io::Result<crate::protocol::StatusBody> {
    let mut file = OpenOptions::new().read(true).write(true).open(pipe_name)?;
    file.write_all(crate::protocol::STATUS_READ_REQUEST)?;
    file.flush()?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    (&mut reader)
        .take(1024 * 1024)
        .read_until(b'\n', &mut line)?;
    if line.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty reply"));
    }
    crate::protocol::decode_status_reply(&line)
        .map_err(|code| io::Error::other(format!("status_read refused: {}", code.as_str())))
}

fn image_path(process: HANDLE) -> io::Result<String> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(from_wide(&buf[..len as usize]))
}
