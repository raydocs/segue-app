//! The Windows half: every OS call the services make. Nothing here decides
//! anything; it applies what [`crate::service`] and [`crate::release`] ask
//! for and reads the machine back.
//!
//! Compiled only for Windows. The Linux CI type-checks it with
//! `cargo check --target x86_64-pc-windows-msvc`; it runs on the Windows test
//! machine.

pub mod host;
pub mod job;
pub mod machine;
pub mod nrpt;
pub mod pipe;
pub mod scm;
pub mod setup;
pub mod tono;
pub mod trust;
pub mod updater;
pub mod wfp;

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

/// NUL-terminated UTF-16.
pub fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain(Some(0)).collect()
}

/// The text before the first NUL.
pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// A `WIN32_ERROR` or a `u32` HRESULT as an `io::Error`; 0 is success.
pub fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub fn guid(value: segue_helper::Guid) -> windows_sys::core::GUID {
    windows_sys::core::GUID::from_u128(value.to_u128())
}

pub fn from_guid(value: &windows_sys::core::GUID) -> segue_helper::Guid {
    segue_helper::Guid {
        data1: value.data1,
        data2: value.data2,
        data3: value.data3,
        data4: value.data4,
    }
}

/// A kernel handle closed on drop.
pub struct Handle(pub HANDLE);

impl Handle {
    /// `None` for a null or `INVALID_HANDLE_VALUE` result, leaving the
    /// calling API's last error intact for the caller to read.
    pub fn new(raw: HANDLE) -> Option<Self> {
        // Lazy: an eagerly built `Self(raw)` would be dropped on `None`, and
        // `CloseHandle(NULL)` overwrites the last error with ERROR_INVALID_HANDLE.
        (!raw.is_null() && raw as isize != -1).then(|| Self(raw))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

// SAFETY: a kernel handle may be used and closed from any thread.
unsafe impl Send for Handle {}

#[cfg(test)]
mod tests {
    use super::Handle;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_INVALID_PARAMETER};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    #[test]
    fn a_failed_open_keeps_its_last_error() {
        // No process has PID 0xFFFF_FFFC, so OpenProcess fails with
        // ERROR_INVALID_PARAMETER, which callers such as the Tono executor
        // check read after `Handle::new` returns `None`.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, 0xFFFF_FFFC) };
        assert!(Handle::new(raw).is_none());
        assert_eq!(unsafe { GetLastError() }, ERROR_INVALID_PARAMETER);
    }
}
