//! Authenticode. A file's publisher is the subject of the leaf certificate
//! of its first signer, after `WinVerifyTrust` accepts the signature. The
//! pipe compares a caller's publisher with the service's own, and the
//! supervisor compares `segue-kernel.exe`'s before every spawn.
//!
//! With the `unsigned-test-package` feature, which no Segue build enables, a
//! file without a signature counts as published by its own folder under
//! Program Files, which only administrators can write.
//!
//! Revocation is not checked online: the service runs before the network is
//! up and must not stall on a CRL fetch.

use std::path::Path;
use std::ptr::null_mut;
use std::sync::Mutex;
use std::time::SystemTime;

use windows_sys::Win32::Foundation::TRUST_E_NOSIGNATURE;
use windows_sys::Win32::Security::Cryptography::{
    CertNameToStrW, CERT_X500_NAME_STR, X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::*;

use super::{from_wide, wide};
use crate::caller::same_image;

/// The installed `Segue.exe`'s publisher, verified once per file version.
/// The tray app opens a pipe connection for every request, and each one
/// would otherwise hash and verify the whole executable again. Only the
/// installed app image is cached: it lives under Program Files, which only
/// administrators can write, and a changed size or write time verifies it
/// again. Every other image is verified on every call.
#[derive(Default)]
pub struct AppPublisher {
    verified: Mutex<Option<(String, u64, SystemTime, String)>>,
}

impl AppPublisher {
    pub fn publisher(&self, image: &str, app_image: Option<&str>) -> Option<String> {
        let is_app = app_image.is_some_and(|app| same_image(app, image));
        let stamp = std::fs::metadata(image)
            .ok()
            .and_then(|m| Some((m.len(), m.modified().ok()?)));
        let (true, Some((len, modified))) = (is_app, stamp) else {
            return publisher(Path::new(image));
        };
        let mut verified = self.verified.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((path, l, m, subject)) = verified.as_ref() {
            if same_image(path, image) && *l == len && *m == modified {
                return Some(subject.clone());
            }
        }
        let subject = publisher(Path::new(image));
        *verified = subject
            .clone()
            .map(|s| (image.to_owned(), len, modified, s));
        subject
    }
}

/// `None` when the file is unsigned or its signature does not verify.
pub fn publisher(path: &Path) -> Option<String> {
    let (code, subject) = verify(path);
    if cfg!(feature = "unsigned-test-package") && code == TRUST_E_NOSIGNATURE {
        return installed_folder(path);
    }
    subject
}

/// The folder of a file installed under Program Files.
fn installed_folder(path: &Path) -> Option<String> {
    let folder = path.canonicalize().ok()?.parent()?.to_owned();
    let root = Path::new(&std::env::var_os("ProgramFiles")?)
        .canonicalize()
        .ok()?;
    (folder != root && folder.starts_with(root))
        .then(|| format!("unsigned in {}", folder.display()))
}

/// What `WinVerifyTrust` answers, and the signer when it accepts.
fn verify(path: &Path) -> (i32, Option<String>) {
    let file_path = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: file_path.as_ptr(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let code = unsafe {
        WinVerifyTrust(
            null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    let subject = if code == 0 {
        unsafe { leaf_subject(&data) }
    } else {
        None
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    (code, subject)
}

unsafe fn leaf_subject(data: &WINTRUST_DATA) -> Option<String> {
    let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
    if provider.is_null() {
        return None;
    }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
    if signer.is_null() {
        return None;
    }
    let cert = WTHelperGetProvCertFromChain(signer, 0);
    if cert.is_null() || (*cert).pCert.is_null() {
        return None;
    }
    let info = (*(*cert).pCert).pCertInfo;
    if info.is_null() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let len = CertNameToStrW(
        X509_ASN_ENCODING,
        &(*info).Subject,
        CERT_X500_NAME_STR,
        buf.as_mut_ptr(),
        buf.len() as u32,
    );
    (len > 1).then(|| from_wide(&buf))
}
