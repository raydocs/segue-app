//! The NRPT tables in the registry. Segue writes and deletes only keys with
//! its own prefix (`segue_helper::nrpt::KEY_PREFIX`); it reads every key so
//! the read-back can see a foreign rule for an armed suffix, and counts the
//! Group Policy table's rules.

use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::System::Registry::*;

use segue_helper::nrpt::{is_segue_key, LOCAL_TABLE, POLICY_TABLE};
use segue_helper::{NrptRule, ObservedNrptRule, RegValue};

use super::{check, from_wide, wide};
use crate::machine::NrptState;
use crate::migration::is_tono_nrpt_key;

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

fn open(path: &str, access: REG_SAM_FLAGS) -> io::Result<Option<Key>> {
    let mut key: HKEY = null_mut();
    match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, access, &mut key) } {
        ERROR_FILE_NOT_FOUND => Ok(None),
        code => check(code).map(|()| Some(Key(key))),
    }
}

fn subkeys(key: &Key) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for index in 0.. {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        let code = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                buf.as_mut_ptr(),
                &mut len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if code == ERROR_NO_MORE_ITEMS {
            break;
        }
        check(code)?;
        names.push(from_wide(&buf[..len as usize]));
    }
    Ok(names)
}

/// One value's raw bytes as UTF-16 units, `None` when absent or of another
/// type.
fn value(key: &Key, sub: &str, name: &str, kind: REG_ROUTINE_FLAGS) -> Option<Vec<u16>> {
    let sub = wide(sub);
    let name = wide(name);
    let mut size = 0u32;
    let first = unsafe {
        RegGetValueW(
            key.0,
            sub.as_ptr(),
            name.as_ptr(),
            kind,
            null_mut(),
            null_mut(),
            &mut size,
        )
    };
    if first != 0 {
        return None;
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
    let code = unsafe {
        RegGetValueW(
            key.0,
            sub.as_ptr(),
            name.as_ptr(),
            kind,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    (code == 0).then(|| {
        buf.truncate(size as usize / 2);
        buf
    })
}

pub fn read() -> io::Result<NrptState> {
    let mut local = Vec::new();
    if let Some(table) = open(LOCAL_TABLE, KEY_READ)? {
        for key in subkeys(&table)? {
            let names = value(&table, &key, "Name", RRF_RT_REG_MULTI_SZ)
                .map(|units| {
                    units
                        .split(|&c| c == 0)
                        .filter(|s| !s.is_empty())
                        .map(String::from_utf16_lossy)
                        .collect()
                })
                .unwrap_or_default();
            let servers = value(&table, &key, "GenericDNSServers", RRF_RT_REG_SZ)
                .map(|u| from_wide(&u))
                .unwrap_or_default();
            let config_options = value(&table, &key, "ConfigOptions", RRF_RT_REG_DWORD)
                .filter(|u| u.len() >= 2)
                .map(|u| u32::from(u[0]) | (u32::from(u[1]) << 16));
            local.push(ObservedNrptRule {
                key,
                names,
                servers,
                config_options,
            });
        }
    }
    let policy_rules = match open(POLICY_TABLE, KEY_READ)? {
        Some(table) => subkeys(&table)?.len(),
        None => 0,
    };
    Ok(NrptState {
        local,
        policy_rules,
    })
}

fn segue_path(key: &str) -> io::Result<String> {
    if !is_segue_key(key) || key.contains('\\') {
        return Err(io::Error::other("not a Segue NRPT key"));
    }
    Ok(format!(r"{LOCAL_TABLE}\{key}"))
}

/// Creates the key or rewrites its values in place.
pub fn write(rule: &NrptRule) -> io::Result<()> {
    let path = wide(segue_path(&rule.key)?);
    let mut key: HKEY = null_mut();
    check(unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            null(),
            &mut key,
            null_mut(),
        )
    })?;
    let key = Key(key);
    for (name, value) in rule.values() {
        let (kind, bytes): (REG_VALUE_TYPE, Vec<u8>) = match value {
            RegValue::Dword(v) => (REG_DWORD, v.to_le_bytes().to_vec()),
            RegValue::Sz(text) => (REG_SZ, units_bytes(&wide(text))),
            RegValue::MultiSz(items) => {
                let mut units: Vec<u16> = Vec::new();
                for item in items {
                    units.extend(item.encode_utf16());
                    units.push(0);
                }
                units.push(0);
                (REG_MULTI_SZ, units_bytes(&units))
            }
        };
        check(unsafe {
            RegSetValueExW(
                key.0,
                wide(name).as_ptr(),
                0,
                kind,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        })?;
    }
    Ok(())
}

pub fn delete(key: &str) -> io::Result<()> {
    let path = wide(segue_path(key)?);
    match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, path.as_ptr()) } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        code => check(code),
    }
}

/// Deletes one Tono NRPT key (step 5, used only when Tono's binaries are gone).
pub fn delete_tono(key: &str) -> io::Result<()> {
    if !is_tono_nrpt_key(key) || key.contains('\\') {
        return Err(io::Error::other("not a Tono NRPT key"));
    }
    let path = wide(format!(r"{LOCAL_TABLE}\{key}"));
    match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, path.as_ptr()) } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        code => check(code),
    }
}

fn units_bytes(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|u| u.to_le_bytes()).collect()
}
