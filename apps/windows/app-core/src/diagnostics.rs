//! Redacted diagnostics zip export for the Windows tray app (rule 5).
//!
//! Normally `SegueService` supplies `%ProgramData%\Segue\logs\*.log`,
//! `*.last-failure.json`, `service_version`, and `installed_build` over
//! `\\.\pipe\segue-service` (`diagnostics_read`), because `%ProgramData%\Segue`
//! is locked to `SYSTEM` and `Administrators`. When the service does not
//! answer, a best-effort local fallback still reads any user-readable
//! `*.last-failure.json` records and writes `status.json` + `readbacks.json` so
//! testers always get an actionable zip.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use segue_client::Phase;
use serde::{Deserialize, Serialize};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;

use crate::app::AppProduct;
use crate::protocol::{
    DiagnosticsDump, DiagnosticsFile, DiagnosticsPayload, HelperStatus, KernelStatus,
    PROTOCOL_VERSION,
};

const MAX_FALLBACK_LOG_BYTES: usize = 64 * 1024;
const MAX_FALLBACK_FAILURE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsVersions {
    pub app_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_build: Option<String>,
    pub helper_protocol_version: i64,
    pub os: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsDocument {
    pub schema_version: u32,
    pub exported_at: String,
    pub versions: DiagnosticsVersions,
    pub availability: String,
    pub phase: Phase,
    pub status_line: String,
    pub shows_connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper: Option<HelperStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<KernelStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadbackSample {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper: Option<HelperStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<KernelStatus>,
}

pub struct SnapshotInput {
    pub availability: &'static str,
    pub phase: Phase,
    pub status_line: String,
    pub shows_connected: bool,
    pub helper: Option<HelperStatus>,
    pub kernel: Option<KernelStatus>,
    pub last_error: Option<String>,
    pub samples: Vec<ReadbackSample>,
}

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn current_home() -> Option<String> {
    std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOME").ok().filter(|s| !s.is_empty()))
}

pub fn default_state_dir() -> PathBuf {
    let data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    Path::new(&data).join("Segue")
}

pub fn default_export_dir(home: Option<&str>) -> PathBuf {
    if let Some(home) = home.map(Path::new) {
        for sub in ["Downloads", "Desktop"] {
            let candidate = home.join(sub);
            if candidate.is_dir() {
                return candidate;
            }
        }
        if home.is_dir() {
            return home.to_path_buf();
        }
    }
    std::env::temp_dir()
}

pub fn os_summary() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Best-effort read-only local fallback when `SegueService` cannot answer
/// `diagnostics_read` (service stopped, not installed, or wedged). Never reads
/// config, ticket, or token files and never modifies permissions.
pub fn fallback_collect_from_state_dir(state_dir: &Path) -> DiagnosticsPayload {
    let installed_build = fs::read_to_string(state_dir.join("current"))
        .ok()
        .and_then(|text| {
            let trimmed = text.trim();
            let plain = !trimmed.is_empty()
                && trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                && trimmed != "."
                && trimmed != "..";
            plain.then(|| trimmed.to_owned())
        });

    let last_failures = read_matching(state_dir, MAX_FALLBACK_FAILURE_BYTES, |name| {
        name.ends_with(".last-failure.json")
    });
    let logs = read_matching(&state_dir.join("logs"), MAX_FALLBACK_LOG_BYTES, |name| {
        name.ends_with(".log") || name.ends_with(".log.1")
    });

    DiagnosticsPayload {
        service_version: String::new(),
        installed_build,
        last_failures,
        logs,
        dumps: Vec::new(),
    }
}

fn read_matching(
    dir: &Path,
    max_bytes: usize,
    predicate: impl Fn(&str) -> bool,
) -> Vec<DiagnosticsFile> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_type()
                .is_ok_and(|ft| ft.is_file() && !ft.is_symlink())
        })
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| predicate(n))
        .collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|name| {
            let body = read_bounded_utf8(&dir.join(&name), max_bytes)?;
            Some(DiagnosticsFile { name, body })
        })
        .collect()
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let len = meta.len();
    let cap = max_bytes as u64;
    let offset = len.saturating_sub(cap);
    if offset > 0 {
        file.seek(SeekFrom::Start(offset)).ok()?;
    }
    let mut buf = Vec::with_capacity(len.min(cap) as usize);
    file.take(cap).read_to_end(&mut buf).ok()?;
    let slice = if offset > 0 {
        let mut start = 0;
        while start < buf.len() && (buf[start] & 0b1100_0000) == 0b1000_0000 {
            start += 1;
        }
        &buf[start..]
    } else {
        &buf[..]
    };
    Some(String::from_utf8_lossy(slice).into_owned())
}

#[allow(clippy::too_many_arguments)]
pub fn write_diagnostics_zip(
    product: AppProduct,
    directory: &Path,
    snapshot: SnapshotInput,
    payload: DiagnosticsPayload,
    collection_note: Option<String>,
    now_secs: u64,
    home: Option<&str>,
    secrets: &[&str],
) -> io::Result<PathBuf> {
    if !directory.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "export directory missing",
        ));
    }

    let doc = DiagnosticsDocument {
        schema_version: 1,
        exported_at: iso_timestamp(now_secs),
        versions: DiagnosticsVersions {
            app_version: product.version.to_owned(),
            service_version: (!payload.service_version.is_empty())
                .then_some(payload.service_version),
            installed_build: payload.installed_build,
            helper_protocol_version: PROTOCOL_VERSION,
            os: os_summary(),
        },
        availability: snapshot.availability.to_owned(),
        phase: snapshot.phase,
        status_line: snapshot.status_line,
        shows_connected: snapshot.shows_connected,
        helper: snapshot.helper,
        kernel: snapshot.kernel,
        last_error: snapshot.last_error,
        collection_note,
    };

    let mut status_json = serde_json::to_string_pretty(&doc).map_err(io::Error::other)?;
    status_json.push('\n');
    let mut readbacks_json =
        serde_json::to_string_pretty(&snapshot.samples).map_err(io::Error::other)?;
    readbacks_json.push('\n');

    let mut entries: Vec<(String, String)> = vec![
        ("status.json".to_owned(), status_json),
        ("readbacks.json".to_owned(), readbacks_json),
    ];

    let mut seen_failures: BTreeMap<String, usize> = BTreeMap::new();
    for item in payload.last_failures {
        let safe = ZipStore::safe_file_name(&item.name);
        let n = seen_failures.entry(safe.clone()).or_insert(0);
        *n += 1;
        let path = if *n == 1 {
            format!("last-failures/{safe}")
        } else {
            format!("last-failures/{n}-{safe}")
        };
        entries.push((path, item.body));
    }

    let mut seen_logs: BTreeMap<String, usize> = BTreeMap::new();
    for item in payload.logs {
        let safe = ZipStore::safe_file_name(&item.name);
        let n = seen_logs.entry(safe.clone()).or_insert(0);
        *n += 1;
        let path = if *n == 1 {
            format!("logs/{safe}")
        } else {
            format!("logs/{n}-{safe}")
        };
        entries.push((path, item.body));
    }

    let mut redacted_files: Vec<(String, Vec<u8>)> = entries
        .into_iter()
        .map(|(name, text)| (name, redact(&text, home, secrets, &[]).into_bytes()))
        .collect();

    // Crash dumps are binary and cannot be redacted: the user chose to
    // export them. `dumps.json` lists every dump, including any whose bytes
    // did not fit the service's budget.
    if !payload.dumps.is_empty() {
        let listing: Vec<DiagnosticsDump> = payload
            .dumps
            .iter()
            .map(|d| DiagnosticsDump {
                data: None,
                ..d.clone()
            })
            .collect();
        let mut text = serde_json::to_string_pretty(&listing).map_err(io::Error::other)?;
        text.push('\n');
        redacted_files.push(("dumps.json".to_owned(), text.into_bytes()));
    }
    for dump in payload.dumps {
        let Some(bytes) = dump.data.and_then(|d| BASE64.decode(d).ok()) else {
            continue;
        };
        let name = format!("dumps/{}", ZipStore::safe_file_name(&dump.name));
        if !redacted_files.iter().any(|(n, _)| *n == name) {
            redacted_files.push((name, bytes));
        }
    }

    let archive = ZipStore::archive(&redacted_files, now_secs);
    let filename = format!("{}-diagnostics-{}.zip", product.slug, file_stamp(now_secs));
    let dest = directory.join(filename);
    let tmp = directory.join(format!(
        ".{}-diagnostics-{}-{}.tmp",
        product.slug,
        std::process::id(),
        now_secs
    ));
    fs::write(&tmp, archive)?;
    fs::rename(&tmp, &dest).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(dest)
}

// ---- UTC date formatting (Howard Hinnant civil-from-days) ------------------

#[derive(Clone, Copy)]
struct UtcParts {
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
}

fn utc_parts(epoch_secs: u64) -> UtcParts {
    let days = (epoch_secs / 86_400) as i64;
    let rem = (epoch_secs % 86_400) as u32;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;

    UtcParts {
        year,
        month: m,
        day: d,
        hour,
        minute,
        second,
    }
}

pub fn iso_timestamp(epoch_secs: u64) -> String {
    let p = utc_parts(epoch_secs);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        p.year, p.month, p.day, p.hour, p.minute, p.second
    )
}

pub fn file_stamp(epoch_secs: u64) -> String {
    let p = utc_parts(epoch_secs);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        p.year, p.month, p.day, p.hour, p.minute, p.second
    )
}

// ---- PKZIP STORE writer & reader -------------------------------------------

pub struct ZipStore;

impl ZipStore {
    pub fn safe_file_name(name: &str) -> String {
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        let cleaned: String = base
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if cleaned.is_empty() || cleaned == "." || cleaned == ".." || cleaned.starts_with('.') {
            "log.txt".to_owned()
        } else {
            cleaned
        }
    }

    pub fn archive(files: &[(String, Vec<u8>)], now_secs: u64) -> Vec<u8> {
        let (dos_time, dos_date) = dos_stamp(now_secs);
        let mut locals = Vec::new();
        let mut central = Vec::new();
        let mut count: u16 = 0;

        for (name, bytes) in files {
            let name_bytes = name.as_bytes();
            if name_bytes.len() > usize::from(u16::MAX)
                || u32::try_from(bytes.len()).is_err()
                || count == u16::MAX
            {
                continue;
            }
            let crc = crc32(bytes);
            let offset = locals.len() as u32;
            let len = bytes.len() as u32;
            let name_len = name_bytes.len() as u16;

            // Local file header (0x04034B50)
            push_u32(&mut locals, 0x0403_4B50);
            push_u16(&mut locals, 20);
            push_u16(&mut locals, 0);
            push_u16(&mut locals, 0);
            push_u16(&mut locals, dos_time);
            push_u16(&mut locals, dos_date);
            push_u32(&mut locals, crc);
            push_u32(&mut locals, len);
            push_u32(&mut locals, len);
            push_u16(&mut locals, name_len);
            push_u16(&mut locals, 0);
            locals.extend_from_slice(name_bytes);
            locals.extend_from_slice(bytes);

            // Central directory header (0x02014B50)
            push_u32(&mut central, 0x0201_4B50);
            push_u16(&mut central, 20);
            push_u16(&mut central, 20);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, dos_time);
            push_u16(&mut central, dos_date);
            push_u32(&mut central, crc);
            push_u32(&mut central, len);
            push_u32(&mut central, len);
            push_u16(&mut central, name_len);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u32(&mut central, 0);
            push_u32(&mut central, offset);
            central.extend_from_slice(name_bytes);

            count += 1;
        }

        let central_offset = locals.len() as u32;
        let central_size = central.len() as u32;
        let mut out = locals;
        out.extend_from_slice(&central);

        // End of central directory (0x06054B50)
        push_u32(&mut out, 0x0605_4B50);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        push_u16(&mut out, count);
        push_u16(&mut out, count);
        push_u32(&mut out, central_size);
        push_u32(&mut out, central_offset);
        push_u16(&mut out, 0);
        out
    }

    #[cfg(test)]
    pub fn read(data: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
        let mut offset = 0usize;
        let mut files = BTreeMap::new();
        while offset + 4 <= data.len() {
            let sig = read_u32(data, offset);
            if sig == 0x0201_4B50 || sig == 0x0605_4B50 {
                break;
            }
            if sig != 0x0403_4B50 || offset + 30 > data.len() {
                return Err("bad local header");
            }
            let method = read_u16(data, offset + 8);
            let crc = read_u32(data, offset + 14);
            let comp = read_u32(data, offset + 18) as usize;
            let uncomp = read_u32(data, offset + 22) as usize;
            let name_len = read_u16(data, offset + 26) as usize;
            let extra_len = read_u16(data, offset + 28) as usize;
            let name_start = offset + 30;
            let data_start = name_start + name_len + extra_len;
            if method != 0
                || comp != uncomp
                || name_start + name_len > data.len()
                || data_start + comp > data.len()
            {
                return Err("unsupported entry");
            }
            let name = std::str::from_utf8(&data[name_start..name_start + name_len])
                .map_err(|_| "non-utf8 name")?
                .to_owned();
            let payload = data[data_start..data_start + comp].to_vec();
            if crc32(&payload) != crc {
                return Err("crc mismatch");
            }
            files.insert(name, payload);
            offset = data_start + comp;
        }
        if files.is_empty() && data.len() < 22 {
            return Err("truncated zip");
        }
        Ok(files)
    }
}

fn dos_stamp(now_secs: u64) -> (u16, u16) {
    let p = utc_parts(now_secs);
    let year = (p.year - 1980).clamp(0, 127) as u16;
    let time = ((p.hour as u16) << 11) | ((p.minute as u16) << 5) | ((p.second as u16) / 2);
    let date = (year << 9) | ((p.month as u16) << 5) | (p.day as u16);
    (time, date)
}

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = if (crc & 1) == 1 { 0xEDB8_8320 } else { 0 };
            crc = (crc >> 1) ^ mask;
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[cfg(test)]
fn read_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

#[cfg(test)]
fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

// ---- Redactor --------------------------------------------------------------

const SECRET_KEYS: &[&str] = &[
    "token",
    "authorization",
    "proxy_authorization",
    "refreshtoken",
    "accesstoken",
    "ticket",
    "deviceticket",
    "refresh_token",
    "access_token",
    "device_ticket",
    "password",
    "obfs_password",
    "auth_str",
    "secret",
    "private_key",
    "privatekey",
    "secret_key",
    "secretkey",
    "api_key",
    "apikey",
    "psk",
    "signing_key",
    "signingkey",
];

const KV_SECRET_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "ticket",
    "device_ticket",
    "password",
    "obfs_password",
    "auth_str",
    "secret",
    "private_key",
    "secret_key",
    "api_key",
    "psk",
    "signing_key",
];

pub fn redact(text: &str, home: Option<&str>, secrets: &[&str], peer_addresses: &[&str]) -> String {
    let mut out = text.to_owned();

    let mut sorted_secrets: Vec<&str> = secrets.iter().copied().filter(|s| s.len() >= 8).collect();
    sorted_secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for secret in sorted_secrets {
        out = out.replace(secret, "<redacted>");
    }

    out = redact_private_keys(&out);
    out = redact_keyed_json_secrets(&out);
    out = redact_key_value_secrets(&out);
    out = redact_bearer(&out);
    out = redact_tickets(&out);
    out = redact_jwts(&out);
    if let Some(home) = home {
        out = redact_home(&out, home);
    }
    out = redact_windows_user_profiles(&out);

    let mut peers: Vec<&str> = peer_addresses
        .iter()
        .copied()
        .filter(|p| p.len() >= 3 && (p.contains('.') || p.contains(':')))
        .collect();
    peers.sort_by_key(|p| std::cmp::Reverse(p.len()));
    for peer in peers {
        out = out.replace(peer, "<peer>");
    }
    redact_contextual_peers(&out)
}

fn is_secret_json_key(key: &str) -> bool {
    SECRET_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
}

fn is_secret_kv_key(key: &str) -> bool {
    KV_SECRET_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
}

fn redact_private_keys(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..begin]);
        let after_begin = &rest[begin..];
        let Some(header_end) = after_begin.find("PRIVATE KEY-----") else {
            out.push_str("-----BEGIN ");
            rest = &after_begin["-----BEGIN ".len()..];
            continue;
        };
        let label = &after_begin["-----BEGIN ".len()..header_end];
        if !label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
        {
            out.push_str("-----BEGIN ");
            rest = &after_begin["-----BEGIN ".len()..];
            continue;
        }
        let body_start = header_end + "PRIVATE KEY-----".len();
        let footer = format!("-----END {label}PRIVATE KEY-----");
        if let Some(end_rel) = after_begin[body_start..].find(&footer) {
            out.push_str("<redacted-key>");
            rest = &after_begin[body_start + end_rel + footer.len()..];
        } else {
            out.push_str("<redacted-key>");
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn redact_keyed_json_secrets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let Some(key_end) = scan_json_string(bytes, i + 1) else {
            out.push('"');
            i += 1;
            continue;
        };
        let key = &text[i + 1..key_end];
        let mut j = skip_ascii_ws(bytes, key_end + 1);
        if is_secret_json_key(key) && j < bytes.len() && bytes[j] == b':' {
            j = skip_ascii_ws(bytes, j + 1);
            if j < bytes.len() && bytes[j] == b'"' {
                if let Some(val_end) = scan_json_string(bytes, j + 1) {
                    out.push('"');
                    out.push_str(key);
                    out.push_str("\":\"<redacted>\"");
                    i = val_end + 1;
                    continue;
                }
            }
        }
        out.push_str(&text[i..key_end + 1]);
        i = key_end + 1;
    }
    out
}

fn scan_json_string(bytes: &[u8], mut i: usize) -> Option<usize> {
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

fn skip_ascii_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn redact_key_value_secrets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_is_ident && is_ident_byte(bytes[i]) {
            let mut key_end = i;
            while key_end < bytes.len() && is_ident_byte(bytes[key_end]) {
                key_end += 1;
            }
            let key = &text[i..key_end];
            if is_secret_kv_key(key) {
                let eq = skip_ascii_ws(bytes, key_end);
                if eq < bytes.len() && bytes[eq] == b'=' {
                    let val_start = skip_ascii_ws(bytes, eq + 1);
                    let mut val_end = val_start;
                    while val_end < bytes.len()
                        && !bytes[val_end].is_ascii_whitespace()
                        && !matches!(bytes[val_end], b'"' | b'\'' | b',' | b';' | b'}' | b']')
                    {
                        val_end += 1;
                    }
                    if val_end > val_start {
                        let val = &text[val_start..val_end];
                        if !val.starts_with("<redacted") {
                            out.push_str(key);
                            out.push_str("=<redacted>");
                            i = val_end;
                            continue;
                        }
                    }
                }
            }
            out.push_str(key);
            i = key_end;
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_bearer_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn redact_bearer(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_ident && i + 6 <= bytes.len() && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") {
            let ws_start = i + 6;
            let mut j = ws_start;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j > ws_start {
                let tok_start = j;
                while j < bytes.len() && is_bearer_token_byte(bytes[j]) {
                    j += 1;
                }
                if j - tok_start >= 8 {
                    out.push_str("Bearer <redacted>");
                    i = j;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn redact_tickets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"SGT1.") {
            let p1 = i + 5;
            let mut j = p1;
            while j < bytes.len() && is_b64url_byte(bytes[j]) {
                j += 1;
            }
            if j > p1 && j < bytes.len() && bytes[j] == b'.' {
                let p2 = j + 1;
                let mut k = p2;
                while k < bytes.len() && is_b64url_byte(bytes[k]) {
                    k += 1;
                }
                if k > p2 {
                    out.push_str("<redacted-ticket>");
                    i = k;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_jwts(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_b64 = i > 0 && is_b64url_byte(bytes[i - 1]);
        if !prev_b64 && bytes[i..].starts_with(b"eyJ") {
            let mut j = i;
            while j < bytes.len() && is_b64url_byte(bytes[j]) {
                j += 1;
            }
            if j - i >= 8
                && j + 4 < bytes.len()
                && bytes[j] == b'.'
                && bytes[j + 1..].starts_with(b"eyJ")
            {
                let p2 = j + 1;
                let mut k = p2;
                while k < bytes.len() && is_b64url_byte(bytes[k]) {
                    k += 1;
                }
                if k - p2 >= 8 && k + 1 < bytes.len() && bytes[k] == b'.' {
                    let p3 = k + 1;
                    let mut m = p3;
                    while m < bytes.len() && is_b64url_byte(bytes[m]) {
                        m += 1;
                    }
                    let next_b64 = m < bytes.len() && is_b64url_byte(bytes[m]);
                    if m - p3 >= 8 && !next_b64 {
                        out.push_str("<redacted>");
                        i = m;
                        continue;
                    }
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_home(text: &str, home: &str) -> String {
    let trimmed = home.trim_end_matches(['/', '\\']);
    if trimmed.len() < 2 || trimmed == "/" {
        return text.to_owned();
    }
    let is_win_drive = trimmed.as_bytes().get(1) == Some(&b':');
    let mut out = text.to_owned();
    let json_slash = trimmed.replace('/', "\\/");
    if json_slash != trimmed {
        out = replace_path_prefix(&out, &json_slash, "<home>", is_win_drive);
    }
    let json_backslash = trimmed.replace('\\', "\\\\");
    if json_backslash != trimmed {
        out = replace_path_prefix(&out, &json_backslash, "<home>", true);
    }
    let forward = trimmed.replace('\\', "/");
    if forward != trimmed {
        out = replace_path_prefix(&out, &forward, "<home>", is_win_drive);
    }
    replace_path_prefix(&out, trimmed, "<home>", is_win_drive)
}

fn is_path_boundary(ch: char) -> bool {
    matches!(
        ch,
        '/' | '\\' | '"' | '\'' | ' ' | '\n' | '\r' | '\t' | ',' | '}' | ']' | '%'
    )
}

fn replace_path_prefix(
    text: &str,
    prefix: &str,
    replacement: &str,
    ignore_ascii_case: bool,
) -> String {
    if prefix.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let matched = text
            .get(i..i.saturating_add(prefix.len()))
            .filter(|s| {
                if ignore_ascii_case {
                    s.eq_ignore_ascii_case(prefix)
                } else {
                    *s == prefix
                }
            })
            .map(|_| i + prefix.len());
        if let Some(match_end) = matched {
            let boundary = text[match_end..]
                .chars()
                .next()
                .is_none_or(is_path_boundary);
            if boundary {
                out.push_str(replacement);
                i = match_end;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_windows_user_profiles(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() && i + 2 < bytes.len() && bytes[i + 1] == b':' {
            if let Some(user_start) = match_users_segment(text, i + 2) {
                let mut end = user_start;
                while end < text.len() {
                    let ch = text[end..].chars().next().unwrap();
                    if is_path_boundary(ch) {
                        break;
                    }
                    end += ch.len_utf8();
                }
                if end > user_start {
                    let user = &text[user_start..end];
                    if !user.eq_ignore_ascii_case("Public") && !user.eq_ignore_ascii_case("Default")
                    {
                        out.push_str("<home>");
                        i = end;
                        continue;
                    }
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_users_segment(text: &str, at: usize) -> Option<usize> {
    let rest = text.get(at..)?;
    for prefix in ["\\\\Users\\\\", "\\Users\\", "/Users/"] {
        if rest
            .get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
        {
            return Some(at + prefix.len());
        }
    }
    None
}

fn redact_contextual_peers(text: &str) -> String {
    let out = redact_after_marker(text, "peer", true);
    redact_after_marker(&out, "-->", false)
}

fn redact_after_marker(text: &str, marker: &str, word_boundary: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ident = word_boundary && i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_ident
            && text
                .get(i..i + marker.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(marker))
        {
            let ws_start = i + marker.len();
            let mut j = ws_start;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if !word_boundary || j > ws_start {
                let addr_start = j;
                while j < bytes.len()
                    && (bytes[j].is_ascii_hexdigit() || bytes[j] == b'.' || bytes[j] == b':')
                {
                    j += 1;
                }
                let addr = &text[addr_start..j];
                if !addr.is_empty() && (addr.contains('.') || addr.contains(':')) {
                    out.push_str(&text[i..addr_start]);
                    out.push_str("<peer>");
                    i = j;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_known_vector_and_epoch_zero_formats_utc() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(iso_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(file_stamp(0), "19700101T000000Z");
    }

    #[test]
    fn zip_archive_round_trips_and_scrubs_secrets() {
        let dir = std::env::temp_dir().join(format!("segue-win-zip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let jwt = [
            "eyJ0eXAiOiJKV1QifQ",
            "eyJzdWIiOiJleGFtcGxlIn0",
            "sig_0123456789abcdef",
        ]
        .join(".");
        let pem = [
            &format!("-----BEGIN {}-----", "PRIVATE KEY"),
            "synthetic-private-key-material",
            &format!("-----END {}-----", "PRIVATE KEY"),
        ]
        .join("\n");
        let snapshot = SnapshotInput {
            availability: "ready",
            phase: Phase::Failed,
            status_line: "内核服务异常".to_owned(),
            shows_connected: false,
            helper: None,
            kernel: None,
            last_error: Some(format!(
                "Bearer 0123456789abcdef C:\\Users\\alice\\Segue {jwt}"
            )),
            samples: Vec::new(),
        };
        let payload = DiagnosticsPayload {
            service_version: "0.1.0".to_owned(),
            installed_build: Some("2026.12.10-1".to_owned()),
            last_failures: vec![DiagnosticsFile {
                name: "service.last-failure.json".to_owned(),
                body: r#"{"daemon":"service","stage":"converge","reason":"guard_port_taken","at":1700000000}"#.to_owned(),
            }],
            logs: vec![DiagnosticsFile {
                name: "service.stderr.log".to_owned(),
                body: format!(
                    r#"{{"private_key":"secret-key","token":"secret-tok"}} api_key=sk_secret_123 SGT1.eyJ2IjoxfQ.sig_secret {pem}"#
                ),
            }],
            dumps: vec![
                DiagnosticsDump {
                    name: "SegueService.exe.900.dmp".to_owned(),
                    process: "SegueService".to_owned(),
                    at: 1_700_000_300,
                    size: 6,
                    exception: Some("0xc0000409".to_owned()),
                    data: Some(BASE64.encode(b"MDMP\xff\x00")),
                },
                DiagnosticsDump {
                    name: "segue-kernel.exe.4242.dmp".to_owned(),
                    process: "segue-kernel".to_owned(),
                    at: 1_700_000_100,
                    size: 9 << 20,
                    exception: Some("0xc0000005".to_owned()),
                    data: None,
                },
            ],
        };

        let path = write_diagnostics_zip(
            AppProduct::default(),
            &dir,
            snapshot,
            payload,
            None,
            0,
            Some(r"C:\Users\alice"),
            &[],
        )
        .unwrap();
        assert_eq!(
            path.file_name().unwrap().to_str().unwrap(),
            "segue-diagnostics-19700101T000000Z.zip"
        );
        let raw_zip = fs::read(&path).unwrap();
        assert_eq!(&raw_zip[..4], &[0x50, 0x4B, 0x03, 0x04]);
        let entries = ZipStore::read(&raw_zip).unwrap();

        let status: DiagnosticsDocument = serde_json::from_slice(&entries["status.json"]).unwrap();
        assert_eq!(status.versions.app_version, "0.1.0");
        assert_eq!(status.versions.service_version.as_deref(), Some("0.1.0"));
        assert_eq!(
            status.versions.installed_build.as_deref(),
            Some("2026.12.10-1")
        );
        assert_eq!(status.versions.helper_protocol_version, 1);
        assert!(entries.contains_key("readbacks.json"));
        assert!(entries.contains_key("last-failures/service.last-failure.json"));

        assert_eq!(
            entries["dumps/SegueService.exe.900.dmp"], b"MDMP\xff\x00",
            "dump bytes are copied unchanged"
        );
        assert!(!entries.contains_key("dumps/segue-kernel.exe.4242.dmp"));
        let listing: Vec<DiagnosticsDump> = serde_json::from_slice(&entries["dumps.json"]).unwrap();
        assert_eq!(listing.len(), 2);
        assert!(listing.iter().all(|d| d.data.is_none()));

        for (name, bytes) in &entries {
            if name.starts_with("dumps/") {
                continue;
            }
            let body = std::str::from_utf8(bytes).unwrap();
            for secret in [
                "0123456789abcdef",
                "alice",
                &jwt,
                "synthetic-private-key-material",
                "secret-key",
                "secret-tok",
                "sk_secret_123",
                "sig_secret",
            ] {
                assert!(!body.contains(secret), "{name} leaked {secret}: {body}");
            }
        }
        let log_body = std::str::from_utf8(&entries["logs/service.stderr.log"]).unwrap();
        assert!(log_body.contains("<redacted-key>"), "{log_body}");
        assert!(log_body.contains("<redacted-ticket>"), "{log_body}");
        assert!(log_body.contains("api_key=<redacted>"), "{log_body}");

        let _ = fs::remove_dir_all(&dir);
    }
}
