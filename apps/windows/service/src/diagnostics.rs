//! Service-side log opening and redacted diagnostics collection (rule 5).
//!
//! `%ProgramData%\Segue` is restricted to `SYSTEM` and `Administrators`, so the
//! unprivileged tray app requests logs and `*.last-failure.json` over
//! `\\.\pipe\segue-service` (`diagnostics_read`). Every file is scrubbed here
//! before crossing the pipe, and credential/config files (`kernel.json`,
//! `control.json`, `device.ticket`, `allowed-sid`, `ai-lock.intent`) are never
//! read into the payload.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use serde::Deserialize;

use crate::paths::Paths;
use crate::protocol::{DiagnosticsBody, DiagnosticsFile};

/// Rotate threshold when a daemon opens its stdout/stderr log at startup.
pub const LOG_ROTATE_BYTES: u64 = 1 << 20;
/// Maximum tail read from `kernel.stderr.log` for `KernelReport.last_stderr`.
pub const STDERR_TAIL_BYTES: usize = 2 * 1024;
/// Maximum tail per log file in `diagnostics_read`.
pub const MAX_PER_LOG_BYTES: usize = 64 * 1024;
/// Maximum combined log bytes in `diagnostics_read`, keeping the single-line
/// JSON reply well inside the UI pipe's 1 MiB ceiling.
pub const MAX_TOTAL_LOG_BYTES: usize = 512 * 1024;
const MAX_LAST_FAILURE_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
struct ControlTokenOnly {
    token: String,
}

/// Opens `path` for appending, rotating `path` to `path.1` when it has reached
/// [`LOG_ROTATE_BYTES`]. On Windows `OpenOptions::append` opens with
/// `FILE_APPEND_DATA` and `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`,
/// so concurrent diagnostics reads succeed while the service writes.
pub fn open_log_append(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::metadata(path).is_ok_and(|m| m.len() >= LOG_ROTATE_BYTES) {
        let mut rotated = path.as_os_str().to_os_string();
        rotated.push(".1");
        let _ = fs::remove_file(&rotated);
        let _ = fs::rename(path, &rotated);
    }
    OpenOptions::new().create(true).append(true).open(path)
}

/// One timestamped line on standard output, which the service host sends to
/// `%ProgramData%\Segue\logs\<daemon>.stdout.log`, so an exported
/// diagnostics bundle shows what the daemon did and when.
pub fn event(message: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    println!("{} {message}", utc_stamp(now));
}

/// `YYYY-MM-DDTHH:MM:SSZ` for seconds since the Unix epoch.
pub fn utc_stamp(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs = epoch_secs % 86_400;
    // Days to civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}

/// Redacted tail of `path` (up to [`STDERR_TAIL_BYTES`]), or `None` when the
/// file is missing or whitespace-only.
pub fn redacted_stderr_tail(path: &Path) -> Option<String> {
    let text = read_bounded_utf8(path, STDERR_TAIL_BYTES)?;
    if text.trim().is_empty() {
        return None;
    }
    Some(segue_helper::redact(&text, None, &[], &[]))
}

/// Collects redacted logs, `*.last-failure.json` records, and installed version
/// facts from `paths` without touching machine state.
pub fn collect(paths: &Paths) -> DiagnosticsBody {
    let control_secret = local_control_secret(paths);
    let secrets: Vec<&str> = control_secret.as_deref().into_iter().collect();

    let mut last_failures = Vec::new();
    for (name, body) in read_matching_files(paths.state_dir(), MAX_LAST_FAILURE_BYTES, |name| {
        name.ends_with(".last-failure.json")
    }) {
        last_failures.push(DiagnosticsFile {
            name,
            body: segue_helper::redact(&body, None, &secrets, &[]),
        });
    }

    // The last update/install result, for telemetry. Fixed fields only;
    // `detail` is redacted like everything else.
    if let Some(body) = read_bounded_utf8(
        &paths.state_dir().join("update").join("result.json"),
        MAX_LAST_FAILURE_BYTES,
    ) {
        last_failures.push(DiagnosticsFile {
            name: "update.result.json".to_owned(),
            body: segue_helper::redact(&body, None, &secrets, &[]),
        });
    }

    // Current `.log` files take priority over `.log.1` backups inside the
    // total pipe reply budget.
    let mut raw_logs = read_matching_files(&paths.logs_dir(), MAX_PER_LOG_BYTES, |name| {
        name.ends_with(".log") || name.ends_with(".log.1")
    });
    raw_logs.sort_by(|(a, _), (b, _)| {
        let a_backup = a.ends_with(".1");
        let b_backup = b.ends_with(".1");
        a_backup.cmp(&b_backup).then_with(|| a.cmp(b))
    });

    let mut logs = Vec::new();
    let mut remaining = MAX_TOTAL_LOG_BYTES;
    for (name, body) in raw_logs {
        if remaining == 0 {
            break;
        }
        let redacted = segue_helper::redact(&body, None, &secrets, &[]);
        let clipped = utf8_tail(&redacted, remaining);
        remaining = remaining.saturating_sub(clipped.len());
        logs.push(DiagnosticsFile {
            name,
            body: clipped.to_owned(),
        });
    }

    DiagnosticsBody {
        service_version: env!("CARGO_PKG_VERSION").to_owned(),
        installed_build: paths.installed_build(),
        last_failures,
        logs,
    }
}

fn local_control_secret(paths: &Paths) -> Option<String> {
    let bytes = fs::read(paths.control_token()).ok()?;
    let parsed: ControlTokenOnly = serde_json::from_slice(&bytes).ok()?;
    (parsed.token.len() >= 8).then_some(parsed.token)
}

fn read_matching_files(
    dir: &Path,
    max_bytes: usize,
    predicate: impl Fn(&str) -> bool,
) -> Vec<(String, String)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_type()
                .is_ok_and(|ft| ft.is_file() && !ft.is_symlink())
        })
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| predicate(name))
        .collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|name| {
            let body = read_bounded_utf8(&dir.join(&name), max_bytes)?;
            Some((name, body))
        })
        .collect()
}

pub fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Option<String> {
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

fn utf8_tail(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len() - max_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_stamp_formats_leap_days_and_century_edges() {
        assert_eq!(utc_stamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_stamp(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_stamp(1_796_877_835), "2026-12-10T04:43:55Z");
        assert_eq!(utc_stamp(4_107_542_399), "2100-02-28T23:59:59Z");
    }

    #[test]
    fn open_log_append_rotates_once_past_one_mib() {
        let dir = std::env::temp_dir().join(format!("segue-log-rot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log = dir.join("logs").join("service.stderr.log");
        fs::create_dir_all(log.parent().unwrap()).unwrap();
        fs::write(&log, vec![b'a'; LOG_ROTATE_BYTES as usize]).unwrap();

        {
            use std::io::Write;
            let mut f = open_log_append(&log).unwrap();
            writeln!(f, "fresh line").unwrap();
        }
        assert_eq!(fs::read_to_string(&log).unwrap(), "fresh line\n");
        assert_eq!(
            fs::metadata(dir.join("logs").join("service.stderr.log.1"))
                .unwrap()
                .len(),
            LOG_ROTATE_BYTES
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
