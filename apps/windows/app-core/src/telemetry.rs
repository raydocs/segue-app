//! Automatic telemetry (`docs/design/telemetry.md`), the Windows half of the
//! macOS `TelemetryReporter`.
//!
//! Events carry closed-set codes and a few allowlisted attributes, never
//! free text: no domains, URLs, DNS names, traffic, IP addresses, emails or
//! paths. [`Telemetry::record`] only appends to a bounded queue in
//! `%LOCALAPPDATA%\Segue\telemetry-queue.json`; a background loop posts
//! batches to `POST /api/v1/telemetry` through the account's
//! [`crate::cloud::CloudTransport`], so the same `cloud.json` failover (6 s
//! per entry) applies and nothing ever waits on the network. Turning the
//! switch off deletes the queue and stops recording.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::protocol::DiagnosticsDump;

pub const QUEUE_FILE: &str = "telemetry-queue.json";
pub const SETTINGS_FILE: &str = "settings.json";
pub const RUNNING_MARKER: &str = "app.running";
pub const MAX_QUEUED: usize = 500;
pub const MAX_BATCH: usize = 100;
pub const FLUSH_INTERVAL: Duration = Duration::from_secs(60);
pub const HEALTH_INTERVAL: Duration = Duration::from_secs(30 * 60);
/// The same error or refusal code is recorded at most once in this window.
pub const REPEAT_WINDOW_SECS: u64 = 10 * 60;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub at: u64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub attrs: BTreeMap<String, Value>,
}

impl Event {
    pub fn new(kind: &str) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            at: crate::account::unix_now(),
            kind: kind.to_owned(),
            code: None,
            step: None,
            outcome: None,
            duration_ms: None,
            attrs: BTreeMap::new(),
        }
    }

    pub fn code(mut self, code: &str) -> Self {
        self.code = Some(token(code));
        self
    }

    pub fn step(mut self, step: &str) -> Self {
        self.step = Some(token(step));
        self
    }

    pub fn outcome(mut self, outcome: &str) -> Self {
        self.outcome = Some(token(outcome));
        self
    }

    pub fn duration(mut self, d: Duration) -> Self {
        self.duration_ms = Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self
    }

    pub fn at(mut self, at: u64) -> Self {
        self.at = at;
        self
    }

    pub fn flag(mut self, key: &str, value: bool) -> Self {
        self.attrs.insert(key.to_owned(), Value::Bool(value));
        self
    }

    pub fn int(mut self, key: &str, value: i64) -> Self {
        self.attrs.insert(key.to_owned(), json!(value));
        self
    }

    pub fn tag(mut self, key: &str, value: &str) -> Self {
        self.attrs
            .insert(key.to_owned(), Value::String(token(value)));
        self
    }
}

/// A closed-set code as the cloud accepts it: `[A-Za-z0-9_.-]`, at most 64
/// characters. Anything else becomes `_`; a dotted quad becomes `redacted`.
pub fn token(raw: &str) -> String {
    let out: String = raw
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        return "unknown".into();
    }
    let parts: Vec<&str> = out.split('.').collect();
    if parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        return "redacted".into();
    }
    out
}

/// Builds and versions sent with every batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metadata {
    pub app_version: String,
    pub app_build: Option<String>,
    pub service_build: Option<String>,
    pub os_version: String,
}

impl Metadata {
    /// This process: the build folder `Segue.exe` runs from, and the
    /// Windows version from the registry.
    pub fn current(service_build: Option<String>) -> Self {
        let app_build = std::env::current_exe()
            .ok()
            .and_then(|exe| crate::update::installed_location(&exe))
            .map(|(build, _)| build.to_string());
        Self {
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            app_build,
            service_build,
            os_version: os_version(),
        }
    }

    fn body(&self, events: &[Event]) -> Value {
        json!({
            "platform": "windows",
            "app_version": self.app_version,
            "app_build": self.app_build.as_deref().map(token),
            "helper_build": self.service_build.as_deref().map(token),
            // The kernel ships in the service's build folder (bin\<build>\).
            "kernel_build": self.service_build.as_deref().map(token),
            "os_version": self.os_version,
            "events": events,
        })
    }
}

#[cfg(windows)]
fn os_version() -> String {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    let read = |name: &str| -> Option<String> {
        let key: Vec<u16> = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\0"
            .encode_utf16()
            .collect();
        let value: Vec<u16> = format!("{name}\0").encode_utf16().collect();
        let mut buf = [0u16; 128];
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: valid NUL-terminated names and a buffer of `len` bytes.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        (rc == 0).then(|| {
            let chars = (len as usize / 2).saturating_sub(1);
            String::from_utf16_lossy(&buf[..chars.min(buf.len())])
        })
    };
    let display = read("DisplayVersion").unwrap_or_default();
    let build = read("CurrentBuildNumber").unwrap_or_default();
    clean_version(&format!("Windows {display} (Build {build})"))
}

#[cfg(not(windows))]
fn os_version() -> String {
    clean_version(&format!(
        "{} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    ))
}

/// What the cloud takes as a version: printable ASCII from a small set.
fn clean_version(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || " _.,()+-".contains(*c))
        .take(96)
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QueueFile {
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub dropped: u64,
}

impl QueueFile {
    fn push(&mut self, event: Event) {
        self.events.push(event);
        if self.events.len() > MAX_QUEUED {
            let extra = self.events.len() - MAX_QUEUED;
            self.dropped += extra as u64;
            self.events.drain(..extra);
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Settings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    telemetry: Option<bool>,
    #[serde(default)]
    seen_failures: BTreeMap<String, u64>,
    #[serde(default)]
    seen_update_at: Option<u64>,
    /// Crash dumps already reported, by file name, with their time.
    #[serde(default)]
    seen_dumps: BTreeMap<String, u64>,
}

struct Inner {
    queue: QueueFile,
    settings: Settings,
    last_seen: HashMap<String, u64>,
}

pub struct Telemetry {
    dir: Option<PathBuf>,
    inner: Mutex<Inner>,
}

/// `%LOCALAPPDATA%\Segue`, beside `account.json`.
pub fn default_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Segue"))
}

fn read_json<T: for<'de> Deserialize<'de> + Default>(path: Option<PathBuf>) -> T {
    path.and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_json(path: Option<PathBuf>, value: &impl Serialize) {
    let Some(path) = path else { return };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(bytes) = serde_json::to_vec(value) else {
        return;
    };
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, bytes).is_ok() && std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

impl Telemetry {
    /// `dir` None keeps everything in memory (tests, no profile).
    pub fn new(dir: Option<PathBuf>) -> Self {
        let queue = read_json(dir.as_ref().map(|d| d.join(QUEUE_FILE)));
        let settings = read_json(dir.as_ref().map(|d| d.join(SETTINGS_FILE)));
        Self {
            dir,
            inner: Mutex::new(Inner {
                queue,
                settings,
                last_seen: HashMap::new(),
            }),
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("telemetry lock")
    }

    fn file(&self, name: &str) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join(name))
    }

    pub fn enabled(&self) -> bool {
        self.inner().settings.telemetry.unwrap_or(true)
    }

    /// The settings switch. Off drops what is queued.
    pub fn set_enabled(&self, on: bool) {
        let mut inner = self.inner();
        inner.settings.telemetry = Some(on);
        write_json(self.file(SETTINGS_FILE), &inner.settings);
        if !on {
            inner.queue = QueueFile::default();
            write_json(self.file(QUEUE_FILE), &inner.queue);
        }
    }

    #[cfg(test)]
    pub fn queued(&self) -> Vec<Event> {
        self.inner().queue.events.clone()
    }

    /// Appends to the queue. Never touches the network.
    pub fn record(&self, event: Event) {
        let mut inner = self.inner();
        if !inner.settings.telemetry.unwrap_or(true) {
            return;
        }
        if event.kind == "error" || event.kind == "refusal" {
            let key = format!("{}:{}", event.kind, event.code.as_deref().unwrap_or(""));
            if inner
                .last_seen
                .get(&key)
                .is_some_and(|seen| event.at.saturating_sub(*seen) < REPEAT_WINDOW_SECS)
            {
                return;
            }
            inner.last_seen.insert(key, event.at);
        }
        inner.queue.push(event);
        write_json(self.file(QUEUE_FILE), &inner.queue);
    }

    /// Sends what is queued, oldest first, `MAX_BATCH` at a time, through
    /// `send` (which posts one batch body). Stops at the first failure and
    /// keeps that batch. Blocking: run it on the blocking pool.
    pub fn flush(&self, meta: &Metadata, send: &dyn Fn(Value) -> bool) -> usize {
        let mut sent = 0;
        loop {
            let batch: Vec<Event> = {
                let inner = self.inner();
                if !inner.settings.telemetry.unwrap_or(true) {
                    return sent;
                }
                inner.queue.events.iter().take(MAX_BATCH).cloned().collect()
            };
            if batch.is_empty() || !send(meta.body(&batch)) {
                return sent;
            }
            let ids: std::collections::HashSet<&str> =
                batch.iter().map(|e| e.id.as_str()).collect();
            let mut inner = self.inner();
            inner.queue.events.retain(|e| !ids.contains(e.id.as_str()));
            write_json(self.file(QUEUE_FILE), &inner.queue);
            sent += batch.len();
        }
    }

    /// Adds the count of events the bounded queue dropped to a health event.
    pub fn take_dropped(&self, mut health: Event) -> Event {
        let mut inner = self.inner();
        if inner.queue.dropped > 0 {
            health = health.int("telemetry_dropped", inner.queue.dropped as i64);
            inner.queue.dropped = 0;
        }
        health
    }

    /// Launch: a marker still present means the last run did not exit
    /// cleanly. Leaves a fresh one for this run.
    pub fn take_unclean_exit(&self) -> Option<Event> {
        let marker = self.file(RUNNING_MARKER)?;
        let existed = marker.exists();
        if let Some(parent) = marker.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&marker, crate::account::unix_now().to_string());
        existed.then(|| {
            Event::new("crash")
                .code("unclean_exit")
                .tag("process", "Segue")
        })
    }

    pub fn clear_running_marker(&self) {
        if let Some(marker) = self.file(RUNNING_MARKER) {
            let _ = std::fs::remove_file(marker);
        }
    }

    /// New service last-failure records and update results, from the
    /// service's `diagnostics_read` (the state folder is not user-readable).
    /// Each is reported once.
    pub fn note_service_records(&self, files: &[(String, String)]) -> Vec<Event> {
        #[derive(Deserialize)]
        struct Failure {
            daemon: String,
            stage: String,
            reason: String,
            at: u64,
        }
        #[derive(Deserialize)]
        struct UpdateResult {
            build: String,
            #[serde(default)]
            previous_build: Option<String>,
            stage: String,
            code: String,
            #[serde(default)]
            failed_stage: Option<String>,
            at: u64,
        }
        let mut out = Vec::new();
        let mut inner = self.inner();
        for (name, body) in files {
            if name == UPDATE_RESULT_NAME {
                let Ok(r) = serde_json::from_str::<UpdateResult>(body) else {
                    continue;
                };
                if inner.settings.seen_update_at == Some(r.at)
                    || matches!(r.code.as_str(), "in_progress" | "step_done")
                {
                    continue;
                }
                inner.settings.seen_update_at = Some(r.at);
                let kind = if r.stage == "repair" {
                    "repair"
                } else if r.previous_build.is_none() {
                    "install"
                } else {
                    "update"
                };
                let outcome = match r.code.as_str() {
                    "ok" => "success",
                    "noop" => "noop",
                    "rolled_back" => "rollback",
                    _ => "failure",
                };
                let mut event = Event::new(kind)
                    .at(r.at)
                    .outcome(outcome)
                    .step(r.failed_stage.as_deref().unwrap_or(&r.stage))
                    .tag("to_build", &r.build);
                if outcome != "success" && outcome != "noop" {
                    event = event.code(&r.code);
                }
                if let Some(prev) = &r.previous_build {
                    event = event.tag("from_build", prev);
                }
                out.push(event);
            } else if name.ends_with(".last-failure.json") {
                let Ok(f) = serde_json::from_str::<Failure>(body) else {
                    continue;
                };
                if inner.settings.seen_failures.get(&f.daemon) == Some(&f.at) {
                    continue;
                }
                inner.settings.seen_failures.insert(f.daemon.clone(), f.at);
                let kind = if f.stage == "watchdog" {
                    "watchdog"
                } else {
                    "last_failure"
                };
                out.push(
                    Event::new(kind)
                        .at(f.at)
                        .code(&f.reason)
                        .step(&f.stage)
                        .tag("daemon", &f.daemon)
                        .tag("stage", &f.stage)
                        .tag("reason", &f.reason),
                );
            }
        }
        write_json(self.file(SETTINGS_FILE), &inner.settings);
        drop(inner);
        for event in &out {
            self.record(event.clone());
        }
        out
    }
}

impl Telemetry {
    /// A `crash` event for each Windows Error Reporting dump the service
    /// lists that was not reported yet: the process and the exception code
    /// only. The dump itself never leaves the machine except in a zip the
    /// user exports.
    pub fn note_crash_dumps(&self, dumps: &[DiagnosticsDump]) -> Vec<Event> {
        let mut out = Vec::new();
        let mut inner = self.inner();
        let mut seen = BTreeMap::new();
        for dump in dumps {
            if inner.settings.seen_dumps.get(&dump.name) != Some(&dump.at) {
                out.push(
                    Event::new("crash")
                        .at(dump.at)
                        .code(dump.exception.as_deref().unwrap_or("no_exception_record"))
                        .tag("process", &dump.process)
                        .tag("source", "wer"),
                );
            }
            seen.insert(dump.name.clone(), dump.at);
        }
        if seen == inner.settings.seen_dumps {
            return out;
        }
        // Only what the service still lists, so the map stays small.
        inner.settings.seen_dumps = seen;
        write_json(self.file(SETTINGS_FILE), &inner.settings);
        drop(inner);
        for event in &out {
            self.record(event.clone());
        }
        out
    }
}

/// The name `diagnostics_read` gives `%ProgramData%\Segue\update\result.json`.
pub const UPDATE_RESULT_NAME: &str = "update.result.json";

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("segue-telemetry-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn codes_cannot_carry_paths_addresses_or_emails() {
        assert_eq!(token(r"C:\Users\example\x"), "C__Users_example_x");
        assert_eq!(token("user@example.com"), "user_example.com");
        assert_eq!(token("203.0.113.7"), "redacted");
        assert_eq!(token("intent_write_failed"), "intent_write_failed");
        assert_eq!(
            clean_version("Windows 24H2 (Build 26100)"),
            "Windows 24H2 (Build 26100)"
        );
    }

    #[test]
    fn failed_batches_stay_queued_and_the_switch_drops_everything() {
        let dir = temp_dir("queue");
        let t = Telemetry::new(Some(dir.clone()));
        t.record(Event::new("refusal").code("intent_write_failed"));
        t.record(Event::new("refusal").code("intent_write_failed"));
        t.record(
            Event::new("connect")
                .outcome("success")
                .duration(Duration::from_millis(2100)),
        );
        assert_eq!(t.queued().len(), 2, "a repeat inside the window is skipped");

        assert_eq!(t.flush(&Metadata::default(), &|_| false), 0);
        assert_eq!(
            Telemetry::new(Some(dir.clone())).queued().len(),
            2,
            "kept on disk"
        );

        let bodies = Mutex::new(Vec::new());
        let sent = t.flush(&Metadata::default(), &|body| {
            bodies.lock().unwrap().push(body);
            true
        });
        assert_eq!(sent, 2);
        let body = &bodies.lock().unwrap()[0];
        assert_eq!(body["platform"], "windows");
        assert_eq!(body["events"][0]["code"], "intent_write_failed");
        assert_eq!(body["events"][1]["duration_ms"], 2100);

        t.record(Event::new("error").code("service_transport"));
        t.set_enabled(false);
        t.record(Event::new("error").code("other"));
        assert!(t.queued().is_empty());
        assert!(!Telemetry::new(Some(dir.clone())).enabled());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_queue_is_bounded_and_reports_what_it_dropped() {
        let t = Telemetry::new(None);
        for i in 0..(MAX_QUEUED + 3) {
            t.record(Event::new("health").int("attempts", i as i64));
        }
        assert_eq!(t.queued().len(), MAX_QUEUED);
        let health = t.take_dropped(Event::new("health"));
        assert_eq!(health.attrs["telemetry_dropped"], 3);
    }

    #[test]
    fn service_records_and_update_results_are_reported_once() {
        let dir = temp_dir("records");
        let t = Telemetry::new(Some(dir.clone()));
        let files = vec![
            (
                "service.last-failure.json".to_owned(),
                r#"{"daemon":"service","stage":"watchdog","reason":"kernel_reconnect_timeout","at":1767225600}"#.to_owned(),
            ),
            (
                UPDATE_RESULT_NAME.to_owned(),
                r#"{"build":"42","previous_build":"41","stage":"rollback","code":"rolled_back","failed_stage":"verify_health","detail":"C:\\Users\\example","at":1767225700}"#.to_owned(),
            ),
        ];
        let first = t.note_service_records(&files);
        let summary: Vec<String> = first
            .iter()
            .map(|e| {
                format!(
                    "{}:{}:{}:{}",
                    e.kind,
                    e.code.as_deref().unwrap_or(""),
                    e.step.as_deref().unwrap_or(""),
                    e.outcome.as_deref().unwrap_or("")
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                "watchdog:kernel_reconnect_timeout:watchdog:",
                "update:rolled_back:verify_health:rollback",
            ]
        );
        assert!(!serde_json::to_string(&first).unwrap().contains("example"));
        assert!(Telemetry::new(Some(dir.clone()))
            .note_service_records(&files)
            .is_empty());

        assert!(t.take_unclean_exit().is_none());
        assert_eq!(
            t.take_unclean_exit().unwrap().code.as_deref(),
            Some("unclean_exit")
        );
        t.clear_running_marker();
        assert!(t.take_unclean_exit().is_none());

        let dump = |name: &str, process: &str, at: u64, exception: Option<&str>| DiagnosticsDump {
            name: name.to_owned(),
            process: process.to_owned(),
            at,
            size: 4096,
            exception: exception.map(str::to_owned),
            data: None,
        };
        let first = vec![
            dump(
                "SegueService.exe.900.dmp",
                "SegueService",
                1_767_225_800,
                Some("0xc0000409"),
            ),
            dump(
                "segue-kernel.exe.42.dmp",
                "segue-kernel",
                1_767_225_750,
                None,
            ),
        ];
        let crashes: Vec<String> = t
            .note_crash_dumps(&first)
            .iter()
            .map(|e| {
                format!(
                    "{}:{}:{}:{}",
                    e.kind,
                    e.code.as_deref().unwrap_or(""),
                    e.attrs["process"],
                    e.at
                )
            })
            .collect();
        assert_eq!(
            crashes,
            [
                r#"crash:0xc0000409:"SegueService":1767225800"#,
                r#"crash:no_exception_record:"segue-kernel":1767225750"#,
            ]
        );
        assert!(!serde_json::to_string(&t.queued()).unwrap().contains(".dmp"));
        // Reported once, across restarts; a rewritten dump of the same name is new.
        let reopened = Telemetry::new(Some(dir.clone()));
        assert!(reopened.note_crash_dumps(&first).is_empty());
        let rewritten = [dump(
            "SegueService.exe.900.dmp",
            "SegueService",
            1_767_229_000,
            Some("0xc0000005"),
        )];
        assert_eq!(reopened.note_crash_dumps(&rewritten).len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
