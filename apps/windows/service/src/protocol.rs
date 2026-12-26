//! The pipe envelopes. Same JSON as the macOS helper socket and release
//! socket (`apps/macos/Sources/SegueHelperProtocol`): one object per line,
//! `version` 1, a `kind`, and exactly the one body that kind needs. Tests
//! decode the macOS fixtures in place.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use segue_helper::{AiLayer, ArmIntent, Conflict, DisarmReason, DnsMode, RefusalCode};

pub const PROTOCOL_VERSION: i64 = 1;
/// A request line longer than this is refused unread. `install_bundle`
/// carries up to 2 MiB of kernel config and 8 MiB of policy.
pub const MAX_LINE_BYTES: usize = 12 * 1024 * 1024;

/// How an egress endpoint is dialled. A Hysteria 2 node needs UDP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressTransport {
    #[default]
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Egress {
    pub ip: String,
    pub port: u16,
    /// Absent means TCP.
    #[serde(default)]
    pub transport: EgressTransport,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ArmEvidence {
    pub policy_version: Option<u64>,
    pub posture: String,
}

/// `arm` body. The service fences on `generation` and `intent`; the other
/// fields are the macOS contract and are accepted so one app build talks to
/// both platforms.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ArmBody {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i64,
    pub generation: u64,
    pub intent: ArmIntent,
    pub anchor_revision: u64,
    pub manifest_digest: String,
    pub egress: Vec<Egress>,
    /// utun names on macOS; unused on Windows.
    #[serde(default)]
    pub exit_ifaces: Vec<String>,
    pub strict: bool,
    pub evidence: ArmEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DisarmBody {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i64,
    pub generation: u64,
    pub intent: DisarmReason,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct InstallBundle {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i64,
    pub kernel_config_json: String,
    pub policy_bundle_json: String,
    pub device_ticket: String,
    pub ai_lock_extra_text: String,
}

impl std::fmt::Debug for InstallBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "InstallBundle(kernel_config: {} bytes, policy: {} bytes, ticket: <redacted>, extra: {} bytes)",
            self.kernel_config_json.len(),
            self.policy_bundle_json.len(),
            self.ai_lock_extra_text.len()
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SelectExit {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i64,
    pub exit: String,
}

/// Wait until the status differs from the one the app already has.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StatusWait {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i64,
    /// [`status_digest`] of the last status line the app applied; empty for none.
    pub since: String,
    /// How long to hold the call when nothing changes; capped at
    /// [`STATUS_WAIT_MAX_MS`].
    #[serde(rename = "timeoutMs")]
    pub timeout_ms: u64,
}

pub const STATUS_WAIT_MAX_MS: u64 = 120_000;

/// `update_run`: run the downloaded SegueSetup as SYSTEM, without a UAC
/// prompt (`docs/design/windows.md` §4.4). Nothing here is trusted: the
/// service checks the release against its own keys, copies the bytes out of
/// the handle into a folder only SYSTEM and Administrators can write, and
/// checks the sha256 and Authenticode publisher of that copy.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRun {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i64,
    /// The signed release envelope as the feed served it.
    pub release: String,
    /// A handle, valid in the caller's process, to the downloaded setup
    /// opened for reading. The service duplicates it out of the caller, so
    /// SYSTEM reads only a file the user could already read and never opens
    /// a path the caller chose.
    #[serde(default)]
    pub setup_handle: u64,
    /// The downloaded installer where handles do not cross processes: macOS,
    /// for another product's service. `SegueService` ignores it.
    #[serde(default)]
    pub setup_path: Option<String>,
}

/// The `update_started` reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStarted {
    pub build: u64,
    /// A handle, valid in the caller's process, to the setup process with
    /// only `SYNCHRONIZE` and `PROCESS_QUERY_LIMITED_INFORMATION`: enough to
    /// wait for it and read its exit code.
    pub process_handle: u64,
}

/// Hex SHA-256 of one reply line without its newline. The app sends it back
/// as `status_wait.since`.
pub fn status_digest(line: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    Sha256::digest(line)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Arm(ArmBody),
    Disarm(DisarmBody),
    StatusRead,
    /// `status_read` that answers only once the status changed or the wait
    /// ran out; the service host serves it from its status feed.
    StatusWait(StatusWait),
    /// `include_dumps: true` (top level, beside `kind`) also sends the bytes
    /// of the newest crash dumps the caller may read (`DumpReader`); without
    /// it only their names and exception codes.
    DiagnosticsRead {
        dumps: bool,
    },
    /// Dev only: stop the kernel without releasing the layer.
    KernelPause,
    InstallBundle(InstallBundle),
    SelectExit(SelectExit),
    /// Served by the service host, which knows the caller's process.
    UpdateRun(UpdateRun),
}

const BODY_KEYS: [&str; 10] = [
    "arm",
    "disarm",
    "install_bundle",
    "select_exit",
    "status_wait",
    "update_run",
    "status",
    "diagnostics",
    "update_started",
    "error",
];

/// The top level: an object with an integer `version` equal to 1 and a
/// string `kind`. Returns the object and the kind.
fn envelope(line: &[u8]) -> Result<(Map<String, Value>, String), RefusalCode> {
    let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(line) else {
        return Err(RefusalCode::Malformed);
    };
    match object.get("version").and_then(Value::as_i64) {
        Some(PROTOCOL_VERSION) => {}
        Some(_) => return Err(RefusalCode::UnsupportedVersion),
        None => return Err(RefusalCode::Malformed),
    }
    let Some(kind) = object.get("kind").and_then(Value::as_str) else {
        return Err(RefusalCode::Malformed);
    };
    let kind = kind.to_owned();
    Ok((object, kind))
}

/// Exactly `wanted` (or no body when `None`) among the body keys.
fn only_body(object: &Map<String, Value>, wanted: Option<&str>) -> Result<(), RefusalCode> {
    for key in BODY_KEYS {
        let present = object.get(key).is_some_and(|v| !v.is_null());
        if present != (Some(key) == wanted) {
            return Err(RefusalCode::Malformed);
        }
    }
    Ok(())
}

fn body<T: for<'de> Deserialize<'de>>(
    object: &Map<String, Value>,
    key: &str,
    schema: impl Fn(&T) -> i64,
) -> Result<T, RefusalCode> {
    only_body(object, Some(key))?;
    let value = object.get(key).cloned().unwrap_or(Value::Null);
    let parsed: T = serde_json::from_value(value).map_err(|_| RefusalCode::Malformed)?;
    if schema(&parsed) != PROTOCOL_VERSION {
        return Err(RefusalCode::UnsupportedVersion);
    }
    Ok(parsed)
}

/// One request line from the app.
pub fn decode_request(line: &[u8]) -> Result<Request, RefusalCode> {
    let (object, kind) = envelope(line)?;
    match kind.as_str() {
        "arm" => body(&object, "arm", |b: &ArmBody| b.schema_version).map(Request::Arm),
        "disarm" => body(&object, "disarm", |b: &DisarmBody| b.schema_version).map(Request::Disarm),
        "install_bundle" => body(&object, "install_bundle", |b: &InstallBundle| {
            b.schema_version
        })
        .map(Request::InstallBundle),
        "select_exit" => {
            body(&object, "select_exit", |b: &SelectExit| b.schema_version).map(Request::SelectExit)
        }
        "status_read" => only_body(&object, None).map(|()| Request::StatusRead),
        "status_wait" => {
            body(&object, "status_wait", |b: &StatusWait| b.schema_version).map(Request::StatusWait)
        }
        "update_run" => {
            body(&object, "update_run", |b: &UpdateRun| b.schema_version).map(Request::UpdateRun)
        }
        "diagnostics_read" => only_body(&object, None).map(|()| Request::DiagnosticsRead {
            dumps: object.get("include_dumps").and_then(Value::as_bool) == Some(true),
        }),
        "kernel_pause" => only_body(&object, None).map(|()| Request::KernelPause),
        _ => Err(RefusalCode::Malformed),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_proof_ms: Option<u64>,
    /// The name layer read back as held.
    pub dns_readback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessReport {
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelReport {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit: Option<String>,
    /// Redacted tail (≤2 KiB) of `kernel.stderr.log`, set only while `state`
    /// is `kernel_failed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_stderr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticsFile {
    pub name: String,
    pub body: String,
}

/// Redacted service-side diagnostics snapshot (`diagnostics_read`), letting the
/// unprivileged tray app collect `%ProgramData%\Segue\logs\*.log` and
/// `*.last-failure.json` without weakening the state directory DACL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticsBody {
    pub service_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_build: Option<String>,
    pub last_failures: Vec<DiagnosticsFile>,
    pub logs: Vec<DiagnosticsFile>,
    /// Windows Error Reporting minidumps in `%ProgramData%\Segue\dumps`,
    /// newest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dumps: Vec<DiagnosticsDump>,
}

/// One crash dump. `process` is a closed set (`SegueService`,
/// `segue-kernel`, `Segue`) and `exception` the exception code from the
/// dump's exception stream, such as `0xc0000005`. `data` (base64) only
/// when the request asked for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticsDump {
    pub name: String,
    pub process: String,
    pub at: u64,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// The status read-back. The keys the macOS `HelperStatus` requires are
/// here with the same meaning; the Windows-only ones are added at the end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusBody {
    pub armed: bool,
    pub generation: u64,
    pub held: bool,
    pub rules_digest: String,
    pub evidence: StatusEvidence,
    /// Always present, `null` when nothing is wrong.
    #[serde(default)]
    pub last_error: Option<String>,
    pub ai_layer: AiLayer,
    pub helper: ProcessReport,
    pub kernel: KernelReport,
    pub guard_listening: bool,
    pub dns_mode: DnsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_list_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_status_json: Option<String>,
    // Windows.
    /// The filters enumerated under Segue's provider equal the expected set.
    pub filters_exact: bool,
    /// Every armed name is held by a correct Segue NRPT rule.
    pub names_held: bool,
    /// The LUID the tunnel permit names, while it exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_luid: Option<u64>,
    /// Build folder name of the running `SegueService.exe` (`bin\<build>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// Other programs in Segue's way (`segue_helper::conflict`), the
    /// macOS helper's `conflicts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<Conflict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErrorBody {
    pub code: RefusalCode,
    pub message: String,
}

#[derive(Serialize)]
struct Reply<'a, T: Serialize> {
    version: i64,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'a StatusBody>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostics: Option<&'a DiagnosticsBody>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<&'a T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    update_started: Option<&'a UpdateStarted>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ErrorBody>,
}

fn line<T: Serialize>(reply: &Reply<'_, T>) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(reply).expect("reply serializes");
    bytes.push(b'\n');
    bytes
}

pub fn status_reply(status: &StatusBody) -> Vec<u8> {
    line::<()>(&Reply {
        version: PROTOCOL_VERSION,
        kind: "status",
        status: Some(status),
        diagnostics: None,
        report: None,
        update_started: None,
        error: None,
    })
}

pub fn diagnostics_reply(diagnostics: &DiagnosticsBody) -> Vec<u8> {
    line::<()>(&Reply {
        version: PROTOCOL_VERSION,
        kind: "diagnostics",
        status: None,
        diagnostics: Some(diagnostics),
        report: None,
        update_started: None,
        error: None,
    })
}

pub fn error_reply(code: RefusalCode, message: &str) -> Vec<u8> {
    line::<()>(&Reply {
        version: PROTOCOL_VERSION,
        kind: "error",
        status: None,
        diagnostics: None,
        report: None,
        update_started: None,
        error: Some(ErrorBody {
            code,
            message: message.to_owned(),
        }),
    })
}

pub fn update_started_reply(started: &UpdateStarted) -> Vec<u8> {
    line::<()>(&Reply {
        version: PROTOCOL_VERSION,
        kind: "update_started",
        status: None,
        diagnostics: None,
        report: None,
        update_started: Some(started),
        error: None,
    })
}

/// The one release request, `{"version":1,"kind":"restore"}`.
pub fn decode_release_request(line: &[u8]) -> Result<(), RefusalCode> {
    let (object, kind) = envelope(line)?;
    if kind != "restore" || object.contains_key("report") {
        return Err(RefusalCode::Malformed);
    }
    only_body(&object, None)
}

pub fn report_reply<T: Serialize>(report: &T) -> Vec<u8> {
    line(&Reply {
        version: PROTOCOL_VERSION,
        kind: "report",
        status: None,
        diagnostics: None,
        report: Some(report),
        update_started: None,
        error: None,
    })
}

/// Request line `segue-update` sends on `\\.\pipe\segue-service`.
pub const STATUS_READ_REQUEST: &[u8] = b"{\"version\":1,\"kind\":\"status_read\"}\n";

/// Decodes a `status` reply line returned by `SegueService`.
pub fn decode_status_reply(line: &[u8]) -> Result<StatusBody, RefusalCode> {
    let (object, kind) = envelope(line)?;
    if kind != "status" {
        return Err(RefusalCode::Malformed);
    }
    only_body(&object, Some("status"))?;
    let value = object.get("status").cloned().unwrap_or(Value::Null);
    serde_json::from_value(value).map_err(|_| RefusalCode::Malformed)
}
