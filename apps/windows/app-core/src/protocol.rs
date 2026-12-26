//! The service pipe contract: the same versioned JSON envelopes as the macOS
//! helper socket (`apps/macos/Sources/SegueHelperProtocol`). One message is one
//! JSON object on one line. The app sends `status_read`, `arm`, `disarm`,
//! `install_bundle`, and `select_exit`; the service answers `status` or
//! `error`. The release pipe speaks the
//! separate one-verb `restore` contract.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_VERSION: i64 = 1;

/// `ai_layer` and `dns_mode` strings from the service read-back.
pub mod ai_layer {
    pub const TUNNEL: &str = "tunnel";
    pub const GUARD: &str = "guard";
    pub const DEGRADED: &str = "degraded";
    pub const SYSTEM: &str = "system";
    pub const KERNEL: &str = "kernel";
}

/// `kernel.state` the service reports once it gave up restarting the kernel.
pub const KERNEL_FAILED: &str = "kernel_failed";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    UnsupportedVersion(i64),
    Malformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Arm,
    Disarm,
    StatusRead,
    StatusWait,
    DiagnosticsRead,
    KernelPause,
    InstallBundle,
    SelectExit,
    Status,
    Diagnostics,
    Error,
}

/// How an egress endpoint is dialled. A Hysteria 2 node needs UDP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressTransport {
    #[default]
    Tcp,
    Udp,
}

impl EgressTransport {
    fn is_tcp(&self) -> bool {
        *self == Self::Tcp
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Egress {
    pub ip: String,
    pub port: u16,
    /// Absent on the wire means TCP, and TCP is written as absent, so a TCP
    /// entry has the bytes it had before this field existed.
    #[serde(default, skip_serializing_if = "EgressTransport::is_tcp")]
    pub transport: EgressTransport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
    pub posture: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmIntentName {
    UserConnect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmIntent {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i64,
    pub generation: u64,
    pub intent: ArmIntentName,
    pub anchor_revision: u64,
    pub manifest_digest: String,
    pub egress: Vec<Egress>,
    pub exit_ifaces: Vec<String>,
    pub strict: bool,
    pub evidence: ArmEvidence,
}

impl ArmIntent {
    /// An explicit Connect. The service owns the kernel plan; the app only
    /// names the intent, as the Mac menu does (`HelperRequests.userConnect`).
    pub fn user_connect(generation: u64) -> Self {
        Self {
            schema_version: PROTOCOL_VERSION,
            generation,
            intent: ArmIntentName::UserConnect,
            anchor_revision: 0,
            manifest_digest: String::new(),
            egress: Vec::new(),
            exit_ifaces: Vec::new(),
            strict: false,
            evidence: ArmEvidence {
                policy_version: None,
                posture: "connecting".into(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisarmReason {
    UserDisconnect,
    SignOut,
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisarmIntent {
    #[serde(rename = "schemaVersion")]
    pub schema_version: i64,
    pub generation: u64,
    pub intent: DisarmReason,
}

impl DisarmIntent {
    pub fn new(generation: u64, intent: DisarmReason) -> Self {
        Self {
            schema_version: PROTOCOL_VERSION,
            generation,
            intent,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_proof_ms: Option<u64>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_stderr: Option<String>,
}

/// `install_bundle`: an admitted `/bootstrap` for the service to check again
/// and install.
#[derive(Clone, PartialEq, Eq, Serialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsFile {
    pub name: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsPayload {
    pub service_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_build: Option<String>,
    #[serde(default)]
    pub last_failures: Vec<DiagnosticsFile>,
    #[serde(default)]
    pub logs: Vec<DiagnosticsFile>,
    /// Windows Error Reporting minidumps of `SegueService`, `segue-kernel`
    /// and `Segue`, newest first. Older services send none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dumps: Vec<DiagnosticsDump>,
}

/// One crash dump the service found in `%ProgramData%\Segue\dumps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsDump {
    pub name: String,
    /// `SegueService`, `segue-kernel` or `Segue`.
    pub process: String,
    pub at: u64,
    #[serde(default)]
    pub size: u64,
    /// Such as `0xc0000005`, from the dump's exception stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception: Option<String>,
    /// The dump itself, base64, only when the request set `include_dumps`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// The service read-back. Everything after `last_error` is omitted by older
/// peers, as on the Mac.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperStatus {
    pub armed: bool,
    pub generation: u64,
    pub held: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_interface: Option<String>,
    pub rules_digest: String,
    pub evidence: StatusEvidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_layer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper: Option<ProcessReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<KernelReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_loaded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver_files: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_listening: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_list_error: Option<String>,
    /// The kernel's `GET /v1/status` body, proxied by the service so the app
    /// never reads the kernel's control token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_status_json: Option<String>,
    /// Windows: enumerated WFP filters under Segue's provider match expected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filters_exact: Option<bool>,
    /// Windows: every armed suffix is held by a Segue NRPT rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names_held: Option<bool>,
    /// Windows: the `NET_LUID` named by the WFP tunnel permit while it exists
    /// (`SegueService` sends this in place of macOS `tun_interface`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_luid: Option<u64>,
    /// Other programs in Segue's way, as the service sees them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<crate::conflict::Conflict>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub version: i64,
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arm: Option<ArmIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disarm: Option<DisarmIntent>,
    /// Request bodies kept as JSON: a reply that carries one fails the shape
    /// check instead of being silently ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_bundle: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select_exit: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_wait: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<HelperStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<DiagnosticsPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
    /// `diagnostics_read` only: also send the crash dumps' bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_dumps: Option<bool>,
}

impl Envelope {
    fn bare(kind: Kind) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            kind,
            arm: None,
            disarm: None,
            install_bundle: None,
            select_exit: None,
            status_wait: None,
            status: None,
            diagnostics: None,
            error: None,
            include_dumps: None,
        }
    }

    pub fn status_read() -> Self {
        Self::bare(Kind::StatusRead)
    }

    /// A `status_read` the service answers once its status line's digest
    /// differs from `since` (empty for none), or after `timeout_ms`.
    pub fn status_wait(since: &str, timeout_ms: u64) -> Self {
        Self {
            status_wait: Some(serde_json::json!({
                "schemaVersion": PROTOCOL_VERSION,
                "since": since,
                "timeoutMs": timeout_ms,
            })),
            ..Self::bare(Kind::StatusWait)
        }
    }

    /// With `dumps`, the reply also carries the newest crash dumps' bytes,
    /// for an exported zip; telemetry reads without them.
    pub fn diagnostics_read(dumps: bool) -> Self {
        Self {
            include_dumps: dumps.then_some(true),
            ..Self::bare(Kind::DiagnosticsRead)
        }
    }

    pub fn arm(body: ArmIntent) -> Self {
        Self {
            arm: Some(body),
            ..Self::bare(Kind::Arm)
        }
    }

    pub fn disarm(body: DisarmIntent) -> Self {
        Self {
            disarm: Some(body),
            ..Self::bare(Kind::Disarm)
        }
    }

    pub fn install_bundle(body: &InstallBundle) -> Self {
        Self {
            install_bundle: Some(serde_json::to_value(body).expect("bundle serializes")),
            ..Self::bare(Kind::InstallBundle)
        }
    }

    /// `auto` or an exit name from the kernel's list.
    pub fn select_exit(exit: &str) -> Self {
        Self {
            select_exit: Some(serde_json::json!({
                "schemaVersion": PROTOCOL_VERSION,
                "exit": exit,
            })),
            ..Self::bare(Kind::SelectExit)
        }
    }

    pub fn status(body: HelperStatus) -> Self {
        Self {
            status: Some(body),
            ..Self::bare(Kind::Status)
        }
    }

    pub fn diagnostics(body: DiagnosticsPayload) -> Self {
        Self {
            diagnostics: Some(body),
            ..Self::bare(Kind::Diagnostics)
        }
    }

    pub fn failure(code: &str, message: &str) -> Self {
        Self {
            error: Some(ErrorBody {
                code: code.into(),
                message: message.into(),
            }),
            ..Self::bare(Kind::Error)
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("envelope serializes")
    }

    /// Version first, as the Mac decoder does: a peer on another version gets
    /// `UnsupportedVersion` even when the rest of its envelope is unknown.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| ProtocolError::Malformed)?;
        let version = value
            .get("version")
            .and_then(Value::as_i64)
            .ok_or(ProtocolError::Malformed)?;
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let envelope: Self = serde_json::from_value(value).map_err(|_| ProtocolError::Malformed)?;
        for schema in [
            envelope.arm.as_ref().map(|a| a.schema_version),
            envelope.disarm.as_ref().map(|d| d.schema_version),
        ]
        .into_iter()
        .flatten()
        {
            if schema != PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion(schema));
            }
        }
        if !envelope.shape_is_valid() {
            return Err(ProtocolError::Malformed);
        }
        Ok(envelope)
    }

    fn shape_is_valid(&self) -> bool {
        let present = [
            self.arm.is_some(),
            self.disarm.is_some(),
            self.install_bundle.is_some(),
            self.select_exit.is_some(),
            self.status_wait.is_some(),
            self.status.is_some(),
            self.diagnostics.is_some(),
            self.error.is_some(),
        ];
        let expected = match self.kind {
            Kind::Arm => Some(0),
            Kind::Disarm => Some(1),
            Kind::InstallBundle => Some(2),
            Kind::SelectExit => Some(3),
            Kind::StatusWait => Some(4),
            Kind::Status => Some(5),
            Kind::Diagnostics => Some(6),
            Kind::Error => Some(7),
            Kind::StatusRead | Kind::DiagnosticsRead | Kind::KernelPause => None,
        };
        present
            .iter()
            .enumerate()
            .all(|(i, &p)| p == (Some(i) == expected))
    }
}

/// The kernel status the service proxies in `kernel_status_json`. Only the
/// fields the window shows; unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelStatus {
    pub state: String,
    pub posture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_choice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_exit: Option<String>,
    /// Exit names, from either kernel form: names, or objects with `name`
    /// and quality.
    #[serde(default, deserialize_with = "exit_names")]
    pub exits: Vec<String>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub control_refused: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<KernelPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun: Option<KernelTun>,
}

fn exit_names<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let items = Vec::<Value>::deserialize(d)?;
    Ok(items
        .iter()
        .filter_map(|item| item.as_str().or_else(|| item.get("name")?.as_str()))
        .map(str::to_owned)
        .collect())
}

/// One exit's carrier ladder from `GET /v1/status`: the carrier new dials
/// use (`kind` is a fixed code: `reality`, `hy2`, `xhttp_reality`, `other`)
/// and how often it fell back and recovered since the kernel started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitCarrier {
    pub rung: Option<u64>,
    pub kind: String,
    pub fallbacks: u64,
    pub recoveries: u64,
}

/// Last per-exit snapshot. No measurement timestamp is supplied. Control
/// RTT is smoothed; loss is an aged fraction of bytes replayed, not packet
/// loss. Stalls count abandoned carriers with outstanding work.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExitDetail {
    pub name: String,
    pub srtt_ms: Option<u64>,
    pub loss: Option<f64>,
    pub stalls: Option<u64>,
    pub carrier: Option<ExitCarrier>,
}

pub fn exit_details(kernel_status_json: &str) -> Vec<ExitDetail> {
    #[derive(Deserialize)]
    struct Doc {
        #[serde(default)]
        exits: Vec<Value>,
    }
    let Ok(doc) = serde_json::from_str::<Doc>(kernel_status_json) else {
        return Vec::new();
    };
    doc.exits
        .into_iter()
        .filter_map(|mut e| {
            let name = e.get("name")?.as_str()?.to_owned();
            let q = &e["quality"];
            Some(ExitDetail {
                name,
                srtt_ms: q["srtt_ms"].as_u64(),
                loss: q["loss"].as_f64().filter(|n| (0.0..=1.0).contains(n)),
                stalls: q["stalls"].as_u64(),
                carrier: serde_json::from_value(e["carrier"].take()).ok(),
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelPolicy {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelTun {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

pub mod release {
    //! `\\.\pipe\segue-release`: one verb, `restore`, answered by a read-back
    //! of the machine. The Mac report names PF and resolver files; Windows
    //! will name WFP and NRPT, so the app reads only `outcome` and `failures`.

    use super::{ErrorBody, ProtocolError, PROTOCOL_VERSION};
    use serde::{Deserialize, Serialize};
    use serde_json::Value;

    pub const RESTORED: &str = "restored";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Kind {
        Restore,
        Report,
        Error,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Report {
        pub outcome: String,
        #[serde(default)]
        pub failures: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Envelope {
        pub version: i64,
        pub kind: Kind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub report: Option<Report>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<ErrorBody>,
    }

    impl Envelope {
        pub fn restore() -> Self {
            Self {
                version: PROTOCOL_VERSION,
                kind: Kind::Restore,
                report: None,
                error: None,
            }
        }

        pub fn report(report: Report) -> Self {
            Self {
                version: PROTOCOL_VERSION,
                kind: Kind::Report,
                report: Some(report),
                error: None,
            }
        }

        pub fn encode(&self) -> Vec<u8> {
            serde_json::to_vec(self).expect("envelope serializes")
        }

        pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
            let value: Value =
                serde_json::from_slice(bytes).map_err(|_| ProtocolError::Malformed)?;
            let version = value
                .get("version")
                .and_then(Value::as_i64)
                .ok_or(ProtocolError::Malformed)?;
            if version != PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion(version));
            }
            let envelope: Self =
                serde_json::from_value(value).map_err(|_| ProtocolError::Malformed)?;
            let valid = match envelope.kind {
                Kind::Restore => envelope.report.is_none() && envelope.error.is_none(),
                Kind::Report => envelope.report.is_some() && envelope.error.is_none(),
                Kind::Error => envelope.error.is_some() && envelope.report.is_none(),
            };
            if !valid {
                return Err(ProtocolError::Malformed);
            }
            Ok(envelope)
        }
    }
}

/// The macOS helper fixtures, read in place so the two apps cannot drift.
pub mod fixtures {
    pub const HELPER_STATUS: &str =
        include_str!("../../../macos/Tests/SegueKitTests/Fixtures/helper-status.json");
    pub const KERNEL_CONNECTED: &str =
        include_str!("../../../macos/Tests/SegueKitTests/Fixtures/status-connected.json");
    pub const KERNEL_RECONNECTING: &str =
        include_str!("../../../macos/Tests/SegueKitTests/Fixtures/status-reconnecting.json");
    pub const HELPER_VERSION_2: &str =
        include_str!("../../../macos/Tests/SegueKitTests/Fixtures/helper-version-2.json");
    #[cfg(test)]
    pub const HELPER_ARM: &str =
        include_str!("../../../macos/Tests/SegueKitTests/Fixtures/helper-arm.json");
    #[cfg(test)]
    pub const HELPER_DISARM: &str =
        include_str!("../../../macos/Tests/SegueKitTests/Fixtures/helper-disarm.json");
    #[cfg(test)]
    pub const HELPER_STATUS_READ: &str =
        include_str!("../../../macos/Tests/SegueKitTests/Fixtures/helper-status-read.json");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).unwrap()
    }

    #[test]
    fn requests_encode_byte_for_byte_like_the_mac_fixtures() {
        assert_eq!(
            json(&Envelope::status_read().encode()),
            json(fixtures::HELPER_STATUS_READ.as_bytes())
        );
        assert_eq!(
            json(&Envelope::disarm(DisarmIntent::new(4, DisarmReason::UserDisconnect)).encode()),
            json(fixtures::HELPER_DISARM.as_bytes())
        );
        // Arm round-trips every field of the fixture, including the
        // camelCase `schemaVersion` beside snake_case keys.
        let arm = Envelope::decode(fixtures::HELPER_ARM.as_bytes()).unwrap();
        assert_eq!(arm.arm.as_ref().unwrap().evidence.policy_version, Some(7));
        assert_eq!(json(&arm.encode()), json(fixtures::HELPER_ARM.as_bytes()));
        // A user Connect omits `policy_version`, as Swift's encoder does.
        let connect = json(&Envelope::arm(ArmIntent::user_connect(5)).encode());
        assert!(connect["arm"]["evidence"].get("policy_version").is_none());
        assert_eq!(connect["arm"]["intent"], "user_connect");
        // The two verbs the service decodes with `schemaVersion` bodies.
        let exit = json(&Envelope::select_exit("la").encode());
        assert_eq!(
            exit,
            serde_json::json!({"version": 1, "kind": "select_exit",
                               "select_exit": {"schemaVersion": 1, "exit": "la"}})
        );
        let bundle = InstallBundle {
            schema_version: PROTOCOL_VERSION,
            kernel_config_json: "{}".into(),
            policy_bundle_json: "{}".into(),
            device_ticket: "SGT1.secret".into(),
            ai_lock_extra_text: String::new(),
        };
        let wire = json(&Envelope::install_bundle(&bundle).encode());
        assert_eq!(wire["kind"], "install_bundle");
        assert_eq!(wire["install_bundle"]["schemaVersion"], 1);
        assert_eq!(wire["install_bundle"]["device_ticket"], "SGT1.secret");
        assert!(
            !format!("{bundle:?}").contains("secret"),
            "Debug hides the ticket"
        );
    }

    #[test]
    fn status_fixture_decodes_and_other_versions_are_refused() {
        let reply = Envelope::decode(fixtures::HELPER_STATUS.as_bytes()).unwrap();
        let status = reply.status.unwrap();
        assert!(status.armed && status.held);
        assert_eq!(status.tun_interface.as_deref(), Some("utun4"));
        assert_eq!(status.last_error, None);
        assert_eq!(
            Envelope::decode(fixtures::HELPER_VERSION_2.as_bytes()),
            Err(ProtocolError::UnsupportedVersion(2))
        );
        // A status reply that also carries an arm body is not a status reply.
        let mut mixed = json(fixtures::HELPER_STATUS.as_bytes());
        mixed["arm"] = json(fixtures::HELPER_ARM.as_bytes())["arm"].clone();
        assert_eq!(
            Envelope::decode(&serde_json::to_vec(&mixed).unwrap()),
            Err(ProtocolError::Malformed)
        );
        let kernel: KernelStatus = serde_json::from_str(fixtures::KERNEL_CONNECTED).unwrap();
        assert_eq!(kernel.current_exit.as_deref(), Some("ny"));
        assert_eq!(kernel.policy.unwrap().version, Some(7));
    }

    #[test]
    fn real_service_status_and_release_replies_decode() {
        use segue_helper::{AiLayer, DnsMode};
        use segue_service::protocol::{
            report_reply, status_reply, KernelReport as SvcKernel, ProcessReport as SvcProcess,
            StatusBody, StatusEvidence as SvcEvidence,
        };
        use segue_service::release::ReleaseReport;

        let line = status_reply(&StatusBody {
            armed: true,
            generation: 9,
            held: true,
            rules_digest: "deadbeef".into(),
            evidence: SvcEvidence {
                tcp_proof_ms: None,
                dns_readback: true,
            },
            last_error: None,
            ai_layer: AiLayer::Tunnel,
            helper: SvcProcess {
                state: "running".into(),
            },
            kernel: SvcKernel {
                state: "running".into(),
                pid: Some(u32::MAX - 3),
                last_exit: None,
                last_stderr: None,
            },
            guard_listening: true,
            dns_mode: DnsMode::Kernel,
            ai_list_error: None,
            kernel_status_json: Some(fixtures::KERNEL_CONNECTED.into()),
            filters_exact: true,
            names_held: true,
            tun_luid: Some(0x0006_0000_0100_0000),
            build: Some("42".into()),
            conflicts: vec![segue_helper::Conflict::new(
                "wfp_block",
                Some("Example VPN".into()),
                "1 条拦截规则",
            )],
        });
        let status = Envelope::decode(line.strip_suffix(b"\n").unwrap())
            .unwrap()
            .status
            .unwrap();
        assert!(status.armed && status.held);
        assert_eq!(status.tun_interface, None);
        assert_eq!(status.tun_luid, Some(0x0006_0000_0100_0000));
        assert_eq!(status.filters_exact, Some(true));
        assert_eq!(status.names_held, Some(true));
        assert_eq!(status.ai_layer.as_deref(), Some("tunnel"));
        assert_eq!(status.dns_mode.as_deref(), Some("kernel"));
        assert_eq!(status.kernel.unwrap().pid, Some(u32::MAX - 3));
        assert_eq!(status.conflicts[0].owner.as_deref(), Some("Example VPN"));

        let release_line = report_reply(&ReleaseReport {
            anchor_loaded: false,
            resolver_files_removed: vec!["{segue}".into()],
            resolver_files_remaining: Vec::new(),
            dns_restored_services: Vec::new(),
            dns_missing_services: Vec::new(),
            dns_mode: DnsMode::System,
            intent_cleared: true,
            snapshot_cleared: true,
            failures: Vec::new(),
            outcome: "restored",
            filters_remaining: 0,
        });
        let report = release::Envelope::decode(release_line.strip_suffix(b"\n").unwrap())
            .unwrap()
            .report
            .unwrap();
        assert_eq!(report.outcome, release::RESTORED);
        assert!(report.failures.is_empty());

        let diag_line =
            segue_service::protocol::diagnostics_reply(&segue_service::protocol::DiagnosticsBody {
                service_version: "0.1.0".into(),
                installed_build: Some("2026.12.10-1".into()),
                last_failures: vec![segue_service::protocol::DiagnosticsFile {
                    name: "service.last-failure.json".into(),
                    body: "{}".into(),
                }],
                logs: vec![segue_service::protocol::DiagnosticsFile {
                    name: "service.stderr.log".into(),
                    body: "ok\n".into(),
                }],
                dumps: vec![segue_service::protocol::DiagnosticsDump {
                    name: "segue-kernel.exe.42.dmp".into(),
                    process: "segue-kernel".into(),
                    at: 1_700_000_100,
                    size: 6,
                    exception: Some("0xc0000005".into()),
                    data: Some("TURNUP8A".into()),
                }],
            });
        let diag = Envelope::decode(diag_line.strip_suffix(b"\n").unwrap())
            .unwrap()
            .diagnostics
            .unwrap();
        assert_eq!(diag.installed_build.as_deref(), Some("2026.12.10-1"));
        assert_eq!(diag.last_failures.len(), 1);
        assert_eq!(diag.logs.len(), 1);
        assert_eq!(diag.dumps[0].process, "segue-kernel");
        assert_eq!(diag.dumps[0].exception.as_deref(), Some("0xc0000005"));
        assert_eq!(diag.dumps[0].data.as_deref(), Some("TURNUP8A"));

        for (dumps, want) in [(false, false), (true, true)] {
            let line = Envelope::diagnostics_read(dumps).encode();
            assert_eq!(
                segue_service::protocol::decode_request(&line),
                Ok(segue_service::protocol::Request::DiagnosticsRead { dumps: want })
            );
        }
    }
}
