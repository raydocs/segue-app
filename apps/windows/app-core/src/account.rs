//! Sign-in and `/bootstrap` sync, the Windows form of the macOS
//! `AccountSessionModel` and `BootstrapAdmission`, on `segue-client`:
//!
//! - email sign-in (`client_platform: "windows"`), refresh-token rotation,
//!   and sign-out through the cloud;
//! - `/bootstrap` admitted with `admit_catalog`, `admit_policy` (signatures,
//!   expiry, rollback floors, rule 9) and `admit_ticket` (signature, window,
//!   this device), then `prepare` for the kernel config;
//! - the result goes to the service as `install_bundle`, which checks the
//!   policy and ticket again with its own keys; the floors move only after
//!   the service accepted it.
//!
//! A 401 ends the session and drops the refresh token; a 403 plan or quota
//! hold keeps it. Neither disarms: only Disconnect, Restore network and a
//! completed sign-out do (rule 1).
//!
//! The network calls block; the app runs them with `spawn_blocking`.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use segue_client::{
    admit_catalog, admit_policy, admit_ticket, canonical_json, classify_account_response, prepare,
    AccountFailure, ApiRequest, CatalogError, CredentialKey, CredentialStore, HttpTransport,
    Method, PolicyError, PrepareInput, Secret, SequenceFloor, TicketError,
    DEFAULT_TICKET_REFRESH_MARGIN_SECS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cloud::{trusted, CloudConfig, CloudTransport};
use crate::protocol::{InstallBundle, PROTOCOL_VERSION};

/// Mirrors the kernel's fixed NRPT address; the service sets it anyway.
const KERNEL_DNS_LISTEN: &str = "127.83.0.2:53";

/// The cloud half of the account: a transport that holds the session token.
pub trait Cloud: HttpTransport + Send + Sync {
    fn set_access_token(&self, token: Option<&str>);
}

impl Cloud for CloudTransport {
    fn set_access_token(&self, token: Option<&str>) {
        CloudTransport::set_access_token(self, token);
    }
}

pub trait Credentials: CredentialStore + Send + Sync {}
impl<T: CredentialStore + Send + Sync> Credentials for T {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Entitlement {
    #[default]
    Active,
    PlanExpired,
    QuotaExhausted,
}

/// What survives a restart, in the user's `%LOCALAPPDATA%\Segue`. No token
/// or ticket is in here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    #[serde(default)]
    pub installation_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub device_id: Option<u64>,
    /// `{sequence} {digest}` floors.
    #[serde(default)]
    pub catalog_floor: Option<String>,
    #[serde(default)]
    pub policy_floor: Option<String>,
    #[serde(default)]
    pub ticket_floor: Option<String>,
    #[serde(default)]
    pub server_time: u64,
    #[serde(default)]
    pub catalog_revision: Option<u64>,
    #[serde(default)]
    pub policy_version: Option<u64>,
    #[serde(default)]
    pub ticket_not_after: Option<u64>,
}

#[derive(Default)]
struct State {
    saved: Saved,
    signed_in: bool,
    entitlement: Entitlement,
    challenge: Option<String>,
    pending_email: Option<String>,
    working: bool,
    status: Option<String>,
    error: Option<String>,
    /// In memory only.
    access_expires_at: u64,
    has_access: bool,
    /// Filled by [`Account::load_devices`]; dropped at sign-out.
    devices: Option<Vec<DeviceView>>,
    device_limit: Option<u64>,
}

/// One active device on the account, from `GET /api/v1/me`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceView {
    pub id: u64,
    pub name: String,
    /// `windows`, `macos`, …
    pub platform: String,
    pub last_seen_at: Option<u64>,
    /// This PC.
    pub current: bool,
}

/// What the window shows about the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountView {
    /// `false` when no `cloud.json` came with this build.
    pub configured: bool,
    pub signed_in: bool,
    /// Waiting for the 6-digit code.
    pub awaiting_code: bool,
    pub email: Option<String>,
    pub plan: Option<String>,
    pub entitlement: Entitlement,
    pub working: bool,
    pub status: Option<String>,
    pub error: Option<String>,
    pub catalog_revision: Option<u64>,
    pub policy_version: Option<u64>,
    /// Active devices, this PC first; `None` until loaded.
    pub devices: Option<Vec<DeviceView>>,
    pub device_limit: Option<u64>,
}

/// A bootstrap that passed admission, waiting for the service.
pub struct Admitted {
    pub bundle: InstallBundle,
    saved: Saved,
}

impl std::fmt::Debug for Admitted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admitted")
            .field("bundle", &self.bundle)
            .finish_non_exhaustive()
    }
}

/// How sign-out ended (the macOS `ServerLogoutOutcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOut {
    /// The server session is gone; local credentials are cleared. The app
    /// now disarms with `sign_out`.
    Revoked,
    /// The cloud could not be reached. Local credentials are cleared;
    /// protection stays.
    Offline,
    /// The cloud refused. Nothing changed.
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Failure {
    Account(AccountFailure),
    RateLimited,
    Http(String),
    Transport,
    Undecodable,
    Admission(String),
    Store,
}

/// The account section's message lines.
pub struct Notice {
    status: Option<String>,
    error: Option<String>,
}

pub struct Account {
    config: Option<CloudConfig>,
    cloud: Option<Box<dyn Cloud>>,
    credentials: Box<dyn Credentials>,
    state_file: Option<PathBuf>,
    clock: fn() -> u64,
    device_name: String,
    state: Mutex<State>,
    /// One refresh at a time: the cloud revokes the whole session family
    /// when a refresh token is used twice, and telemetry refreshes too.
    refresh_lock: Mutex<()>,
    /// Codes of failures shown to the user, for telemetry to collect.
    failure_codes: Mutex<Vec<String>>,
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Account {
    pub fn new(
        config: Option<CloudConfig>,
        cloud: Option<Box<dyn Cloud>>,
        credentials: Box<dyn Credentials>,
        state_file: Option<PathBuf>,
        clock: fn() -> u64,
        device_name: String,
    ) -> Self {
        let saved: Saved = state_file
            .as_ref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let signed_in = config.is_some()
            && credentials
                .get(CredentialKey::RefreshToken)
                .ok()
                .flatten()
                .is_some();
        Self {
            config,
            cloud,
            credentials,
            state_file,
            clock,
            device_name,
            state: Mutex::new(State {
                saved,
                signed_in,
                ..State::default()
            }),
            refresh_lock: Mutex::new(()),
            failure_codes: Mutex::new(Vec::new()),
        }
    }

    /// No `cloud.json`: the window has no account section and Connect is
    /// not gated on sign-in, as on a bare Mac build.
    pub fn unconfigured() -> Self {
        Self::new(
            None,
            None,
            Box::new(MemoryCredentials::default()),
            None,
            unix_now,
            String::new(),
        )
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("account lock")
    }

    pub fn view(&self) -> AccountView {
        let s = self.state();
        AccountView {
            configured: self.configured(),
            signed_in: s.signed_in,
            awaiting_code: s.challenge.is_some(),
            email: s.saved.email.clone().filter(|_| s.signed_in),
            plan: s.saved.plan.clone().filter(|_| s.signed_in),
            entitlement: s.entitlement,
            working: s.working,
            status: s.status.clone(),
            error: s.error.clone(),
            catalog_revision: s.saved.catalog_revision.filter(|_| s.signed_in),
            policy_version: s.saved.policy_version.filter(|_| s.signed_in),
            devices: s.devices.clone().filter(|_| s.signed_in),
            device_limit: s.device_limit.filter(|_| s.signed_in),
        }
    }

    pub fn configured(&self) -> bool {
        self.config.is_some() && self.cloud.is_some()
    }

    pub fn signed_in(&self) -> bool {
        self.state().signed_in
    }

    /// Connect needs a sync first: never synced on this PC, or the ticket
    /// has expired (the macOS `mustSyncBeforeConnect`).
    pub fn must_sync_before_connect(&self) -> bool {
        let s = self.state();
        self.configured()
            && s.signed_in
            && s.saved
                .ticket_not_after
                .is_none_or(|not_after| (self.clock)() >= not_after)
    }

    /// The device ticket runs out within [`DEFAULT_TICKET_REFRESH_MARGIN_SECS`]
    /// or already has: the relay takes no new connection after that.
    pub fn ticket_renewal_due(&self) -> bool {
        self.ticket_left()
            .is_some_and(|left| left <= DEFAULT_TICKET_REFRESH_MARGIN_SECS)
    }

    pub fn ticket_expired(&self) -> bool {
        self.ticket_left() == Some(0)
    }

    /// Seconds left on the ticket; `None` while signed out or never synced.
    pub(crate) fn ticket_left(&self) -> Option<u64> {
        let s = self.state();
        (self.configured() && s.signed_in)
            .then_some(s.saved.ticket_not_after)?
            .map(|not_after| not_after.saturating_sub((self.clock)()))
    }

    /// What the account section says now, for [`Account::restore_notice`].
    pub fn notice(&self) -> Notice {
        let s = self.state();
        Notice {
            status: s.status.clone(),
            error: s.error.clone(),
        }
    }

    /// Put `before` back after work the user did not ask for. A session that
    /// ended or a plan on hold keeps its own message.
    pub fn restore_notice(&self, before: Notice) {
        let mut s = self.state();
        if s.signed_in && s.entitlement == Entitlement::Active {
            s.status = before.status;
            s.error = before.error;
        }
    }

    pub fn note(&self, error: impl Into<String>) {
        let mut s = self.state();
        s.error = Some(error.into());
        s.status = None;
    }

    /// Starts an action; `false` while another is running.
    pub fn begin(&self) -> bool {
        let mut s = self.state();
        if s.working || !self.configured() {
            return false;
        }
        s.working = true;
        s.error = None;
        s.status = None;
        true
    }

    pub fn end(&self) {
        self.state().working = false;
    }

    pub fn cancel_sign_in(&self) {
        let mut s = self.state();
        s.challenge = None;
        s.pending_email = None;
        s.status = None;
        s.error = None;
    }

    fn cloud(&self) -> &dyn Cloud {
        self.cloud.as_deref().expect("configured")
    }

    fn config(&self) -> &CloudConfig {
        self.config.as_ref().expect("configured")
    }

    fn installation_id(&self) -> Result<String, Failure> {
        let mut s = self.state();
        if let Some(id) = &s.saved.installation_id {
            return Ok(id.clone());
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        s.saved.installation_id = Some(id.clone());
        let saved = s.saved.clone();
        drop(s);
        self.save(&saved)?;
        Ok(id)
    }

    fn save(&self, saved: &Saved) -> Result<(), Failure> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let write = || -> std::io::Result<()> {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let tmp = path.with_extension("json.tmp");
            std::fs::write(
                &tmp,
                serde_json::to_vec_pretty(saved).expect("saved encodes"),
            )?;
            std::fs::rename(&tmp, path)
        };
        write().map_err(|_| Failure::Store)
    }

    fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value, Failure> {
        let request = ApiRequest {
            method,
            path: path.into(),
            body: body.map(|b| b.to_string().into_bytes()),
        };
        let reply = self
            .cloud()
            .send(&request)
            .map_err(|_| Failure::Transport)?;
        if reply.status == 200 {
            return serde_json::from_slice(&reply.body).map_err(|_| Failure::Undecodable);
        }
        let code = serde_json::from_slice::<Value>(&reply.body)
            .ok()
            .and_then(|v| v["error"]["code"].as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("HTTP_{}", reply.status));
        // Verification precedes a session. Its 401 asks for a new code.
        if path == "/api/v1/auth/email/verify" && code == "INVALID_OR_EXPIRED_CODE" {
            return Err(Failure::Http(code));
        }
        Err(match classify_account_response(reply.status, &code) {
            Some(failure) => Failure::Account(failure),
            None if reply.status == 429 => Failure::RateLimited,
            None => Failure::Http(code),
        })
    }

    /// `POST /api/v1/auth/email/start`.
    pub fn start_sign_in(&self, email: &str) {
        let email = email.trim().to_lowercase();
        if email.is_empty() || !email.contains('@') {
            return self.note("请输入邮箱地址。");
        }
        let result = self.installation_id().and_then(|install| {
            self.call(
                Method::Post,
                "/api/v1/auth/email/start",
                Some(json!({
                    "email": email,
                    "deviceName": self.device_name,
                    "installationId": install,
                    "client_platform": "windows",
                })),
            )
        });
        match result.and_then(|reply| {
            reply["challengeId"]
                .as_str()
                .map(str::to_owned)
                .ok_or(Failure::Undecodable)
        }) {
            Ok(challenge) => {
                let mut s = self.state();
                s.challenge = Some(challenge);
                s.status = Some(format!("验证码已发送到 {email}，请输入 6 位验证码。"));
                s.pending_email = Some(email);
            }
            Err(failure) => self.fail(failure),
        }
    }

    /// `POST /api/v1/auth/email/verify`. On success the caller syncs.
    pub fn verify_code(&self, code: &str) -> bool {
        let code = code.trim();
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            self.note("请输入 6 位验证码。");
            return false;
        }
        let Some(challenge) = self.state().challenge.clone() else {
            return false;
        };
        let result = self.installation_id().and_then(|install| {
            self.call(
                Method::Post,
                "/api/v1/auth/email/verify",
                Some(json!({
                    "challengeId": challenge,
                    "code": code,
                    "deviceName": self.device_name,
                    "installationId": install,
                    "clientVersion": env!("CARGO_PKG_VERSION"),
                })),
            )
        });
        let reply = match result {
            Ok(reply) => reply,
            Err(failure) => {
                self.fail(failure);
                return false;
            }
        };
        let (Some(access), Some(refresh), Some(expires), Some(device)) = (
            reply["accessToken"].as_str(),
            reply["refreshToken"].as_str(),
            reply["expiresAt"].as_u64(),
            reply["device"]["device_id"].as_u64(),
        ) else {
            self.fail(Failure::Undecodable);
            return false;
        };
        if self
            .credentials
            .set(CredentialKey::RefreshToken, &Secret::new(refresh))
            .is_err()
        {
            self.fail(Failure::Store);
            return false;
        }
        self.cloud().set_access_token(Some(access));
        let mut s = self.state();
        s.access_expires_at = expires;
        s.has_access = true;
        s.signed_in = true;
        s.entitlement = Entitlement::Active;
        s.challenge = None;
        s.pending_email = None;
        s.saved.email = reply["user"]["email"].as_str().map(str::to_owned);
        s.saved.plan = reply["user"]["plan"].as_str().map(str::to_owned);
        s.saved.device_id = Some(device);
        let saved = s.saved.clone();
        drop(s);
        let _ = self.save(&saved);
        true
    }

    fn refresh(&self) -> Result<(), Failure> {
        let _one_at_a_time = self.refresh_lock.lock().expect("refresh lock");
        let token = self
            .credentials
            .get(CredentialKey::RefreshToken)
            .map_err(|_| Failure::Store)?
            .ok_or(Failure::Account(AccountFailure::SessionEnded))?;
        let token = String::from_utf8(token.expose().to_vec())
            .map_err(|_| Failure::Account(AccountFailure::SessionEnded))?;
        let install = self.installation_id()?;
        let reply = self.call(
            Method::Post,
            "/api/v1/auth/refresh",
            Some(json!({"refreshToken": token, "installationId": install})),
        )?;
        let (Some(access), Some(refresh), Some(expires)) = (
            reply["accessToken"].as_str(),
            reply["refreshToken"].as_str(),
            reply["expiresAt"].as_u64(),
        ) else {
            return Err(Failure::Undecodable);
        };
        self.credentials
            .set(CredentialKey::RefreshToken, &Secret::new(refresh))
            .map_err(|_| Failure::Store)?;
        self.cloud().set_access_token(Some(access));
        let mut s = self.state();
        s.access_expires_at = expires;
        s.has_access = true;
        Ok(())
    }

    /// A call with the session token, refreshing it first when it is about
    /// to expire and once more if the cloud says it ended early.
    fn authed(&self, method: Method, path: &str) -> Result<Value, Failure> {
        let fresh = {
            let s = self.state();
            s.has_access && (self.clock)() + 60 < s.access_expires_at
        };
        if !fresh {
            self.refresh()?;
        }
        match self.call(method, path, None) {
            Err(Failure::Account(AccountFailure::SessionEnded)) => {
                self.refresh()?;
                self.call(method, path, None)
            }
            other => other,
        }
    }

    /// `POST /api/v1/telemetry` with one batch body. Refreshes the session
    /// like any call, but a failure only leaves the batch queued: it never
    /// signs out or shows an error. Blocking.
    pub fn post_telemetry(&self, body: Value) -> bool {
        if !self.configured() || !self.signed_in() {
            return false;
        }
        let fresh = {
            let s = self.state();
            s.has_access && (self.clock)() + 60 < s.access_expires_at
        };
        if !fresh && self.refresh().is_err() {
            return false;
        }
        match self.call(Method::Post, "/api/v1/telemetry", Some(body.clone())) {
            Ok(_) => true,
            Err(Failure::Account(AccountFailure::SessionEnded)) => {
                self.refresh().is_ok()
                    && self
                        .call(Method::Post, "/api/v1/telemetry", Some(body))
                        .is_ok()
            }
            Err(_) => false,
        }
    }

    /// `GET /api/v1/me`: the account's active devices, this PC first.
    pub fn load_devices(&self) {
        if let Err(failure) = self.fetch_devices() {
            self.fail(failure);
        }
    }

    /// `DELETE /api/v1/devices/{id}` for another device, then reload the
    /// list. This PC leaves the account with [`Account::sign_out`].
    pub fn remove_device(&self, id: u64) {
        let Some(name) = self
            .state()
            .devices
            .iter()
            .flatten()
            .find(|d| d.id == id && !d.current)
            .map(|d| d.name.clone())
        else {
            return;
        };
        let result = self
            .authed(Method::Delete, &format!("/api/v1/devices/{id}"))
            .and_then(|_| self.fetch_devices());
        match result {
            Ok(()) => {
                self.state().status = Some(format!("已移除设备「{name}」，空出一个设备名额。"))
            }
            Err(failure) => self.fail(failure),
        }
    }

    fn fetch_devices(&self) -> Result<(), Failure> {
        let reply = self.authed(Method::Get, "/api/v1/me")?;
        let install = self.installation_id()?;
        let mut devices: Vec<DeviceView> = reply["devices"]
            .as_array()
            .ok_or(Failure::Undecodable)?
            .iter()
            .filter(|d| d["status"] == "active")
            .map(|d| {
                Some(DeviceView {
                    id: d["device_id"].as_u64()?,
                    name: d["name"].as_str()?.to_owned(),
                    platform: d["platform"].as_str()?.to_owned(),
                    last_seen_at: d["last_seen_at"].as_u64(),
                    current: d["install_id"].as_str()? == install,
                })
            })
            .collect::<Option<_>>()
            .ok_or(Failure::Undecodable)?;
        devices.sort_by_key(|d| !d.current);
        let mut s = self.state();
        s.devices = Some(devices);
        s.device_limit = reply["user"]["device_limit"].as_u64();
        Ok(())
    }

    /// Fetches and admits `/bootstrap`. Nothing is saved until
    /// [`Account::commit`].
    pub fn fetch(&self) -> Option<Admitted> {
        match self
            .authed(Method::Get, "/api/v1/bootstrap")
            .and_then(|reply| self.admit(&reply))
        {
            Ok(admitted) => Some(admitted),
            Err(failure) => {
                self.fail(failure);
                None
            }
        }
    }

    fn admit(&self, reply: &Value) -> Result<Admitted, Failure> {
        let config = self.config();
        let saved = self.state().saved.clone();
        let server_time = reply["server_time"]
            .as_u64()
            .unwrap_or(0)
            .max(saved.server_time);
        let now = (self.clock)().max(server_time);
        let device = saved
            .device_id
            .or_else(|| reply["device"]["device_id"].as_u64());

        let catalog_bytes = canonical_json(&reply["catalog"]);
        let catalog = admit_catalog(
            catalog_bytes.as_bytes(),
            now,
            &trusted(&config.catalog_public_keys),
            parse_floor(&saved.catalog_floor).as_ref(),
        )
        .map_err(|e| Failure::Admission(catalog_copy(&e)))?;

        let policy_bytes = canonical_json(&reply["policy"]);
        let policy = admit_policy(
            policy_bytes.as_bytes(),
            now,
            server_time,
            &trusted(&config.policy_public_keys),
            parse_floor(&saved.policy_floor).as_ref(),
        )
        .map_err(|e| Failure::Admission(policy_copy(&e)))?;

        let ticket_text = reply["ticket"].as_str().ok_or(Failure::Undecodable)?;
        let ticket = admit_ticket(
            ticket_text.as_bytes(),
            now,
            DEFAULT_TICKET_REFRESH_MARGIN_SECS,
            &trusted(&config.ticket_public_keys),
            parse_floor(&saved.ticket_floor).as_ref(),
            device,
        )
        .map_err(|e| Failure::Admission(ticket_copy(&e)))?;

        let plan = prepare(&PrepareInput {
            listen: "127.0.0.1:1080".into(),
            dns_listen: KERNEL_DNS_LISTEN.into(),
            dns_domestic: config.domestic_dns(),
            nodes: catalog.nodes.clone(),
            policy_bundle_path: "policy.bundle".into(),
            policy_installed_path: "policy.installed".into(),
            public_keys: config.policy_key_refs(),
            ticket_path: "device.ticket".into(),
            ai_route: catalog.ai_route.clone(),
            control_listen: Some("127.0.0.1:0".into()),
            control_token_file: Some("control.json".into()),
            fake_ip_state: "fakeip.state".into(),
            enable_tun: true,
        })
        .map_err(|e| Failure::Admission(format!("云端返回了无效的配置。（{e}）")))?;

        let mut next = saved;
        next.catalog_floor = Some(format!("{} {}", catalog.revision, catalog.digest));
        next.policy_floor = Some(format!("{} {}", policy.version, policy.digest));
        next.ticket_floor = Some(format!("{} {}", ticket.view.not_after, ticket.digest));
        next.server_time = server_time;
        next.catalog_revision = Some(catalog.revision);
        next.policy_version = Some(policy.version);
        next.ticket_not_after = Some(ticket.view.not_after);
        next.device_id = reply["device"]["device_id"].as_u64().or(device);

        Ok(Admitted {
            bundle: InstallBundle {
                schema_version: PROTOCOL_VERSION,
                kernel_config_json: plan.config_json,
                policy_bundle_json: policy_bytes,
                device_ticket: ticket_text.to_owned(),
                ai_lock_extra_text: ai_lock_extra(&reply["policy"]),
            },
            saved: next,
        })
    }

    /// The service accepted the bundle: move the floors.
    pub fn commit(&self, admitted: Admitted) {
        let mut s = self.state();
        s.entitlement = Entitlement::Active;
        s.status = Some(format!(
            "已同步 节点目录 v{} · 策略 v{}",
            admitted.saved.catalog_revision.unwrap_or(0),
            admitted.saved.policy_version.unwrap_or(0)
        ));
        s.saved = admitted.saved;
        let saved = s.saved.clone();
        drop(s);
        if self.save(&saved).is_err() {
            self.note("配置已同步，但无法保存本机同步记录。");
        }
    }

    /// `POST /api/v1/auth/logout` with the refresh token, then clear this
    /// PC's credentials. Does not disarm; the caller does on `Revoked`.
    pub fn sign_out(&self) -> SignOut {
        let token = self
            .credentials
            .get(CredentialKey::RefreshToken)
            .ok()
            .flatten()
            .and_then(|t| String::from_utf8(t.expose().to_vec()).ok());
        let Some(token) = token else {
            self.clear_local();
            return SignOut::Revoked;
        };
        let result = self.installation_id().and_then(|install| {
            self.call(
                Method::Post,
                "/api/v1/auth/logout",
                Some(json!({"refreshToken": token, "installationId": install})),
            )
        });
        match result {
            Ok(_) | Err(Failure::Account(AccountFailure::SessionEnded)) => {
                self.clear_local();
                SignOut::Revoked
            }
            Err(Failure::Transport) => {
                self.clear_local();
                self.state().status =
                    Some("无法连接云端。本机已退出登录，AI 保护状态未改变。".into());
                SignOut::Offline
            }
            Err(failure) => {
                self.fail(failure);
                SignOut::Rejected
            }
        }
    }

    fn clear_local(&self) {
        let _ = self.credentials.delete(CredentialKey::RefreshToken);
        if let Some(cloud) = &self.cloud {
            cloud.set_access_token(None);
        }
        let mut s = self.state();
        s.signed_in = false;
        s.has_access = false;
        s.access_expires_at = 0;
        s.devices = None;
        s.device_limit = None;
        s.entitlement = Entitlement::Active;
        s.challenge = None;
        s.pending_email = None;
        s.status = None;
        s.error = None;
        s.saved.email = None;
        s.saved.plan = None;
        s.saved.device_id = None;
        s.saved.ticket_not_after = None;
        let saved = s.saved.clone();
        drop(s);
        let _ = self.save(&saved);
    }

    /// Failure codes since the last call, oldest first.
    pub fn take_failure_codes(&self) -> Vec<String> {
        std::mem::take(&mut *self.failure_codes.lock().expect("failure codes"))
    }

    fn fail(&self, failure: Failure) {
        let code = match &failure {
            Failure::Account(AccountFailure::SessionEnded) => "cloud_SESSION_ENDED".to_owned(),
            Failure::Account(AccountFailure::PlanExpired) => "cloud_PLAN_EXPIRED".to_owned(),
            Failure::Account(_) => "cloud_QUOTA_EXHAUSTED".to_owned(),
            Failure::RateLimited => "cloud_rate_limited".to_owned(),
            Failure::Http(code) => format!("cloud_{code}"),
            Failure::Transport => "cloud_transport".to_owned(),
            Failure::Undecodable => "cloud_undecodable".to_owned(),
            Failure::Admission(_) => "bootstrap_admission".to_owned(),
            Failure::Store => "credential_store".to_owned(),
        };
        if let Ok(mut codes) = self.failure_codes.lock() {
            codes.push(code);
            if codes.len() > 50 {
                codes.remove(0);
            }
        }
        let message = match &failure {
            Failure::Account(AccountFailure::SessionEnded) => {
                let _ = self.credentials.delete(CredentialKey::RefreshToken);
                self.cloud().set_access_token(None);
                let mut s = self.state();
                s.signed_in = false;
                s.has_access = false;
                "登录已失效，请重新登录。AI 保护状态未改变。".to_owned()
            }
            Failure::Account(hold) => {
                self.state().entitlement = if *hold == AccountFailure::PlanExpired {
                    Entitlement::PlanExpired
                } else {
                    Entitlement::QuotaExhausted
                };
                match hold {
                    AccountFailure::PlanExpired => "套餐已过期，AI 保护状态未改变。",
                    _ => "流量配额已用尽，AI 保护状态未改变。",
                }
                .to_owned()
            }
            Failure::RateLimited => "尝试次数过多，请稍后再试。".into(),
            Failure::Http(code) if code == "ACCOUNT_PENDING" => "此账号尚待激活。".into(),
            Failure::Http(code) if code == "INVALID_OR_EXPIRED_CODE" || code == "INVALID_CODE" => {
                "验证码不正确或已过期，请重新输入或重新发送。".into()
            }
            Failure::Http(code)
                if code == "CATALOG_UNAVAILABLE" || code == "POLICY_UNAVAILABLE" =>
            {
                "云端配置暂不可用，请稍后再同步。".into()
            }
            Failure::Http(code) => format!("云端拒绝了请求（{code}）。"),
            Failure::Transport => "无法连接 Segue 云服务，请检查网络。".into(),
            Failure::Undecodable => "无法理解云端的回复。".into(),
            Failure::Admission(copy) => copy.clone(),
            Failure::Store => "无法读写本机的登录凭据。".into(),
        };
        self.note(message);
    }
}

fn parse_floor(text: &Option<String>) -> Option<SequenceFloor> {
    let (sequence, digest) = text.as_deref()?.split_once(' ')?;
    Some(SequenceFloor {
        sequence: sequence.parse().ok()?,
        digest: digest.to_owned(),
    })
}

/// `suffix`/`cidr` lines for the signed policy's own AI names and prefixes,
/// as the Mac renders `ai-lock.extra.txt`.
fn ai_lock_extra(envelope: &Value) -> String {
    let body = envelope["body"]
        .as_str()
        .and_then(|b| STANDARD.decode(b.trim()).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or_default();
    let mut lines: Vec<String> = Vec::new();
    for (key, directive) in [("ai_domains", "suffix"), ("ai_cidrs", "cidr")] {
        for item in body[key].as_array().into_iter().flatten() {
            if let Some(value) = item.as_str() {
                let line = format!("{directive} {}", value.trim());
                if !lines.contains(&line) {
                    lines.push(line);
                }
            }
        }
    }
    lines.iter().map(|line| format!("{line}\n")).collect()
}

fn signature_copy(code: &str) -> String {
    format!("无法验证云端签名的配置。（{code}）")
}

fn catalog_copy(error: &CatalogError) -> String {
    match error {
        CatalogError::NoKey
        | CatalogError::DuplicateKey
        | CatalogError::BadKey
        | CatalogError::UnknownKey
        | CatalogError::BadSignature => signature_copy(error.code()),
        CatalogError::Expired => "云端节点目录已过期。".into(),
        CatalogError::Rollback | CatalogError::DigestConflict => {
            "已拒绝过期或冲突的节点目录更新。".into()
        }
        other => format!("云端返回了无效的节点目录。（{}）", other.code()),
    }
}

fn policy_copy(error: &PolicyError) -> String {
    match error {
        PolicyError::DirectRuleCoversAi => {
            "这份规则会绕过 AI 保护，已拒绝。（direct_rule_covers_ai）".into()
        }
        PolicyError::NoKey
        | PolicyError::DuplicateKey
        | PolicyError::BadKey
        | PolicyError::UnknownKey
        | PolicyError::BadSignature => signature_copy(error.code()),
        PolicyError::Expired | PolicyError::ServerTime => "云端保护规则已过期。".into(),
        PolicyError::Rollback | PolicyError::DigestConflict => {
            "已拒绝过期或冲突的保护规则更新。".into()
        }
        other => format!("云端返回了无效的保护规则。（{}）", other.code()),
    }
}

fn ticket_copy(error: &TicketError) -> String {
    match error {
        TicketError::DeviceMismatch => "云端签发的票据属于另一台设备。".into(),
        TicketError::Expired | TicketError::NotYetValid => {
            "设备票据不在有效期内，请检查本机时间后重新同步。".into()
        }
        TicketError::NoKey
        | TicketError::DuplicateKey
        | TicketError::BadKey
        | TicketError::UnknownKey
        | TicketError::BadSignature => signature_copy(error.code()),
        other => format!("云端返回了无效的设备票据。（{}）", other.code()),
    }
}

/// The credential store for builds without Credential Manager, and tests.
#[derive(Default)]
pub struct MemoryCredentials(Mutex<std::collections::HashMap<&'static str, Secret>>);

fn credential_name(key: CredentialKey) -> &'static str {
    match key {
        CredentialKey::RefreshToken => "refresh-token",
        CredentialKey::DeviceId => "device-id",
    }
}

impl CredentialStore for MemoryCredentials {
    fn get(&self, key: CredentialKey) -> Result<Option<Secret>, segue_client::CredentialError> {
        Ok(self
            .0
            .lock()
            .expect("creds")
            .get(credential_name(key))
            .cloned())
    }
    fn set(&self, key: CredentialKey, value: &Secret) -> Result<(), segue_client::CredentialError> {
        self.0
            .lock()
            .expect("creds")
            .insert(credential_name(key), value.clone());
        Ok(())
    }
    fn delete(&self, key: CredentialKey) -> Result<(), segue_client::CredentialError> {
        self.0.lock().expect("creds").remove(credential_name(key));
        Ok(())
    }
}

/// Windows Credential Manager, one generic credential per key under
/// `Segue/<cloud endpoint>`, readable only by this user.
#[cfg(windows)]
pub struct WindowsCredentials {
    service: String,
}

#[cfg(windows)]
impl WindowsCredentials {
    pub fn new(account_key: &str) -> Self {
        Self {
            service: format!("Segue/{account_key}"),
        }
    }

    fn entry(&self, key: CredentialKey) -> Result<keyring::Entry, segue_client::CredentialError> {
        keyring::Entry::new(&self.service, credential_name(key))
            .map_err(|_| segue_client::CredentialError::Unavailable)
    }
}

#[cfg(windows)]
impl CredentialStore for WindowsCredentials {
    fn get(&self, key: CredentialKey) -> Result<Option<Secret>, segue_client::CredentialError> {
        match self.entry(key)?.get_secret() {
            Ok(bytes) => Ok(Some(Secret::new(bytes))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(segue_client::CredentialError::Unavailable),
        }
    }
    fn set(&self, key: CredentialKey, value: &Secret) -> Result<(), segue_client::CredentialError> {
        self.entry(key)?
            .set_secret(value.expose())
            .map_err(|_| segue_client::CredentialError::Refused)
    }
    fn delete(&self, key: CredentialKey) -> Result<(), segue_client::CredentialError> {
        match self.entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(segue_client::CredentialError::Refused),
        }
    }
}

/// A scripted cloud for tests: the Worker's contract vectors
/// (`crates/segue-client/vectors/cloud`) behind the real request paths.
#[cfg(test)]
pub mod test_cloud {
    use std::sync::{Arc, Mutex};

    use segue_client::{ApiRequest, ApiResponse, HttpTransport, TransportError};
    use serde_json::{json, Value};

    use super::Cloud;

    pub const BOOTSTRAP: &str =
        include_str!("../../../../crates/segue-client/vectors/cloud/bootstrap.json");
    pub const KEYS: &str = include_str!("../../../../crates/segue-client/vectors/cloud/keys.json");
    /// `keys.json`'s `now`.
    pub const NOW: u64 = 1_767_225_605;

    /// Clones share their state, so a test keeps one and the account another.
    #[derive(Clone)]
    pub struct TestCloud {
        pub bootstrap: Arc<Mutex<Value>>,
        pub requests: Arc<Mutex<Vec<String>>>,
        pub token: Arc<Mutex<Option<String>>>,
        /// The `devices` array `/api/v1/me` serves; a delete marks one revoked.
        pub devices: Arc<Mutex<Value>>,
    }

    impl TestCloud {
        pub fn new() -> Self {
            Self {
                bootstrap: Arc::new(Mutex::new(serde_json::from_str(BOOTSTRAP).unwrap())),
                requests: Arc::default(),
                token: Arc::default(),
                devices: Arc::new(Mutex::new(json!([]))),
            }
        }
    }

    impl HttpTransport for TestCloud {
        fn send(&self, req: &ApiRequest) -> Result<ApiResponse, TransportError> {
            self.requests.lock().unwrap().push(req.path.clone());
            let body = match req.path.as_str() {
                "/api/v1/auth/email/start" => json!({"challengeId": "c-1", "expiresIn": 600}),
                "/api/v1/auth/email/verify"
                    if serde_json::from_slice::<Value>(req.body.as_ref().unwrap()).unwrap()
                        ["code"]
                        == "000000" =>
                {
                    return Ok(ApiResponse {
                        status: 401,
                        body: br#"{"error":{"code":"INVALID_OR_EXPIRED_CODE"}}"#.to_vec(),
                    });
                }
                "/api/v1/auth/email/verify" | "/api/v1/auth/refresh" => json!({
                    "accessToken": "access-1",
                    "refreshToken": "refresh-1",
                    "expiresAt": NOW + 3600,
                    "user": {"email": "user@example.com", "plan": "beta"},
                    "device": {"device_id": 2},
                }),
                "/api/v1/bootstrap" if self.token.lock().unwrap().is_some() => {
                    self.bootstrap.lock().unwrap().clone()
                }
                "/api/v1/auth/logout" => json!({}),
                "/api/v1/me" => json!({
                    "user": {"email": "user@example.com", "plan": "beta", "device_limit": 2},
                    "devices": self.devices.lock().unwrap().clone(),
                }),
                path if path.starts_with("/api/v1/devices/") => {
                    let id: u64 = path.rsplit('/').next().unwrap().parse().unwrap();
                    let mut devices = self.devices.lock().unwrap();
                    for device in devices.as_array_mut().unwrap() {
                        if device["device_id"] == id {
                            device["status"] = json!("revoked");
                        }
                    }
                    json!({"revoked": true, "device_id": id})
                }
                _ => {
                    return Ok(ApiResponse {
                        status: 401,
                        body: br#"{"error":{"code":"UNAUTHORIZED","message":"m"}}"#.to_vec(),
                    })
                }
            };
            Ok(ApiResponse {
                status: 200,
                body: body.to_string().into_bytes(),
            })
        }
    }

    impl Cloud for TestCloud {
        fn set_access_token(&self, token: Option<&str>) {
            *self.token.lock().unwrap() = token.map(str::to_owned);
        }
    }

    pub fn config() -> crate::cloud::CloudConfig {
        let mut keys: Value = serde_json::from_str(KEYS).unwrap();
        keys["api_urls"] = json!(["https://cloud.example"]);
        serde_json::from_value(keys).unwrap()
    }

    pub fn account(cloud: &TestCloud) -> super::Account {
        super::Account::new(
            Some(config()),
            Some(Box::new(cloud.clone())),
            Box::new(super::MemoryCredentials::default()),
            None,
            || NOW,
            "Test-PC".into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use segue_client::seal;

    use super::test_cloud::{account, TestCloud};
    use super::*;

    fn signed_in(cloud: &TestCloud) -> Account {
        let account = account(cloud);
        assert!(!account.signed_in());
        account.start_sign_in("User@Example.com ");
        assert!(account.view().awaiting_code);
        assert!(
            !account.verify_code("12345"),
            "five digits are refused locally"
        );
        assert!(account.verify_code("123456"));
        assert!(account.signed_in() && account.must_sync_before_connect());
        account
    }

    #[test]
    fn a_rejected_email_code_leaves_the_challenge_open_for_retry() {
        let cloud = TestCloud::new();
        let account = account(&cloud);
        account.start_sign_in("lin@segue.example");
        assert!(!account.verify_code("000000"));
        let view = account.view();
        assert!(view.awaiting_code && !view.signed_in);
        assert_eq!(
            view.error.as_deref(),
            Some("验证码不正确或已过期，请重新输入或重新发送。")
        );
        assert!(account.verify_code("123456"));
    }

    #[test]
    fn signs_in_and_admits_the_worker_bootstrap_into_a_bundle() {
        let cloud = TestCloud::new();
        let account = signed_in(&cloud);
        let admitted = account.fetch().expect("the Worker's bootstrap is admitted");
        let bundle = &admitted.bundle;

        let kernel: Value = serde_json::from_str(&bundle.kernel_config_json).unwrap();
        assert_eq!(kernel["tun"], json!({}), "a tun-mode plan");
        assert_eq!(kernel["exits"][0]["name"], "la-1");
        // The Worker's node offers REALITY, then Hysteria 2, then XHTTP
        // REALITY: one exit with its fallback carriers, in order.
        assert_eq!(kernel["exits"][0]["fallbacks"], json!(["la-1#1", "la-1#2"]));
        assert_eq!(kernel["outbounds"]["la-1#1"]["protocol"], "hysteria");
        assert_eq!(
            kernel["outbounds"]["la-1#2"]["streamSettings"]["network"],
            "xhttp"
        );
        assert_eq!(kernel["policy"]["ai_route"], "ai");
        let policy: Value = serde_json::from_str(&bundle.policy_bundle_json).unwrap();
        let bootstrap: Value = serde_json::from_str(test_cloud::BOOTSTRAP).unwrap();
        assert_eq!(
            policy, bootstrap["policy"],
            "the signed envelope is forwarded"
        );
        assert!(bundle.device_ticket.starts_with("SGT1."));
        assert!(bundle.ai_lock_extra_text.contains("suffix claude.ai\n"));
        assert!(bundle
            .ai_lock_extra_text
            .ends_with("cidr 160.79.104.0/23\ncidr 153.61.224.0/22\ncidr 2607:6bc0::/48\n"));

        // Nothing is recorded until the service accepted the bundle.
        assert!(account.must_sync_before_connect());
        assert_eq!(account.view().policy_version, None);
        account.commit(admitted);
        assert!(!account.must_sync_before_connect());
        assert_eq!(account.view().catalog_revision, Some(12));
    }

    #[test]
    fn a_signed_policy_with_a_direct_rule_over_ai_is_refused() {
        let cloud = TestCloud::new();
        let account = signed_in(&cloud);
        let seed = seal::seed_from_label("segue-cloud-contract-policy-v1");
        {
            let mut bootstrap = cloud.bootstrap.lock().unwrap();
            let body = STANDARD
                .decode(bootstrap["policy"]["body"].as_str().unwrap())
                .unwrap();
            let mut body: Value = serde_json::from_slice(&body).unwrap();
            body["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({"action": {"type": "direct"}, "domain_suffix": "api.claude.ai"}));
            bootstrap["policy"] =
                serde_json::from_slice(&seal::policy_document(&seed, 1, &body)).unwrap();
        }
        assert!(account.fetch().is_none());
        let error = account.view().error.unwrap();
        assert!(error.contains("direct_rule_covers_ai"), "{error}");

        // A policy signed by another key is refused the same way.
        let stranger = seal::seed_from_label("not-the-cloud");
        cloud.bootstrap.lock().unwrap()["policy"] = serde_json::from_slice(&seal::policy_document(
            &stranger,
            1,
            &json!({"version": 9, "expires_at": u64::MAX}),
        ))
        .unwrap();
        assert!(account.fetch().is_none());
        assert!(account.view().error.unwrap().contains("bad_signature"));
    }

    #[test]
    fn lists_this_pc_first_and_removes_only_another_device() {
        let cloud = TestCloud::new();
        let account = signed_in(&cloud);
        let install = account.state().saved.installation_id.clone().unwrap();
        *cloud.devices.lock().unwrap() = json!([
            {"device_id": 1, "name": "Old PC", "status": "revoked", "platform": "windows", "install_id": "old", "last_seen_at": 10},
            {"device_id": 7, "name": "MacBook", "status": "active", "platform": "macos", "install_id": "mac", "last_seen_at": 20},
            {"device_id": 2, "name": "Test-PC", "status": "active", "platform": "windows", "install_id": install, "last_seen_at": 30},
        ]);

        account.load_devices();
        let view = account.view();
        assert_eq!(view.device_limit, Some(2));
        let listed: Vec<_> = view
            .devices
            .unwrap()
            .iter()
            .map(|d| (d.id, d.current))
            .collect();
        assert_eq!(
            listed,
            [(2, true), (7, false)],
            "revoked hidden, this PC first"
        );

        account.remove_device(2);
        assert!(
            !cloud
                .requests
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.starts_with("/api/v1/devices/")),
            "this PC is never removed from the list"
        );

        account.remove_device(7);
        let view = account.view();
        let listed: Vec<_> = view.devices.unwrap().iter().map(|d| d.id).collect();
        assert_eq!(listed, [2]);
        assert_eq!(
            view.status.as_deref(),
            Some("已移除设备「MacBook」，空出一个设备名额。")
        );
        assert!(view.signed_in);

        assert_eq!(account.sign_out(), SignOut::Revoked);
        assert_eq!(account.view().devices, None);
    }

    #[test]
    fn sign_out_revokes_the_server_session_then_clears_this_pc() {
        let cloud = TestCloud::new();
        let account = signed_in(&cloud);
        assert_eq!(account.sign_out(), SignOut::Revoked);
        assert!(!account.signed_in());
        assert!(cloud
            .requests
            .lock()
            .unwrap()
            .ends_with(&["/api/v1/auth/logout".to_owned()]));
        assert_eq!(
            account.credentials.get(CredentialKey::RefreshToken),
            Ok(None)
        );
        assert_eq!(*cloud.token.lock().unwrap(), None);
    }
}
