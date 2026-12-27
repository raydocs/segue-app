//! The window's actions: poll, Connect, Disconnect, Restore network, the exit
//! picker, and the account (sign-in, sync, sign-out). Each pipe action sends
//! one envelope and applies the read-back; the model lock is never held
//! across a pipe round trip, and cloud calls run on the blocking pool.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use serde::Serialize;

use crate::account::{Account, AccountView, SignOut};
use crate::diagnostics::{
    current_home, default_export_dir, default_state_dir, fallback_collect_from_state_dir, redact,
    unix_now_secs, write_diagnostics_zip,
};
#[cfg(test)]
use crate::loopback_proxy::FakeUserEnv;
use crate::loopback_proxy::UserEnv;
use crate::model::{refusal_copy, ClientError, Model, View};
use crate::pipe::{PipeError, Transport, RELEASE_PIPE, SERVICE_PIPE, TRANSACT_TIMEOUT};
use crate::protocol::{
    release, ArmIntent, DiagnosticsPayload, DisarmIntent, DisarmReason, Envelope, ErrorBody,
    HelperStatus, Kind, ProtocolError,
};
use crate::telemetry::{Event, Metadata, Telemetry};
use crate::update::{Installed, Prepare, UpdateView, Updater};

/// How long Restore waits for the service before going to SegueRelease,
/// the same 3 s as the macOS menu.
pub const RESTORE_SERVICE_TIMEOUT: Duration = Duration::from_secs(3);
/// An exported zip's `diagnostics_read`, which carries up to 16 MiB of
/// crash dumps.
pub const EXPORT_DIAGNOSTICS_TIMEOUT: Duration = Duration::from_secs(20);

/// How long one `status_wait` may hold when nothing changes. The local
/// survey (proxy settings) is read at least this often.
pub const STATUS_WAIT: Duration = Duration::from_secs(30);
/// How often the ticket's age is looked at, and how often an expired one is
/// tried again.
const RENEW_CHECK: Duration = Duration::from_secs(60);
/// The wait after a failed renewal while the old ticket still works.
const RENEW_RETRY: Duration = Duration::from_secs(300);

pub struct App {
    model: Mutex<Model>,
    transport: Transport,
    env: Arc<dyn UserEnv>,
    account: Arc<Account>,
    /// Set once its signature check has run, off the window's path.
    updater: OnceLock<Arc<Updater>>,
    telemetry: Arc<Telemetry>,
    /// From the service's last `diagnostics_read`.
    service_build: Mutex<Option<String>>,
    product: AppProduct,
}

/// How a product built on this app signs its diagnostics.
#[derive(Debug, Clone, Copy)]
pub struct AppProduct {
    /// The zip is `<slug>-diagnostics-<time>.zip`.
    pub slug: &'static str,
    pub version: &'static str,
}

impl Default for AppProduct {
    fn default() -> Self {
        Self {
            slug: "segue",
            version: env!("CARGO_PKG_VERSION"),
        }
    }
}

/// What the window renders: the protection view, the account beside it,
/// and a newer build when the release feed offers one.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Screen {
    #[serde(flatten)]
    pub view: View,
    pub account: AccountView,
    pub update: Option<UpdateView>,
}

impl App {
    #[cfg(test)]
    pub fn new(transport: Transport) -> Self {
        Self::with_env(
            transport,
            Arc::new(FakeUserEnv::from_scenario("off")),
            Account::unconfigured(),
        )
    }

    pub fn with_env(transport: Transport, env: Arc<dyn UserEnv>, account: Account) -> Self {
        let mut model = Model::default();
        model.set_local(env.survey());
        Self {
            model: Mutex::new(model),
            transport,
            env,
            account: Arc::new(account),
            updater: OnceLock::new(),
            telemetry: Arc::new(Telemetry::new(None)),
            service_build: Mutex::new(None),
            product: AppProduct::default(),
        }
    }

    pub fn with_product(mut self, product: AppProduct) -> Self {
        self.product = product;
        self
    }

    pub fn with_telemetry(mut self, telemetry: Telemetry) -> Self {
        self.telemetry = Arc::new(telemetry);
        self
    }

    pub fn telemetry(&self) -> &Arc<Telemetry> {
        &self.telemetry
    }

    /// The settings switch (on by default).
    pub fn set_telemetry(&self, on: bool) {
        self.telemetry.set_enabled(on);
        if !on {
            self.model().events.clear();
        }
    }

    /// Moves what the model noticed into the queue, adds a health sample
    /// and the service's new last-failure and update records when asked,
    /// then sends. Never touches protection; cloud calls run on the
    /// blocking pool.
    pub async fn telemetry_tick(&self, with_health: bool) -> usize {
        let (events, health) = {
            let mut m = self.model();
            let events = std::mem::take(&mut m.events);
            (events, with_health.then(|| m.health()))
        };
        for event in events {
            self.telemetry.record(event);
        }
        for code in self.account.take_failure_codes() {
            self.telemetry
                .record(Event::new("error").code(&code).tag("source", "account"));
        }
        let mut service_build = None;
        if with_health && self.telemetry.enabled() {
            if let Ok(Ok(payload)) =
                tokio::time::timeout(RESTORE_SERVICE_TIMEOUT, self.service_diagnostics(false)).await
            {
                service_build = payload.installed_build.clone();
                let files: Vec<(String, String)> = payload
                    .last_failures
                    .iter()
                    .map(|f| (f.name.clone(), f.body.clone()))
                    .collect();
                self.telemetry.note_service_records(&files);
                self.telemetry.note_crash_dumps(&payload.dumps);
            }
            if let Some(health) = health {
                self.telemetry.record(self.telemetry.take_dropped(health));
            }
        }
        if let Some(build) = service_build.clone() {
            *self.service_build.lock().expect("build lock") = Some(build);
        }
        let telemetry = Arc::clone(&self.telemetry);
        let account = Arc::clone(&self.account);
        let meta = Metadata::current(self.service_build.lock().expect("build lock").clone());
        tokio::task::spawn_blocking(move || {
            telemetry.flush(&meta, &|body| account.post_telemetry(body))
        })
        .await
        .unwrap_or(0)
    }

    /// The release feed reader, once it exists; later calls change nothing.
    pub fn set_updater(&self, updater: Option<Updater>) {
        if let Some(updater) = updater {
            let _ = self.updater.set(Arc::new(updater));
        }
    }

    pub fn screen(&self, view: View) -> Screen {
        Screen {
            view,
            account: self.account.view(),
            update: self.updater.get().and_then(|u| u.view()),
        }
    }

    /// Reads the release feed (at launch and every 6 hours), then downloads
    /// and verifies a newer build in the background so the click only swaps.
    pub async fn check_update(&self) {
        let Some(updater) = self.updater.get().cloned() else {
            return;
        };
        let ready = tokio::task::spawn_blocking(move || {
            updater.check();
            updater.prepare()
        })
        .await
        .ok()
        .flatten();
        // Only failures: a ready download is not something to fix, and the
        // click reports the update itself.
        if let Some(Prepare {
            build,
            result: Err(error),
            elapsed,
        }) = ready
        {
            self.telemetry.record(
                Event::new("update")
                    .code(crate::update::error_code(error))
                    .step("prefetch")
                    .outcome("failure")
                    .tag("to_build", &build.to_string())
                    .duration(elapsed),
            );
        }
    }

    /// 更新并重启. Holds the window's busy state for the setup run (and for
    /// the download, when the background one did not finish), so no other action and no poll lands while setup swaps
    /// the services. Returns whether the new build is running and this
    /// process should quit.
    pub async fn install_update(&self) -> bool {
        let Some(updater) = self.updater.get().cloned() else {
            return false;
        };
        if !self.model().begin() {
            return false;
        }
        let started = std::time::Instant::now();
        let feed = Arc::clone(&updater);
        let outcome = tokio::task::spawn_blocking(move || updater.install())
            .await
            .unwrap_or(Installed::Stayed);
        // Setup's own steps (swap, health, rollback) arrive from its
        // result file; this is what the app saw.
        let event = match (&outcome, feed.view().and_then(|v| v.error)) {
            (Installed::Relaunched, _) => {
                Some(Event::new("update").step("relaunch").outcome("applied"))
            }
            (Installed::Stayed, Some(error)) => Some(
                Event::new("update")
                    .code(crate::update::error_code(&error))
                    .step("app")
                    .outcome("failure"),
            ),
            (Installed::Stayed, None) => None,
        };
        if let Some(event) = event {
            self.telemetry.record(event.duration(started.elapsed()));
        }
        self.model().busy = false;
        outcome == Installed::Relaunched
    }

    fn model(&self) -> MutexGuard<'_, Model> {
        self.model.lock().expect("model lock")
    }

    pub fn view(&self) -> View {
        self.model().view()
    }

    /// A status poll. Skipped while a user action is in flight, whose own
    /// reply carries the newer read-back.
    pub async fn refresh(&self) -> View {
        self.read_status(false).await
    }

    /// Only an explicit recheck acknowledges the last failed action. A
    /// background poll or opening the tray must leave that message visible.
    pub async fn recheck(&self) -> View {
        self.read_status(true).await
    }

    async fn read_status(&self, explicit: bool) -> View {
        let serial = {
            let mut m = self.model();
            if m.busy || (explicit && !m.begin()) {
                return m.view();
            }
            m.begin_read()
        };
        let result = self.service(Envelope::status_read()).await;
        let local = self.env.survey();
        let mut m = self.model();
        m.set_local(local);
        m.settle_poll(serial, result);
        if explicit {
            m.busy = false;
        }
        m.view()
    }

    /// Holds one `status_wait` until the service's status differs from
    /// `since` or [`STATUS_WAIT`] passes, then applies it as a poll would.
    /// Returns the view and the digest of the line received (`None` when the
    /// call failed). While a user action is in flight its reply wins, as in
    /// [`App::refresh`].
    pub async fn wait_status(&self, since: &str) -> (View, Option<String>) {
        // A long wait must neither supersede a short refresh nor undo an
        // action completed while its reply was in transit.
        let serial = {
            let m = self.model();
            if m.busy {
                return (m.view(), None);
            }
            m.read_serial
        };
        let request = Envelope::status_wait(since, STATUS_WAIT.as_millis() as u64);
        let reply = self
            .transport
            .transact_within(
                SERVICE_PIPE,
                &request.encode(),
                STATUS_WAIT + crate::pipe::TRANSACT_TIMEOUT,
            )
            .await;
        let digest = reply.as_deref().ok().map(status_digest);
        let result = reply.map_err(pipe_error).and_then(|line| status_of(&line));
        let local = self.env.survey();
        let mut m = self.model();
        if m.busy || m.read_serial != serial {
            return (m.view(), None);
        }
        m.set_local(local);
        m.settle_poll(serial, result);
        (m.view(), digest)
    }

    /// Connect. With a cloud account configured, as on the Mac: signed out
    /// refuses, and a PC that never synced or whose ticket expired syncs
    /// first and connects only if the service took the bundle.
    pub async fn connect(&self) -> View {
        self.connect_if(|| true).await
    }

    /// A sync can outlast the user's decision to connect. Finish the sync
    /// (including its rollback floors), but don't arm a cancelled attempt.
    pub async fn connect_if(&self, still_wanted: impl FnOnce() -> bool) -> View {
        if self.account.configured() {
            if !self.account.signed_in() {
                self.account.note("请先登录账号，再开启保护。");
                return self.view();
            }
            if self.account.must_sync_before_connect() && !self.sync().await {
                return self.view();
            }
        }
        if !still_wanted() {
            return self.view();
        }
        let Some((serial, generation)) = ({
            let mut m = self.model();
            m.begin().then(|| {
                m.connect_in_flight = true;
                m.connect_started = Some(std::time::Instant::now());
                (m.begin_read(), m.next_generation())
            })
        }) else {
            return self.view();
        };
        let result = self
            .fenced(generation, |g| Envelope::arm(ArmIntent::user_connect(g)))
            .await;
        let local = self.env.survey();
        let mut m = self.model();
        m.connect_in_flight = false;
        m.busy = false;
        m.set_local(local);
        if let Err(error) = &result {
            m.connect_failed(error);
        }
        m.settle_action(serial, result);
        m.view()
    }

    /// Explicit Disconnect. Besides it only Restore and a completed sign-out
    /// disarm; quitting the app never does.
    pub async fn disconnect(&self) -> View {
        self.disarm(DisarmReason::UserDisconnect).await
    }

    async fn disarm(&self, reason: DisarmReason) -> View {
        let Some((serial, generation)) = ({
            let mut m = self.model();
            m.begin().then(|| (m.begin_read(), m.next_generation()))
        }) else {
            return self.view();
        };
        let result = self
            .fenced(generation, |g| {
                Envelope::disarm(DisarmIntent::new(g, reason))
            })
            .await;
        let local = self.env.survey();
        let mut m = self.model();
        m.busy = false;
        m.set_local(local);
        m.settle_action(serial, result);
        m.view()
    }

    /// Turns off a dead loopback WinINet proxy on the user's click. A live
    /// loopback listener (such as Clash Verge) is left untouched.
    pub async fn clear_dead_proxy(&self) -> View {
        if !self.model().begin() {
            return self.view();
        }
        let outcome = self.env.clear_dead_proxy();
        let local = self.env.survey();
        let mut m = self.model();
        m.busy = false;
        m.set_local(local);
        m.apply_clear_proxy(outcome);
        m.view()
    }

    /// Shows the confirm step. Changes nothing on the machine.
    pub fn request_restore(&self) -> View {
        let mut m = self.model();
        m.restore_needs_confirmation = true;
        m.view()
    }

    pub fn cancel_restore(&self) -> View {
        let mut m = self.model();
        m.restore_needs_confirmation = false;
        m.view()
    }

    /// Restore network: ask the service to disarm; if it gives no answer in
    /// time or could not release the layer (`release_failed`), SegueRelease
    /// clears WFP, NRPT, and intent without it.
    pub async fn confirm_restore(&self) -> View {
        let Some((serial, generation)) = ({
            let mut m = self.model();
            (m.restore_needs_confirmation && !m.busy).then(|| {
                m.restore_needs_confirmation = false;
                m.begin();
                (m.begin_read(), m.next_generation())
            })
        }) else {
            return self.view();
        };
        let outcome = tokio::time::timeout(
            RESTORE_SERVICE_TIMEOUT,
            self.fenced(generation, |g| {
                Envelope::disarm(DisarmIntent::new(g, DisarmReason::UserDisconnect))
            }),
        )
        .await
        .unwrap_or(Err(ClientError::TimedOut));
        match outcome {
            Err(error) if error.release_takes_over() => {
                let report = self.release().await;
                let mut m = self.model();
                match report {
                    Ok(report) => m.restored(report),
                    Err(error) => m.release_failed(error),
                }
            }
            result => self.model().settle_action(serial, result),
        }
        let mut m = self.model();
        m.busy = false;
        m.view()
    }

    /// Exports a redacted diagnostics zip to the user's Downloads folder (or
    /// fallback profile/temp folder), collecting logs and last-failure records
    /// through `SegueService` (`diagnostics_read`) with a read-only local
    /// fallback when the service is unreachable.
    pub async fn export_diagnostics(&self) -> View {
        let home = current_home();
        let dir = default_export_dir(home.as_deref());
        let state_dir = default_state_dir();
        let _ = self
            .export_diagnostics_with(
                &dir,
                Some(&state_dir),
                home.as_deref(),
                unix_now_secs(),
                &[],
            )
            .await;
        self.view()
    }

    /// `secrets` are cut out of every text, beside what is always redacted.
    pub async fn export_diagnostics_with(
        &self,
        directory: &Path,
        fallback_state_dir: Option<&Path>,
        home: Option<&str>,
        now_secs: u64,
        secrets: &[&str],
    ) -> Option<PathBuf> {
        let snapshot = {
            let mut m = self.model();
            if m.busy {
                return None;
            }
            m.busy = true;
            m.snapshot()
        };

        let (payload, collection_note) =
            match tokio::time::timeout(EXPORT_DIAGNOSTICS_TIMEOUT, self.service_diagnostics(true))
                .await
                .unwrap_or(Err(ClientError::TimedOut))
            {
                Ok(payload) => (payload, None),
                Err(error) => {
                    let fallback = fallback_state_dir
                        .map(fallback_collect_from_state_dir)
                        .unwrap_or_else(|| DiagnosticsPayload {
                            service_version: String::new(),
                            installed_build: None,
                            last_failures: Vec::new(),
                            logs: Vec::new(),
                            dumps: Vec::new(),
                        });
                    (
                        fallback,
                        Some(format!("service_diagnostics_unavailable:{error:?}")),
                    )
                }
            };

        let written = write_diagnostics_zip(
            self.product,
            directory,
            snapshot,
            payload,
            collection_note,
            now_secs,
            home,
            secrets,
        );

        let mut m = self.model();
        m.busy = false;
        match written {
            Ok(path) => {
                let display = redact(&path.to_string_lossy(), home, &[], &[]);
                m.exported(display);
                Some(path)
            }
            Err(_) => {
                m.export_failed();
                None
            }
        }
    }

    /// Sends an `arm` or `disarm` built from a generation. When the service
    /// refuses it with `stale_generation` (for instance right after
    /// `SegueRelease` advanced the stored generation, or before the first
    /// poll), read status once and retry with the stored generation plus one.
    async fn fenced(
        &self,
        known: u64,
        build: impl Fn(u64) -> Envelope,
    ) -> Result<HelperStatus, ClientError> {
        match self.service(build(known)).await {
            Err(ClientError::Rejected { code, .. }) if code == "stale_generation" => {
                let fresh = self.service(Envelope::status_read()).await?;
                self.service(build(fresh.generation.saturating_add(1)))
                    .await
            }
            other => other,
        }
    }

    /// `select_exit` with `auto` or a name from the kernel's exit list.
    pub async fn select_exit(&self, exit: &str) -> View {
        let Some(serial) = ({
            let mut m = self.model();
            m.begin().then(|| m.begin_read())
        }) else {
            return self.view();
        };
        let result = self.service(Envelope::select_exit(exit)).await;
        let mut m = self.model();
        m.busy = false;
        m.settle_action(serial, result);
        m.view()
    }

    pub async fn start_sign_in(&self, email: String) -> View {
        if self.account.begin() {
            let account = Arc::clone(&self.account);
            let _ = tokio::task::spawn_blocking(move || account.start_sign_in(&email)).await;
            self.account.end();
        }
        self.view()
    }

    /// Verifies the code, then syncs, as the Mac does after sign-in.
    pub async fn verify_code(&self, code: String) -> View {
        if !self.account.begin() {
            return self.view();
        }
        let account = Arc::clone(&self.account);
        let signed_in = tokio::task::spawn_blocking(move || account.verify_code(&code))
            .await
            .unwrap_or(false);
        self.account.end();
        if signed_in {
            self.sync().await;
        }
        self.view()
    }

    pub async fn load_devices(&self) -> View {
        if self.account.begin() {
            let account = Arc::clone(&self.account);
            let _ = tokio::task::spawn_blocking(move || account.load_devices()).await;
            self.account.end();
        }
        self.view()
    }

    pub async fn remove_device(&self, id: u64) -> View {
        if self.account.begin() {
            let account = Arc::clone(&self.account);
            let _ = tokio::task::spawn_blocking(move || account.remove_device(id)).await;
            self.account.end();
        }
        self.view()
    }

    pub fn cancel_sign_in(&self) -> View {
        self.account.cancel_sign_in();
        self.view()
    }

    /// Fetch and admit `/bootstrap`, hand it to the service as
    /// `install_bundle`, and only then move the floors. Returns whether the
    /// service holds the new bundle.
    pub async fn sync(&self) -> bool {
        if !self.account.begin() {
            return false;
        }
        let account = Arc::clone(&self.account);
        let admitted = tokio::task::spawn_blocking(move || account.fetch())
            .await
            .ok()
            .flatten();
        let installed = match admitted {
            None => false,
            Some(admitted) => {
                let reply = self
                    .service(Envelope::install_bundle(&admitted.bundle))
                    .await;
                match reply {
                    Ok(status) => {
                        let mut m = self.model();
                        let serial = m.begin_read();
                        m.settle_poll(serial, Ok(status));
                        drop(m);
                        self.account.commit(admitted);
                        true
                    }
                    Err(error) => {
                        self.model()
                            .events
                            .push(crate::model::error_event(&error, "sync"));
                        self.account.note(match error {
                            ClientError::Rejected { code, .. } => refusal_copy(&code),
                            ClientError::NotInstalled => {
                                "配置已下载，但保护服务未安装。".to_owned()
                            }
                            ClientError::Unauthorized => {
                                "配置已下载，但保护服务拒绝了此应用。".to_owned()
                            }
                            _ => "配置已下载，但无法交给保护服务。".to_owned(),
                        });
                        false
                    }
                }
            }
        };
        self.account.end();
        installed
    }

    /// While protection is on, renew the device ticket before it runs out;
    /// the service puts it into the running kernel. Quiet: a failure shows
    /// nothing and is tried again. Returns how long to wait before the next
    /// call.
    pub async fn renew_ticket_if_due(&self) -> Duration {
        if !self.model().armed() || !self.account.ticket_renewal_due() {
            return RENEW_CHECK;
        }
        let before = self.account.notice();
        let renewed = self.sync().await;
        self.account.restore_notice(before);
        if renewed || self.account.ticket_expired() {
            RENEW_CHECK
        } else {
            RENEW_RETRY
        }
    }

    /// Sign out through the cloud; disarm with `sign_out` only once the
    /// server session is gone (the macOS `.revoked`).
    pub async fn sign_out(&self) -> View {
        if !self.account.begin() {
            return self.view();
        }
        let account = Arc::clone(&self.account);
        let outcome = tokio::task::spawn_blocking(move || account.sign_out())
            .await
            .unwrap_or(SignOut::Rejected);
        self.account.end();
        if outcome == SignOut::Revoked {
            return self.disarm(DisarmReason::SignOut).await;
        }
        self.view()
    }

    async fn service(&self, request: Envelope) -> Result<HelperStatus, ClientError> {
        let reply = self
            .transport
            .transact(SERVICE_PIPE, &request.encode())
            .await
            .map_err(pipe_error)?;
        status_of(&reply)
    }

    async fn service_diagnostics(&self, dumps: bool) -> Result<DiagnosticsPayload, ClientError> {
        let reply = self
            .transport
            .transact_within(
                SERVICE_PIPE,
                &Envelope::diagnostics_read(dumps).encode(),
                if dumps {
                    EXPORT_DIAGNOSTICS_TIMEOUT
                } else {
                    TRANSACT_TIMEOUT
                },
            )
            .await
            .map_err(pipe_error)?;
        let reply = Envelope::decode(&reply).map_err(protocol_error)?;
        match reply.kind {
            Kind::Diagnostics => reply.diagnostics.ok_or(ClientError::Malformed),
            Kind::Error => Err(refusal(reply.error.unwrap_or(ErrorBody {
                code: String::new(),
                message: String::new(),
            }))),
            _ => Err(ClientError::Malformed),
        }
    }

    async fn release(&self) -> Result<release::Report, ClientError> {
        let reply = self
            .transport
            .transact(RELEASE_PIPE, &release::Envelope::restore().encode())
            .await
            .map_err(pipe_error)?;
        let reply = release::Envelope::decode(&reply).map_err(protocol_error)?;
        match reply.kind {
            release::Kind::Report => reply.report.ok_or(ClientError::Malformed),
            release::Kind::Error => Err(refusal(reply.error.unwrap_or(ErrorBody {
                code: String::new(),
                message: String::new(),
            }))),
            release::Kind::Restore => Err(ClientError::Malformed),
        }
    }
}

fn status_of(reply: &[u8]) -> Result<HelperStatus, ClientError> {
    let reply = Envelope::decode(reply).map_err(protocol_error)?;
    match reply.kind {
        Kind::Status => reply.status.ok_or(ClientError::Malformed),
        Kind::Error => Err(refusal(reply.error.unwrap_or(ErrorBody {
            code: String::new(),
            message: String::new(),
        }))),
        _ => Err(ClientError::Malformed),
    }
}

/// Hex SHA-256 of a reply line without its newline, as the service's
/// `status_digest` computes it.
fn status_digest(line: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(line)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn pipe_error(error: PipeError) -> ClientError {
    match error {
        PipeError::NotInstalled => ClientError::NotInstalled,
        PipeError::AccessDenied => ClientError::Unauthorized,
        PipeError::TimedOut => ClientError::TimedOut,
        PipeError::Closed | PipeError::Failed => ClientError::Transport,
    }
}

fn protocol_error(error: ProtocolError) -> ClientError {
    match error {
        ProtocolError::UnsupportedVersion(version) => ClientError::VersionMismatch(Some(version)),
        ProtocolError::Malformed => ClientError::Malformed,
    }
}

fn refusal(error: ErrorBody) -> ClientError {
    match error.code.as_str() {
        "unauthorized" => ClientError::Unauthorized,
        "unsupported_version" => ClientError::VersionMismatch(None),
        "malformed" => ClientError::Malformed,
        _ => ClientError::Rejected {
            code: error.code,
            message: error.message,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use segue_client::Phase;

    use super::*;
    use crate::fake::{FakeService, CONNECT_DELAY};
    use crate::model::RESTORED_NOTICE;

    fn app(scenario: &str) -> App {
        App::new(Transport::Fake(Arc::new(FakeService::new(scenario))))
    }

    #[test]
    fn status_wait_matches_what_the_service_decodes_and_digests() {
        use segue_service::protocol as service;
        let line = Envelope::status_wait("abc", 30_000).encode();
        match service::decode_request(&line) {
            Ok(service::Request::StatusWait(wait)) => {
                assert_eq!((wait.since.as_str(), wait.timeout_ms), ("abc", 30_000));
            }
            other => panic!("service decoded {other:?}"),
        }
        let reply = br#"{"version":1,"kind":"status"}"#;
        assert_eq!(status_digest(reply), service::status_digest(reply));
    }

    /// A refused Connect is queued with its connect failure, and a health
    /// sample rides along; nothing is sent while signed out.
    #[tokio::test]
    async fn a_refused_connect_is_queued_for_telemetry() {
        let app = app("refuse:intent_write_failed");
        app.refresh().await;
        app.connect().await;
        assert_eq!(
            app.telemetry_tick(true).await,
            0,
            "signed out: nothing leaves"
        );
        let queued = app.telemetry().queued();
        let kinds: Vec<String> = queued
            .iter()
            .map(|e| format!("{}:{}", e.kind, e.code.as_deref().unwrap_or("")))
            .collect();
        assert!(
            kinds.contains(&"refusal:intent_write_failed".to_owned()),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&"connect:intent_write_failed".to_owned()),
            "{kinds:?}"
        );
        assert!(kinds.iter().any(|k| k.starts_with("health:")), "{kinds:?}");
    }

    /// Another program's TUN takeover is shown with its name, reported once
    /// as its kind only, and named as the reason of the failed connect.
    #[tokio::test]
    async fn a_conflict_is_shown_and_reported_by_kind_only() {
        let app = app("refuse:intent_write_failed,clash_tun");
        let view = app.refresh().await;
        assert!(
            view.conflict
                .as_deref()
                .is_some_and(|c| c.starts_with("Clash Verge 正在接管网络（虚拟网卡 Mihomo")),
            "{:?}",
            view.conflict
        );
        app.refresh().await;
        app.connect().await;
        app.telemetry_tick(false).await;
        let queued = app.telemetry().queued();
        let conflicts: Vec<_> = queued
            .iter()
            .filter(|e| e.code.as_deref() == Some("conflict_tun_route"))
            .collect();
        assert_eq!(conflicts.len(), 1, "{queued:?}");
        assert_eq!(conflicts[0].kind, "error");
        let connect = queued.iter().find(|e| e.kind == "connect").unwrap();
        assert_eq!(connect.attrs["reason"], "conflict_tun_route");
        let wire = serde_json::to_string(&queued).unwrap();
        assert!(
            !wire.contains("Clash") && !wire.contains("Mihomo"),
            "{wire}"
        );
    }

    /// Clash Verge's strict route blocks Segue's DNS: connected, but the
    /// window says AI names do not resolve and to turn off strict route.
    #[tokio::test]
    async fn a_dns_block_is_never_shown_as_plain_connected() {
        let view = app("connected,clash_strict").refresh().await;
        assert_eq!(view.phase, Phase::Connected);
        assert_eq!(view.chip, "需要处理");
        assert_eq!(view.title, "已连接，但 AI 域名无法解析");
        let conflict = view.conflict.unwrap_or_default();
        assert!(
            conflict.starts_with("Clash Verge 拦截了 DNS")
                && conflict.contains("关闭 Clash Verge 的“严格路由”"),
            "{conflict}"
        );
        let plain = app("connected,clash_tun").refresh().await;
        assert_eq!(plain.title, "AI 保护已生效");
    }

    /// End to end against `services/cloud/scripts/telemetry-e2e-cloud.ts`:
    /// signs in through its `cloud.json` (first entry dead), injects an
    /// `intent_write_failed` refusal and sends it. Runs only when
    /// `SEGUE_TELEMETRY_E2E_DIR` names that directory.
    #[tokio::test(flavor = "multi_thread")]
    async fn live_cloud_receives_an_injected_refusal() {
        let Some(dir) = std::env::var_os("SEGUE_TELEMETRY_E2E_DIR").map(PathBuf::from) else {
            return;
        };
        let email = std::env::var("SEGUE_TELEMETRY_E2E_EMAIL")
            .unwrap_or_else(|_| "win-e2e@example.com".into());
        let config = crate::cloud::CloudConfig::read(&dir.join("cloud.json")).expect("cloud.json");
        let transport =
            crate::cloud::CloudTransport::new(&config, &tokio::runtime::Handle::current())
                .expect("transport");
        let account = Account::new(
            Some(config),
            Some(Box::new(transport)),
            Box::new(crate::account::MemoryCredentials::default()),
            None,
            crate::account::unix_now,
            "Win-E2E".into(),
        );
        let app = App::with_env(
            Transport::Fake(Arc::new(FakeService::new("refuse:intent_write_failed"))),
            Arc::new(FakeUserEnv::from_scenario("off")),
            account,
        );
        app.start_sign_in(email.clone()).await;
        let code = std::fs::read_to_string(dir.join("otp").join(&email)).expect("otp");
        app.verify_code(code.trim().to_owned()).await;
        assert!(app.account.signed_in(), "{:?}", app.account.view().error);
        // The throwaway cloud publishes no catalog, so a Connect would stop
        // at sync; deliver the refusal through the model's reply path.
        {
            let mut m = app.model();
            let serial = m.begin_read();
            m.settle_action(
                serial,
                Err(ClientError::Rejected {
                    code: "intent_write_failed".into(),
                    message: String::new(),
                }),
            );
        }
        let sent = app.telemetry_tick(true).await;
        // The refusal, the health sample, and the sync failure
        // (`cloud_CATALOG_UNAVAILABLE`) verify_code ran into.
        assert!(sent >= 3, "sent {sent}");
        assert!(app.telemetry().queued().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn connect_holds_the_ai_lock_first_then_reports_the_fixture_exit() {
        let app = app("off");
        let off = app.refresh().await;
        assert_eq!(off.phase, Phase::Off);
        assert!(!off.switch_on && !off.switch_disabled);

        let arming = app.connect().await;
        assert_eq!(arming.phase, Phase::Connecting);
        assert!(arming.switch_on);
        assert_eq!(arming.health[1].value, "guard · dns:guard");

        tokio::time::sleep(CONNECT_DELAY).await;
        let connected = app.refresh().await;
        assert_eq!(connected.phase, Phase::Connected);
        assert_eq!(connected.subtitle, "AI 经 纽约 · 其他流量智能分流");
        assert_eq!(connected.health[2].value, "有效 · v7");
        assert!(connected.alert.is_none());

        assert_eq!(app.disconnect().await.phase, Phase::Off);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_names_its_action_and_outlives_the_next_poll() {
        let app = app("refuse:nrpt_rule_foreign");
        app.refresh().await;
        let refused = app.connect().await;
        assert_eq!(refused.phase, Phase::Failed);
        let error = refused
            .alert
            .as_ref()
            .and_then(|a| a.error.clone())
            .unwrap();
        assert!(
            error.contains("NRPT") && error.ends_with("（nrpt_rule_foreign）"),
            "{error}"
        );
        let polled = app.refresh().await;
        assert_eq!(polled.alert.and_then(|a| a.error), Some(error));
        assert!(!polled.switch_on);
        let checked = app.recheck().await;
        assert_eq!(checked.phase, Phase::Off);
        assert!(checked.alert.is_none());
        assert!(!checked.switch_disabled);
    }

    #[tokio::test(start_paused = true)]
    async fn restore_goes_to_segue_release_only_when_the_service_is_silent() {
        let wedged = app("wedged");
        let pending = wedged.wait_status("");
        tokio::pin!(pending);
        tokio::select! {
            biased;
            _ = &mut pending => panic!("wedged service answered"),
            _ = tokio::task::yield_now() => {}
        }
        let timeout = wedged.refresh().await;
        assert!(timeout.alert.unwrap().offer_restore);
        assert!(
            !wedged.confirm_restore().await.busy,
            "no confirm step, no restore"
        );
        assert!(wedged.request_restore().restore_confirm);
        let restored = wedged.confirm_restore().await;
        assert_eq!(restored.phase, Phase::Off);
        assert_eq!(pending.await.0.phase, Phase::Off, "late wait undid Restore");
        assert_eq!(
            restored.alert.and_then(|a| a.notice).as_deref(),
            Some(RESTORED_NOTICE)
        );
        assert_eq!(wedged.refresh().await.phase, Phase::Off);

        // A caller-check refusal would be repeated by SegueRelease.
        let refused = app("unauthorized");
        refused.request_restore();
        let view = refused.confirm_restore().await;
        assert_eq!(view.title, "保护服务拒绝连接");
        assert!(view.alert.unwrap().notice.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unavailable_service_disables_the_switch_and_offers_restore() {
        let missing = app("not_installed").refresh().await;
        assert_eq!(missing.title, "未安装保护服务");
        assert!(missing.switch_disabled);
        let alert = missing.alert.unwrap();
        assert!(alert.offer_recheck && alert.offer_restore && alert.danger);

        let version = app("version").refresh().await;
        assert_eq!(version.title, "保护服务版本不匹配");
        assert!(version.alert.unwrap().reason.unwrap().contains("v2"));
    }

    #[tokio::test]
    async fn a_degraded_or_timed_out_tunnel_offers_the_retry_it_describes() {
        for scenario in ["degraded", "guard"] {
            let view = app(scenario).refresh().await;
            if scenario == "guard" {
                assert_eq!(view.subtitle, "联网后自动重试，停止将解除保护");
            } else {
                assert!(view.subtitle.contains("重新连接"));
            }
            let alert = view.alert.unwrap();
            assert!(alert.offer_reconnect && !alert.offer_recheck);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn kernel_failure_keeps_the_lock_and_shows_the_stderr_tail() {
        let view = app("kernel_failed").refresh().await;
        assert_eq!(view.phase, Phase::Failed);
        assert_eq!(view.ai_badge, "内核级保持");
        let alert = view.alert.unwrap();
        assert!(alert.detail.unwrap().contains("create adapter failed"));
        assert!(alert.offer_reconnect && alert.offer_export && alert.offer_restore);
    }

    #[tokio::test(start_paused = true)]
    async fn export_diagnostics_collects_from_service_and_falls_back_when_offline() {
        use crate::diagnostics::{DiagnosticsDocument, ZipStore};

        let root = std::env::temp_dir().join(format!("segue-app-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let export_dir = root.join("Users").join("alice").join("Downloads");
        let fallback_state = root.join("ProgramData").join("Segue");
        std::fs::create_dir_all(&export_dir).unwrap();
        std::fs::create_dir_all(fallback_state.join("config")).unwrap();

        let failing = app("kernel_failed");
        let initial = failing.refresh().await;
        assert!(initial.alert.unwrap().offer_export);
        let home_str = root
            .join("Users")
            .join("alice")
            .to_string_lossy()
            .into_owned();
        let zip_path = failing
            .export_diagnostics_with(
                &export_dir,
                None,
                Some(&home_str),
                1_700_000_500,
                &["203.0.113.77"],
            )
            .await
            .unwrap();
        let after = failing.view();
        let notice = after.alert.unwrap().notice.unwrap();
        assert!(notice.starts_with("已导出诊断包：<home>"), "{notice}");
        assert!(!notice.contains("alice"), "{notice}");

        let entries = ZipStore::read(&std::fs::read(&zip_path).unwrap()).unwrap();
        let doc: DiagnosticsDocument = serde_json::from_slice(&entries["status.json"]).unwrap();
        assert_eq!(doc.versions.service_version.as_deref(), Some("0.1.0"));
        assert_eq!(doc.versions.installed_build.as_deref(), Some("dev"));
        assert_eq!(doc.versions.helper_protocol_version, 1);
        assert!(doc.collection_note.is_none());
        assert!(entries.contains_key("readbacks.json"));
        assert!(entries.contains_key("last-failures/service.last-failure.json"));
        assert!(entries.contains_key("logs/service.stderr.log"));
        assert!(entries.contains_key("logs/kernel.stderr.log"));

        std::fs::write(fallback_state.join("current"), "2026.12.10-2\n").unwrap();
        std::fs::write(
            fallback_state.join("release.last-failure.json"),
            r#"{"daemon":"release","stage":"restore","reason":"wfp_remove_failed","at":1700000333}"#,
        )
        .unwrap();
        std::fs::write(
            fallback_state.join("config").join("kernel.json"),
            r#"{"outbounds":{"ny":{"password":"must-not-be-collected"}}}"#,
        )
        .unwrap();

        let offline = app("not_installed");
        offline.refresh().await;
        let offline_zip = offline
            .export_diagnostics_with(
                &export_dir,
                Some(&fallback_state),
                Some(&home_str),
                1_700_000_600,
                &[],
            )
            .await
            .unwrap();
        let offline_entries = ZipStore::read(&std::fs::read(&offline_zip).unwrap()).unwrap();
        let offline_doc: DiagnosticsDocument =
            serde_json::from_slice(&offline_entries["status.json"]).unwrap();
        assert_eq!(offline_doc.availability, "not_installed");
        assert_eq!(
            offline_doc.versions.installed_build.as_deref(),
            Some("2026.12.10-2")
        );
        assert!(offline_doc
            .collection_note
            .unwrap()
            .contains("service_diagnostics_unavailable"));
        assert!(offline_entries.contains_key("last-failures/release.last-failure.json"));
        for (name, bytes) in &offline_entries {
            assert!(!name.contains("kernel.json"), "{name}");
            assert!(!std::str::from_utf8(bytes)
                .unwrap()
                .contains("must-not-be-collected"));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    mod real_service {
        use std::collections::BTreeMap;
        use std::io;
        use std::path::PathBuf;
        use std::sync::{Arc, Mutex};

        use segue_client::Phase;
        use segue_helper::wfp::{Lifetime, WfpPlan};
        use segue_helper::{Guid, KernelState, NrptRule, ObservedNrptRule};
        use segue_service::kernel::{
            KernelChild, KernelControl, KernelLauncher, KernelStatus as SvcKernelStatus,
            LaunchRequest,
        };
        use segue_service::machine::{Machine, NrptState, WfpState};
        use segue_service::paths::Paths;
        use segue_service::protocol::{
            decode_release_request, decode_request, error_reply, report_reply,
        };
        use segue_service::release::{Restorer, ServiceControl};
        use segue_service::service::Service;
        use serde_json::Value;
        use tokio::io::{duplex, AsyncBufReadExt, AsyncWriteExt, BufReader};

        use crate::app::App;
        use crate::model::{Tone, RESTORED_NOTICE};
        use crate::pipe::{Transport, RELEASE_PIPE};
        use crate::protocol::fixtures;

        const LIST: &str =
            "suffix anthropic.com\nsuffix openai.com\ncidr 160.79.104.0/23\ncidr 2607:6bc0::/48\n";
        const LUID: u64 = 0x0006_0000_0100_0000;

        #[derive(Default)]
        struct KernelSim {
            pid: Option<u32>,
            state: Option<KernelState>,
            omit_tun_name: bool,
        }

        struct Child(Arc<Mutex<KernelSim>>);

        impl KernelChild for Child {
            fn pid(&self) -> u32 {
                4242
            }
            fn try_exit(&mut self) -> Option<i64> {
                None
            }
            fn terminate(&mut self) {
                self.0.lock().unwrap().pid = None;
            }
        }

        struct Launcher(Arc<Mutex<KernelSim>>);

        impl KernelLauncher for Launcher {
            fn launch(&mut self, _: &LaunchRequest) -> io::Result<Box<dyn KernelChild>> {
                let mut sim = self.0.lock().unwrap();
                sim.pid = Some(4242);
                if sim.state.is_none() {
                    sim.state = Some(KernelState::Reconnecting);
                }
                Ok(Box::new(Child(Arc::clone(&self.0))))
            }
        }

        struct Control(Arc<Mutex<KernelSim>>);

        impl KernelControl for Control {
            fn status(&self) -> Option<SvcKernelStatus> {
                let sim = self.0.lock().unwrap();
                sim.pid?;
                let state = sim.state?;
                let raw = match state {
                    KernelState::Connected if sim.omit_tun_name => {
                        format!(
                            r#"{{"state":"connected","posture":"connected","tun_luid":{LUID}}}"#
                        )
                    }
                    KernelState::Connected => {
                        let mut v: Value =
                            serde_json::from_str(fixtures::KERNEL_CONNECTED).unwrap();
                        v["control_refused"] = Value::Array(Vec::new());
                        v["tun"]["interface"] = Value::String("Segue".into());
                        v["tun_luid"] = Value::from(LUID);
                        v.to_string()
                    }
                    _ => fixtures::KERNEL_RECONNECTING.to_owned(),
                };
                let luid = (state == KernelState::Connected).then_some(LUID);
                Some(SvcKernelStatus { state, luid, raw })
            }
            fn select_exit(&self, _: &str) -> Option<String> {
                None
            }
            fn connect(&self) {}
            fn wake(&self) {}
            fn renew_ticket(&self) -> bool {
                false
            }
        }

        #[derive(Default)]
        struct World {
            filters: BTreeMap<Guid, Lifetime>,
            provider: bool,
            nrpt: BTreeMap<String, ObservedNrptRule>,
            guard: bool,
            hide_live_luid: bool,
            service_fail_nrpt_delete: bool,
            release_calls: usize,
        }

        #[derive(Clone)]
        struct SimMachine {
            world: Arc<Mutex<World>>,
            kernel: Arc<Mutex<KernelSim>>,
            is_release_daemon: bool,
        }

        impl Machine for SimMachine {
            fn wfp_read(&mut self) -> io::Result<WfpState> {
                let w = self.world.lock().unwrap();
                Ok(WfpState {
                    filters: w.filters.keys().copied().collect(),
                    provider: w.provider,
                })
            }
            fn wfp_apply(&mut self, plan: &WfpPlan) -> io::Result<()> {
                let mut w = self.world.lock().unwrap();
                if plan.ensure_provider {
                    w.provider = true;
                }
                for f in &plan.install {
                    w.filters.insert(f.key, f.lifetime);
                }
                for k in &plan.remove {
                    w.filters.remove(k);
                }
                if plan.remove_provider {
                    w.provider = false;
                }
                Ok(())
            }
            fn nrpt_read(&mut self) -> io::Result<NrptState> {
                let w = self.world.lock().unwrap();
                Ok(NrptState {
                    local: w.nrpt.values().cloned().collect(),
                    policy_rules: 0,
                })
            }
            fn nrpt_write(&mut self, rule: &NrptRule) -> io::Result<()> {
                self.world
                    .lock()
                    .unwrap()
                    .nrpt
                    .insert(rule.key.clone(), ObservedNrptRule::of(rule));
                Ok(())
            }
            fn nrpt_delete(&mut self, key: &str) -> io::Result<()> {
                if !self.is_release_daemon && self.world.lock().unwrap().service_fail_nrpt_delete {
                    return Err(io::Error::other("nrpt locked"));
                }
                self.world.lock().unwrap().nrpt.remove(key);
                Ok(())
            }
            fn flush_resolver_cache(&mut self) -> io::Result<()> {
                Ok(())
            }
            fn tunnel_luid(&mut self) -> Option<u64> {
                if self.world.lock().unwrap().hide_live_luid {
                    return None;
                }
                self.kernel.lock().unwrap().pid.map(|_| LUID)
            }
            fn set_guard(&mut self, listen: bool) -> io::Result<()> {
                self.world.lock().unwrap().guard = listen;
                Ok(())
            }
        }

        struct ScmSim {
            world: Arc<Mutex<World>>,
            kernel: Arc<Mutex<KernelSim>>,
        }

        impl ServiceControl for ScmSim {
            fn stop_service(&mut self) -> bool {
                self.world
                    .lock()
                    .unwrap()
                    .filters
                    .retain(|_, l| *l != Lifetime::Session);
                true
            }
            fn stop_kernel(&mut self) -> bool {
                self.kernel.lock().unwrap().pid = None;
                true
            }
            fn start_service(&mut self) {}
        }

        struct LiveHarness {
            dir: PathBuf,
            paths: Paths,
            world: Arc<Mutex<World>>,
            kernel: Arc<Mutex<KernelSim>>,
            service: Arc<Mutex<Service<SimMachine>>>,
            app: App,
        }

        impl LiveHarness {
            fn new(tag: &str) -> Self {
                let dir = std::env::temp_dir()
                    .join(format!("segue-ui-real-svc-{tag}-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                let bin = dir.join("bin");
                std::fs::create_dir_all(&bin).unwrap();
                std::fs::write(bin.join("ai-lock.txt"), LIST).unwrap();
                let paths = Paths::new(dir.join("state"), bin);
                let world = Arc::new(Mutex::new(World::default()));
                let kernel = Arc::new(Mutex::new(KernelSim::default()));
                let svc = Self::make_service(&paths, &world, &kernel);
                let service = Arc::new(Mutex::new(svc));

                let svc_handle = Arc::clone(&service);
                let paths_for_release = paths.clone();
                let world_for_release = Arc::clone(&world);
                let kernel_for_release = Arc::clone(&kernel);
                let transport = Transport::Duplex(Arc::new(move |pipe| {
                    let (client, server) = duplex(64 * 1024);
                    let is_release = pipe == RELEASE_PIPE;
                    let svc = Arc::clone(&svc_handle);
                    let paths = paths_for_release.clone();
                    let world = Arc::clone(&world_for_release);
                    let kernel = Arc::clone(&kernel_for_release);
                    tokio::spawn(async move {
                        let mut stream = BufReader::new(server);
                        let mut line = Vec::new();
                        if stream.read_until(b'\n', &mut line).await.is_err() {
                            return;
                        }
                        let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
                        let reply = if is_release {
                            world.lock().unwrap().release_calls += 1;
                            match decode_release_request(trimmed) {
                                Ok(()) => {
                                    let machine = SimMachine {
                                        world: Arc::clone(&world),
                                        kernel: Arc::clone(&kernel),
                                        is_release_daemon: true,
                                    };
                                    let scm = ScmSim {
                                        world: Arc::clone(&world),
                                        kernel: Arc::clone(&kernel),
                                    };
                                    let report =
                                        Restorer::new(paths.clone(), machine, scm).restore();
                                    // `SegueRelease` restarts `SegueService`, which reloads intent from disk.
                                    *svc.lock().unwrap() =
                                        LiveHarness::make_service(&paths, &world, &kernel);
                                    report_reply(&report)
                                }
                                Err(code) => error_reply(code, "bad release request"),
                            }
                        } else {
                            match decode_request(trimmed) {
                                Ok(req) => svc.lock().unwrap().handle(req),
                                Err(code) => error_reply(code, "bad service request"),
                            }
                        };
                        let _ = stream.get_mut().write_all(&reply).await;
                    });
                    Ok(client)
                }));

                Self {
                    dir,
                    paths,
                    world,
                    kernel,
                    service,
                    app: App::new(transport),
                }
            }

            fn make_service(
                paths: &Paths,
                world: &Arc<Mutex<World>>,
                kernel: &Arc<Mutex<KernelSim>>,
            ) -> Service<SimMachine> {
                let mut svc = Service::start(
                    paths.clone(),
                    SimMachine {
                        world: Arc::clone(world),
                        kernel: Arc::clone(kernel),
                        is_release_daemon: false,
                    },
                    Box::new(Launcher(Arc::clone(kernel))),
                    Box::new(Control(Arc::clone(kernel))),
                    false,
                );
                svc.converge();
                svc
            }
        }

        impl Drop for LiveHarness {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        #[tokio::test(start_paused = true)]
        async fn real_service_status_json_reaches_connected_without_tun_interface() {
            let h = LiveHarness::new("connected");
            assert_eq!(h.app.refresh().await.phase, Phase::Off);

            let arming = h.app.connect().await;
            assert_eq!(arming.phase, Phase::Connecting);
            assert_eq!(arming.health[1].value, "guard · dns:guard");

            h.kernel.lock().unwrap().state = Some(KernelState::Connected);
            h.service.lock().unwrap().tick(1_000);

            let connected = h.app.refresh().await;
            assert_eq!(connected.phase, Phase::Connected);
            assert_eq!(connected.subtitle, "AI 经 纽约 · 其他流量智能分流");
            assert_eq!(connected.health[3].value, "Segue");
            assert_eq!(connected.health[3].tone, Tone::Ok);
            assert_eq!(connected.footer, "WinTun Segue · 托盘常驻");
            assert!(connected.alert.is_none());

            // Minimal kernel JSON (no `tun.interface`, only `tun_luid` on the
            // service read-back) still shows Connected with the LUID.
            h.kernel.lock().unwrap().omit_tun_name = true;
            h.service.lock().unwrap().tick(2_000);
            let minimal = h.app.refresh().await;
            assert_eq!(minimal.phase, Phase::Connected);
            assert_eq!(minimal.health[3].value, format!("0x{LUID:x}"));
            assert_eq!(minimal.health[3].tone, Tone::Ok);

            // When the service no longer sees the live WinTun LUID, Connected
            // drops immediately even if the kernel still claims connected.
            h.world.lock().unwrap().hide_live_luid = true;
            h.service.lock().unwrap().tick(3_000);
            let missing_tun = h.app.refresh().await;
            assert_eq!(missing_tun.phase, Phase::ProtectedOffline);
            assert_eq!(
                missing_tun.alert.and_then(|a| a.reason).as_deref(),
                Some("保护服务没有看到隧道。")
            );
        }

        #[tokio::test(start_paused = true)]
        async fn stale_generation_retries_and_release_failed_falls_back_to_segue_release() {
            let h = LiveHarness::new("restore");
            h.app.refresh().await;
            h.app.connect().await;
            h.kernel.lock().unwrap().state = Some(KernelState::Connected);
            h.service.lock().unwrap().tick(1_000);
            assert_eq!(h.app.refresh().await.phase, Phase::Connected);

            // Advance the service's stored generation behind the app's back;
            // `disconnect` hits `stale_generation`, re-reads status, and retries.
            let bump = decode_request(
                br#"{"version":1,"kind":"arm","arm":{"schemaVersion":1,"generation":10,"intent":"user_connect","anchor_revision":0,"manifest_digest":"","egress":[],"exit_ifaces":[],"strict":false,"evidence":{"posture":"connecting"}}}"#,
            )
            .unwrap();
            h.service.lock().unwrap().handle(bump);
            assert_eq!(h.app.disconnect().await.phase, Phase::Off);
            assert_eq!(
                h.paths.intent_store().load().unwrap().unwrap().generation,
                11
            );

            // `confirm_restore` retries `stale_generation` without needing SegueRelease.
            h.app.connect().await;
            let bump = decode_request(
                br#"{"version":1,"kind":"arm","arm":{"schemaVersion":1,"generation":20,"intent":"user_connect","anchor_revision":0,"manifest_digest":"","egress":[],"exit_ifaces":[],"strict":false,"evidence":{"posture":"connecting"}}}"#,
            )
            .unwrap();
            h.service.lock().unwrap().handle(bump);
            h.app.request_restore();
            let restored_by_svc = h.app.confirm_restore().await;
            assert_eq!(restored_by_svc.phase, Phase::Off);
            assert_eq!(h.world.lock().unwrap().release_calls, 0);

            // Plain `disconnect` surfaces `release_failed` without calling SegueRelease.
            h.app.connect().await;
            h.world.lock().unwrap().service_fail_nrpt_delete = true;
            let failed_disconnect = h.app.disconnect().await;
            assert_eq!(h.world.lock().unwrap().release_calls, 0);
            let alert = failed_disconnect.alert.unwrap();
            assert!(alert.error.unwrap().ends_with("（release_failed）"));
            assert!(alert.offer_restore);

            // `confirm_restore` on `release_failed` hands over to `SegueRelease`,
            // which clears NRPT, WFP, and intent and restarts `SegueService`.
            h.app.request_restore();
            let restored = h.app.confirm_restore().await;
            assert_eq!(h.world.lock().unwrap().release_calls, 1);
            assert_eq!(
                restored.alert.and_then(|a| a.notice).as_deref(),
                Some(RESTORED_NOTICE)
            );
            assert!(h.world.lock().unwrap().nrpt.is_empty());
            assert!(h.world.lock().unwrap().filters.is_empty());

            // Immediately after Restore (while `model.helper` is `None` and the
            // restarted service holds generation >= 22), `connect` hits
            // `stale_generation` on generation 1 and retries cleanly.
            h.world.lock().unwrap().service_fail_nrpt_delete = false;
            let reconnected = h.app.connect().await;
            assert_eq!(reconnected.phase, Phase::Connecting);
            assert!(reconnected.alert.is_none());
        }
    }

    fn signed_in_app(scenario: &str) -> (App, Arc<FakeService>) {
        let fake = Arc::new(FakeService::new(scenario));
        let cloud = crate::account::test_cloud::TestCloud::new();
        let app = App::with_env(
            Transport::Fake(Arc::clone(&fake)),
            Arc::new(FakeUserEnv::from_scenario("off")),
            crate::account::test_cloud::account(&cloud),
        );
        (app, fake)
    }

    #[tokio::test(start_paused = true)]
    async fn connect_needs_sign_in_then_installs_the_bundle_before_arming() {
        let (app, fake) = signed_in_app("off");
        app.refresh().await;
        let refused = app.connect().await;
        assert_eq!(refused.phase, Phase::Off, "signed out never arms");
        assert!(app.account.view().error.unwrap().contains("登录"));

        app.start_sign_in("user@example.com".into()).await;
        app.verify_code("123456".into()).await;
        assert_eq!(fake.bundles(), 1, "sign-in syncs into the service");
        let account = app.account.view();
        assert!(account.signed_in && account.error.is_none(), "{account:?}");
        assert_eq!(account.policy_version, Some(1));

        assert_eq!(app.connect_if(|| false).await.phase, Phase::Off);
        assert_eq!(app.refresh().await.phase, Phase::Off, "cancel never armed");
        assert_eq!(app.connect().await.phase, Phase::Connecting);
        assert_eq!(fake.bundles(), 1, "a fresh ticket needs no second sync");
    }

    /// An armed PC left alone renews the ticket in its last hour. A failure
    /// changes nothing the user sees and is tried again, sooner once the
    /// ticket has run out.
    #[tokio::test(start_paused = true)]
    async fn an_armed_pc_renews_its_ticket_before_it_runs_out() {
        use crate::account::test_cloud;
        use std::sync::atomic::{AtomicU64, Ordering};
        static CLOCK: AtomicU64 = AtomicU64::new(0);
        let bootstrap: serde_json::Value = serde_json::from_str(test_cloud::BOOTSTRAP).unwrap();
        CLOCK.store(bootstrap["server_time"].as_u64().unwrap(), Ordering::SeqCst);
        let cloud = test_cloud::TestCloud::new();
        let fake = Arc::new(FakeService::new("off"));
        let account = Account::new(
            Some(test_cloud::config()),
            Some(Box::new(cloud.clone())),
            Box::new(crate::account::MemoryCredentials::default()),
            None,
            || CLOCK.load(Ordering::SeqCst),
            "Test-PC".into(),
        );
        let app = App::with_env(
            Transport::Fake(Arc::clone(&fake)),
            Arc::new(FakeUserEnv::from_scenario("off")),
            account,
        );
        app.start_sign_in("user@example.com".into()).await;
        app.verify_code("123456".into()).await;
        CLOCK.fetch_add(app.account.ticket_left().unwrap() - 600, Ordering::SeqCst);
        assert_eq!(app.renew_ticket_if_due().await, RENEW_CHECK);
        assert_eq!(fake.bundles(), 1, "off: connect syncs when it has to");

        app.connect().await;
        assert_eq!(app.renew_ticket_if_due().await, RENEW_CHECK);
        assert_eq!(fake.bundles(), 2, "ten minutes left");

        let good = cloud.bootstrap.lock().unwrap().take();
        app.account.note("earlier");
        assert_eq!(app.renew_ticket_if_due().await, RENEW_RETRY);
        CLOCK.fetch_add(600, Ordering::SeqCst);
        assert_eq!(app.renew_ticket_if_due().await, RENEW_CHECK, "expired");
        assert_eq!(fake.bundles(), 2);
        assert_eq!(app.account.view().error.as_deref(), Some("earlier"));

        *cloud.bootstrap.lock().unwrap() = good;
        CLOCK.fetch_sub(1200, Ordering::SeqCst);
        app.renew_ticket_if_due().await;
        assert_eq!(fake.bundles(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_bundle_the_service_refuses_is_not_recorded_and_does_not_arm() {
        let (app, fake) = signed_in_app("refuse:bundle_policy_invalid");
        app.start_sign_in("user@example.com".into()).await;
        app.verify_code("123456".into()).await;
        assert_eq!(fake.bundles(), 0);
        let account = app.account.view();
        assert!(account
            .error
            .unwrap()
            .ends_with("（bundle_policy_invalid）"));
        assert_eq!(
            account.policy_version, None,
            "floors stay where the service is"
        );

        let view = app.connect().await;
        assert_eq!(
            view.phase,
            Phase::Off,
            "connect syncs again, is refused, and stops"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_exit_picker_switches_only_while_connected() {
        let connected = app("connected");
        let view = connected.refresh().await;
        assert_eq!(view.exits, ["la", "ny"]);
        assert!(view.exit_switchable);

        let la = connected.select_exit("la").await;
        assert_eq!(la.exit_choice, "la");
        assert_eq!(la.exit, "洛杉矶");
        assert_eq!(la.subtitle, "AI 经 洛杉矶 · 其他流量智能分流");
        let auto = connected.select_exit("auto").await;
        assert_eq!(auto.exit, "自动 · 纽约");

        let unknown = connected.select_exit("tokyo").await;
        assert!(unknown
            .alert
            .unwrap()
            .error
            .unwrap()
            .contains("exit_invalid"));

        let off = app("off");
        assert!(!off.refresh().await.exit_switchable);
        let failed = off.select_exit("la").await;
        assert!(failed
            .alert
            .unwrap()
            .error
            .unwrap()
            .contains("exit_select_failed"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_loopback_proxy_is_cleared_on_click_and_a_live_one_is_left_alone() {
        let env = Arc::new(FakeUserEnv::from_scenario("off"));
        env.set_proxy(true, "127.0.0.1:7890", &[]);
        let ui = App::with_env(
            Transport::Fake(Arc::new(FakeService::new("off"))),
            env.clone(),
            Account::unconfigured(),
        );
        let view = ui.refresh().await;
        assert!(view.dead_proxy.unwrap().contains("127.0.0.1:7890"));

        let after_proxy = ui.clear_dead_proxy().await;
        assert!(!env.proxy_enabled());
        assert!(after_proxy
            .alert
            .and_then(|a| a.notice)
            .unwrap()
            .contains("127.0.0.1:7890"));
        assert!(after_proxy.dead_proxy.is_none());

        // A live loopback listener (Clash Verge) shows no dead-proxy button and stays enabled.
        env.set_proxy(true, "127.0.0.1:7897", &[7897]);
        assert!(ui.refresh().await.dead_proxy.is_none());
        ui.clear_dead_proxy().await;
        assert!(env.proxy_enabled());
    }
}
