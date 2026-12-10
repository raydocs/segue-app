//! The window's actions: poll, Connect, Disconnect, Restore network, the exit
//! picker, and the account (sign-in, sync, sign-out). Each pipe action sends
//! one envelope and applies the read-back; the model lock is never held
//! across a pipe round trip, and cloud calls run on the blocking pool.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::Serialize;

use crate::account::{Account, AccountView, SignOut};
use crate::model::{refusal_copy, ClientError, Model, View};
use crate::pipe::{PipeError, Transport, RELEASE_PIPE, SERVICE_PIPE};
use crate::protocol::{
    release, ArmIntent, DisarmIntent, DisarmReason, Envelope, HelperStatus, Kind, ProtocolError,
};

/// How long Restore waits for the service before going to SegueRelease,
/// the same 3 s as the macOS menu.
pub const RESTORE_SERVICE_TIMEOUT: Duration = Duration::from_secs(3);

pub struct App {
    model: Mutex<Model>,
    transport: Transport,
    account: Arc<Account>,
}

/// What the window renders: the protection view and the account beside it.
#[derive(Debug, Serialize)]
pub struct Screen {
    #[serde(flatten)]
    pub view: View,
    pub account: AccountView,
}

impl App {
    pub fn new(transport: Transport, account: Account) -> Self {
        Self {
            model: Mutex::new(Model::default()),
            transport,
            account: Arc::new(account),
        }
    }

    pub fn screen(&self, view: View) -> Screen {
        Screen {
            view,
            account: self.account.view(),
        }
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
        let Some(serial) = ({
            let mut m = self.model();
            (!m.busy).then(|| m.begin_read())
        }) else {
            return self.view();
        };
        let result = self.service(Envelope::status_read()).await;
        let mut m = self.model();
        m.settle_poll(serial, result);
        m.view()
    }

    /// Connect. With a cloud account configured, as on the Mac: signed out
    /// refuses, and a PC that never synced or whose ticket expired syncs
    /// first and connects only if the service took the bundle.
    pub async fn connect(&self) -> View {
        if self.account.configured() {
            if !self.account.signed_in() {
                self.account.note("请先登录账号，再开启保护。");
                return self.view();
            }
            if self.account.must_sync_before_connect() && !self.sync().await {
                return self.view();
            }
        }
        let Some((serial, generation)) = ({
            let mut m = self.model();
            m.begin().then(|| {
                m.connect_in_flight = true;
                (m.begin_read(), m.next_generation())
            })
        }) else {
            return self.view();
        };
        let result = self
            .service(Envelope::arm(ArmIntent::user_connect(generation)))
            .await;
        let mut m = self.model();
        m.connect_in_flight = false;
        m.busy = false;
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
        let disarm = DisarmIntent::new(generation, reason);
        let result = self.service(Envelope::disarm(disarm)).await;
        let mut m = self.model();
        m.busy = false;
        m.settle_action(serial, result);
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
    /// time, SegueRelease clears WFP, NRPT, and intent without it.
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
        let disarm = DisarmIntent::new(generation, DisarmReason::UserDisconnect);
        let outcome = tokio::time::timeout(
            RESTORE_SERVICE_TIMEOUT,
            self.service(Envelope::disarm(disarm)),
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
                        self.account.note(match error {
                            ClientError::Rejected(code) => refusal_copy(&code),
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
        let reply = Envelope::decode(&reply).map_err(protocol_error)?;
        match reply.kind {
            Kind::Status => reply.status.ok_or(ClientError::Malformed),
            Kind::Error => Err(refusal(reply.error.map(|e| e.code).unwrap_or_default())),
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
            release::Kind::Error => Err(refusal(reply.error.map(|e| e.code).unwrap_or_default())),
            release::Kind::Restore => Err(ClientError::Malformed),
        }
    }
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

fn refusal(code: String) -> ClientError {
    match code.as_str() {
        "unauthorized" => ClientError::Unauthorized,
        "unsupported_version" => ClientError::VersionMismatch(None),
        "malformed" => ClientError::Malformed,
        _ => ClientError::Rejected(code),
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
        App::new(
            Transport::Fake(Arc::new(FakeService::new(scenario))),
            Account::unconfigured(),
        )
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
        assert_eq!(connected.subtitle, "AI 固定走 ny · 普通流量智能分流");
        assert_eq!(connected.health[2].value, "有效 · v7");
        assert!(connected.alert.is_none());

        assert_eq!(app.disconnect().await.phase, Phase::Off);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_names_its_action_and_outlives_the_next_poll() {
        let app = app("refuse:tono_active");
        app.refresh().await;
        let refused = app.connect().await;
        assert_eq!(refused.phase, Phase::Failed);
        let error = refused
            .alert
            .as_ref()
            .and_then(|a| a.error.clone())
            .unwrap();
        assert!(
            error.contains("Tono") && error.ends_with("（tono_active）"),
            "{error}"
        );
        let polled = app.refresh().await;
        assert_eq!(polled.alert.and_then(|a| a.error), Some(error));
        assert!(!polled.switch_on);
    }

    #[tokio::test(start_paused = true)]
    async fn restore_goes_to_segue_release_only_when_the_service_is_silent() {
        let wedged = app("wedged");
        assert!(
            !wedged.confirm_restore().await.busy,
            "no confirm step, no restore"
        );
        assert!(wedged.request_restore().restore_confirm);
        let restored = wedged.confirm_restore().await;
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

    #[tokio::test(start_paused = true)]
    async fn kernel_failure_keeps_the_lock_and_shows_the_stderr_tail() {
        let view = app("kernel_failed").refresh().await;
        assert_eq!(view.phase, Phase::Failed);
        assert_eq!(view.ai_badge, "内核级保持");
        let alert = view.alert.unwrap();
        assert!(alert.detail.unwrap().contains("create adapter failed"));
        assert!(alert.offer_reconnect && alert.offer_restore);
    }

    fn signed_in_app(scenario: &str) -> (App, Arc<FakeService>) {
        let fake = Arc::new(FakeService::new(scenario));
        let cloud = crate::account::test_cloud::TestCloud::new();
        let app = App::new(
            Transport::Fake(Arc::clone(&fake)),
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

        assert_eq!(app.connect().await.phase, Phase::Connecting);
        assert_eq!(fake.bundles(), 1, "a fresh ticket needs no second sync");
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
        assert_eq!(la.exit, "la");
        assert_eq!(la.subtitle, "AI 固定走 la · 普通流量智能分流");
        let auto = connected.select_exit("auto").await;
        assert_eq!(auto.exit, "自动优选 · ny");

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
}
