//! The window's actions: poll, Connect, Disconnect, and Restore network.
//! Each sends one envelope and applies the read-back; the model lock is never
//! held across a pipe round trip.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::model::{ClientError, Model, View};
use crate::pipe::{PipeError, Transport, RELEASE_PIPE, SERVICE_PIPE};
use crate::protocol::{
    release, ArmIntent, DisarmIntent, DisarmReason, Envelope, ErrorBody, HelperStatus, Kind,
    ProtocolError,
};
#[cfg(test)]
use crate::tono::FakeUserEnv;
use crate::tono::UserEnv;

/// How long Restore waits for the service before going to SegueRelease,
/// the same 3 s as the macOS menu.
pub const RESTORE_SERVICE_TIMEOUT: Duration = Duration::from_secs(3);

pub struct App {
    model: Mutex<Model>,
    transport: Transport,
    env: Arc<dyn UserEnv>,
}

impl App {
    #[cfg(test)]
    pub fn new(transport: Transport) -> Self {
        Self::with_env(transport, Arc::new(FakeUserEnv::from_scenario("off")))
    }

    pub fn with_env(transport: Transport, env: Arc<dyn UserEnv>) -> Self {
        let mut model = Model::default();
        model.set_local(env.survey());
        Self {
            model: Mutex::new(model),
            transport,
            env,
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
        let local = self.env.survey();
        let mut m = self.model();
        m.set_local(local);
        m.settle_poll(serial, result);
        m.view()
    }

    pub async fn connect(&self) -> View {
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
        let local = self.env.survey();
        let mut m = self.model();
        m.connect_in_flight = false;
        m.busy = false;
        m.set_local(local);
        m.settle_action(serial, result);
        m.view()
    }

    /// Explicit Disconnect, the only button besides Restore that disarms.
    /// Quitting the app never sends disarm.
    pub async fn disconnect(&self) -> View {
        let Some((serial, generation)) = ({
            let mut m = self.model();
            m.begin().then(|| (m.begin_read(), m.next_generation()))
        }) else {
            return self.view();
        };
        let disarm = DisarmIntent::new(generation, DisarmReason::UserDisconnect);
        let result = self.service(Envelope::disarm(disarm)).await;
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

    /// Launches Tono's registered uninstaller on the user's click.
    /// `%ProgramData%\Tono` stays untouched.
    pub async fn uninstall_tono(&self) -> View {
        if !self.model().begin() {
            return self.view();
        }
        let outcome = self.env.launch_tono_uninstaller();
        let local = self.env.survey();
        let mut m = self.model();
        m.busy = false;
        m.set_local(local);
        m.apply_tono_uninstall(outcome);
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

    async fn service(&self, request: Envelope) -> Result<HelperStatus, ClientError> {
        let reply = self
            .transport
            .transact(SERVICE_PIPE, &request.encode())
            .await
            .map_err(pipe_error)?;
        let reply = Envelope::decode(&reply).map_err(protocol_error)?;
        match reply.kind {
            Kind::Status => reply.status.ok_or(ClientError::Malformed),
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

    #[tokio::test(start_paused = true)]
    async fn dead_proxy_and_tono_uninstall_run_on_click_and_tell_users_to_sign_up() {
        let env = Arc::new(FakeUserEnv::from_scenario("off"));
        env.set_proxy(true, "127.0.0.1:7890", &[]);
        env.set_tono_uninstallable(true, None);
        let ui = App::with_env(
            Transport::Fake(Arc::new(FakeService::new("off,tono_dns_leftover"))),
            env.clone(),
        );
        let view = ui.refresh().await;
        let mig = view.migration.expect("migration banner");
        assert!(mig.offer_clear_proxy);
        assert!(mig.dead_proxy.unwrap().contains("127.0.0.1:7890"));
        assert!(mig.offer_uninstall_tono);
        let prompt = mig.tono_prompt.unwrap();
        assert!(
            prompt.contains("不会导入") && prompt.contains("注册新的 Segue 账户"),
            "{prompt}"
        );
        assert!(
            view.health
                .iter()
                .any(|h| h.label == "Tono 遗留 DNS 快照" && h.value.contains("protected-dns.json")),
            "diagnostics report un-restored Tono DNS captures"
        );

        let after_proxy = ui.clear_dead_proxy().await;
        assert!(!env.proxy_enabled());
        assert!(after_proxy
            .alert
            .and_then(|a| a.notice)
            .unwrap()
            .contains("127.0.0.1:7890"));
        assert!(
            !after_proxy.migration.as_ref().unwrap().offer_clear_proxy,
            "dead proxy prompt gone, Tono uninstall prompt still standing"
        );
        assert!(after_proxy.migration.unwrap().offer_uninstall_tono);

        // A live loopback listener (Clash Verge) shows no dead-proxy button and stays enabled.
        env.set_proxy(true, "127.0.0.1:7897", &[7897]);
        let live_view = ui.refresh().await;
        assert!(!live_view.migration.unwrap().offer_clear_proxy);
        ui.clear_dead_proxy().await;
        assert!(env.proxy_enabled());

        let after_uninstall = ui.uninstall_tono().await;
        assert_eq!(env.uninstaller_launches(), 1);
        let notice = after_uninstall.alert.and_then(|a| a.notice).unwrap();
        assert!(notice.contains("注册新的 Segue 账户"), "{notice}");
    }

    #[tokio::test(start_paused = true)]
    async fn tono_update_in_flight_and_handoff_refusal_show_exact_reasons() {
        let updating = app("tono_updating");
        let polled = updating.refresh().await;
        let mig = polled.migration.expect("in-flight migration banner");
        assert!(mig.update_in_flight.unwrap().contains("正在完成更新"));
        assert!(
            !mig.offer_uninstall_tono,
            "do not offer uninstall mid-update"
        );

        let refused = updating.connect().await;
        let err = refused.alert.unwrap().error.unwrap();
        assert!(
            err.contains("正在完成更新")
                && err.contains("注册新的 Segue 账户")
                && err.ends_with("（tono_active）"),
            "{err}"
        );

        let handoff_refused = app("tono_refused:TONO_WFP_ENGINE_WEDGED");
        handoff_refused.refresh().await;
        let view = handoff_refused.connect().await;
        let alert = view.alert.unwrap();
        assert!(alert.error.unwrap().ends_with("（tono_active）"));
        assert_eq!(
            alert.detail.as_deref(),
            Some("Tono 返回原因：TONO_WFP_ENGINE_WEDGED")
        );
    }
}
