//! What the window shows, derived from the last service read-back the same
//! way the macOS `ConnectionModel` and `SeguePopoverView` derive it. The
//! window keeps no state machine of its own: every field of [`View`] comes
//! from the read-back, the last error, and whether a request is in flight.

use segue_client::Phase;
use serde::Serialize;

use crate::diagnostics::{ReadbackSample, SnapshotInput};
use crate::protocol::{
    ai_layer, release, HelperStatus, KernelStatus, KERNEL_FAILED, PROTOCOL_VERSION,
};
use crate::telemetry::Event;
use crate::tono::{ClearProxyOutcome, LocalSurvey};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    Unknown,
    Ready,
    NotInstalled,
    VersionMismatch,
    Unauthorized,
}

impl Availability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Ready => "ready",
            Self::NotInstalled => "not_installed",
            Self::VersionMismatch => "version_mismatch",
            Self::Unauthorized => "unauthorized",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    NotInstalled,
    VersionMismatch(Option<i64>),
    Unauthorized,
    Malformed,
    Rejected { code: String, message: String },
    Transport,
    TimedOut,
}

impl ClientError {
    /// SegueRelease takes over Restore when the service gave no answer, or when
    /// the service cleared intent and could not release the layer
    /// (`release_failed`). A definitive refusal (version, caller check) would
    /// be repeated by the release service, which checks callers the same way.
    pub fn release_takes_over(&self) -> bool {
        matches!(
            self,
            ClientError::TimedOut | ClientError::Transport | ClientError::NotInstalled
        ) || matches!(self, ClientError::Rejected { code, .. } if code == "release_failed")
    }
}

pub const RESTORED_NOTICE: &str = "SegueRelease 服务已恢复本机网络。";
pub const PARTIAL_RESTORE_NOTICE: &str =
    "SegueRelease 服务已恢复本机网络，但部分项目没有读回干净。请导出诊断信息。";
pub const EXPORT_WRITE_FAILED: &str = "无法写入诊断压缩包，请检查下载目录权限。";
const MAX_READBACK_SAMPLES: usize = 20;

pub struct Model {
    availability: Availability,
    mismatched_version: Option<i64>,
    helper: Option<HelperStatus>,
    kernel: Option<KernelStatus>,
    samples: Vec<ReadbackSample>,
    local: LocalSurvey,
    /// From the last status poll; the next good poll clears it.
    poll_error: Option<String>,
    /// From the last button the user pressed; kept until the next one, so a
    /// refusal does not vanish on the next poll.
    action_error: Option<String>,
    action_detail: Option<String>,
    notice: Option<String>,
    pub restore_needs_confirmation: bool,
    pub busy: bool,
    pub connect_in_flight: bool,
    read_serial: u64,
    /// Telemetry events this model noticed; the app moves them to the queue.
    pub events: Vec<Event>,
    /// Click to first fully connected read-back.
    pub connect_started: Option<std::time::Instant>,
    reconnect_started: Option<std::time::Instant>,
}

/// How long a Connect may take before it is reported as a timeout.
pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

impl Default for Model {
    fn default() -> Self {
        Self {
            availability: Availability::Unknown,
            mismatched_version: None,
            helper: None,
            kernel: None,
            samples: Vec::new(),
            local: LocalSurvey::default(),
            poll_error: None,
            action_error: None,
            action_detail: None,
            notice: None,
            restore_needs_confirmation: false,
            busy: false,
            connect_in_flight: false,
            read_serial: 0,
            events: Vec::new(),
            connect_started: None,
            reconnect_started: None,
        }
    }
}

impl Model {
    /// Starts a user action. Returns false while another one is in flight.
    pub fn begin(&mut self) -> bool {
        if self.busy {
            return false;
        }
        self.busy = true;
        self.notice = None;
        self.action_error = None;
        self.action_detail = None;
        true
    }

    /// The service's last read-back says a Tono update is running.
    pub fn tono_update_in_flight(&self) -> bool {
        self.helper
            .as_ref()
            .and_then(|h| h.tono.as_ref())
            .is_some_and(|t| t.update.state == "in_flight")
    }

    pub fn set_local(&mut self, local: LocalSurvey) {
        self.local = local;
    }

    pub fn apply_clear_proxy(&mut self, outcome: Result<ClearProxyOutcome, String>) {
        match outcome {
            Ok(ClearProxyOutcome::Cleared(server)) => {
                self.events.push(
                    Event::new("migration")
                        .step("clear_dead_proxy")
                        .outcome("success"),
                );
                self.local.dead_proxy = None;
                if let Some(tono) = self.helper.as_mut().and_then(|h| h.tono.as_mut()) {
                    if tono.proxy.state == "dead" {
                        tono.proxy.state = "none".into();
                        tono.proxy.server = None;
                    }
                }
                self.notice = Some(format!("已关闭失效的本机系统代理（{server}）。"));
            }
            Ok(ClearProxyOutcome::AlreadyOff) => {
                self.local.dead_proxy = None;
                self.notice = Some("本机系统代理已处于关闭状态。".into());
            }
            Ok(ClearProxyOutcome::LiveUntouched) => {
                self.local.dead_proxy = None;
                self.notice = Some("检测到该本机代理端口已有程序监听，未修改代理设置。".into());
            }
            Err(err) => {
                self.events.push(
                    Event::new("migration")
                        .code("clear_proxy_failed")
                        .step("clear_dead_proxy")
                        .outcome("failure"),
                );
                self.action_error = Some(err);
            }
        }
    }

    pub fn apply_tono_uninstall(&mut self, outcome: Result<(), String>) {
        self.events.push(
            Event::new("migration")
                .step("launch_tono_uninstaller")
                .outcome(if outcome.is_ok() {
                    "success"
                } else {
                    "failure"
                }),
        );
        match outcome {
            Ok(()) => {
                self.notice = Some(
                    "已启动 Tono 卸载程序，请按向导完成卸载。%ProgramData%\\Tono 记录会保留；旧 Tono 账户不会导入，请注册新的 Segue 账户。"
                        .into(),
                );
            }
            Err(err) => {
                self.action_error = Some(err);
            }
        }
    }

    /// A read started later wins; replies to older reads are dropped.
    pub fn begin_read(&mut self) -> u64 {
        self.read_serial += 1;
        self.read_serial
    }

    pub fn next_generation(&self) -> u64 {
        self.helper.as_ref().map_or(0, |h| h.generation) + 1
    }

    pub fn settle_poll(&mut self, serial: u64, result: Result<HelperStatus, ClientError>) {
        if serial != self.read_serial {
            return;
        }
        match result {
            Ok(status) => {
                self.apply(status);
                self.poll_error = None;
            }
            Err(error) => {
                if let Some((message, _)) = self.note(error) {
                    self.poll_error = Some(message);
                }
            }
        }
    }

    pub fn settle_action(&mut self, serial: u64, result: Result<HelperStatus, ClientError>) {
        if serial != self.read_serial {
            return;
        }
        match result {
            Ok(status) => {
                self.apply(status);
                self.poll_error = None;
            }
            Err(error) => {
                if let Some((message, detail)) = self.note(error) {
                    self.action_error = Some(message);
                    self.action_detail = detail;
                }
            }
        }
    }

    pub fn restored(&mut self, report: release::Report) {
        let clean = report.outcome == release::RESTORED;
        self.events.push(
            Event::new("repair")
                .code(&report.outcome)
                .step("release_restore")
                .outcome(if clean { "success" } else { "partial" }),
        );
        if clean {
            self.helper = None;
            self.kernel = None;
        }
        self.notice = Some(
            if clean {
                RESTORED_NOTICE
            } else {
                PARTIAL_RESTORE_NOTICE
            }
            .into(),
        );
    }

    pub fn release_failed(&mut self, error: ClientError) {
        self.events.push(error_event(&error, "release"));
        self.action_error = Some(release_error_copy(&error).into());
    }

    fn apply(&mut self, status: HelperStatus) {
        let old_helper = self.helper.take();
        let old_kernel_state = self.kernel.as_ref().map(|k| k.state.clone());
        self.availability = Availability::Ready;
        self.mismatched_version = None;
        self.kernel = status
            .kernel_status_json
            .as_deref()
            .and_then(|json| serde_json::from_str(json).ok());
        self.note_transitions(old_helper.as_ref(), old_kernel_state.as_deref(), &status);
        self.helper = Some(status);
        self.note_connect_progress();
        let sample = ReadbackSample {
            helper: self.helper.clone(),
            kernel: self.kernel.clone(),
        };
        if self.samples.last() != Some(&sample) {
            self.samples.push(sample);
            if self.samples.len() > MAX_READBACK_SAMPLES {
                let drop_count = self.samples.len() - MAX_READBACK_SAMPLES;
                self.samples.drain(..drop_count);
            }
        }
    }

    fn note_transitions(
        &mut self,
        old: Option<&HelperStatus>,
        old_kernel: Option<&str>,
        new: &HelperStatus,
    ) {
        let new_kernel = self.kernel.as_ref().map(|k| k.state.as_str());
        if old_kernel != new_kernel {
            if old_kernel == Some("connected") && new_kernel == Some("reconnecting") {
                self.reconnect_started = Some(std::time::Instant::now());
                self.events
                    .push(Event::new("reconnect").step("started").outcome("started"));
            } else if old_kernel == Some("reconnecting") {
                if let Some(started) = self.reconnect_started.take() {
                    let ok = new_kernel == Some("connected");
                    self.events.push(
                        Event::new("reconnect")
                            .step("finished")
                            .outcome(if ok { "success" } else { "failure" })
                            .duration(started.elapsed()),
                    );
                }
            }
        }
        let failed = |h: Option<&HelperStatus>| {
            h.and_then(|h| h.kernel.as_ref())
                .is_some_and(|r| r.state == KERNEL_FAILED)
        };
        if failed(Some(new)) && !failed(old) {
            // The exit text is a code; the stderr tail may name hosts.
            let exit = new
                .kernel
                .as_ref()
                .and_then(|r| r.last_exit.as_deref())
                .unwrap_or(KERNEL_FAILED);
            self.events.push(
                Event::new("kernel_failure")
                    .code(exit)
                    .tag("kernel_state", KERNEL_FAILED)
                    .flag("armed", new.armed),
            );
        }
        let last_error = new.last_error.as_deref().filter(|e| !e.is_empty());
        if let Some(text) =
            last_error.filter(|e| Some(*e) != old.and_then(|h| h.last_error.as_deref()))
        {
            let code = text.split(' ').next().unwrap_or("service_error");
            self.events.push(
                Event::new("error")
                    .code(code)
                    .tag("source", "service_status"),
            );
        }
        let refusal = |h: Option<&HelperStatus>| {
            h.and_then(|h| h.tono.as_ref())
                .and_then(|t| t.last_refusal.clone())
        };
        let tono_active = |h: Option<&HelperStatus>| {
            h.and_then(|h| h.tono.as_ref())
                .is_some_and(|t| t.wfp_filters > 0 || t.wfp_provider || !t.nrpt_keys.is_empty())
        };
        if let Some(reason) = refusal(Some(new)) {
            if refusal(old).as_deref() != Some(reason.as_str()) {
                self.events.push(
                    Event::new("migration")
                        .code(reason.split([' ', ':']).next().unwrap_or("refused"))
                        .step("handoff")
                        .outcome("failure"),
                );
            }
        } else if tono_active(old) && !tono_active(Some(new)) {
            self.events
                .push(Event::new("migration").step("handoff").outcome("success"));
        }
    }

    /// Reports connect time once the read-back is fully connected, or a
    /// timeout after [`CONNECT_TIMEOUT`].
    fn note_connect_progress(&mut self) {
        let Some(started) = self.connect_started else {
            return;
        };
        if self.view().phase == Phase::Connected {
            self.connect_started = None;
            self.events.push(
                Event::new("connect")
                    .outcome("success")
                    .duration(started.elapsed()),
            );
        } else if started.elapsed() > CONNECT_TIMEOUT {
            self.connect_started = None;
            let state = self
                .helper
                .as_ref()
                .and_then(|h| h.kernel.as_ref())
                .map(|r| r.state.clone())
                .or_else(|| self.kernel.as_ref().map(|k| k.posture.clone()))
                .unwrap_or_else(|| "no_readback".into());
            self.events.push(
                Event::new("connect")
                    .code(&state)
                    .outcome("timeout")
                    .duration(started.elapsed()),
            );
        }
    }

    /// A Connect the service refused or could not answer.
    pub fn connect_failed(&mut self, error: &ClientError) {
        if let Some(started) = self.connect_started.take() {
            self.events.push(
                Event::new("connect")
                    .code(&error_code(error))
                    .outcome("failure")
                    .duration(started.elapsed()),
            );
        }
    }

    /// The health sample sent every 30 minutes.
    pub fn health(&self) -> Event {
        let view = self.view();
        let h = self.helper.as_ref();
        let mut event = Event::new("health")
            .flag("protected", view.phase == Phase::Connected)
            .flag("armed", h.is_some_and(|h| h.armed))
            .flag("ai_lock_held", h.is_some_and(|h| h.held))
            .tag("helper", self.availability.as_str())
            .int("helper_protocol", PROTOCOL_VERSION)
            .flag(
                "tono_present",
                self.local.tono_uninstallable || h.is_some_and(|h| h.tono.is_some()),
            );
        if let Some(k) = self.kernel.as_ref() {
            event = event
                .tag("kernel_state", &k.state)
                .tag("posture", &k.posture);
        }
        if let Some(layer) = h.and_then(|h| h.ai_layer.as_deref()) {
            event = event.tag("ai_layer", layer);
        }
        if let Some(dns) = h.and_then(|h| h.dns_mode.as_deref()) {
            event = event.tag("dns_mode", dns);
        }
        if let Some(r) = h.and_then(|h| h.kernel.as_ref()) {
            event = event.tag("service_state", &r.state);
        }
        event
    }

    /// Captures the current model state for `status.json` + `readbacks.json`
    /// without clearing `action_error`, so the exported zip records the error
    /// the user saw when they clicked Export.
    pub fn snapshot(&self) -> SnapshotInput {
        let view = self.view();
        SnapshotInput {
            availability: self.availability.as_str(),
            phase: view.phase,
            status_line: view.title,
            shows_connected: view.phase == Phase::Connected,
            helper: self.helper.clone(),
            kernel: self.kernel.clone(),
            last_error: self
                .action_error
                .clone()
                .or_else(|| self.poll_error.clone()),
            samples: self.samples.clone(),
        }
    }

    pub fn exported(&mut self, display_path: String) {
        self.notice = Some(format!("已导出诊断包：{display_path}"));
    }

    pub fn export_failed(&mut self) {
        self.action_error = Some(EXPORT_WRITE_FAILED.into());
    }

    /// An unavailable service replaces the whole read-back; anything else is
    /// a message beside the read-back that still stands.
    fn note(&mut self, error: ClientError) -> Option<(String, Option<String>)> {
        self.events.push(error_event(&error, "service"));
        let availability = match error {
            ClientError::NotInstalled => Availability::NotInstalled,
            ClientError::VersionMismatch(version) => {
                self.mismatched_version = version;
                Availability::VersionMismatch
            }
            ClientError::Unauthorized => Availability::Unauthorized,
            other => return Some(service_error_copy(&other)),
        };
        if availability != Availability::VersionMismatch {
            self.mismatched_version = None;
        }
        self.availability = availability;
        self.helper = None;
        self.kernel = None;
        self.poll_error = None;
        None
    }

    pub fn view(&self) -> View {
        let h = self.helper.as_ref();
        let k = self.kernel.as_ref();
        let unavailable = matches!(
            self.availability,
            Availability::NotInstalled | Availability::VersionMismatch | Availability::Unauthorized
        );
        let armed = h.is_some_and(|h| h.armed);
        let held = h.is_some_and(|h| h.held);
        let hold_unproved = self.availability == Availability::Ready && armed && !held;
        let helper_tun_name = h
            .and_then(|h| h.tun_interface.as_deref())
            .filter(|t| !t.is_empty());
        let helper_tun_luid = h.and_then(|h| h.tun_luid).filter(|&luid| luid != 0);
        let helper_sees_tun = helper_tun_luid.is_some() || helper_tun_name.is_some();
        let revoked = k.is_some_and(|k| k.revoked);
        let kernel_connected = k.is_some_and(|k| k.state == "connected") && !revoked;
        let shows_connected = self.availability == Availability::Ready
            && kernel_connected
            && helper_sees_tun
            && armed
            && held;
        let kernel_report = h.and_then(|h| h.kernel.as_ref());
        let kernel_starting =
            armed && k.is_none() && kernel_report.is_some_and(|r| r.state == "running");
        let connecting = !unavailable
            && !shows_connected
            && !revoked
            && (self.connect_in_flight
                || kernel_starting
                || k.is_some_and(|k| k.posture == "connecting"));
        let layer = h.and_then(|h| h.ai_layer.as_deref());
        let dns = h.and_then(|h| h.dns_mode.as_deref());
        let guarding = !unavailable
            && !shows_connected
            && !connecting
            && !revoked
            && (armed
                || layer == Some(ai_layer::GUARD)
                || k.is_some_and(|k| k.state == "reconnecting"));
        let ai_list_error = h.and_then(|h| h.ai_list_error.as_deref());
        let degraded =
            layer == Some(ai_layer::DEGRADED) || ai_list_error.is_some() || hold_unproved;
        let kernel_failed = kernel_report.is_some_and(|r| r.state == KERNEL_FAILED);
        let service_error = h
            .and_then(|h| h.last_error.as_deref())
            .filter(|e| !e.is_empty());
        let control_refused = k.is_some_and(|k| !k.control_refused.is_empty());
        let current_exit = k.and_then(|k| k.current_exit.as_deref());
        let kernel_tun_name = k
            .and_then(|k| k.tun.as_ref()?.interface.as_deref())
            .filter(|t| !t.is_empty());
        let tun = helper_tun_name
            .or(kernel_tun_name)
            .map(str::to_owned)
            .or_else(|| helper_tun_luid.map(|luid| format!("0x{luid:x}")));
        let error = self.action_error.as_deref().or(self.poll_error.as_deref());

        let phase = if unavailable || revoked || degraded {
            Phase::Failed
        } else if shows_connected {
            Phase::Connected
        } else if connecting {
            Phase::Connecting
        } else if kernel_failed {
            Phase::Failed
        } else if guarding {
            Phase::ProtectedOffline
        } else if error.is_some() && (self.availability == Availability::Ready || k.is_none()) {
            Phase::Failed
        } else {
            Phase::Off
        };

        let chip = match phase {
            Phase::Connected => "AI 锁已生效",
            Phase::Connecting => "正在锁定 AI",
            Phase::ProtectedOffline => "仅锁 AI · 不泄漏",
            Phase::Failed => "需要处理",
            _ => "未开启",
        };

        let (title, subtitle): (&str, String) = match phase {
            Phase::Connected => (
                "已保护连接",
                current_exit.map_or(
                    "AI 流量已锁定隧道 · 普通流量智能分流".into(),
                    |exit| format!("AI 固定走 {exit} · 普通流量智能分流"),
                ),
            ),
            Phase::Connecting => (
                "正在跃动建连…",
                "本地 Guard 已先接管 AI 域名，正在建立载波".into(),
            ),
            Phase::ProtectedOffline => (
                "隧道重连中",
                "AI 域名已被安全护盾拦住，普通网页照常访问".into(),
            ),
            Phase::Failed => match self.availability {
                _ if revoked => (
                    "设备已吊销",
                    "此设备访问权限已被撤销，请解除保护或重新配置".into(),
                ),
                _ if degraded => (
                    "AI 护盾降级",
                    "规则未能完整写入系统，请查看下方详情或恢复网络".into(),
                ),
                Availability::NotInstalled => (
                    "未安装保护服务",
                    "请先运行 Segue 安装程序安装系统保护服务".into(),
                ),
                Availability::VersionMismatch => (
                    "保护服务版本不匹配",
                    "App 与后台保护服务协议版本不一致，请同步更新".into(),
                ),
                Availability::Unauthorized => (
                    "保护服务拒绝连接",
                    "系统保护服务拒绝了当前应用的签名授权".into(),
                ),
                _ if kernel_failed => (
                    "内核服务异常",
                    "内核未能正常启动，可先重新连接或恢复网络".into(),
                ),
                _ => ("连接出现异常", "请按上方提示处理".into()),
            },
            _ => ("保护已关闭", "当前全部流量直连，拨动开关唤醒灵鳐".into()),
        };

        let (ai_badge, ai_detail): (&str, String) = match phase {
            Phase::Connected => (
                "隧道锁定",
                current_exit.map_or("固定 IDC 出口".into(), |exit| {
                    format!("固定 {exit} 出口")
                }),
            ),
            Phase::Connecting => ("先锁后连", "Guard 防泄漏拦截中".into()),
            Phase::ProtectedOffline => ("Guard 拦截", "空 NOERROR · 绝不直连".into()),
            Phase::Failed if degraded => ("护盾降级", "规则未完整生效".into()),
            Phase::Failed if armed => ("内核级保持", "规则仍在保护中".into()),
            Phase::Failed => ("未就绪", "等待保护服务就绪".into()),
            _ => ("已解除", "未拦截 AI 流量".into()),
        };
        let (ordinary_badge, ordinary_detail) = match phase {
            Phase::Connected => ("智能分流", "国内直连 · 海外加速"),
            Phase::Connecting | Phase::ProtectedOffline => ("直连可用", "未拖垮整机网络"),
            _ => ("系统默认", "全部直接连接"),
        };

        let exit_choice = k.and_then(|k| k.exit_choice.as_deref()).unwrap_or("auto");
        let exit = match (exit_choice, current_exit) {
            ("auto", Some(current)) => format!("自动优选 · {current}"),
            ("auto", None) => "自动优选 (auto)".into(),
            (named, _) => named.into(),
        };

        let detail = if let Some(tono_detail) = &self.action_detail {
            Some(tono_detail.clone())
        } else if let Some(list_error) = ai_list_error {
            Some(format!("AI 名单异常：{list_error}"))
        } else if layer == Some(ai_layer::DEGRADED) {
            Some(service_error.map_or(
                "AI 护盾处于降级状态，部分规则未完整生效。".into(),
                |e| format!("AI 护盾降级（{e}），请恢复网络或导出诊断信息。"),
            ))
        } else if let Some(line) = kernel_report
            .filter(|_| kernel_failed)
            .and_then(|r| r.last_stderr.as_deref())
            .and_then(|s| s.trim().lines().last())
        {
            Some(format!(
                "内核退出详情：{}",
                line.chars().take(120).collect::<String>()
            ))
        } else {
            service_error
                .filter(|e| *e != KERNEL_FAILED)
                .map(|e| format!("保护服务报错：{e}"))
        };
        let reason = match self.availability {
            Availability::NotInstalled => Some(
                "Segue 保护服务未安装。请运行 Segue 安装程序，然后重新打开此窗口。本应用不会自行安装服务。".into(),
            ),
            Availability::VersionMismatch => Some(match self.mismatched_version {
                Some(v) => format!(
                    "保护服务使用协议 v{v}，本应用使用 v{PROTOCOL_VERSION}。请同时更新两者。"
                ),
                None => "本应用与保护服务的协议版本不同。请同时更新两者。".into(),
            }),
            Availability::Unauthorized => Some("保护服务没有接受这个应用。请重新运行 Segue 安装程序修复。".into()),
            _ if revoked => Some("此设备已被吊销。".into()),
            _ if kernel_connected && !shows_connected => Some(
                [
                    (!helper_sees_tun, "保护服务没有看到隧道。"),
                    (!armed, "AI 锁尚未开启。"),
                    (armed && !held, "AI 锁规则尚未读回生效。"),
                ]
                .iter()
                .filter(|(missing, _)| *missing)
                .map(|(_, text)| *text)
                .collect::<String>(),
            ),
            _ => None,
        };
        let warning = (shows_connected && control_refused)
            .then(|| "部分中继拒绝了控制通道，建议重新连接或更新 Segue。".to_owned());
        let confirm = self.restore_needs_confirmation;
        let offer_reconnect = !confirm
            && !unavailable
            && !revoked
            && ((shows_connected && control_refused) || (armed && !shows_connected && !connecting));
        let offer_restore = !confirm
            && (unavailable
                || kernel_failed
                || degraded
                || (error.is_some() && armed)
                || (revoked && armed));
        let danger = error.is_some() || unavailable || revoked || kernel_failed || degraded;
        let offer_export =
            !confirm && (danger || self.notice.as_deref() == Some(PARTIAL_RESTORE_NOTICE));
        let alert = (unavailable
            || error.is_some()
            || self.notice.is_some()
            || reason.is_some()
            || warning.is_some()
            || detail.is_some()
            || offer_reconnect)
            .then(|| Alert {
                danger,
                notice: self.notice.clone(),
                warning,
                error: error.map(Into::into),
                reason,
                detail,
                offer_reconnect,
                offer_recheck: unavailable && !confirm,
                offer_export,
                offer_restore,
            });

        let mut health = vec![
            HealthRow {
                label: "系统保护服务 (SegueService)",
                value: match self.availability {
                    Availability::Ready => format!("运行中 · v{PROTOCOL_VERSION}"),
                    Availability::NotInstalled => "未安装".into(),
                    Availability::VersionMismatch => "版本不匹配".into(),
                    Availability::Unauthorized => "未授权".into(),
                    Availability::Unknown => "检测中".into(),
                },
                tone: match self.availability {
                    Availability::Ready => Tone::Ok,
                    Availability::Unknown => Tone::Muted,
                    _ => Tone::Danger,
                },
            },
            HealthRow {
                label: "AI 护盾 / DNS (NRPT)",
                value: match (layer, dns) {
                    (Some(layer), Some(dns)) => format!("{layer} · dns:{dns}"),
                    (Some(layer), None) => layer.into(),
                    _ if armed => "armed".into(),
                    _ => "未启用".into(),
                },
                tone: if degraded {
                    Tone::Danger
                } else if layer == Some(ai_layer::TUNNEL) {
                    Tone::Ok
                } else if layer == Some(ai_layer::GUARD) || armed {
                    Tone::Warning
                } else {
                    Tone::Muted
                },
            },
            HealthRow {
                label: "签名策略 (Ed25519)",
                value: match k.and_then(|k| k.policy.as_ref()) {
                    Some(p) => match (p.valid, p.version) {
                        (true, Some(v)) => format!("有效 · v{v}"),
                        (false, Some(v)) => format!("已失效 · v{v}"),
                        (true, None) => "内置策略有效".into(),
                        (false, None) => "未载入".into(),
                    },
                    None => "未载入".into(),
                },
                tone: match k.and_then(|k| k.policy.as_ref()) {
                    Some(p) if p.valid => Tone::Ok,
                    Some(p) if p.version.is_some() => Tone::Warning,
                    _ => Tone::Muted,
                },
            },
            HealthRow {
                label: "隧道接口 (WinTun)",
                value: tun.clone().unwrap_or_else(|| "未建立".into()),
                tone: if tun.is_some() { Tone::Ok } else { Tone::Muted },
            },
        ];

        let tono = h.and_then(|s| s.tono.as_ref());
        if let Some(files) = tono
            .map(|t| &t.captured_dns_files)
            .filter(|f| !f.is_empty())
        {
            health.push(HealthRow {
                label: "Tono 遗留 DNS 快照",
                value: format!("保留未恢复 · {}", files.join(", ")),
                tone: Tone::Warning,
            });
        }

        let migration = self.migration_view(tono, shows_connected);

        let switch_on = shows_connected || connecting || guarding || armed;
        let exits = k.map(|k| k.exits.clone()).unwrap_or_default();
        View {
            phase,
            chip,
            title: title.into(),
            subtitle,
            switch_on,
            switch_disabled: self.busy || unavailable || confirm,
            busy: self.busy,
            ai_badge,
            ai_detail,
            ordinary_badge,
            ordinary_detail,
            exit,
            exit_choice: exit_choice.into(),
            exit_switchable: shows_connected && !self.busy && !confirm,
            exits,
            alert,
            migration,
            restore_confirm: confirm,
            restore_disabled: self.busy || confirm,
            export_disabled: self.busy,
            health,
            footer: match tun.as_deref() {
                Some(tun) if shows_connected => format!("WinTun {tun} · 托盘常驻"),
                _ => format!("托盘常驻 · 服务协议 v{PROTOCOL_VERSION}"),
            },
            protocol_version: PROTOCOL_VERSION,
        }
    }

    fn migration_view(
        &self,
        tono: Option<&crate::protocol::TonoStatus>,
        shows_connected: bool,
    ) -> Option<MigrationView> {
        let already_showing_tono_error = self
            .action_error
            .as_deref()
            .is_some_and(|e| e.ends_with("（tono_active）"));
        let tono_updating = tono.is_some_and(|t| t.update.state == "in_flight");
        let update_in_flight = (tono_updating && !already_showing_tono_error).then(|| {
            "Tono 正在完成更新，请等待更新结束后再开启 Segue。旧 Tono 账户不会导入，请注册新的 Segue 账户。"
                .to_owned()
        });

        let dead_server = self.local.dead_proxy.as_deref().or_else(|| {
            tono.filter(|t| t.proxy.state == "dead")
                .and_then(|t| t.proxy.server.as_deref())
        });
        let dead_proxy = dead_server.map(|server| {
            format!("检测到本机系统代理指向 {server}，但该端口没有程序监听，会导致网页无法打开。")
        });
        let offer_clear_proxy = dead_proxy.is_some();

        let uninstallable = !tono_updating
            && (self.local.tono_uninstallable || tono.is_some_and(|t| t.app_uninstallable));
        let (tono_prompt, offer_uninstall_tono) = if uninstallable {
            (
                Some(
                    "检测到本机装有旧版 Tono：旧 Tono 账户不会导入，请注册新的 Segue 账户。可点击卸载 Tono（%ProgramData%\\Tono 记录将保留）。"
                        .into(),
                ),
                true,
            )
        } else if !tono_updating
            && !shows_connected
            && tono.is_some_and(|t| {
                t.state_dir_present
                    || t.tono_service == "disabled"
                    || t.wfp_filters > 0
                    || !t.nrpt_keys.is_empty()
            })
        {
            (
                Some("检测到本机曾安装 Tono：旧 Tono 账户不会导入，请注册新的 Segue 账户。".into()),
                false,
            )
        } else {
            (None, false)
        };

        (update_in_flight.is_some() || dead_proxy.is_some() || tono_prompt.is_some()).then_some(
            MigrationView {
                update_in_flight,
                dead_proxy,
                offer_clear_proxy,
                tono_prompt,
                offer_uninstall_tono,
            },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tone {
    Ok,
    Warning,
    Danger,
    Muted,
}

#[derive(Debug, Serialize)]
pub struct HealthRow {
    pub label: &'static str,
    pub value: String,
    pub tone: Tone,
}

#[derive(Debug, Serialize)]
pub struct Alert {
    pub danger: bool,
    pub notice: Option<String>,
    pub warning: Option<String>,
    pub error: Option<String>,
    pub reason: Option<String>,
    pub detail: Option<String>,
    pub offer_reconnect: bool,
    pub offer_recheck: bool,
    pub offer_export: bool,
    pub offer_restore: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationView {
    pub update_in_flight: Option<String>,
    pub dead_proxy: Option<String>,
    pub offer_clear_proxy: bool,
    pub tono_prompt: Option<String>,
    pub offer_uninstall_tono: bool,
}

/// The window's one input. `phase` is `segue-client`'s `Phase`, derived the
/// way the macOS popover derives its visual state; the copy mirrors the popover.
#[derive(Debug, Serialize)]
pub struct View {
    pub phase: Phase,
    pub chip: &'static str,
    pub title: String,
    pub subtitle: String,
    pub switch_on: bool,
    pub switch_disabled: bool,
    pub busy: bool,
    pub ai_badge: &'static str,
    pub ai_detail: String,
    pub ordinary_badge: &'static str,
    pub ordinary_detail: &'static str,
    pub exit: String,
    /// `auto` or the chosen exit name, for the picker.
    pub exit_choice: String,
    /// The picker sends `select_exit` only while connected and idle.
    pub exit_switchable: bool,
    /// The kernel's exits, without `auto`.
    pub exits: Vec<String>,
    pub alert: Option<Alert>,
    pub migration: Option<MigrationView>,
    pub restore_confirm: bool,
    pub restore_disabled: bool,
    pub export_disabled: bool,
    pub health: Vec<HealthRow>,
    pub footer: String,
    pub protocol_version: i64,
}

/// The closed-set code of a service error.
pub fn error_code(error: &ClientError) -> String {
    match error {
        ClientError::Rejected { code, .. } => code.clone(),
        ClientError::NotInstalled => "service_not_installed".into(),
        ClientError::VersionMismatch(_) => "service_version_mismatch".into(),
        ClientError::Unauthorized => "service_unauthorized".into(),
        ClientError::Malformed => "service_malformed".into(),
        ClientError::Transport => "service_transport".into(),
        ClientError::TimedOut => "service_timed_out".into(),
    }
}

pub fn error_event(error: &ClientError, source: &str) -> Event {
    let kind = if matches!(error, ClientError::Rejected { .. }) {
        "refusal"
    } else {
        "error"
    };
    Event::new(kind)
        .code(&error_code(error))
        .tag("source", source)
}

fn service_error_copy(error: &ClientError) -> (String, Option<String>) {
    match error {
        ClientError::Rejected { code, message } if code == "tono_active" => {
            tono_refusal_copy(message)
        }
        ClientError::Rejected { code, .. } => (refusal_copy(code), None),
        ClientError::Malformed => ("无法理解保护服务的回复。请导出诊断信息。".into(), None),
        ClientError::TimedOut => ("保护服务没有及时回应。".into(), None),
        _ => ("无法连接本机的保护服务。".into(), None),
    }
}

fn tono_refusal_copy(message: &str) -> (String, Option<String>) {
    if message.starts_with("tono_update_in_flight:") {
        return (
            "Tono 正在完成更新，请等待更新结束并注册新的 Segue 账户后再开启 Segue。（tono_active）"
                .into(),
            None,
        );
    }
    if let Some(reason) = message.strip_prefix("tono_refused:") {
        let reason = reason.trim();
        let detail = (!reason.is_empty()).then(|| format!("Tono 返回原因：{reason}"));
        return (
            "Tono 未能解除网络保护，Segue 未开启；请处理后重试并注册新的 Segue 账户。（tono_active）"
                .into(),
            detail,
        );
    }
    (refusal_copy("tono_active"), None)
}

/// One refusal code, one action (rule 6). Codes are the macOS
/// `HelperErrorCode` table plus the codes the Windows plan adds.
pub fn refusal_copy(code: &str) -> String {
    let action = match code {
        "intent_write_failed" => {
            "未能保存 AI 锁意图，系统状态没有改变。请重试；仍失败时使用「急救恢复网络」。"
        }
        "internal" => "保护服务内部出错。请导出诊断信息。",
        "dev_verb_refused" => "正式版保护服务不接受此开发命令。",
        "bundle_not_configured" => "保护服务缺少配置目录。请重新运行 Segue 安装程序修复。",
        "bundle_kernel_config_invalid"
        | "bundle_policy_invalid"
        | "bundle_ticket_invalid"
        | "bundle_ai_list_invalid" => "配置包无效。请重新同步配置。",
        "bundle_write_failed" => "配置包写入失败。请重试，仍失败时导出诊断信息。",
        "exit_invalid" => "出口名称无效。请换一个出口。",
        "exit_select_failed" => "内核没有切换出口。请重新连接。",
        "disarm_reason_refused" => "保护服务不接受这个解除原因。",
        "stale_generation" => "请求代数已过期，系统状态没有改变。请重试。",
        "release_failed" => {
            "已清除 AI 锁意图，但系统规则暂未全部释放，后台正在重试；也可使用「急救恢复网络」。"
        }
        "nrpt_rule_foreign" => {
            "另一个程序已为 AI 域名写入 NRPT 规则，Segue 无法接管这些名称。请移除冲突规则后重试。"
        }
        "nrpt_overridden_by_policy" => {
            "组策略的 NRPT 表覆盖了本机规则，AI 域名锁无法生效。请联系管理员。"
        }
        "guard_port_taken" => "本机 DNS 守卫地址已被其他程序占用。请关闭占用 53 端口的程序后重试。",
        "wintun_failed" => "无法创建 WinTun 虚拟网卡。请重新运行 Segue 安装程序修复。",
        "tono_active" => {
            "Tono 仍在运行或正在更新。请等 Tono 完成或先卸载 Tono，并注册新的 Segue 账户后再开启 Segue。"
        }
        "setup_rejected" => "下载的更新未通过校验，已丢弃，当前版本未改动。",
        "setup_busy" => "上一次更新仍在进行。请稍后再试。",
        _ => "保护服务拒绝了请求。",
    };
    format!("{action}（{code}）")
}

fn release_error_copy(error: &ClientError) -> &'static str {
    match error {
        ClientError::NotInstalled => "SegueRelease 服务未安装。",
        ClientError::VersionMismatch(_) => "SegueRelease 服务的协议版本不同。请更新 Segue。",
        ClientError::Unauthorized => "SegueRelease 服务拒绝了此应用。",
        ClientError::Malformed => "无法理解 SegueRelease 服务的回复。",
        ClientError::Rejected { .. } => "SegueRelease 服务拒绝了请求。",
        ClientError::Transport | ClientError::TimedOut => "无法连接本机的 SegueRelease 服务。",
    }
}

#[cfg(test)]
mod tests {
    use segue_helper::RefusalCode;

    use super::*;

    #[test]
    fn every_rejected_refusal_code_has_a_specific_action() {
        for code in RefusalCode::ALL {
            if matches!(
                code,
                RefusalCode::UnsupportedVersion
                    | RefusalCode::Malformed
                    | RefusalCode::Unauthorized
            ) {
                continue;
            }
            let copy = refusal_copy(code.as_str());
            assert!(
                !copy.starts_with("保护服务拒绝了请求。"),
                "unmapped refusal code {code}: {copy}"
            );
        }
    }
}
