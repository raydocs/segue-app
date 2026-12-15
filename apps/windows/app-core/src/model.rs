//! What the window shows, derived from the last service read-back the same
//! way the macOS `ConnectionModel` and `SeguePopoverView` derive it. The
//! window keeps no state machine of its own: every field of [`View`] comes
//! from the read-back, the last error, and whether a request is in flight.

use segue_client::Phase;
use serde::Serialize;

use crate::conflict::{self, Conflict};
use crate::diagnostics::{ReadbackSample, SnapshotInput};
use crate::loopback_proxy::{ClearProxyOutcome, LocalSurvey};
use crate::protocol::{
    ai_layer, exit_details, release, ExitDetail, HelperStatus, KernelStatus, KERNEL_FAILED,
    PROTOCOL_VERSION,
};
use crate::telemetry::Event;

/// Only display aliases change. Pipe commands and snapshot lookups use the original ID.
pub fn node_name(name: &str) -> &str {
    match name {
        "ny" => "纽约",
        "la" => "洛杉矶",
        _ => name,
    }
}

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
    pub(crate) read_serial: u64,
    /// Telemetry events this model noticed; the app moves them to the queue.
    pub events: Vec<Event>,
    /// Click to first fully connected read-back.
    pub connect_started: Option<std::time::Instant>,
    reconnect_started: Option<std::time::Instant>,
    /// Conflict kinds in the last read-back and survey, so each kind is
    /// reported once when it appears.
    conflict_kinds: Vec<String>,
    pub(crate) route_rechecked: bool,
    exit_details: Vec<ExitDetail>,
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
            conflict_kinds: Vec::new(),
            route_rechecked: false,
            exit_details: Vec::new(),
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

    pub fn set_local(&mut self, local: LocalSurvey) {
        self.local = local;
        self.note_conflicts();
    }

    /// Other programs in Segue's way: the service's scan, then this user's
    /// own proxy settings.
    pub fn conflicts(&self) -> Vec<Conflict> {
        let mut all: Vec<Conflict> = self
            .helper
            .as_ref()
            .map(|h| h.conflicts.clone())
            .unwrap_or_default();
        all.extend(self.local.conflicts.iter().cloned());
        all
    }

    /// One telemetry event per conflict kind when it appears. The kind is
    /// the only part sent: no program name, adapter, port or suffix.
    fn note_conflicts(&mut self) {
        let mut kinds: Vec<String> = Vec::new();
        for c in self.conflicts() {
            if !kinds.contains(&c.kind) {
                kinds.push(c.kind);
            }
        }
        let armed = self.helper.as_ref().is_some_and(|h| h.armed);
        for kind in kinds.iter().filter(|k| !self.conflict_kinds.contains(k)) {
            self.events.push(
                Event::new("error")
                    .code(&format!("conflict_{kind}"))
                    .tag("source", "conflict_scan")
                    .flag("armed", armed),
            );
        }
        self.route_rechecked &= kinds.iter().any(|k| k == conflict::TUN_DEFAULT);
        self.conflict_kinds = kinds;
    }

    /// `reason=conflict_<kind>` on a failed or slow connect.
    fn with_conflict(&self, event: Event) -> Event {
        match self.conflicts().first() {
            Some(c) => event.tag("reason", &conflict::telemetry_code(c)),
            None => event,
        }
    }

    pub fn apply_clear_proxy(&mut self, outcome: Result<ClearProxyOutcome, String>) {
        match outcome {
            Ok(ClearProxyOutcome::Cleared(server)) => {
                self.events.push(
                    Event::new("repair")
                        .step("clear_dead_proxy")
                        .outcome("success"),
                );
                self.local.dead_proxy = None;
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
                    Event::new("repair")
                        .code("clear_proxy_failed")
                        .step("clear_dead_proxy")
                        .outcome("failure"),
                );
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
            Ok(status) => self.apply(status),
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
            Ok(status) => self.apply(status),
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
            self.poll_error = None;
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
        self.poll_error = None;
        let old_helper = self.helper.take();
        let old_kernel_state = self.kernel.as_ref().map(|k| k.state.clone());
        self.availability = Availability::Ready;
        self.mismatched_version = None;
        self.kernel = status
            .kernel_status_json
            .as_deref()
            .and_then(|json| serde_json::from_str(json).ok());
        let exits = status
            .kernel_status_json
            .as_deref()
            .map(exit_details)
            .unwrap_or_default();
        self.note_carriers(exits);
        self.note_transitions(old_helper.as_ref(), old_kernel_state.as_deref(), &status);
        self.helper = Some(status);
        self.note_conflicts();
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
            let event = Event::new("connect")
                .code(&state)
                .outcome("timeout")
                .duration(started.elapsed());
            self.events.push(self.with_conflict(event));
        }
    }

    /// A Connect the service refused or could not answer.
    pub fn connect_failed(&mut self, error: &ClientError) {
        if let Some(started) = self.connect_started.take() {
            let event = Event::new("connect")
                .code(&error_code(error))
                .outcome("failure")
                .duration(started.elapsed());
            self.events.push(self.with_conflict(event));
        }
    }

    /// One `carrier` event per move of an exit's carrier ladder: step
    /// `fallback` (outcome `fallback`) when it moved down, `recover`
    /// (outcome `success`) when probes brought it back up. The code is the
    /// carrier now in use and `from_carrier` the one before, both fixed
    /// kinds; `attempts` counts moves one read-back saw. A kernel restart
    /// resets the counters, so a drop counts from zero. The same events as
    /// the Mac app.
    fn note_carriers(&mut self, new: Vec<ExitDetail>) {
        for exit in &new {
            let Some(now) = &exit.carrier else { continue };
            let before = self
                .exit_details
                .iter()
                .find(|e| e.name == exit.name)
                .and_then(|e| e.carrier.as_ref())
                .filter(|b| now.fallbacks >= b.fallbacks && now.recoveries >= b.recoveries);
            let moves = [
                (
                    now.fallbacks - before.map_or(0, |b| b.fallbacks),
                    "fallback",
                    "fallback",
                ),
                (
                    now.recoveries - before.map_or(0, |b| b.recoveries),
                    "recover",
                    "success",
                ),
            ];
            for (count, step, outcome) in moves {
                if count == 0 {
                    continue;
                }
                let mut event = Event::new("carrier")
                    .code(&now.kind)
                    .step(step)
                    .outcome(outcome)
                    .int("attempts", i64::try_from(count).unwrap_or(i64::MAX));
                if let Some(b) = before.filter(|b| b.kind != now.kind) {
                    event = event.tag("from_carrier", &b.kind);
                }
                self.events.push(event);
            }
        }
        self.exit_details = new;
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
            .int("helper_protocol", PROTOCOL_VERSION);
        if let Some(k) = self.kernel.as_ref() {
            event = event
                .tag("kernel_state", &k.state)
                .tag("posture", &k.posture);
            if let Some(c) = self
                .exit_details
                .iter()
                .find(|e| Some(&e.name) == k.current_exit.as_ref())
                .and_then(|e| e.carrier.as_ref())
            {
                event = event.tag("carrier", &c.kind);
            }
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
            ClientError::Rejected { ref code, .. } => {
                if let Some(reason) = conflict::failure_reason(code, &self.conflicts()) {
                    return Some((reason, None));
                }
                return Some(service_error_copy(&error));
            }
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
        // Keep the last intent for Disconnect, never old tunnel evidence.
        let stale = self.poll_error.is_some();
        let h = self.helper.as_ref().filter(|_| !stale);
        let k = self.kernel.as_ref().filter(|_| !stale);
        let unavailable = matches!(
            self.availability,
            Availability::NotInstalled | Availability::VersionMismatch | Availability::Unauthorized
        );
        let armed = self.helper.as_ref().is_some_and(|h| h.armed);
        let held = h.is_some_and(|h| h.held);
        let hold_unproved = !stale && self.availability == Availability::Ready && armed && !held;
        let helper_tun_name = h
            .and_then(|h| h.tun_interface.as_deref())
            .filter(|t| !t.is_empty());
        let helper_tun_luid = h.and_then(|h| h.tun_luid).filter(|&luid| luid != 0);
        let helper_sees_tun = helper_tun_luid.is_some() || helper_tun_name.is_some();
        let revoked = k.is_some_and(|k| k.revoked);
        let kernel_connected = k.is_some_and(|k| k.state == "connected") && !revoked;
        let layer = h.and_then(|h| h.ai_layer.as_deref());
        let dns = h.and_then(|h| h.dns_mode.as_deref());
        let on_guard = layer == Some(ai_layer::GUARD) || dns == Some(ai_layer::GUARD);
        let shows_connected = self.availability == Availability::Ready
            && !on_guard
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
        let guarding = !unavailable
            && !shows_connected
            && !connecting
            && !revoked
            && (armed || on_guard || k.is_some_and(|k| k.state == "reconnecting"));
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
        let conflicts = self.conflicts();
        let dns_blocked = !stale && conflict::blocks_dns(&conflicts);
        let competing = !stale && conflicts.iter().any(|c| c.kind == conflict::TUN_DEFAULT);
        let ai_unconfirmed = shows_connected
            && (!conflicts.is_empty()
                || layer != Some(ai_layer::TUNNEL)
                || dns != Some(ai_layer::KERNEL)
                || service_error.is_some()
                || h.is_some_and(|s| {
                    !s.evidence.dns_readback
                        || s.filters_exact == Some(false)
                        || s.names_held == Some(false)
                }));

        let phase = if unavailable || revoked || degraded || stale {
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
            _ if competing || dns_blocked || ai_unconfirmed || error.is_some() => "需要处理",
            Phase::Connected => "AI 保护已生效",
            Phase::Connecting => "正在建立隧道",
            Phase::ProtectedOffline => "AI 访问已暂停",
            Phase::Failed => "需要处理",
            _ => "未开启",
        };

        let (title, subtitle): (&str, String) = match phase {
            Phase::Connected if dns_blocked => {
                ("AI 保护未确认", "隧道已连接，域名解析可能受限".into())
            }
            Phase::Connected if ai_unconfirmed => {
                ("AI 保护未确认", "隧道已连接，请先暂停 AI 访问".into())
            }
            _ if self.poll_error.is_some() && !unavailable => {
                ("无法确认保护状态", "请重新检测".into())
            }
            Phase::Connected => (
                "AI 保护已生效",
                format!(
                    "AI 经 {} · 其他流量智能分流",
                    current_exit.map(node_name).unwrap_or("专属节点")
                ),
            ),
            Phase::Connecting => ("正在连接…", "连接完成前，AI 服务暂不可用".into()),
            Phase::ProtectedOffline if competing => {
                ("AI 访问已暂停", "路由冲突解除后自动重试".into())
            }
            Phase::ProtectedOffline if service_error == Some("kernel_reconnect_timeout") => {
                ("AI 访问已暂停", "联网后自动重试，停止将解除保护".into())
            }
            Phase::ProtectedOffline => ("AI 访问已暂停", "正在自动重试，停止将解除保护".into()),
            Phase::Failed => match self.availability {
                _ if revoked => (
                    "设备已吊销",
                    "此设备访问权限已被撤销，请解除保护或重新配置".into(),
                ),
                _ if degraded && !armed => (
                    "AI 保护未完全生效",
                    "请暂停使用 AI，重新检测保护状态".into(),
                ),
                _ if degraded => ("AI 保护未完全生效", "请暂停使用 AI，重新连接后再试".into()),
                Availability::NotInstalled => ("未安装保护服务", "请先运行 Segue 安装程序".into()),
                Availability::VersionMismatch => (
                    "保护服务版本不匹配",
                    "App 与后台保护服务协议版本不一致，请同步更新".into(),
                ),
                Availability::Unauthorized => (
                    "保护服务拒绝连接",
                    "系统保护服务拒绝了当前应用的签名授权".into(),
                ),
                _ if kernel_failed => ("内核服务异常", "AI 服务暂不可用，请重新连接".into()),
                _ => ("连接出现异常", "无法确认保护状态，请重新检测".into()),
            },
            Phase::Off if competing && self.route_rechecked => {
                ("暂未连接", "仍有默认路由冲突，AI 保护未开启".into())
            }
            Phase::Off if competing => ("暂未连接", "默认路由冲突，AI 保护未开启".into()),
            _ => ("保护已关闭", "连接后，AI 将走专属节点".into()),
        };

        let (ai_badge, ai_detail): (&str, String) = match phase {
            _ if stale => ("状态未知", "等待保护服务确认".into()),
            Phase::Connected if ai_unconfirmed => ("未确认", "AI 流量路径尚未确认".into()),
            Phase::Connected => (
                "隧道锁定",
                current_exit.map_or("固定 IDC 出口".into(), |exit| {
                    format!("固定 {exit} 出口")
                }),
            ),
            Phase::Connecting => ("先锁后连", "Guard 防泄漏拦截中".into()),
            Phase::ProtectedOffline => ("Guard 拦截", "空 NOERROR · 绝不直连".into()),
            Phase::Failed if degraded => ("护盾降级", "规则未完整生效".into()),
            Phase::Failed if held && on_guard => ("内核级保持", "AI 访问已暂停".into()),
            Phase::Failed if armed => ("未确认", "请重新检测保护状态".into()),
            Phase::Failed => ("未就绪", "等待保护服务就绪".into()),
            _ => ("已解除", "未拦截 AI 流量".into()),
        };
        let (ordinary_badge, ordinary_detail) = match phase {
            _ if stale => ("状态未知", "请重新检测"),
            _ if !conflicts.is_empty() => ("路径未确认", "普通流量可能经过其他出口"),
            Phase::Connected => ("智能分流", "国内直连 · 海外加速"),
            Phase::Connecting | Phase::ProtectedOffline => ("直连可用", "未拖垮整机网络"),
            _ => ("系统默认", "全部直接连接"),
        };

        let exit_choice = k.and_then(|k| k.exit_choice.as_deref()).unwrap_or("auto");
        let exit = match (exit_choice, current_exit) {
            ("auto", Some(current)) if shows_connected => format!("自动 · {}", node_name(current)),
            ("auto", _) => "自动优选".into(),
            (named, _) => node_name(named).into(),
        };

        let detail = if let Some(action_detail) = &self.action_detail {
            Some(action_detail.clone())
        } else if let Some(list_error) = ai_list_error {
            Some(format!("AI 名单异常：{list_error}"))
        } else if layer == Some(ai_layer::DEGRADED) {
            Some(service_error.map_or("AI 保护规则未完整生效。".into(), |e| {
                format!("AI 保护降级（{e}）")
            }))
        } else if let Some(line) = kernel_report
            .filter(|_| kernel_failed)
            .and_then(|r| r.last_stderr.as_deref())
            .and_then(|s| s.trim().lines().last())
        {
            Some(format!(
                "内核退出详情：{}",
                line.chars().take(120).collect::<String>()
            ))
        } else if service_error == Some("kernel_reconnect_timeout") {
            Some("上次重连超时，请检查网络后重试。".into())
        } else {
            service_error.filter(|e| *e != KERNEL_FAILED).map(|e| {
                conflict::failure_reason(e, &conflicts)
                    .unwrap_or_else(|| format!("保护服务报错：{e}"))
            })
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
            _ if kernel_connected && on_guard && helper_sees_tun && armed && held => Some("保护服务正在拦截 AI 流量。".into()),
            _ if kernel_connected && !shows_connected => Some(
                [
                    (!helper_sees_tun, "保护服务没有看到隧道。"),
                    (!armed, "AI 保护尚未开启。"),
                    (armed && !held, "AI 保护规则尚未读回生效。"),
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
            && !competing
            && !unavailable
            && !revoked
            && self.poll_error.is_none()
            && ((shows_connected && control_refused)
                || (armed && (degraded || (!shows_connected && !connecting))));
        let offer_restore = !confirm
            && (unavailable
                || stale
                || phase == Phase::ProtectedOffline
                || kernel_failed
                || degraded
                || (error.is_some() && armed)
                || (revoked && armed));
        let danger = error.is_some() || unavailable || revoked || kernel_failed || degraded;
        let offer_export =
            !confirm && (danger || self.notice.as_deref() == Some(PARTIAL_RESTORE_NOTICE));
        let alert = (danger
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
                offer_recheck: danger && !offer_reconnect && !confirm,
                offer_export,
                offer_restore,
            });

        let health = vec![
            HealthRow {
                label: "系统保护服务 (SegueService)",
                value: match self.availability {
                    _ if stale => "未确认".into(),
                    Availability::Ready => format!("运行中 · v{PROTOCOL_VERSION}"),
                    Availability::NotInstalled => "未安装".into(),
                    Availability::VersionMismatch => "版本不匹配".into(),
                    Availability::Unauthorized => "未授权".into(),
                    Availability::Unknown => "检测中".into(),
                },
                tone: match self.availability {
                    _ if stale => Tone::Warning,
                    Availability::Ready => Tone::Ok,
                    Availability::Unknown => Tone::Muted,
                    _ => Tone::Danger,
                },
            },
            HealthRow {
                label: "AI 保护 / DNS (NRPT)",
                value: match (layer, dns) {
                    _ if stale => "未确认".into(),
                    (Some(layer), Some(dns)) => format!("{layer} · dns:{dns}"),
                    (Some(layer), None) => layer.into(),
                    _ if armed => "armed".into(),
                    _ => "未启用".into(),
                },
                tone: if degraded {
                    Tone::Danger
                } else if shows_connected && !ai_unconfirmed {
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

        let dead_proxy = self.local.dead_proxy.as_deref().map(|server| {
            format!("检测到本机系统代理指向 {server}，但该端口没有程序监听，会导致网页无法打开。")
        });

        let switch_on = shows_connected || connecting || guarding || armed;
        let exits = k.map(|k| k.exits.clone()).unwrap_or_default();
        let rules = match self.availability {
            _ if stale => "读取失败，状态未知",
            Availability::NotInstalled => "未安装保护服务",
            Availability::Unauthorized => "保护服务拒绝访问",
            Availability::VersionMismatch => "保护服务版本不匹配",
            Availability::Unknown => "等待保护服务回执",
            _ if revoked => "设备已吊销",
            _ if ai_list_error.is_some() => "AI 名单异常",
            _ if degraded => "本机保护规则不完整",
            _ if !armed => "未开启",
            _ if dns_blocked => "DNS 解析可能受限",
            _ if ai_unconfirmed => "等待规则确认",
            _ if kernel_failed => "内核异常，AI 访问暂停",
            _ if service_error == Some("kernel_reconnect_timeout") => "重连超时，AI 访问暂停",
            _ if on_guard => "隧道未就绪，AI 访问暂停",
            _ if service_error.is_some() => "保护服务报错，请查看提示",
            _ if shows_connected
                && layer == Some(ai_layer::TUNNEL)
                && dns == Some(ai_layer::KERNEL) =>
            {
                "本机隧道规则已生效"
            }
            _ => "等待规则确认",
        };
        let current_node =
            current_exit.filter(|_| phase == Phase::Connected && self.poll_error.is_none());
        let path = current_node.and_then(|name| self.exit_details.iter().find(|e| e.name == name));
        View {
            phase,
            rules,
            current_node: current_node.map(str::to_owned),
            path: path.cloned(),
            route_blocked: competing && matches!(phase, Phase::Off | Phase::ProtectedOffline),
            ai_unconfirmed,
            chip,
            title: title.into(),
            subtitle,
            switch_on,
            switch_disabled: self.busy || unavailable || confirm || (stale && !armed),
            busy: self.busy,
            ai_badge,
            ai_detail,
            ordinary_badge,
            ordinary_detail,
            exit,
            exit_choice: exit_choice.into(),
            exit_switchable: phase == Phase::Connected && !self.busy && !confirm,
            exits,
            alert,
            conflict: if stale || (conflicts.is_empty() && !ai_unconfirmed) {
                None
            } else if competing {
                Some("普通流量仍按系统设置选路。\n网络环境变化后，请重新检测。")
            } else if dns_blocked {
                Some("普通上网正常时，AI 域名也可能\n无法解析。请咨询网络管理员。")
            } else if conflicts.is_empty() {
                Some("尚未收到完整的保护状态。\n普通流量与 AI 流量分开处理。")
            } else {
                Some("普通流量可能经过其他出口。\n网络规则见「连接详情」。")
            },
            conflict_detail: (!stale)
                .then(|| conflict::description(&conflicts))
                .flatten(),
            dead_proxy,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tone {
    Ok,
    Warning,
    Danger,
    Muted,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HealthRow {
    pub label: &'static str,
    pub value: String,
    pub tone: Tone,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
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

/// The window's one input. `phase` is `segue-client`'s `Phase`, derived the
/// way the macOS popover derives its visual state; the copy mirrors the popover.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct View {
    pub phase: Phase,
    pub rules: &'static str,
    pub current_node: Option<String>,
    pub path: Option<ExitDetail>,
    pub route_blocked: bool,
    pub ai_unconfirmed: bool,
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
    /// The summary stays short; adapter and rule details belong in the drawer.
    pub conflict: Option<&'static str>,
    pub conflict_detail: Option<String>,
    /// A loopback system proxy with nothing listening, offered for clearing.
    pub dead_proxy: Option<String>,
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
        ClientError::Rejected { code, .. } => (refusal_copy(code), None),
        ClientError::Malformed => ("无法理解保护服务的回复。请导出诊断信息。".into(), None),
        ClientError::TimedOut => ("保护服务没有及时回应。".into(), None),
        _ => ("无法连接本机的保护服务。".into(), None),
    }
}

/// One refusal code, one action (rule 6). Codes are the macOS
/// `HelperErrorCode` table plus the codes the Windows plan adds.
pub fn refusal_copy(code: &str) -> String {
    let action = match code {
        "tun_default" => "默认路由冲突，Segue 未启动新隧道。请在路由变更后重试。",
        "intent_write_failed" => {
            "未能保存 AI 保护意图，系统状态没有改变。请重试；仍失败时使用「急救恢复网络」。"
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
            "已清除 AI 保护意图，但系统规则暂未全部释放，后台正在重试；也可使用「急救恢复网络」。"
        }
        "nrpt_rule_foreign" => "AI 域名已有 NRPT 规则，请向网络管理员确认。",
        "nrpt_overridden_by_policy" => {
            "组策略的 NRPT 表覆盖了本机规则，AI 域名锁无法生效。请联系管理员。"
        }
        "guard_port_taken" => "本机 DNS 守卫地址已被占用。请向网络管理员确认端口设置。",
        "wintun_failed" => "无法创建 WinTun 虚拟网卡。请重新运行 Segue 安装程序修复。",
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
    fn either_guard_overrides_a_connected_kernel_until_both_recover() {
        use crate::protocol::{fixtures, Envelope};
        let mut model = Model::default();
        let mut status = Envelope::decode(fixtures::HELPER_STATUS.as_bytes())
            .unwrap()
            .status
            .unwrap();
        status.kernel_status_json = Some(fixtures::KERNEL_CONNECTED.into());
        for (layer, dns) in [
            (ai_layer::GUARD, ai_layer::KERNEL),
            (ai_layer::TUNNEL, ai_layer::GUARD),
        ] {
            status.ai_layer = Some(layer.into());
            status.dns_mode = Some(dns.into());
            model.apply(status.clone());
            let paused = model.view();
            assert_eq!(paused.phase, Phase::ProtectedOffline, "{layer}/{dns}");
            assert_eq!(paused.chip, "AI 访问已暂停");
            assert_eq!(paused.rules, "隧道未就绪，AI 访问暂停");
            assert!(paused.switch_on && !paused.exit_switchable && paused.current_node.is_none());
            assert!(paused.alert.unwrap().offer_reconnect);
            status.ai_layer = Some(ai_layer::TUNNEL.into());
            status.dns_mode = Some(ai_layer::KERNEL.into());
            model.apply(status.clone());
            let recovered = model.view();
            assert_eq!(recovered.chip, "AI 保护已生效");
            assert_eq!(recovered.title, "AI 保护已生效");
            assert!(recovered.exit_switchable);
        }
    }

    #[test]
    fn path_uses_the_current_exit_and_drops_stale_or_missing_evidence() {
        use crate::protocol::{fixtures, Envelope};
        let mut model = Model::default();
        let mut status = Envelope::decode(fixtures::HELPER_STATUS.as_bytes())
            .unwrap()
            .status
            .unwrap();
        let mut kernel: serde_json::Value =
            serde_json::from_str(fixtures::KERNEL_CONNECTED).unwrap();
        kernel["exit_choice"] = serde_json::json!("auto");
        kernel["exits"] = serde_json::json!([
            {"name":"la", "quality":{"srtt_ms":7,"loss":0.5,"stalls":1}},
            {"name":"ny", "quality":{"srtt_ms":null,"loss":1.1,"stalls":3}}
        ]);
        status.kernel_status_json = Some(kernel.to_string());
        model.apply(status);
        let view = model.view();
        assert_eq!(view.rules, "等待规则确认");
        assert!(view.ai_unconfirmed);
        assert_eq!(view.title, "AI 保护未确认");
        let path = view.path.unwrap();
        assert_eq!(path.name, "ny");
        assert_eq!(
            (path.srtt_ms, path.loss, path.stalls),
            (None, None, Some(3))
        );
        assert!(path.carrier.is_none());
        let serial = model.begin_read();
        model.settle_poll(serial, Err(ClientError::TimedOut));
        assert!(model.view().path.is_none());
        assert_eq!(model.view().rules, "读取失败，状态未知");
        let stale = model.view();
        assert_eq!(stale.phase, Phase::Failed);
        assert!(!stale.exit_switchable && stale.switch_on);
        assert!(stale.alert.unwrap().offer_restore);
    }

    /// Each move of an exit's carrier ladder is one `carrier` event with
    /// fixed kinds only; the health sample names the carrier in use.
    #[test]
    fn carrier_fallback_and_recovery_are_reported() {
        use crate::protocol::{fixtures, Envelope};
        let mut model = Model::default();
        let mut read = |kind: &str, fallbacks: u64, recoveries: u64| {
            let mut status = Envelope::decode(fixtures::HELPER_STATUS.as_bytes())
                .unwrap()
                .status
                .unwrap();
            let mut kernel: serde_json::Value =
                serde_json::from_str(fixtures::KERNEL_CONNECTED).unwrap();
            let exit = kernel["current_exit"].as_str().unwrap().to_owned();
            kernel["exits"] = serde_json::json!([{"name": exit, "carrier":
                {"rung": 0, "kind": kind, "fallbacks": fallbacks, "recoveries": recoveries}}]);
            status.kernel_status_json = Some(kernel.to_string());
            let serial = model.begin_read();
            model.settle_poll(serial, Ok(status));
        };
        read("reality", 0, 0);
        read("hy2", 1, 0);
        read("hy2", 1, 0);
        read("reality", 1, 1);
        let carrier: Vec<_> = model
            .events
            .iter()
            .filter(|e| e.kind == "carrier")
            .map(|e| {
                format!(
                    "{}:{}:{}",
                    e.step.as_deref().unwrap_or(""),
                    e.code.as_deref().unwrap_or(""),
                    e.outcome.as_deref().unwrap_or("")
                )
            })
            .collect();
        assert_eq!(
            carrier,
            ["fallback:hy2:fallback", "recover:reality:success"]
        );
        let first = model.events.iter().find(|e| e.kind == "carrier").unwrap();
        assert_eq!(first.attrs["from_carrier"], "reality");
        assert_eq!(model.health().attrs["carrier"], "reality");
    }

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
