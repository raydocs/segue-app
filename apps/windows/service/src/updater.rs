//! `segue-update`: versioned folder placement, atomic `current` swap, SCM
//! `ImagePath` and Start-menu shortcut read-back, 60 s `status_read` health
//! check with automatic rollback, and one-shot boot repair (`docs/design/windows.md` §4).
//!
//! Portable state machine; OS primitives live behind [`UpdateHost`] so the
//! install, no-op reinstall, rollback, and killed-at-each-step scenarios run
//! on the Linux CI as well as on Windows.
//!
//! Rules upheld here:
//! - Rule 1: `ai-lock.intent` is read to check the post-swap `status_read`, and
//!   never written.
//! - Rule 5: a failed update or repair records `update.last-failure.json`
//!   (closed stage and reason sets, readable by `Users`) and leaves logs intact.
//! - Rule 7: nothing consumes a build floor; reinstalling the current build is
//!   a no-op when healthy and a repair when anything drifted. Numeric
//!   downgrades (`target < current`) are refused with exit code 3.
//! - Rule 8: `SegueService`'s pipe handler never imports or reads this module's
//!   `update\result.json`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use segue_helper::last_failure::{FailureReason, FailureStage};
use segue_helper::{AiLayer, AiLockList, IntentStore};

use crate::caller::{parse_allowed_sids, same_image};
use crate::paths::{valid_build_name, Paths};
use crate::protocol::StatusBody;
use crate::spec::{ServiceSpec, SEGUE_RELEASE, SEGUE_SERVICE};

/// Official WireGuard `wintun.dll` 0.14.1 (`wintun/bin/amd64/wintun.dll`).
pub const WINTUN_0_14_1_AMD64_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

/// Daemon name for `<state_dir>/update.last-failure.json`.
pub const UPDATE_DAEMON: &str = "update";

/// How long `segue-update` polls `status_read` for the new build to report
/// healthy before rolling back (`docs/design/windows.md` §4.3).
pub const HEALTH_TIMEOUT: Duration = Duration::from_secs(60);
pub const HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Exit code when `target < installed` (matches macOS `install-helper.sh`).
pub const EXIT_DOWNGRADE_REFUSED: i32 = 3;

/// Privileged binaries that must live in `%ProgramFiles%\Segue\bin\<build>\`
/// and carry the updater's own Authenticode publisher.
pub const SEGUE_BIN_EXES: [&str; 4] = [
    "SegueService.exe",
    "SegueRelease.exe",
    "segue-update.exe",
    "segue-kernel.exe",
];

pub const APP_EXE: &str = "Segue.exe";
pub const WINTUN_DLL: &str = "wintun.dll";
pub const AI_LOCK_TXT: &str = "ai-lock.txt";
pub const CLOUD_JSON: &str = "cloud.json";

const MAX_CLOUD_CONFIG_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStage {
    VerifySource,
    PlaceFolders,
    StopServices,
    SwapCurrent,
    WriteBindings,
    StartServices,
    VerifyHealth,
    Commit,
    Rollback,
    Repair,
}

impl UpdateStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VerifySource => "verify_source",
            Self::PlaceFolders => "place_folders",
            Self::StopServices => "stop_services",
            Self::SwapCurrent => "swap_current",
            Self::WriteBindings => "write_bindings",
            Self::StartServices => "start_services",
            Self::VerifyHealth => "verify_health",
            Self::Commit => "commit",
            Self::Rollback => "rollback",
            Self::Repair => "repair",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "verify_source" => Some(Self::VerifySource),
            "place_folders" => Some(Self::PlaceFolders),
            "stop_services" => Some(Self::StopServices),
            "swap_current" => Some(Self::SwapCurrent),
            "write_bindings" => Some(Self::WriteBindings),
            "start_services" => Some(Self::StartServices),
            "verify_health" => Some(Self::VerifyHealth),
            "commit" => Some(Self::Commit),
            "rollback" => Some(Self::Rollback),
            "repair" => Some(Self::Repair),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepEdge {
    Before,
    After,
}

/// Optional test-only fault injection (`--dev --kill-at <stage>[:before|:after]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillPoint {
    pub stage: UpdateStage,
    pub edge: StepEdge,
}

impl KillPoint {
    pub fn parse(spec: &str) -> Option<Self> {
        let (stage_str, edge) = match spec.split_once(':') {
            Some((s, "before")) => (s, StepEdge::Before),
            Some((s, "after")) => (s, StepEdge::After),
            Some(_) => return None,
            None => (spec, StepEdge::After),
        };
        Some(Self {
            stage: UpdateStage::parse(stage_str)?,
            edge,
        })
    }
}

/// Contents of `%ProgramData%\Segue\update\result.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResult {
    pub build: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_build: Option<String>,
    pub stage: UpdateStage,
    /// `in_progress`, `step_done`, `ok`, `noop`, `rolled_back`, or `failed`.
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_stage: Option<UpdateStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdaterLayout {
    /// `%ProgramFiles%\Segue`
    pub program_files: PathBuf,
    /// `%ProgramData%\Segue`
    pub state_dir: PathBuf,
    /// `%ProgramData%\Microsoft\Windows\Start Menu\Programs\Segue.lnk`
    pub shortcut_path: PathBuf,
}

impl UpdaterLayout {
    pub fn bin_root(&self) -> PathBuf {
        self.program_files.join("bin")
    }

    pub fn app_root(&self) -> PathBuf {
        self.program_files.join("app")
    }

    pub fn bin_dir(&self, build: &str) -> PathBuf {
        self.bin_root().join(build)
    }

    pub fn app_dir(&self, build: &str) -> PathBuf {
        self.app_root().join(build)
    }

    pub fn app_exe(&self, build: &str) -> PathBuf {
        self.app_dir(build).join(APP_EXE)
    }

    pub fn current_pointer(&self) -> PathBuf {
        self.state_dir.join("current")
    }

    pub fn allowed_sid(&self) -> PathBuf {
        self.state_dir.join("allowed-sid")
    }

    pub fn lock_file(&self) -> PathBuf {
        self.state_dir.join("update.lock")
    }

    pub fn update_dir(&self) -> PathBuf {
        self.state_dir.join("update")
    }

    pub fn result_file(&self) -> PathBuf {
        self.update_dir().join("result.json")
    }

    pub fn boot_dir(&self) -> PathBuf {
        self.state_dir.join("boot")
    }

    pub fn boot_updater_exe(&self) -> PathBuf {
        self.boot_dir().join("segue-update.exe")
    }

    pub fn paths_for_build(&self, build: &str) -> Paths {
        Paths::new(&self.state_dir, self.bin_dir(build))
    }

    pub fn read_current(&self) -> Option<String> {
        let raw = fs::read_to_string(self.current_pointer()).ok()?;
        let trimmed = raw.trim();
        valid_build_name(trimmed).then(|| trimmed.to_owned())
    }

    pub fn read_result(&self) -> Option<UpdateResult> {
        let bytes = fs::read(self.result_file()).ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyRequest {
    pub source_dir: PathBuf,
    pub build: String,
    pub sid: Option<String>,
    pub dev: bool,
    pub kill_at: Option<KillPoint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    Installed {
        build: String,
        previous_build: Option<String>,
    },
    NoOp {
        build: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairOutcome {
    NotInstalled,
    Clean { build: String },
    Repaired { build: String },
    RolledBack { from: String, to: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    DowngradeRefused {
        installed: String,
        requested: String,
    },
    RolledBack {
        stage: UpdateStage,
        reason: FailureReason,
        detail: String,
        restored_build: String,
    },
    Failed {
        stage: UpdateStage,
        reason: FailureReason,
        detail: String,
    },
    /// Fault-injection stop (`--dev --kill-at`), used by tests to verify
    /// recovery after termination at a named step.
    Killed { stage: UpdateStage, edge: StepEdge },
}

impl UpdateError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::DowngradeRefused { .. } => EXIT_DOWNGRADE_REFUSED,
            Self::Killed { .. } => 99,
            Self::RolledBack { .. } | Self::Failed { .. } => 1,
        }
    }
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DowngradeRefused {
                installed,
                requested,
            } => write!(
                f,
                "build {requested} is lower than installed build {installed}; refusing downgrade"
            ),
            Self::RolledBack {
                stage,
                detail,
                restored_build,
                ..
            } => write!(
                f,
                "failed at {} ({detail}); rolled back to build {restored_build}",
                stage.as_str()
            ),
            Self::Failed { stage, detail, .. } => {
                write!(f, "failed at {}: {detail}", stage.as_str())
            }
            Self::Killed { stage, edge } => {
                write!(f, "killed at {} ({edge:?})", stage.as_str())
            }
        }
    }
}

/// OS boundary for `segue-update`. Real Windows implementation lives in
/// `crate::win::updater::WinUpdateHost`; tests provide a deterministic fake.
pub trait UpdateHost {
    /// Holds the exclusive updater lock until dropped.
    fn acquire_lock(&mut self, lock_path: &Path) -> io::Result<Box<dyn std::any::Any>>;

    /// This `segue-update.exe`'s own verified Authenticode publisher.
    fn own_publisher(&self) -> Option<String>;

    /// Verified Authenticode publisher of `path`, or `None` if unsigned/invalid.
    fn file_publisher(&self, path: &Path) -> Option<String>;

    /// Verifies `wintun.dll`: valid Authenticode signature and expected digest.
    fn verify_wintun(&self, path: &Path) -> bool;

    /// SID of the user running this process (`S-1-5-18` when `LocalSystem`).
    fn current_user_sid(&self) -> io::Result<String>;

    /// Applies `%ProgramData%\Segue` DACL and keeps `*.last-failure.json`
    /// readable by `Users`.
    fn protect_state_dir(&mut self, state_dir: &Path) -> io::Result<()>;

    /// Atomically writes `%ProgramData%\Segue\current` (write-temp, flush,
    /// `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`).
    fn write_current_atomic(&mut self, current_path: &Path, build: &str) -> io::Result<()>;

    /// Registers or updates both services in SCM pointing at `bin_dir`.
    fn install_services(&mut self, bin_dir: &Path, extra: &[&str]) -> io::Result<()>;

    /// Reads back one service's `ImagePath` from SCM.
    fn read_service_image(&self, spec: &ServiceSpec) -> io::Result<Option<String>>;

    /// Stops both services (`SegueService` and `SegueRelease`) and any
    /// lingering kernel job; leaves WFP and NRPT untouched.
    fn stop_services(&mut self) -> io::Result<()>;

    /// Starts `SegueRelease` and `SegueService`.
    fn start_services(&mut self) -> io::Result<()>;

    /// True when `spec` is currently `SERVICE_RUNNING`.
    fn service_running(&self, spec: &ServiceSpec) -> bool;

    /// Writes the Start-menu `.lnk` shortcut pointing to `target_exe`.
    fn write_shortcut(&mut self, shortcut_path: &Path, target_exe: &Path) -> io::Result<()>;

    /// Reads back the `.lnk` shortcut's target path.
    fn read_shortcut(&self, shortcut_path: &Path) -> io::Result<Option<PathBuf>>;

    /// Registers the boot-time one-shot repair task pointing to `boot_exe`.
    fn install_boot_repair(&mut self, boot_exe: &Path) -> io::Result<()>;

    /// Reads back the executable path configured in the boot-time repair task.
    fn read_boot_repair(&self) -> io::Result<Option<PathBuf>>;

    /// Waits up to `timeout` for `status_read` on `\\.\pipe\segue-service` to
    /// satisfy `accept`, returning the last seen status or error on timeout.
    fn wait_for_healthy_status(
        &mut self,
        timeout: Duration,
        accept: &dyn Fn(&StatusBody) -> bool,
    ) -> Result<StatusBody, String>;
}

pub struct Updater<'a, H: UpdateHost> {
    layout: UpdaterLayout,
    host: &'a mut H,
}

impl<'a, H: UpdateHost> Updater<'a, H> {
    pub fn new(layout: UpdaterLayout, host: &'a mut H) -> Self {
        Self { layout, host }
    }

    pub fn layout(&self) -> &UpdaterLayout {
        &self.layout
    }

    /// Install, reinstall, or update to `req.build` from `req.source_dir`.
    pub fn apply(&mut self, req: &ApplyRequest) -> Result<ApplyOutcome, UpdateError> {
        if !valid_build_name(&req.build) {
            return Err(UpdateError::Failed {
                stage: UpdateStage::VerifySource,
                reason: FailureReason::CommandFailed,
                detail: format!("invalid build name {:?}", req.build),
            });
        }
        fs::create_dir_all(&self.layout.state_dir).map_err(|e| UpdateError::Failed {
            stage: UpdateStage::VerifySource,
            reason: FailureReason::IoFailed,
            detail: format!("create state dir: {e}"),
        })?;
        let _lock = self
            .host
            .acquire_lock(&self.layout.lock_file())
            .map_err(|e| UpdateError::Failed {
                stage: UpdateStage::VerifySource,
                reason: FailureReason::IoFailed,
                detail: format!("acquire update lock: {e}"),
            })?;

        let previous_build = self.layout.read_current();
        if let (Some(prev), Ok(req_num)) = (&previous_build, req.build.parse::<u64>()) {
            if let Ok(prev_num) = prev.parse::<u64>() {
                if req_num < prev_num {
                    return Err(UpdateError::DowngradeRefused {
                        installed: prev.clone(),
                        requested: req.build.clone(),
                    });
                }
            }
        }

        let prev_dev = self.existing_service_has_dev();
        let same_build = previous_build.as_deref() == Some(req.build.as_str());

        // Step 1: verify_source (and fast no-op check when the same build is
        // already installed, verified, bound, and reporting healthy).
        self.begin_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::VerifySource,
            req.kill_at,
        )?;
        let resolved_sids = match self.verify_source_and_sids(req) {
            Ok(sids) => sids,
            Err((reason, detail)) => {
                return Err(self.fail_without_rollback(
                    &req.build,
                    previous_build.as_deref(),
                    UpdateStage::VerifySource,
                    reason,
                    detail,
                ));
            }
        };
        if same_build && self.same_build_is_healthy(req, &resolved_sids) {
            self.write_result(&UpdateResult {
                build: req.build.clone(),
                previous_build,
                stage: UpdateStage::VerifySource,
                code: "noop".into(),
                failed_stage: None,
                detail: None,
                at: now_secs(),
            });
            return Ok(ApplyOutcome::NoOp {
                build: req.build.clone(),
            });
        }
        self.end_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::VerifySource,
            req.kill_at,
        )?;

        // Step 2: place_folders. Staged under %ProgramFiles%\Segue first and
        // re-verified there. For a new build, moved into bin\<build> and
        // app\<build> before services stop; for a same-build repair where the
        // running service locks bin\<build>, the final swap happens right after
        // stop_services.
        self.begin_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::PlaceFolders,
            req.kill_at,
        )?;
        let staged = match self.stage_and_verify(&req.source_dir, &req.build) {
            Ok(staged) => staged,
            Err((reason, detail)) => {
                return Err(self.fail_without_rollback(
                    &req.build,
                    previous_build.as_deref(),
                    UpdateStage::PlaceFolders,
                    reason,
                    detail,
                ));
            }
        };
        let defer_folder_swap = same_build
            && (self.layout.bin_dir(&req.build).exists()
                || self.layout.app_dir(&req.build).exists());
        if !defer_folder_swap {
            if let Err((reason, detail)) = self.promote_staged(&staged, &req.build) {
                staged.cleanup();
                return Err(self.fail_without_rollback(
                    &req.build,
                    previous_build.as_deref(),
                    UpdateStage::PlaceFolders,
                    reason,
                    detail,
                ));
            }
        }
        self.end_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::PlaceFolders,
            req.kill_at,
        )?;

        let rollback_target = previous_build.as_deref().filter(|p| *p != req.build);

        // Step 3: stop_services (WFP and NRPT stay untouched).
        self.begin_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::StopServices,
            req.kill_at,
        )?;
        if let Err(e) = self.host.stop_services() {
            staged.cleanup();
            return Err(self.fail_or_rollback(
                &req.build,
                rollback_target,
                prev_dev,
                UpdateStage::StopServices,
                FailureReason::ServiceStopFailed,
                format!("stop services: {e}"),
            ));
        }
        if defer_folder_swap {
            if let Err((reason, detail)) = self.promote_staged(&staged, &req.build) {
                staged.cleanup();
                return Err(self.fail_or_rollback(
                    &req.build,
                    rollback_target,
                    prev_dev,
                    UpdateStage::PlaceFolders,
                    reason,
                    detail,
                ));
            }
        }
        self.end_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::StopServices,
            req.kill_at,
        )?;

        // Step 4: swap_current (atomic MoveFileEx WRITE_THROUGH + read-back).
        self.begin_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::SwapCurrent,
            req.kill_at,
        )?;
        if let Err((reason, detail)) = self.swap_and_verify_current(&req.build) {
            return Err(self.fail_or_rollback(
                &req.build,
                rollback_target,
                prev_dev,
                UpdateStage::SwapCurrent,
                reason,
                detail,
            ));
        }
        self.end_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::SwapCurrent,
            req.kill_at,
        )?;

        // Step 5: write_bindings (state dir DACL, allowed-sid, SCM ImagePath +
        // read-back, Start-menu shortcut + read-back, boot repair + read-back).
        self.begin_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::WriteBindings,
            req.kill_at,
        )?;
        if let Err((reason, detail)) =
            self.write_and_verify_bindings(&req.build, Some(&resolved_sids), req.dev, false)
        {
            return Err(self.fail_or_rollback(
                &req.build,
                rollback_target,
                prev_dev,
                UpdateStage::WriteBindings,
                reason,
                detail,
            ));
        }
        self.end_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::WriteBindings,
            req.kill_at,
        )?;

        // Step 6: start_services.
        self.begin_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::StartServices,
            req.kill_at,
        )?;
        if let Err((reason, detail)) = self.start_and_check_running() {
            return Err(self.fail_or_rollback(
                &req.build,
                rollback_target,
                prev_dev,
                UpdateStage::StartServices,
                reason,
                detail,
            ));
        }
        self.end_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::StartServices,
            req.kill_at,
        )?;

        // Step 7: verify_health (60 s status_read for new build + AI layer matching intent).
        self.begin_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::VerifyHealth,
            req.kill_at,
        )?;
        let armed = expected_armed(&self.layout.state_dir);
        if let Err(detail) = self.host.wait_for_healthy_status(HEALTH_TIMEOUT, &|s| {
            status_matches_intent(s, &req.build, armed)
        }) {
            return Err(self.fail_or_rollback(
                &req.build,
                rollback_target,
                prev_dev,
                UpdateStage::VerifyHealth,
                FailureReason::HealthCheckFailed,
                detail,
            ));
        }
        self.end_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::VerifyHealth,
            req.kill_at,
        )?;

        // Step 8: commit (promote boot\segue-update.exe to the verified build,
        // prune folders older than current and previous, mark result.json ok).
        self.begin_step(
            &req.build,
            previous_build.as_deref(),
            UpdateStage::Commit,
            req.kill_at,
        )?;
        self.commit_build(&req.build, previous_build.as_deref());
        if let Some(kp) = req.kill_at {
            if kp.stage == UpdateStage::Commit && kp.edge == StepEdge::After {
                return Err(UpdateError::Killed {
                    stage: UpdateStage::Commit,
                    edge: StepEdge::After,
                });
            }
        }

        Ok(ApplyOutcome::Installed {
            build: req.build.clone(),
            previous_build,
        })
    }

    /// One-shot boot check (`\Segue\BootRepair`): reads `%ProgramData%\Segue\current`,
    /// repairs any SCM `ImagePath`, Start-menu shortcut, or boot task that
    /// disagrees with `current`, finishes an interrupted update, or rolls back
    /// to `previous_build` if `current` does not report healthy within 60 s.
    pub fn repair(&mut self) -> Result<RepairOutcome, UpdateError> {
        if !self.layout.state_dir.exists() {
            return Ok(RepairOutcome::NotInstalled);
        }
        let _lock = self
            .host
            .acquire_lock(&self.layout.lock_file())
            .map_err(|e| UpdateError::Failed {
                stage: UpdateStage::Repair,
                reason: FailureReason::IoFailed,
                detail: format!("acquire update lock: {e}"),
            })?;

        let Some(current) = self.layout.read_current() else {
            return Ok(RepairOutcome::NotInstalled);
        };
        let last_result = self.layout.read_result();
        let was_in_progress = last_result
            .as_ref()
            .is_some_and(|r| matches!(r.code.as_str(), "in_progress" | "step_done"));
        let fallback = last_result
            .as_ref()
            .and_then(|r| r.previous_build.clone())
            .filter(|prev| prev != &current && self.installed_tree_valid(prev));

        let dev = self.existing_service_has_dev();

        if !self.installed_tree_valid(&current) {
            if let Some(prev) = fallback.as_deref() {
                return self
                    .rollback_on_repair(
                        &current,
                        prev,
                        dev,
                        FailureReason::SignatureInvalid,
                        "current build folder incomplete or untrusted",
                    )
                    .map(|()| RepairOutcome::RolledBack {
                        from: current,
                        to: prev.to_owned(),
                    });
            }
            return Err(self.fail_without_rollback(
                &current,
                None,
                UpdateStage::Repair,
                FailureReason::SignatureInvalid,
                format!("build {current} is incomplete or untrusted and no fallback build exists"),
            ));
        }

        let bindings_ok = self.bindings_match_build(&current, dev);
        if bindings_ok && !was_in_progress {
            if !self.host.service_running(&SEGUE_RELEASE)
                || !self.host.service_running(&SEGUE_SERVICE)
            {
                let _ = self.host.start_services();
            }
            return Ok(RepairOutcome::Clean { build: current });
        }

        self.write_result(&UpdateResult {
            build: current.clone(),
            previous_build: fallback.clone(),
            stage: UpdateStage::Repair,
            code: "in_progress".into(),
            failed_stage: None,
            detail: None,
            at: now_secs(),
        });

        // If a service is registered against another build's ImagePath, stop
        // before rewriting so no process keeps running from the wrong folder.
        if !self.service_images_match(&current, dev) {
            let _ = self.host.stop_services();
        }

        if let Err((reason, detail)) = self.write_and_verify_bindings(&current, None, dev, false) {
            if let Some(prev) = fallback.as_deref() {
                return self
                    .rollback_on_repair(&current, prev, dev, reason, &detail)
                    .map(|()| RepairOutcome::RolledBack {
                        from: current,
                        to: prev.to_owned(),
                    });
            }
            return Err(self.fail_without_rollback(
                &current,
                None,
                UpdateStage::Repair,
                reason,
                detail,
            ));
        }

        if let Err((reason, detail)) = self.start_and_check_running() {
            if let Some(prev) = fallback.as_deref() {
                return self
                    .rollback_on_repair(&current, prev, dev, reason, &detail)
                    .map(|()| RepairOutcome::RolledBack {
                        from: current,
                        to: prev.to_owned(),
                    });
            }
            return Err(self.fail_without_rollback(
                &current,
                None,
                UpdateStage::Repair,
                reason,
                detail,
            ));
        }

        let armed = expected_armed(&self.layout.state_dir);
        if let Err(detail) = self.host.wait_for_healthy_status(HEALTH_TIMEOUT, &|s| {
            status_matches_intent(s, &current, armed)
        }) {
            if let Some(prev) = fallback.as_deref() {
                return self
                    .rollback_on_repair(
                        &current,
                        prev,
                        dev,
                        FailureReason::HealthCheckFailed,
                        &detail,
                    )
                    .map(|()| RepairOutcome::RolledBack {
                        from: current,
                        to: prev.to_owned(),
                    });
            }
            return Err(self.fail_without_rollback(
                &current,
                None,
                UpdateStage::Repair,
                FailureReason::HealthCheckFailed,
                detail,
            ));
        }

        self.commit_build(&current, fallback.as_deref());
        Ok(RepairOutcome::Repaired { build: current })
    }

    fn begin_step(
        &self,
        build: &str,
        previous: Option<&str>,
        stage: UpdateStage,
        kill_at: Option<KillPoint>,
    ) -> Result<(), UpdateError> {
        self.write_result(&UpdateResult {
            build: build.to_owned(),
            previous_build: previous.map(str::to_owned),
            stage,
            code: "in_progress".into(),
            failed_stage: None,
            detail: None,
            at: now_secs(),
        });
        if kill_at
            == Some(KillPoint {
                stage,
                edge: StepEdge::Before,
            })
        {
            return Err(UpdateError::Killed {
                stage,
                edge: StepEdge::Before,
            });
        }
        Ok(())
    }

    fn end_step(
        &self,
        build: &str,
        previous: Option<&str>,
        stage: UpdateStage,
        kill_at: Option<KillPoint>,
    ) -> Result<(), UpdateError> {
        self.write_result(&UpdateResult {
            build: build.to_owned(),
            previous_build: previous.map(str::to_owned),
            stage,
            code: "step_done".into(),
            failed_stage: None,
            detail: None,
            at: now_secs(),
        });
        if kill_at
            == Some(KillPoint {
                stage,
                edge: StepEdge::After,
            })
        {
            return Err(UpdateError::Killed {
                stage,
                edge: StepEdge::After,
            });
        }
        Ok(())
    }

    fn verify_source_and_sids(
        &self,
        req: &ApplyRequest,
    ) -> Result<Vec<String>, (FailureReason, String)> {
        self.verify_tree(&req.source_dir.join("bin"), &req.source_dir.join("app"))?;
        self.resolve_allowed_sids(req.sid.as_deref())
    }

    fn resolve_allowed_sids(
        &self,
        explicit_sid: Option<&str>,
    ) -> Result<Vec<String>, (FailureReason, String)> {
        let mut sids = fs::read_to_string(self.layout.allowed_sid())
            .map(|t| parse_allowed_sids(&t))
            .unwrap_or_default();
        if let Some(raw) = explicit_sid {
            let parsed = parse_allowed_sids(raw);
            if parsed.is_empty() {
                return Err((
                    FailureReason::CommandFailed,
                    format!("--sid {raw:?} is not a valid SID"),
                ));
            }
            for sid in parsed {
                if !sids.iter().any(|s| s.eq_ignore_ascii_case(&sid)) {
                    sids.push(sid);
                }
            }
            return Ok(sids);
        }
        let caller_sid = self.host.current_user_sid().map_err(|e| {
            (
                FailureReason::IoFailed,
                format!("read current user SID: {e}"),
            )
        })?;
        if parse_allowed_sids(&caller_sid).is_empty() {
            return Err((
                FailureReason::CommandFailed,
                format!("current user SID {caller_sid:?} is invalid"),
            ));
        }
        // When run as LocalSystem (S-1-5-18) during an automated update, keep
        // the existing user SIDs rather than adding S-1-5-18.
        if !caller_sid.eq_ignore_ascii_case("S-1-5-18")
            && !sids.iter().any(|s| s.eq_ignore_ascii_case(&caller_sid))
        {
            sids.push(caller_sid);
        }
        if sids.is_empty() {
            return Err((
                FailureReason::CommandFailed,
                "no non-SYSTEM user SID available for allowed-sid (pass --sid)".into(),
            ));
        }
        Ok(sids)
    }

    fn verify_tree(&self, bin_dir: &Path, app_dir: &Path) -> Result<(), (FailureReason, String)> {
        let Some(ours) = self.host.own_publisher().filter(|p| !p.trim().is_empty()) else {
            return Err((
                FailureReason::SignatureInvalid,
                "segue-update itself is unsigned".into(),
            ));
        };
        for exe in SEGUE_BIN_EXES {
            let path = bin_dir.join(exe);
            if !path.is_file() {
                return Err((
                    FailureReason::IoFailed,
                    format!("missing {}", path.display()),
                ));
            }
            if self.host.file_publisher(&path).as_deref() != Some(ours.as_str()) {
                return Err((
                    FailureReason::SignatureInvalid,
                    format!("{exe} publisher does not match segue-update"),
                ));
            }
        }
        let app_exe = app_dir.join(APP_EXE);
        if !app_exe.is_file() {
            return Err((
                FailureReason::IoFailed,
                format!("missing {}", app_exe.display()),
            ));
        }
        if self.host.file_publisher(&app_exe).as_deref() != Some(ours.as_str()) {
            return Err((
                FailureReason::SignatureInvalid,
                "Segue.exe publisher does not match segue-update".into(),
            ));
        }
        let wintun = bin_dir.join(WINTUN_DLL);
        if !wintun.is_file() {
            return Err((
                FailureReason::IoFailed,
                format!("missing {}", wintun.display()),
            ));
        }
        if !self.host.verify_wintun(&wintun) {
            return Err((
                FailureReason::SignatureInvalid,
                "wintun.dll failed signature or 0.14.1 SHA-256 verification".into(),
            ));
        }
        let ai_list_path = bin_dir.join(AI_LOCK_TXT);
        let text = fs::read_to_string(&ai_list_path).map_err(|e| {
            (
                FailureReason::AiListInvalid,
                format!("read {}: {e}", ai_list_path.display()),
            )
        })?;
        let list = AiLockList::parse(&text).map_err(|_| {
            (
                FailureReason::AiListInvalid,
                "staged ai-lock.txt is invalid".into(),
            )
        })?;
        if list.suffixes().is_empty() || list.cidrs().is_empty() {
            return Err((
                FailureReason::AiListInvalid,
                "staged ai-lock.txt must not be empty".into(),
            ));
        }
        let bin_cloud = bin_dir.join(CLOUD_JSON);
        let app_cloud = app_dir.join(CLOUD_JSON);
        validate_cloud_json(&bin_cloud)?;
        validate_cloud_json(&app_cloud)?;
        if !same_file_digest(&bin_cloud, &app_cloud) {
            return Err((
                FailureReason::CommandFailed,
                "bin\\cloud.json and app\\cloud.json must match".into(),
            ));
        }
        Ok(())
    }

    fn installed_tree_valid(&self, build: &str) -> bool {
        valid_build_name(build)
            && self
                .verify_tree(&self.layout.bin_dir(build), &self.layout.app_dir(build))
                .is_ok()
    }

    fn same_build_is_healthy(&mut self, req: &ApplyRequest, expected_sids: &[String]) -> bool {
        let build = &req.build;
        if !self.installed_tree_valid(build) {
            return false;
        }
        // Every file in bin\<build> and app\<build> must match byte for byte.
        for name in SEGUE_BIN_EXES
            .into_iter()
            .chain([WINTUN_DLL, AI_LOCK_TXT, CLOUD_JSON])
        {
            if !same_file_digest(
                &req.source_dir.join("bin").join(name),
                &self.layout.bin_dir(build).join(name),
            ) {
                return false;
            }
        }
        for name in [APP_EXE, CLOUD_JSON] {
            if !same_file_digest(
                &req.source_dir.join("app").join(name),
                &self.layout.app_dir(build).join(name),
            ) {
                return false;
            }
        }
        if !same_file_digest(
            &self.layout.bin_dir(build).join("segue-update.exe"),
            &self.layout.boot_updater_exe(),
        ) {
            return false;
        }
        let stored_sids = fs::read_to_string(self.layout.allowed_sid())
            .map(|t| parse_allowed_sids(&t))
            .unwrap_or_default();
        if !expected_sids.iter().all(|want| {
            stored_sids
                .iter()
                .any(|have| have.eq_ignore_ascii_case(want))
        }) {
            return false;
        }
        if !self.bindings_match_build(build, req.dev) {
            return false;
        }
        if !self.host.service_running(&SEGUE_RELEASE) || !self.host.service_running(&SEGUE_SERVICE)
        {
            return false;
        }
        let armed = expected_armed(&self.layout.state_dir);
        self.host
            .wait_for_healthy_status(Duration::from_secs(2), &|s| {
                status_matches_intent(s, build, armed)
            })
            .is_ok()
    }

    fn stage_and_verify(
        &self,
        source_dir: &Path,
        build: &str,
    ) -> Result<StagedFolders, (FailureReason, String)> {
        let pid = std::process::id();
        fs::create_dir_all(self.layout.bin_root())
            .and_then(|()| fs::create_dir_all(self.layout.app_root()))
            .map_err(|e| {
                (
                    FailureReason::IoFailed,
                    format!("create install roots: {e}"),
                )
            })?;
        let stage_bin = self.layout.bin_root().join(format!(".stage.{build}.{pid}"));
        let stage_app = self.layout.app_root().join(format!(".stage.{build}.{pid}"));
        let _ = fs::remove_dir_all(&stage_bin);
        let _ = fs::remove_dir_all(&stage_app);
        fs::create_dir_all(&stage_bin)
            .and_then(|()| fs::create_dir_all(&stage_app))
            .map_err(|e| (FailureReason::IoFailed, format!("create stage dirs: {e}")))?;

        let staged = StagedFolders {
            bin: stage_bin,
            app: stage_app,
        };
        let copy_res = (|| -> io::Result<()> {
            for name in SEGUE_BIN_EXES
                .into_iter()
                .chain([WINTUN_DLL, AI_LOCK_TXT, CLOUD_JSON])
            {
                fs::copy(source_dir.join("bin").join(name), staged.bin.join(name))?;
            }
            for name in [APP_EXE, CLOUD_JSON] {
                fs::copy(source_dir.join("app").join(name), staged.app.join(name))?;
            }
            Ok(())
        })();
        if let Err(e) = copy_res {
            staged.cleanup();
            return Err((FailureReason::IoFailed, format!("stage files: {e}")));
        }
        if let Err(err) = self.verify_tree(&staged.bin, &staged.app) {
            staged.cleanup();
            return Err(err);
        }
        Ok(staged)
    }

    fn promote_staged(
        &self,
        staged: &StagedFolders,
        build: &str,
    ) -> Result<(), (FailureReason, String)> {
        let pid = std::process::id();
        replace_dir_from_stage(
            &staged.bin,
            &self.layout.bin_dir(build),
            &self.layout.bin_root().join(format!(".old.{build}.{pid}")),
        )
        .map_err(|e| (FailureReason::IoFailed, format!("place bin/{build}: {e}")))?;
        replace_dir_from_stage(
            &staged.app,
            &self.layout.app_dir(build),
            &self.layout.app_root().join(format!(".old.{build}.{pid}")),
        )
        .map_err(|e| (FailureReason::IoFailed, format!("place app/{build}: {e}")))?;
        self.verify_tree(&self.layout.bin_dir(build), &self.layout.app_dir(build))
    }

    fn swap_and_verify_current(&mut self, build: &str) -> Result<(), (FailureReason, String)> {
        let path = self.layout.current_pointer();
        self.host
            .write_current_atomic(&path, build)
            .map_err(|e| (FailureReason::IoFailed, format!("write current: {e}")))?;
        if self.layout.read_current().as_deref() != Some(build) {
            return Err((
                FailureReason::IoFailed,
                "current pointer read-back did not match".into(),
            ));
        }
        Ok(())
    }

    fn write_and_verify_bindings(
        &mut self,
        build: &str,
        sids: Option<&[String]>,
        dev: bool,
        force_boot_copy: bool,
    ) -> Result<(), (FailureReason, String)> {
        self.host
            .protect_state_dir(&self.layout.state_dir)
            .map_err(|e| (FailureReason::IoFailed, format!("protect state dir: {e}")))?;

        if let Some(sids) = sids {
            let mut body = sids.join("\n");
            body.push('\n');
            fs::write(self.layout.allowed_sid(), body)
                .map_err(|e| (FailureReason::IoFailed, format!("write allowed-sid: {e}")))?;
        }

        // Ensure a boot updater copy exists before registering the boot task;
        // on an upgrade, keep the previously committed copy until commit_build.
        // Boot repair runs boot\segue-update.exe itself, and Windows refuses to
        // replace a running image, so a rollback from boot repair keeps the
        // running copy (a signed updater) and the next commit_build replaces it.
        let boot_exe = self.layout.boot_updater_exe();
        let force_boot_copy = force_boot_copy && !is_running_image(&boot_exe);
        if force_boot_copy || !boot_exe.is_file() {
            if let Some(parent) = boot_exe.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| (FailureReason::IoFailed, format!("create boot dir: {e}")))?;
            }
            copy_atomic(
                &self.layout.bin_dir(build).join("segue-update.exe"),
                &boot_exe,
            )
            .map_err(|e| (FailureReason::IoFailed, format!("copy boot updater: {e}")))?;
        }

        let bin_dir = self.layout.bin_dir(build);
        let extra: &[&str] = if dev { &["--dev"] } else { &[] };
        self.host
            .install_services(&bin_dir, extra)
            .map_err(|e| (FailureReason::IoFailed, format!("install services: {e}")))?;
        if !self.service_images_match(build, dev) {
            return Err((
                FailureReason::ImagePathMismatch,
                "SCM ImagePath read-back disagreed with current build".into(),
            ));
        }

        let app_exe = self.layout.app_exe(build);
        self.host
            .write_shortcut(&self.layout.shortcut_path, &app_exe)
            .map_err(|e| {
                (
                    FailureReason::IoFailed,
                    format!("write Start-menu shortcut: {e}"),
                )
            })?;
        if !self.shortcut_matches(build) {
            return Err((
                FailureReason::IoFailed,
                "Start-menu shortcut read-back disagreed with current build".into(),
            ));
        }

        self.host.install_boot_repair(&boot_exe).map_err(|e| {
            (
                FailureReason::IoFailed,
                format!("install boot repair task: {e}"),
            )
        })?;
        if !self.boot_repair_matches() {
            return Err((
                FailureReason::IoFailed,
                "boot repair task read-back disagreed with boot updater".into(),
            ));
        }

        Ok(())
    }

    fn start_and_check_running(&mut self) -> Result<(), (FailureReason, String)> {
        self.host
            .start_services()
            .map_err(|e| (FailureReason::CommandFailed, format!("start services: {e}")))?;
        if !self.host.service_running(&SEGUE_RELEASE) {
            return Err((
                FailureReason::CommandFailed,
                "SegueRelease is not running after start".into(),
            ));
        }
        Ok(())
    }

    fn commit_build(&self, build: &str, previous_build: Option<&str>) {
        let boot_exe = self.layout.boot_updater_exe();
        if let Some(parent) = boot_exe.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = copy_atomic(
            &self.layout.bin_dir(build).join("segue-update.exe"),
            &boot_exe,
        );
        self.prune_folders(build, previous_build);
        self.write_result(&UpdateResult {
            build: build.to_owned(),
            previous_build: previous_build.map(str::to_owned),
            stage: UpdateStage::Commit,
            code: "ok".into(),
            failed_stage: None,
            detail: None,
            at: now_secs(),
        });
    }

    fn prune_folders(&self, keep_current: &str, keep_previous: Option<&str>) {
        for root in [self.layout.bin_root(), self.layout.app_root()] {
            let Ok(entries) = fs::read_dir(&root) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name == keep_current || keep_previous == Some(name) {
                    continue;
                }
                if name.starts_with(".stage.")
                    || name.starts_with(".old.")
                    || valid_build_name(name)
                {
                    let _ = fs::remove_dir_all(&path);
                }
            }
        }
    }

    fn fail_without_rollback(
        &self,
        build: &str,
        previous: Option<&str>,
        stage: UpdateStage,
        reason: FailureReason,
        detail: String,
    ) -> UpdateError {
        self.record_failure(reason);
        self.write_result(&UpdateResult {
            build: build.to_owned(),
            previous_build: previous.map(str::to_owned),
            stage,
            code: "failed".into(),
            failed_stage: Some(stage),
            detail: Some(detail.clone()),
            at: now_secs(),
        });
        UpdateError::Failed {
            stage,
            reason,
            detail,
        }
    }

    fn fail_or_rollback(
        &mut self,
        attempted_build: &str,
        rollback_target: Option<&str>,
        prev_dev: bool,
        failed_stage: UpdateStage,
        reason: FailureReason,
        detail: String,
    ) -> UpdateError {
        self.record_failure(reason);
        let Some(prev) = rollback_target.filter(|p| self.installed_tree_valid(p)) else {
            self.write_result(&UpdateResult {
                build: attempted_build.to_owned(),
                previous_build: rollback_target.map(str::to_owned),
                stage: failed_stage,
                code: "failed".into(),
                failed_stage: Some(failed_stage),
                detail: Some(detail.clone()),
                at: now_secs(),
            });
            return UpdateError::Failed {
                stage: failed_stage,
                reason,
                detail,
            };
        };

        self.write_result(&UpdateResult {
            build: attempted_build.to_owned(),
            previous_build: Some(prev.to_owned()),
            stage: UpdateStage::Rollback,
            code: "in_progress".into(),
            failed_stage: Some(failed_stage),
            detail: Some(detail.clone()),
            at: now_secs(),
        });

        if let Err(rb_err) = self.execute_rollback(prev, prev_dev) {
            let combined = format!("{detail}; rollback to {prev} also failed: {rb_err}");
            self.write_result(&UpdateResult {
                build: attempted_build.to_owned(),
                previous_build: Some(prev.to_owned()),
                stage: UpdateStage::Rollback,
                code: "failed".into(),
                failed_stage: Some(failed_stage),
                detail: Some(combined.clone()),
                at: now_secs(),
            });
            return UpdateError::Failed {
                stage: failed_stage,
                reason,
                detail: combined,
            };
        }

        self.write_result(&UpdateResult {
            build: prev.to_owned(),
            previous_build: Some(prev.to_owned()),
            stage: UpdateStage::Rollback,
            code: "rolled_back".into(),
            failed_stage: Some(failed_stage),
            detail: Some(detail.clone()),
            at: now_secs(),
        });
        UpdateError::RolledBack {
            stage: failed_stage,
            reason,
            detail,
            restored_build: prev.to_owned(),
        }
    }

    fn rollback_on_repair(
        &mut self,
        bad_build: &str,
        prev: &str,
        prev_dev: bool,
        reason: FailureReason,
        detail: &str,
    ) -> Result<(), UpdateError> {
        self.record_failure(reason);
        self.write_result(&UpdateResult {
            build: bad_build.to_owned(),
            previous_build: Some(prev.to_owned()),
            stage: UpdateStage::Rollback,
            code: "in_progress".into(),
            failed_stage: Some(UpdateStage::Repair),
            detail: Some(detail.to_owned()),
            at: now_secs(),
        });
        if let Err(rb_err) = self.execute_rollback(prev, prev_dev) {
            let combined = format!("{detail}; boot rollback to {prev} failed: {rb_err}");
            self.write_result(&UpdateResult {
                build: bad_build.to_owned(),
                previous_build: Some(prev.to_owned()),
                stage: UpdateStage::Rollback,
                code: "failed".into(),
                failed_stage: Some(UpdateStage::Repair),
                detail: Some(combined.clone()),
                at: now_secs(),
            });
            return Err(UpdateError::Failed {
                stage: UpdateStage::Repair,
                reason,
                detail: combined,
            });
        }
        self.write_result(&UpdateResult {
            build: prev.to_owned(),
            previous_build: Some(prev.to_owned()),
            stage: UpdateStage::Rollback,
            code: "rolled_back".into(),
            failed_stage: Some(UpdateStage::Repair),
            detail: Some(detail.to_owned()),
            at: now_secs(),
        });
        Ok(())
    }

    fn execute_rollback(&mut self, prev: &str, prev_dev: bool) -> Result<(), String> {
        let _ = self.host.stop_services();
        self.swap_and_verify_current(prev).map_err(|(_, d)| d)?;
        self.write_and_verify_bindings(prev, None, prev_dev, true)
            .map_err(|(_, d)| d)?;
        self.start_and_check_running().map_err(|(_, d)| d)?;
        let armed = expected_armed(&self.layout.state_dir);
        self.host
            .wait_for_healthy_status(HEALTH_TIMEOUT, &|s| status_matches_intent(s, prev, armed))?;
        Ok(())
    }

    fn existing_service_has_dev(&self) -> bool {
        self.host
            .read_service_image(&SEGUE_SERVICE)
            .ok()
            .flatten()
            .is_some_and(|img| img.split_whitespace().any(|tok| tok == "--dev"))
    }

    fn service_images_match(&self, build: &str, dev: bool) -> bool {
        let bin_dir = self.layout.bin_dir(build);
        let extra: &[&str] = if dev { &["--dev"] } else { &[] };
        let want_svc = SEGUE_SERVICE.image_path(&bin_dir, extra);
        let want_rel = SEGUE_RELEASE.image_path(&bin_dir, &[]);
        let have_svc = self.host.read_service_image(&SEGUE_SERVICE).ok().flatten();
        let have_rel = self.host.read_service_image(&SEGUE_RELEASE).ok().flatten();
        have_svc.is_some_and(|h| same_command_line(&h, &want_svc))
            && have_rel.is_some_and(|h| same_command_line(&h, &want_rel))
    }

    fn shortcut_matches(&self, build: &str) -> bool {
        let want_path = self.layout.app_exe(build);
        let want = canonical_or_raw(&want_path);
        self.host
            .read_shortcut(&self.layout.shortcut_path)
            .ok()
            .flatten()
            .is_some_and(|have| same_image(&canonical_or_raw(&have), &want))
    }

    fn boot_repair_matches(&self) -> bool {
        let want = self.layout.boot_updater_exe().display().to_string();
        self.layout.boot_updater_exe().is_file()
            && self
                .host
                .read_boot_repair()
                .ok()
                .flatten()
                .is_some_and(|have| same_image(&have.display().to_string(), &want))
    }

    pub fn bindings_match_build(&self, build: &str, dev: bool) -> bool {
        self.service_images_match(build, dev)
            && self.shortcut_matches(build)
            && self.boot_repair_matches()
    }

    fn record_failure(&self, reason: FailureReason) {
        self.layout
            .paths_for_build("current")
            .failures(UPDATE_DAEMON)
            .record(FailureStage::Startup, reason);
    }

    fn write_result(&self, result: &UpdateResult) {
        let path = self.layout.result_file();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut bytes) = serde_json::to_vec_pretty(result) {
            bytes.push(b'\n');
            let tmp = path.with_extension("json.tmp");
            if fs::write(&tmp, bytes).is_ok() {
                let _ = fs::rename(&tmp, &path);
            }
        }
    }
}

struct StagedFolders {
    bin: PathBuf,
    app: PathBuf,
}

impl StagedFolders {
    fn cleanup(&self) {
        let _ = fs::remove_dir_all(&self.bin);
        let _ = fs::remove_dir_all(&self.app);
    }
}

/// True when `status_read` reports `expected_build` and an AI layer matching
/// `expected_armed` (`ai-lock.intent`).
pub fn status_matches_intent(
    status: &StatusBody,
    expected_build: &str,
    expected_armed: bool,
) -> bool {
    if status.build.as_deref() != Some(expected_build) || status.armed != expected_armed {
        return false;
    }
    if expected_armed {
        status.held
            && matches!(status.ai_layer, AiLayer::Guard | AiLayer::Tunnel)
            && status.filters_exact
            && status.names_held
            && status.guard_listening
    } else {
        !status.held
            && status.ai_layer == AiLayer::System
            && status.filters_exact
            && status.names_held
    }
}

/// Reads `ai-lock.intent` without modifying it: missing or unreadable is clear,
/// matching what a starting `SegueService` converges to.
pub fn expected_armed(state_dir: &Path) -> bool {
    matches!(IntentStore::in_dir(state_dir).load(), Ok(Some(intent)) if intent.armed)
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let bytes = fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn same_file_digest(a: &Path, b: &Path) -> bool {
    match (sha256_file(a), sha256_file(b)) {
        (Ok(da), Ok(db)) => da == db,
        _ => false,
    }
}

/// True when `path` is this process's own executable.
fn is_running_image(path: &Path) -> bool {
    let (Ok(own), Ok(path)) = (
        std::env::current_exe().and_then(fs::canonicalize),
        fs::canonicalize(path),
    ) else {
        return false;
    };
    own == path
}

fn copy_atomic(src: &Path, dst: &Path) -> io::Result<()> {
    let tmp = dst.with_extension(format!("tmp.{}", std::process::id()));
    fs::copy(src, &tmp)?;
    fs::rename(&tmp, dst).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

fn replace_dir_from_stage(stage: &Path, dst: &Path, backup: &Path) -> io::Result<()> {
    let _ = fs::remove_dir_all(backup);
    let had_dst = dst.exists();
    if had_dst {
        fs::rename(dst, backup)?;
    }
    if let Err(err) = fs::rename(stage, dst) {
        if had_dst {
            let _ = fs::rename(backup, dst);
        }
        return Err(err);
    }
    if had_dst {
        let _ = fs::remove_dir_all(backup);
    }
    Ok(())
}

/// Compares quoted SCM `ImagePath` strings case-insensitively across `/` vs `\`.
fn same_command_line(a: &str, b: &str) -> bool {
    let split = |s: &str| -> (String, String) {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix('"') {
            if let Some((exe, tail)) = rest.split_once('"') {
                return (exe.to_owned(), tail.trim().to_owned());
            }
        }
        match s.split_once(' ') {
            Some((exe, tail)) => (exe.to_owned(), tail.trim().to_owned()),
            None => (s.to_owned(), String::new()),
        }
    };
    let (exe_a, args_a) = split(a);
    let (exe_b, args_b) = split(b);
    same_image(&exe_a, &exe_b) && args_a == args_b
}

fn canonical_or_raw(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

#[derive(Deserialize)]
struct CloudKeyEntry {
    #[allow(dead_code)]
    key_id: u32,
    public_key: String,
}

#[derive(Deserialize)]
struct CloudJsonCheck {
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    api_urls: Option<Vec<String>>,
    catalog_public_keys: Vec<CloudKeyEntry>,
    policy_public_keys: Vec<CloudKeyEntry>,
    ticket_public_keys: Vec<CloudKeyEntry>,
    #[serde(default)]
    allow_insecure_loopback: Option<bool>,
}

/// Validates `cloud.json` for both `SegueService.exe` and `Segue.exe`:
/// bounded size, at least one valid cloud endpoint, and non-empty 32-byte
/// Ed25519 public keys for catalog, policy, and ticket verification.
pub fn validate_cloud_json(path: &Path) -> Result<(), (FailureReason, String)> {
    let meta = fs::metadata(path).map_err(|_| {
        (
            FailureReason::IoFailed,
            format!("missing {}", path.display()),
        )
    })?;
    if !meta.is_file() || meta.len() > MAX_CLOUD_CONFIG_BYTES {
        return Err((
            FailureReason::CommandFailed,
            format!("{} exceeds 256 KiB or is not a file", path.display()),
        ));
    }
    let text = fs::read_to_string(path).map_err(|e| {
        (
            FailureReason::IoFailed,
            format!("read {}: {e}", path.display()),
        )
    })?;
    let cfg: CloudJsonCheck = serde_json::from_str(&text).map_err(|e| {
        (
            FailureReason::CommandFailed,
            format!("parse {}: {e}", path.display()),
        )
    })?;
    let allow_http_loopback = cfg.allow_insecure_loopback == Some(true);
    let mut url_count = 0usize;
    for raw in cfg.api_urls.iter().flatten().chain(cfg.base_url.iter()) {
        let u = raw.trim();
        if !valid_cloud_endpoint(u, allow_http_loopback) {
            return Err((
                FailureReason::CommandFailed,
                format!("invalid cloud endpoint {u:?} in {}", path.display()),
            ));
        }
        url_count += 1;
    }
    if url_count == 0 {
        return Err((
            FailureReason::CommandFailed,
            format!("{} has no api_urls or base_url", path.display()),
        ));
    }
    for (label, keys) in [
        ("catalog_public_keys", &cfg.catalog_public_keys),
        ("policy_public_keys", &cfg.policy_public_keys),
        ("ticket_public_keys", &cfg.ticket_public_keys),
    ] {
        if keys.is_empty()
            || !keys.iter().all(|k| {
                STANDARD
                    .decode(k.public_key.trim())
                    .is_ok_and(|bytes| bytes.len() == 32)
            })
        {
            return Err((
                FailureReason::CommandFailed,
                format!("{} has empty or invalid {label}", path.display()),
            ));
        }
    }
    Ok(())
}

fn valid_cloud_endpoint(url: &str, allow_http_loopback: bool) -> bool {
    if url.is_empty()
        || url.len() > 2048
        || url.contains('@')
        || url.contains('#')
        || url.contains('?')
        || url.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return false;
    }
    let (is_http, rest) = if let Some(r) = url.strip_prefix("https://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        if !allow_http_loopback {
            return false;
        }
        (true, r)
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split_once(']').map(|(h, _)| format!("[{h}]"))
    } else {
        Some(
            authority
                .split_once(':')
                .map_or(authority, |(h, _)| h)
                .to_ascii_lowercase(),
        )
    };
    let Some(host) = host.filter(|h| !h.is_empty()) else {
        return false;
    };
    if is_http {
        matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]")
    } else {
        true
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
