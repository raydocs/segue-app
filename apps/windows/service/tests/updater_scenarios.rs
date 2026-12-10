//! Lane W4 updater scenarios: clean install, same-build idempotent no-op and
//! damaged-build repair, versioned folder retention and pruning, downgrade
//! refusal, automatic rollback when a new build fails `status_read`, boot-time
//! `ImagePath` and shortcut repair, and killing an update before and after
//! every step.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use segue_helper::{AiLayer, ArmIntent, ArmRequest, DnsMode, FailureReason, IntentStore};
use segue_service::protocol::{KernelReport, ProcessReport, StatusBody, StatusEvidence};
use segue_service::spec::{ServiceSpec, SEGUE_RELEASE, SEGUE_SERVICE};
use segue_service::updater::{
    expected_armed, ApplyOutcome, ApplyRequest, KillPoint, RepairOutcome, StepEdge, UpdateError,
    UpdateHost, UpdateStage, Updater, UpdaterLayout, AI_LOCK_TXT, APP_EXE, CLOUD_JSON,
    SEGUE_BIN_EXES, UPDATE_DAEMON, WINTUN_DLL,
};

const PUBLISHER: &str = "CN=Segue Example Inc, O=Segue Example Inc, C=US";
const USER_SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
const AI_LIST: &str =
    "suffix anthropic.com\nsuffix openai.com\ncidr 160.79.104.0/23\ncidr 2607:6bc0::/48\n";
const VALID_CLOUD_JSON: &str = r#"{
  "api_urls": ["https://cloud1.example.test", "https://cloud2.example.test"],
  "catalog_public_keys": [{"key_id": 1, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}],
  "policy_public_keys": [{"key_id": 1, "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="}],
  "ticket_public_keys": [{"key_id": 1, "public_key": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA="}]
}"#;

#[derive(Clone)]
enum BuildHealth {
    Healthy,
    NoReply,
    Degraded,
    ReportsWrongBuild(String),
}

struct FakeHost {
    state_dir: PathBuf,
    own_pub: Option<String>,
    caller_sid: String,
    untrusted_files: BTreeSet<String>,
    bad_wintun: bool,
    service_images: BTreeMap<String, String>,
    running: BTreeSet<String>,
    running_service_build: Option<String>,
    shortcut_target: Option<PathBuf>,
    boot_task_exe: Option<PathBuf>,
    build_health: BTreeMap<String, BuildHealth>,
    stops: usize,
    starts: usize,
    current_writes: usize,
    scm_installs: usize,
}

impl FakeHost {
    fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            own_pub: Some(PUBLISHER.into()),
            caller_sid: USER_SID.into(),
            untrusted_files: BTreeSet::new(),
            bad_wintun: false,
            service_images: BTreeMap::new(),
            running: BTreeSet::new(),
            running_service_build: None,
            shortcut_target: None,
            boot_task_exe: None,
            build_health: BTreeMap::new(),
            stops: 0,
            starts: 0,
            current_writes: 0,
            scm_installs: 0,
        }
    }

    fn build_from_service_image(&self) -> Option<String> {
        let img = self.service_images.get(SEGUE_SERVICE.name)?;
        let unquoted = img
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.split_once('"').map(|(p, _)| p))
            .unwrap_or(img);
        Path::new(unquoted)
            .parent()?
            .file_name()?
            .to_str()
            .map(str::to_owned)
    }
}

impl UpdateHost for FakeHost {
    fn acquire_lock(&mut self, lock_path: &Path) -> io::Result<Box<dyn Any>> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(lock_path, b"locked")?;
        Ok(Box::new(()))
    }

    fn own_publisher(&self) -> Option<String> {
        self.own_pub.clone()
    }

    fn file_publisher(&self, path: &Path) -> Option<String> {
        let name = path.file_name()?.to_str()?;
        if self.untrusted_files.contains(name) {
            return Some("CN=Someone Else".into());
        }
        let bytes = fs::read(path).ok()?;
        if bytes.starts_with(b"UNSIGNED") {
            return None;
        }
        Some(PUBLISHER.into())
    }

    fn verify_wintun(&self, path: &Path) -> bool {
        !self.bad_wintun
            && fs::read(path)
                .map(|b| b.starts_with(b"WINTUN-0.14.1"))
                .unwrap_or(false)
    }

    fn current_user_sid(&self) -> io::Result<String> {
        Ok(self.caller_sid.clone())
    }

    fn protect_state_dir(&mut self, state_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(state_dir)
    }

    fn write_current_atomic(&mut self, current_path: &Path, build: &str) -> io::Result<()> {
        if let Some(parent) = current_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = current_path.with_extension("tmp");
        fs::write(&tmp, format!("{build}\n"))?;
        fs::rename(&tmp, current_path)?;
        self.current_writes += 1;
        Ok(())
    }

    fn install_services(&mut self, bin_dir: &Path, extra: &[&str]) -> io::Result<()> {
        self.service_images.insert(
            SEGUE_SERVICE.name.into(),
            SEGUE_SERVICE.image_path(bin_dir, extra),
        );
        self.service_images.insert(
            SEGUE_RELEASE.name.into(),
            SEGUE_RELEASE.image_path(bin_dir, &[]),
        );
        self.scm_installs += 1;
        Ok(())
    }

    fn read_service_image(&self, spec: &ServiceSpec) -> io::Result<Option<String>> {
        Ok(self.service_images.get(spec.name).cloned())
    }

    fn stop_services(&mut self) -> io::Result<()> {
        self.running.clear();
        self.running_service_build = None;
        self.stops += 1;
        Ok(())
    }

    fn start_services(&mut self) -> io::Result<()> {
        if self.service_images.contains_key(SEGUE_RELEASE.name) {
            self.running.insert(SEGUE_RELEASE.name.into());
        }
        if self.service_images.contains_key(SEGUE_SERVICE.name) {
            self.running.insert(SEGUE_SERVICE.name.into());
            self.running_service_build = self.build_from_service_image();
        }
        self.starts += 1;
        Ok(())
    }

    fn service_running(&self, spec: &ServiceSpec) -> bool {
        self.running.contains(spec.name)
    }

    fn write_shortcut(&mut self, shortcut_path: &Path, target_exe: &Path) -> io::Result<()> {
        if let Some(parent) = shortcut_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(shortcut_path, target_exe.display().to_string())?;
        self.shortcut_target = Some(target_exe.to_path_buf());
        Ok(())
    }

    fn read_shortcut(&self, _shortcut_path: &Path) -> io::Result<Option<PathBuf>> {
        Ok(self.shortcut_target.clone())
    }

    fn install_boot_repair(&mut self, boot_exe: &Path) -> io::Result<()> {
        self.boot_task_exe = Some(boot_exe.to_path_buf());
        Ok(())
    }

    fn read_boot_repair(&self) -> io::Result<Option<PathBuf>> {
        Ok(self.boot_task_exe.clone())
    }

    fn wait_for_healthy_status(
        &mut self,
        _timeout: Duration,
        accept: &dyn Fn(&StatusBody) -> bool,
    ) -> Result<StatusBody, String> {
        let Some(active) = self.running_service_build.clone() else {
            return Err("service not running".into());
        };
        let health = self
            .build_health
            .get(&active)
            .cloned()
            .unwrap_or(BuildHealth::Healthy);
        let armed = expected_armed(&self.state_dir);
        let status = match health {
            BuildHealth::NoReply => return Err("pipe timed out".into()),
            BuildHealth::Healthy => healthy_status(&active, armed),
            BuildHealth::Degraded => {
                let mut s = healthy_status(&active, armed);
                s.held = false;
                s.ai_layer = AiLayer::Degraded;
                s.filters_exact = false;
                s
            }
            BuildHealth::ReportsWrongBuild(other) => healthy_status(&other, armed),
        };
        if accept(&status) {
            Ok(status)
        } else {
            Err(format!("unhealthy status from build {active}: {status:?}"))
        }
    }
}

fn healthy_status(build: &str, armed: bool) -> StatusBody {
    StatusBody {
        armed,
        generation: if armed { 3 } else { 0 },
        held: armed,
        rules_digest: "digest".into(),
        evidence: StatusEvidence {
            tcp_proof_ms: None,
            dns_readback: true,
        },
        last_error: None,
        ai_layer: if armed {
            AiLayer::Guard
        } else {
            AiLayer::System
        },
        helper: ProcessReport {
            state: "running".into(),
        },
        kernel: KernelReport {
            state: if armed { "running" } else { "stopped" }.into(),
            pid: armed.then_some(4242),
            last_exit: None,
            last_stderr: None,
        },
        guard_listening: armed,
        dns_mode: if armed {
            DnsMode::Guard
        } else {
            DnsMode::System
        },
        ai_list_error: None,
        kernel_status_json: None,
        filters_exact: true,
        names_held: true,
        tun_luid: None,
        build: Some(build.to_owned()),
        conflicts: Vec::new(),
    }
}

struct Rig {
    root: PathBuf,
    layout: UpdaterLayout,
    host: FakeHost,
}

impl Rig {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("segue-w4-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let state_dir = root.join("ProgramData").join("Segue");
        let layout = UpdaterLayout {
            program_files: root.join("ProgramFiles").join("Segue"),
            state_dir: state_dir.clone(),
            shortcut_path: root.join("StartMenu").join("Segue.lnk"),
        };
        Self {
            root,
            layout,
            host: FakeHost::new(state_dir),
        }
    }

    fn stage_payload(&self, build: &str) -> PathBuf {
        let dir = self.root.join("staging").join(build);
        let bin = dir.join("bin");
        let app = dir.join("app");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&app).unwrap();
        for exe in SEGUE_BIN_EXES {
            fs::write(bin.join(exe), format!("SIGNED-{exe}-build-{build}")).unwrap();
        }
        fs::write(bin.join(WINTUN_DLL), b"WINTUN-0.14.1-SIGNED").unwrap();
        fs::write(bin.join(AI_LOCK_TXT), AI_LIST).unwrap();
        fs::write(bin.join(CLOUD_JSON), VALID_CLOUD_JSON).unwrap();
        fs::write(app.join(APP_EXE), format!("SIGNED-Segue-app-{build}")).unwrap();
        fs::write(app.join(CLOUD_JSON), VALID_CLOUD_JSON).unwrap();
        dir
    }

    fn request(&self, build: &str) -> ApplyRequest {
        ApplyRequest {
            source_dir: self.stage_payload(build),
            build: build.into(),
            sid: None,
            dev: false,
            kill_at: None,
        }
    }

    fn apply(&mut self, req: &ApplyRequest) -> Result<ApplyOutcome, UpdateError> {
        Updater::new(self.layout.clone(), &mut self.host).apply(req)
    }

    fn repair(&mut self) -> Result<RepairOutcome, UpdateError> {
        Updater::new(self.layout.clone(), &mut self.host).repair()
    }

    fn assert_whole_build(&self, expected: &str, dev: bool) {
        assert_eq!(
            self.layout.read_current().as_deref(),
            Some(expected),
            "current pointer"
        );
        assert!(self
            .layout
            .bin_dir(expected)
            .join("SegueService.exe")
            .is_file());
        assert!(self.layout.bin_dir(expected).join(WINTUN_DLL).is_file());
        assert!(self.layout.bin_dir(expected).join(CLOUD_JSON).is_file());
        assert!(self.layout.app_exe(expected).is_file());
        assert!(self.layout.app_dir(expected).join(CLOUD_JSON).is_file());
        assert_eq!(
            fs::read(self.layout.bin_dir(expected).join(CLOUD_JSON)).unwrap(),
            fs::read(self.layout.app_dir(expected).join(CLOUD_JSON)).unwrap(),
            "service and app carry identical cloud.json"
        );
        let extra: &[&str] = if dev { &["--dev"] } else { &[] };
        assert_eq!(
            self.host.service_images.get(SEGUE_SERVICE.name),
            Some(&SEGUE_SERVICE.image_path(&self.layout.bin_dir(expected), extra)),
            "SegueService ImagePath"
        );
        assert_eq!(
            self.host.service_images.get(SEGUE_RELEASE.name),
            Some(&SEGUE_RELEASE.image_path(&self.layout.bin_dir(expected), &[])),
            "SegueRelease ImagePath"
        );
        assert_eq!(
            self.host.shortcut_target.as_deref(),
            Some(self.layout.app_exe(expected).as_path()),
            "Start-menu shortcut"
        );
        assert_eq!(
            self.host.boot_task_exe.as_deref(),
            Some(self.layout.boot_updater_exe().as_path()),
            "boot repair task"
        );
        assert_eq!(
            fs::read(self.layout.boot_updater_exe()).unwrap(),
            fs::read(self.layout.bin_dir(expected).join("segue-update.exe")).unwrap(),
            "committed boot updater binary matches active build"
        );
        assert!(self.host.service_running(&SEGUE_SERVICE));
        assert!(self.host.service_running(&SEGUE_RELEASE));
        assert_eq!(
            self.host.running_service_build.as_deref(),
            Some(expected),
            "running service process build"
        );
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn clean_install_same_build_noop_and_damaged_same_build_repair() {
    let mut rig = Rig::new("install-noop");
    let req = rig.request("41");
    assert_eq!(
        rig.apply(&req),
        Ok(ApplyOutcome::Installed {
            build: "41".into(),
            previous_build: None,
        })
    );
    rig.assert_whole_build("41", false);
    assert_eq!(rig.layout.read_result().unwrap().code, "ok");

    // Installing the exact same build a second time is a true no-op.
    let (stops, starts, writes, scm) = (
        rig.host.stops,
        rig.host.starts,
        rig.host.current_writes,
        rig.host.scm_installs,
    );
    assert_eq!(
        rig.apply(&req),
        Ok(ApplyOutcome::NoOp { build: "41".into() })
    );
    assert_eq!(
        (
            rig.host.stops,
            rig.host.starts,
            rig.host.current_writes,
            rig.host.scm_installs
        ),
        (stops, starts, writes, scm),
        "no-op reinstall stops nothing and rewrites nothing"
    );
    assert_eq!(rig.layout.read_result().unwrap().code, "noop");

    // Damaging a binary or drifting ImagePath takes the full repair path.
    fs::write(
        rig.layout.bin_dir("41").join(AI_LOCK_TXT),
        "suffix anthropic.com\ncidr 160.79.104.0/23\n",
    )
    .unwrap();
    rig.host.service_images.insert(
        SEGUE_SERVICE.name.into(),
        "\"C:\\wrong\\SegueService.exe\"".into(),
    );
    assert_eq!(
        rig.apply(&req),
        Ok(ApplyOutcome::Installed {
            build: "41".into(),
            previous_build: Some("41".into()),
        })
    );
    rig.assert_whole_build("41", false);
}

#[test]
fn versioned_folders_keep_previous_build_then_prune_older_and_refuse_downgrade() {
    let mut rig = Rig::new("prune");
    rig.apply(&rig.request("41")).unwrap();

    // Service-triggered update runs as LocalSystem (S-1-5-18) without --sid:
    // must keep the installing user's SID in allowed-sid.
    rig.host.caller_sid = "S-1-5-18".into();
    assert_eq!(
        rig.apply(&rig.request("42")),
        Ok(ApplyOutcome::Installed {
            build: "42".into(),
            previous_build: Some("41".into()),
        })
    );
    rig.assert_whole_build("42", false);
    assert_eq!(
        fs::read_to_string(rig.layout.allowed_sid()).unwrap().trim(),
        USER_SID,
        "LocalSystem update preserves installing user's SID"
    );
    assert!(
        rig.layout.bin_dir("41").is_dir() && rig.layout.app_dir("41").is_dir(),
        "previous build stays until the next successful update"
    );

    assert_eq!(
        rig.apply(&rig.request("41")),
        Err(UpdateError::DowngradeRefused {
            installed: "42".into(),
            requested: "41".into(),
        })
    );
    assert_eq!(
        UpdateError::DowngradeRefused {
            installed: "42".into(),
            requested: "41".into(),
        }
        .exit_code(),
        3
    );

    rig.apply(&rig.request("43")).unwrap();
    rig.assert_whole_build("43", false);
    assert!(!rig.layout.bin_dir("41").exists() && !rig.layout.app_dir("41").exists());
    assert!(rig.layout.bin_dir("42").is_dir() && rig.layout.bin_dir("43").is_dir());
}

#[test]
fn bad_signatures_wintun_or_ai_list_fail_before_stopping_services() {
    let mut rig = Rig::new("verify");
    rig.apply(&rig.request("41")).unwrap();
    let stops_before = rig.host.stops;

    rig.host.untrusted_files.insert("segue-kernel.exe".into());
    let err = rig.apply(&rig.request("42")).unwrap_err();
    assert!(matches!(
        err,
        UpdateError::Failed {
            stage: UpdateStage::VerifySource,
            reason: FailureReason::SignatureInvalid,
            ..
        }
    ));
    rig.host.untrusted_files.clear();

    rig.host.bad_wintun = true;
    let err = rig.apply(&rig.request("42")).unwrap_err();
    assert!(matches!(
        err,
        UpdateError::Failed {
            stage: UpdateStage::VerifySource,
            reason: FailureReason::SignatureInvalid,
            ..
        }
    ));
    rig.host.bad_wintun = false;

    let bad_list = rig.request("42");
    fs::write(
        bad_list.source_dir.join("bin").join(AI_LOCK_TXT),
        "cidr 10.0.0.1/8\n",
    )
    .unwrap();
    let err = rig.apply(&bad_list).unwrap_err();
    assert!(matches!(
        err,
        UpdateError::Failed {
            stage: UpdateStage::VerifySource,
            reason: FailureReason::AiListInvalid,
            ..
        }
    ));

    // Missing, malformed, or mismatched bin/cloud.json vs app/cloud.json is refused.
    let bad_cloud = rig.request("42");
    fs::write(
        bad_cloud.source_dir.join("bin").join(CLOUD_JSON),
        r#"{"api_urls":["http://cloud.example.test"],"catalog_public_keys":[],"policy_public_keys":[],"ticket_public_keys":[]}"#,
    )
    .unwrap();
    let err = rig.apply(&bad_cloud).unwrap_err();
    assert!(matches!(
        err,
        UpdateError::Failed {
            stage: UpdateStage::VerifySource,
            reason: FailureReason::CommandFailed,
            ..
        }
    ));

    let mismatched_cloud = rig.request("42");
    fs::write(
        mismatched_cloud.source_dir.join("app").join(CLOUD_JSON),
        VALID_CLOUD_JSON.replace("cloud2.example.test", "cloud3.example.test"),
    )
    .unwrap();
    let err = rig.apply(&mismatched_cloud).unwrap_err();
    assert!(matches!(
        err,
        UpdateError::Failed {
            stage: UpdateStage::VerifySource,
            reason: FailureReason::CommandFailed,
            ..
        }
    ));

    assert_eq!(
        rig.host.stops, stops_before,
        "running services never stopped"
    );
    rig.assert_whole_build("41", false);
    assert!(
        rig.layout
            .paths_for_build("41")
            .failures(UPDATE_DAEMON)
            .read()
            .is_some(),
        "update.last-failure.json recorded"
    );
}

#[test]
fn unhealthy_new_build_rolls_back_to_previous_build_and_never_touches_intent() {
    for bad_mode in [
        BuildHealth::NoReply,
        BuildHealth::Degraded,
        BuildHealth::ReportsWrongBuild("41".into()),
    ] {
        let mut rig = Rig::new("rollback");
        rig.apply(&rig.request("41")).unwrap();

        // Arm intent before updating: rule 1 requires intent stay byte-for-byte unchanged.
        fs::create_dir_all(&rig.layout.state_dir).unwrap();
        let store = IntentStore::in_dir(&rig.layout.state_dir);
        let mut core = segue_helper::HelperCore::start(
            store,
            rig.layout.paths_for_build("41").failures("service"),
        );
        core.arm(ArmRequest {
            generation: 9,
            intent: ArmIntent::UserConnect,
        })
        .unwrap();
        let intent_before = fs::read(rig.layout.state_dir.join("ai-lock.intent")).unwrap();

        rig.host.build_health.insert("42".into(), bad_mode);
        let err = rig.apply(&rig.request("42")).unwrap_err();
        assert!(
            matches!(
                err,
                UpdateError::RolledBack {
                    stage: UpdateStage::VerifyHealth,
                    reason: FailureReason::HealthCheckFailed,
                    ref restored_build,
                    ..
                } if restored_build == "41"
            ),
            "{err:?}"
        );
        rig.assert_whole_build("41", false);

        let intent_after = fs::read(rig.layout.state_dir.join("ai-lock.intent")).unwrap();
        assert_eq!(
            intent_after, intent_before,
            "rule 1: intent untouched across rollback"
        );

        let res = rig.layout.read_result().unwrap();
        assert_eq!(res.stage, UpdateStage::Rollback);
        assert_eq!(res.code, "rolled_back");
        assert_eq!(res.failed_stage, Some(UpdateStage::VerifyHealth));

        let lf = rig
            .layout
            .paths_for_build("41")
            .failures(UPDATE_DAEMON)
            .read()
            .unwrap();
        assert_eq!(lf.reason, FailureReason::HealthCheckFailed);
    }
}

#[test]
fn boot_repair_is_clean_when_aligned_and_fixes_drifted_image_path_or_shortcut() {
    let mut rig = Rig::new("boot-repair");
    let mut req = rig.request("41");
    req.dev = true;
    rig.apply(&req).unwrap();
    assert_eq!(
        rig.repair(),
        Ok(RepairOutcome::Clean { build: "41".into() })
    );

    // Drift SCM ImagePath and Start-menu shortcut away from `current`.
    rig.host.service_images.insert(
        SEGUE_SERVICE.name.into(),
        "\"C:\\stale\\bin\\40\\SegueService.exe\" --dev".into(),
    );
    rig.host.shortcut_target = Some(PathBuf::from("C:\\stale\\app\\40\\Segue.exe"));

    assert_eq!(
        rig.repair(),
        Ok(RepairOutcome::Repaired { build: "41".into() })
    );
    // `--dev` was preserved and all bindings agree with `current` ("41").
    rig.assert_whole_build("41", true);
}

#[test]
fn update_killed_at_each_step_ends_on_one_whole_build_after_boot_repair() {
    let stages = [
        UpdateStage::VerifySource,
        UpdateStage::PlaceFolders,
        UpdateStage::StopServices,
        UpdateStage::SwapCurrent,
        UpdateStage::WriteBindings,
        UpdateStage::StartServices,
        UpdateStage::VerifyHealth,
        UpdateStage::Commit,
    ];

    for stage in stages {
        for edge in [StepEdge::Before, StepEdge::After] {
            let mut rig = Rig::new(&format!("kill-{}-{edge:?}", stage.as_str()));
            let mut base = rig.request("41");
            base.dev = true;
            rig.apply(&base).unwrap();

            // Arm intent to check rule 1 across every kill + boot repair.
            let mut core = segue_helper::HelperCore::start(
                IntentStore::in_dir(&rig.layout.state_dir),
                rig.layout.paths_for_build("41").failures("service"),
            );
            core.arm(ArmRequest {
                generation: 4,
                intent: ArmIntent::UserConnect,
            })
            .unwrap();
            let intent_before = fs::read(rig.layout.state_dir.join("ai-lock.intent")).unwrap();

            let mut update = rig.request("42");
            update.dev = true;
            update.kill_at = Some(KillPoint { stage, edge });
            let err = rig.apply(&update).unwrap_err();
            assert_eq!(err, UpdateError::Killed { stage, edge });

            let recorded = rig.layout.read_result().expect("result.json written");
            assert_eq!(recorded.stage, stage, "result.json names the killed stage");

            // Simulate reboot: boot-repair runs from the previously committed boot updater.
            let outcome = rig.repair().expect("boot repair converges");
            let expected_build = match (stage, edge) {
                (
                    UpdateStage::VerifySource
                    | UpdateStage::PlaceFolders
                    | UpdateStage::StopServices,
                    _,
                )
                | (UpdateStage::SwapCurrent, StepEdge::Before) => "41",
                _ => "42",
            };
            let _ = outcome;
            rig.assert_whole_build(expected_build, true);
            let intent_after = fs::read(rig.layout.state_dir.join("ai-lock.intent")).unwrap();
            assert_eq!(
                intent_after, intent_before,
                "intent unchanged at {stage:?} {edge:?}"
            );
        }
    }

    // Power cut right after `current` flipped to a broken build 42: boot repair
    // rolls back to build 41 so the machine still ends on one whole healthy build.
    let mut rig = Rig::new("kill-broken-after-swap");
    rig.apply(&rig.request("41")).unwrap();
    rig.host
        .build_health
        .insert("42".into(), BuildHealth::NoReply);
    let mut update = rig.request("42");
    update.dev = true;
    update.kill_at = Some(KillPoint {
        stage: UpdateStage::SwapCurrent,
        edge: StepEdge::After,
    });
    assert_eq!(
        rig.apply(&update),
        Err(UpdateError::Killed {
            stage: UpdateStage::SwapCurrent,
            edge: StepEdge::After,
        })
    );
    assert_eq!(rig.layout.read_current().as_deref(), Some("42"));
    assert_eq!(
        rig.repair(),
        Ok(RepairOutcome::RolledBack {
            from: "42".into(),
            to: "41".into(),
        })
    );
    rig.assert_whole_build("41", false);
}

#[test]
fn rule8_service_pipe_handler_never_references_update_state() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/service.rs");
    let text = fs::read_to_string(&src).unwrap();
    for forbidden in ["updater", "result.json", "update/", "update\\"] {
        assert!(
            !text.contains(forbidden),
            "service.rs must never read update state ({forbidden})"
        );
    }
}
