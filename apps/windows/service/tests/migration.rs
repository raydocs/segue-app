//! Lane W6 Tono migration rows against a fake Windows host and `Service`:
//! read-only survey, in-flight update wait, `tono-service-uninstall.exe`
//! handoff, observation gate when a tool exits 0 with leftovers, pending update
//! `--emergency-disarm` handoff (with rollback on refusal), and key-only
//! cleanup when Tono's binaries are gone.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use segue_helper::nrpt::is_segue_key;
use segue_helper::wfp::{Lifetime, WfpPlan};
use segue_helper::{Guid, KernelState, NrptRule, ObservedNrptRule};
use segue_service::kernel::{
    KernelChild, KernelControl, KernelLauncher, KernelStatus, LaunchRequest,
};
use segue_service::machine::{Machine, NrptState, WfpState};
use segue_service::migration::{
    self, is_tono_nrpt_key, CommandOutput, Host, LoopbackEndpoint, MigrationRefusal, ScmState,
    TonoBinaries, TonoSurvey, TonoUpdate, TonoWfpState, TONO_NRPT_CATCH_ALL_KEY, TONO_RELEASE_NAME,
    TONO_SERVICE_NAME, TONO_WFP_SUBLAYER_KEY,
};
use segue_service::paths::Paths;
use segue_service::protocol::decode_request;
use segue_service::service::Service;
use serde_json::Value;

const LIST: &str =
    "suffix anthropic.com\nsuffix openai.com\ncidr 160.79.104.0/23\ncidr 2607:6bc0::/48\n";
const LUID: u64 = 0x0006_0000_0100_0000;
const TONO_ANTHROPIC_KEY: &str = "{a17e4c10-5b21-4e08-9c1a-198018000010}";
const TONO_OPENAI_KEY: &str = "{a17e4c10-5b21-4e08-9c1a-19801800001c}";

// ---- fake kernel ----------------------------------------------------------

#[derive(Default)]
struct KernelSim {
    pid: Option<u32>,
    launches: u32,
}

type Kernel = Arc<Mutex<KernelSim>>;

struct FakeChild(Kernel);

impl KernelChild for FakeChild {
    fn pid(&self) -> u32 {
        1001
    }
    fn try_exit(&mut self) -> Option<i64> {
        None
    }
    fn terminate(&mut self) {
        self.0.lock().unwrap().pid = None;
    }
}

struct FakeLauncher(Kernel);

impl KernelLauncher for FakeLauncher {
    fn launch(&mut self, _: &LaunchRequest) -> io::Result<Box<dyn KernelChild>> {
        let mut sim = self.0.lock().unwrap();
        sim.launches += 1;
        sim.pid = Some(1001);
        Ok(Box::new(FakeChild(self.0.clone())))
    }
}

struct FakeControl(Kernel);

impl KernelControl for FakeControl {
    fn status(&self) -> Option<KernelStatus> {
        self.0.lock().unwrap().pid?;
        Some(KernelStatus {
            state: KernelState::Connected,
            luid: Some(LUID),
            raw: format!(r#"{{"state":"connected","tun_luid":{LUID}}}"#),
        })
    }
    fn select_exit(&self, _: &str) -> Option<String> {
        None
    }
    fn connect(&self) {}
    fn wake(&self) {}
}

// ---- fake machine + fake Tono host ----------------------------------------

struct TonoSim {
    tono_service: ScmState,
    tono_release: ScmState,
    update_json: Option<Vec<u8>>,
    live_procs: BTreeMap<u32, u64>,
    executor_running: bool,
    wfp: TonoWfpState,
    service_uninstaller: Option<PathBuf>,
    service_binary: Option<PathBuf>,
    app_uninstallable: bool,
    state_dir_present: bool,
    captured_dns_files: Vec<String>,
    proxy: Option<(bool, String)>,
    listening_ports: BTreeSet<u16>,
    /// Simulated behavior of `tono-service-uninstall.exe`.
    uninstaller_exit: i32,
    uninstaller_stderr: String,
    uninstaller_leaves_filter: bool,
    uninstaller_leaves_nrpt: bool,
    uninstaller_leaves_service_running: bool,
    /// Simulated behavior of `tono-service.exe --emergency-disarm`.
    disarm_exit: i32,
    disarm_stderr: String,
    disarm_leaves_filter: bool,
    mutations: Vec<String>,
}

impl Default for TonoSim {
    fn default() -> Self {
        Self {
            tono_service: ScmState::Absent,
            tono_release: ScmState::Absent,
            update_json: None,
            live_procs: BTreeMap::new(),
            executor_running: false,
            wfp: TonoWfpState::default(),
            service_uninstaller: None,
            service_binary: None,
            app_uninstallable: false,
            state_dir_present: false,
            captured_dns_files: Vec::new(),
            proxy: None,
            listening_ports: BTreeSet::new(),
            uninstaller_exit: 0,
            uninstaller_stderr: String::new(),
            uninstaller_leaves_filter: false,
            uninstaller_leaves_nrpt: false,
            uninstaller_leaves_service_running: false,
            disarm_exit: 0,
            disarm_stderr: String::new(),
            disarm_leaves_filter: false,
            mutations: Vec::new(),
        }
    }
}

#[derive(Default)]
struct World {
    filters: BTreeMap<Guid, Lifetime>,
    provider: bool,
    nrpt: BTreeMap<String, ObservedNrptRule>,
    guard: bool,
    tono: TonoSim,
}

impl World {
    fn install_armed_tono(&mut self) {
        self.tono.tono_service = ScmState::Running;
        self.tono.tono_release = ScmState::Running;
        self.tono.wfp.provider = true;
        self.tono.wfp.sublayers.insert(TONO_WFP_SUBLAYER_KEY);
        self.tono
            .wfp
            .filters
            .insert(Guid::derived("tono", b"block-all-v4"));
        self.tono
            .wfp
            .filters
            .insert(Guid::derived("tono", b"block-all-v6"));
        self.nrpt.insert(
            TONO_NRPT_CATCH_ALL_KEY.into(),
            ObservedNrptRule {
                key: TONO_NRPT_CATCH_ALL_KEY.into(),
                names: vec![".".into()],
                servers: "198.18.0.2".into(),
                config_options: Some(8),
            },
        );
        for (key, suffix) in [
            (TONO_ANTHROPIC_KEY, "anthropic.com"),
            (TONO_OPENAI_KEY, "openai.com"),
        ] {
            self.nrpt.insert(
                key.into(),
                ObservedNrptRule {
                    key: key.into(),
                    names: vec![format!(".{suffix}"), suffix.into()],
                    servers: "192.0.2.1".into(),
                    config_options: Some(8),
                },
            );
        }
        self.tono.service_uninstaller = Some(PathBuf::from(
            r"C:\Program Files\Tono\resources\tono-service-uninstall.exe",
        ));
        self.tono.service_binary = Some(PathBuf::from(r"C:\ProgramData\Tono\bin\tono-service.exe"));
        self.tono.app_uninstallable = true;
        self.tono.state_dir_present = true;
    }
}

struct FakeTonoHost<'a>(&'a mut World);

impl Host for FakeTonoHost<'_> {
    fn service_state(&mut self, name: &str) -> io::Result<ScmState> {
        Ok(match name {
            TONO_SERVICE_NAME => self.0.tono.tono_service,
            TONO_RELEASE_NAME => self.0.tono.tono_release,
            other => panic!("unexpected service {other}"),
        })
    }

    fn read_update_state_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.0.tono.update_json.clone())
    }

    fn process_alive(&mut self, pid: u32, started_at: u64) -> bool {
        self.0.tono.live_procs.get(&pid) == Some(&started_at)
    }

    fn executor_process_running(&mut self) -> bool {
        self.0.tono.executor_running
    }

    fn tono_wfp(&mut self) -> io::Result<TonoWfpState> {
        Ok(self.0.tono.wfp.clone())
    }

    fn tono_nrpt_keys(&mut self) -> io::Result<Vec<String>> {
        Ok(self
            .0
            .nrpt
            .keys()
            .filter(|k| is_tono_nrpt_key(k))
            .cloned()
            .collect())
    }

    fn binaries(&mut self) -> TonoBinaries {
        TonoBinaries {
            service_uninstaller: self.0.tono.service_uninstaller.clone(),
            service_binary: self.0.tono.service_binary.clone(),
            app_uninstallable: self.0.tono.app_uninstallable,
        }
    }

    fn state_files(&mut self) -> (bool, Vec<String>) {
        (
            self.0.tono.state_dir_present,
            self.0.tono.captured_dns_files.clone(),
        )
    }

    fn wininet_proxy(&mut self) -> Option<(bool, String)> {
        self.0.tono.proxy.clone()
    }

    fn loopback_listening(&mut self, endpoint: &LoopbackEndpoint) -> bool {
        self.0.tono.listening_ports.contains(&endpoint.port)
    }

    fn run_service_uninstaller(&mut self, path: &Path) -> io::Result<CommandOutput> {
        self.0
            .tono
            .mutations
            .push(format!("run_uninstaller {}", path.display()));
        // Real `tono-service-uninstall.exe` refuses if an update is pending.
        let update = migration::inspect_update_state(
            self.0.tono.update_json.as_deref(),
            self.0.tono.executor_running,
            self.0.tono.tono_service.is_running(),
            |pid, at| self.0.tono.live_procs.get(&pid) == Some(&at),
        );
        assert_eq!(
            update,
            TonoUpdate::None,
            "tono-service-uninstall.exe must not be invoked when an update is pending or in flight"
        );
        let code = self.0.tono.uninstaller_exit;
        if matches!(code, 0 | 2 | 4) {
            if !self.0.tono.uninstaller_leaves_filter {
                self.0.tono.wfp = TonoWfpState::default();
            } else {
                self.0.tono.wfp.filters.retain(|_| false);
                self.0
                    .tono
                    .wfp
                    .filters
                    .insert(Guid::derived("tono", b"stuck-filter"));
            }
            if !self.0.tono.uninstaller_leaves_nrpt {
                self.0.nrpt.retain(|k, _| !is_tono_nrpt_key(k));
            }
            if !self.0.tono.uninstaller_leaves_service_running {
                self.0.tono.tono_service = ScmState::Absent;
                self.0.tono.tono_release = ScmState::Absent;
                self.0.tono.service_binary = None;
            }
        }
        Ok(CommandOutput {
            code: Some(code),
            stdout: String::new(),
            stderr: self.0.tono.uninstaller_stderr.clone(),
        })
    }

    fn run_emergency_disarm(&mut self, path: &Path) -> io::Result<CommandOutput> {
        self.0
            .tono
            .mutations
            .push(format!("run_emergency_disarm {}", path.display()));
        // Real `tono-service.exe --emergency-disarm` refuses when TonoService is still running.
        if self.0.tono.tono_service.is_running() {
            return Ok(CommandOutput {
                code: Some(1),
                stdout: String::new(),
                stderr: "The Tono service is still running; nothing was changed.".into(),
            });
        }
        let code = self.0.tono.disarm_exit;
        if code == 0 {
            if !self.0.tono.disarm_leaves_filter {
                self.0.tono.wfp = TonoWfpState::default();
            }
            self.0.nrpt.retain(|k, _| !is_tono_nrpt_key(k));
        }
        Ok(CommandOutput {
            code: Some(code),
            stdout: "Protection removed; your network is restored.".into(),
            stderr: self.0.tono.disarm_stderr.clone(),
        })
    }

    fn stop_service(&mut self, name: &str) -> io::Result<()> {
        self.0.tono.mutations.push(format!("stop {name}"));
        let slot = match name {
            TONO_SERVICE_NAME => &mut self.0.tono.tono_service,
            TONO_RELEASE_NAME => &mut self.0.tono.tono_release,
            other => panic!("unexpected {other}"),
        };
        if *slot == ScmState::Running {
            *slot = ScmState::Stopped;
        }
        Ok(())
    }

    fn start_service(&mut self, name: &str) -> io::Result<()> {
        self.0.tono.mutations.push(format!("start {name}"));
        let slot = match name {
            TONO_SERVICE_NAME => &mut self.0.tono.tono_service,
            TONO_RELEASE_NAME => &mut self.0.tono.tono_release,
            other => panic!("unexpected {other}"),
        };
        if slot.is_present() {
            *slot = ScmState::Running;
        }
        Ok(())
    }

    fn disable_service(&mut self, name: &str) -> io::Result<()> {
        self.0.tono.mutations.push(format!("disable {name}"));
        let slot = match name {
            TONO_SERVICE_NAME => &mut self.0.tono.tono_service,
            TONO_RELEASE_NAME => &mut self.0.tono.tono_release,
            other => panic!("unexpected {other}"),
        };
        if slot.is_present() {
            *slot = ScmState::Disabled;
        }
        Ok(())
    }

    fn delete_service(&mut self, name: &str) -> io::Result<()> {
        self.0.tono.mutations.push(format!("delete {name}"));
        let slot = match name {
            TONO_SERVICE_NAME => &mut self.0.tono.tono_service,
            TONO_RELEASE_NAME => &mut self.0.tono.tono_release,
            other => panic!("unexpected {other}"),
        };
        *slot = ScmState::Absent;
        Ok(())
    }

    fn delete_tono_wfp_by_key(&mut self, state: &TonoWfpState) -> io::Result<()> {
        self.0
            .tono
            .mutations
            .push(format!("delete_tono_wfp {}", state.filters.len()));
        for k in &state.filters {
            self.0.tono.wfp.filters.remove(k);
        }
        for s in &state.sublayers {
            self.0.tono.wfp.sublayers.remove(s);
        }
        self.0.tono.wfp.provider = false;
        Ok(())
    }

    fn delete_tono_nrpt_key(&mut self, key: &str) -> io::Result<()> {
        assert!(
            is_tono_nrpt_key(key),
            "attempted to delete non-Tono NRPT key {key}"
        );
        self.0
            .tono
            .mutations
            .push(format!("delete_tono_nrpt {key}"));
        self.0.nrpt.remove(key);
        Ok(())
    }

    fn flush_resolver_cache(&mut self) -> io::Result<()> {
        self.0.tono.mutations.push("flush_dns".into());
        Ok(())
    }
}

#[derive(Clone)]
struct FakeMachine {
    world: Rc<RefCell<World>>,
    kernel: Kernel,
}

impl Machine for FakeMachine {
    fn wfp_read(&mut self) -> io::Result<WfpState> {
        let w = self.world.borrow();
        Ok(WfpState {
            filters: w.filters.keys().copied().collect(),
            provider: w.provider,
        })
    }
    fn wfp_apply(&mut self, plan: &WfpPlan) -> io::Result<()> {
        let mut w = self.world.borrow_mut();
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
        let w = self.world.borrow();
        Ok(NrptState {
            local: w.nrpt.values().cloned().collect(),
            policy_rules: 0,
        })
    }
    fn nrpt_write(&mut self, rule: &NrptRule) -> io::Result<()> {
        self.world
            .borrow_mut()
            .nrpt
            .insert(rule.key.clone(), ObservedNrptRule::of(rule));
        Ok(())
    }
    fn nrpt_delete(&mut self, key: &str) -> io::Result<()> {
        assert!(is_segue_key(key), "deleted a non-Segue key {key}");
        self.world.borrow_mut().nrpt.remove(key);
        Ok(())
    }
    fn flush_resolver_cache(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn tunnel_luid(&mut self) -> Option<u64> {
        self.kernel.lock().unwrap().pid.map(|_| LUID)
    }
    fn set_guard(&mut self, listen: bool) -> io::Result<()> {
        self.world.borrow_mut().guard = listen;
        Ok(())
    }
    fn tono_survey(&mut self) -> TonoSurvey {
        let mut w = self.world.borrow_mut();
        migration::survey(&mut FakeTonoHost(&mut w)).unwrap()
    }
    fn tono_prepare_arm(&mut self) -> Result<TonoSurvey, MigrationRefusal> {
        let mut w = self.world.borrow_mut();
        migration::prepare_for_arm(&mut FakeTonoHost(&mut w))
    }
}

struct Rig {
    paths: Paths,
    dir: PathBuf,
    world: Rc<RefCell<World>>,
    kernel: Kernel,
}

impl Rig {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("segue-w6-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("ai-lock.txt"), LIST).unwrap();
        Self {
            paths: Paths::new(dir.join("state"), bin),
            dir,
            world: Rc::default(),
            kernel: Arc::default(),
        }
    }

    fn start(&self) -> Service<FakeMachine> {
        let machine = FakeMachine {
            world: self.world.clone(),
            kernel: self.kernel.clone(),
        };
        let mut svc = Service::start(
            self.paths.clone(),
            machine,
            Box::new(FakeLauncher(self.kernel.clone())),
            Box::new(FakeControl(self.kernel.clone())),
            false,
        );
        svc.converge();
        svc
    }

    fn take_mutations(&self) -> Vec<String> {
        std::mem::take(&mut self.world.borrow_mut().tono.mutations)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn request(svc: &mut Service<FakeMachine>, line: &str) -> Value {
    let req = decode_request(line.as_bytes()).expect("valid request");
    let reply = svc.handle(req);
    serde_json::from_slice(&reply).unwrap()
}

fn arm(svc: &mut Service<FakeMachine>, generation: u64) -> Value {
    request(
        svc,
        &format!(
            r#"{{"version":1,"kind":"arm","arm":{{"schemaVersion":1,"generation":{generation},"intent":"user_connect","anchor_revision":1,"manifest_digest":"00","egress":[{{"ip":"192.0.2.10","port":443}}],"exit_ifaces":[],"strict":false,"evidence":{{"policy_version":7,"posture":"connecting"}}}}}}"#
        ),
    )
}

fn status_read(svc: &mut Service<FakeMachine>) -> Value {
    request(svc, r#"{"version":1,"kind":"status_read"}"#)["status"].clone()
}

// ---- tests ----------------------------------------------------------------

#[test]
fn survey_is_strictly_read_only_and_reports_services_wfp_nrpt_update_and_proxy() {
    let rig = Rig::new("survey");
    {
        let mut w = rig.world.borrow_mut();
        w.install_armed_tono();
        w.tono.captured_dns_files = vec![
            "protected-dns.json".into(),
            "protected-secure-dns.json".into(),
        ];
        w.tono.proxy = Some((true, "127.0.0.1:7890".into()));
    }
    let mut svc = rig.start();
    let s = status_read(&mut svc);
    assert!(
        rig.take_mutations().is_empty(),
        "status_read survey must never mutate Tono"
    );
    let tono = &s["tono"];
    assert_eq!(tono["tono_service"], "running");
    assert_eq!(tono["tono_release"], "running");
    assert_eq!(tono["wfp_filters"], 2);
    assert_eq!(tono["wfp_provider"], true);
    assert_eq!(tono["nrpt_keys"].as_array().unwrap().len(), 3);
    assert_eq!(tono["proxy"]["state"], "dead");
    assert_eq!(tono["proxy"]["server"], "127.0.0.1:7890");
    assert_eq!(
        tono["captured_dns_files"],
        serde_json::json!(["protected-dns.json", "protected-secure-dns.json"])
    );

    // A live listener on the loopback port (Clash Verge) is classified as live.
    rig.world.borrow_mut().tono.listening_ports.insert(7890);
    let s = status_read(&mut svc);
    assert_eq!(s["tono"]["proxy"]["state"], "live");
}

#[test]
fn clean_pc_arms_without_touching_tono_and_omits_tono_block() {
    let rig = Rig::new("clean");
    let mut svc = rig.start();
    let initial = status_read(&mut svc);
    assert!(initial.get("tono").is_none());

    let reply = arm(&mut svc, 1);
    assert_eq!(reply["kind"], "status");
    assert_eq!(reply["status"]["armed"], true);
    assert_eq!(reply["status"]["held"], true);
    assert!(reply["status"].get("tono").is_none());
    assert!(rig.take_mutations().is_empty());
}

#[test]
fn inflight_tono_update_refuses_arm_with_tono_active_and_writes_no_intent() {
    let rig = Rig::new("inflight");
    {
        let mut w = rig.world.borrow_mut();
        w.install_armed_tono();
        w.tono.live_procs.insert(4400, 133_780_000_000);
        w.tono.update_json = Some(
            br#"{"consumed_sequence":74,"generation":91,"attempt":{"receipt":{"phase":"installationAuthorized"},"execution":"Consumed","executor":{"pid":4400,"started_at":133780000000}},"manual_installer":null}"#
                .to_vec(),
        );
    }
    let mut svc = rig.start();
    let refused = arm(&mut svc, 1);
    assert_eq!(refused["kind"], "error");
    assert_eq!(refused["error"]["code"], "tono_active");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("tono_update_in_flight:"),
        "{refused:?}"
    );
    assert!(
        rig.take_mutations().is_empty(),
        "an in-flight Tono update must never be interrupted"
    );
    assert_eq!(
        rig.paths.intent_store().load().unwrap(),
        None,
        "refused arm must not persist intent"
    );
    assert!(
        rig.world.borrow().filters.is_empty(),
        "no Segue filters installed"
    );
    assert_eq!(
        rig.paths
            .failures("service")
            .read()
            .unwrap()
            .reason
            .as_str(),
        "tono_active"
    );

    // Once the Tono update commits and the executor exits, arm hands off and succeeds.
    {
        let mut w = rig.world.borrow_mut();
        w.tono.live_procs.clear();
        w.tono.update_json = Some(
            br#"{"consumed_sequence":74,"generation":92,"attempt":{"receipt":{"phase":"committed"},"execution":"Replaced","executor":null},"manual_installer":null}"#
                .to_vec(),
        );
    }
    let ok = arm(&mut svc, 1);
    assert_eq!(ok["kind"], "status", "{ok:?}");
    assert_eq!(ok["status"]["armed"], true);
    assert_eq!(ok["status"]["held"], true);
}

#[test]
fn armed_tono_without_pending_update_hands_off_via_service_uninstaller() {
    for exit_code in [0, 2, 4] {
        let rig = Rig::new(&format!("armed-{exit_code}"));
        {
            let mut w = rig.world.borrow_mut();
            w.install_armed_tono();
            w.tono.uninstaller_exit = exit_code;
        }
        let mut svc = rig.start();
        let reply = arm(&mut svc, 1);
        assert_eq!(reply["kind"], "status", "exit {exit_code}: {reply:?}");
        assert_eq!(reply["status"]["armed"], true);
        assert_eq!(
            reply["status"]["held"], true,
            "Tono NRPT rules cleared before Segue armed"
        );
        assert_eq!(reply["status"]["names_held"], true);

        let mutations = rig.take_mutations();
        assert_eq!(mutations.len(), 1, "{mutations:?}");
        assert!(mutations[0].starts_with("run_uninstaller "));

        let w = rig.world.borrow();
        assert_eq!(w.tono.tono_service, ScmState::Absent);
        assert_eq!(w.tono.tono_release, ScmState::Absent);
        assert!(w.tono.state_dir_present, "%ProgramData%\\Tono stays");
        assert!(w.tono.app_uninstallable, "app remains for user's click");
    }
}

#[test]
fn tono_refusal_or_residual_objects_on_observation_blocks_arm() {
    // Case 1: `tono-service-uninstall.exe` exits 3 (network still protected).
    let rig = Rig::new("refused-exit3");
    {
        let mut w = rig.world.borrow_mut();
        w.install_armed_tono();
        w.tono.uninstaller_exit = 3;
        w.tono.uninstaller_stderr =
            "Cleanup could not prove this machine was made safe: TONO_WFP_ENGINE_WEDGED".into();
    }
    let mut svc = rig.start();
    let reply = arm(&mut svc, 1);
    assert_eq!(reply["error"]["code"], "tono_active");
    let msg = reply["error"]["message"].as_str().unwrap();
    assert!(msg.contains("TONO_WFP_ENGINE_WEDGED"), "{msg}");
    assert_eq!(rig.paths.intent_store().load().unwrap(), None);
    assert!(rig.world.borrow().filters.is_empty());

    // Case 2: uninstaller exits 0, yet observation still sees a Tono WFP filter.
    let rig = Rig::new("residual-filter");
    {
        let mut w = rig.world.borrow_mut();
        w.install_armed_tono();
        w.tono.uninstaller_exit = 0;
        w.tono.uninstaller_leaves_filter = true;
    }
    let mut svc = rig.start();
    let reply = arm(&mut svc, 1);
    assert_eq!(reply["error"]["code"], "tono_active");
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Tono WFP filter"),
        "{reply:?}"
    );
    assert_eq!(rig.paths.intent_store().load().unwrap(), None);
    assert!(rig.world.borrow().filters.is_empty());

    // Case 3: uninstaller exits 0, yet observation still sees a Tono NRPT key.
    let rig = Rig::new("residual-nrpt");
    {
        let mut w = rig.world.borrow_mut();
        w.install_armed_tono();
        w.tono.uninstaller_exit = 0;
        w.tono.uninstaller_leaves_nrpt = true;
    }
    let mut svc = rig.start();
    let reply = arm(&mut svc, 1);
    assert_eq!(reply["error"]["code"], "tono_active");
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Tono NRPT key"),
        "{reply:?}"
    );
    assert_eq!(rig.paths.intent_store().load().unwrap(), None);
}

#[test]
fn pending_tono_update_runs_emergency_disarm_disables_services_and_keeps_ledger() {
    let pending_ledger = br#"{"consumed_sequence":74,"generation":91,"attempt":{"receipt":{"phase":"installationAuthorized","blockedReason":"installationUncertain"},"execution":"Uncertain","executor":{"pid":4400,"started_at":111}},"manual_installer":null}"#.to_vec();

    // Subcase A: `--emergency-disarm` refuses -> Tono services are restarted as they were.
    let rig = Rig::new("pending-refused");
    {
        let mut w = rig.world.borrow_mut();
        w.install_armed_tono();
        w.tono.update_json = Some(pending_ledger.clone());
        w.tono.disarm_exit = 1;
        w.tono.disarm_stderr = "TONO_DNS_SNAPSHOT_UNREADABLE: snapshot damaged".into();
    }
    let mut svc = rig.start();
    let refused = arm(&mut svc, 1);
    assert_eq!(refused["error"]["code"], "tono_active");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("TONO_DNS_SNAPSHOT_UNREADABLE"),
        "{refused:?}"
    );
    assert_eq!(
        rig.world.borrow().tono.tono_service,
        ScmState::Running,
        "TonoService restored when disarm fails"
    );
    assert_eq!(rig.world.borrow().tono.tono_release, ScmState::Running);
    assert_eq!(rig.paths.intent_store().load().unwrap(), None);

    // Subcase B: `--emergency-disarm` succeeds -> both services disabled, ledger kept, Segue arms.
    let rig = Rig::new("pending-ok");
    {
        let mut w = rig.world.borrow_mut();
        w.install_armed_tono();
        // PID 4400 was recycled by Windows for an unrelated process started at 999.
        w.tono.live_procs.insert(4400, 999);
        w.tono.update_json = Some(pending_ledger.clone());
    }
    let mut svc = rig.start();
    let reply = arm(&mut svc, 1);
    assert_eq!(reply["kind"], "status", "{reply:?}");
    assert_eq!(reply["status"]["armed"], true);
    assert_eq!(reply["status"]["held"], true);

    let mutations = rig.take_mutations();
    let stop_pos = mutations
        .iter()
        .position(|m| m == "stop TonoService")
        .unwrap();
    let disarm_pos = mutations
        .iter()
        .position(|m| m.starts_with("run_emergency_disarm "))
        .unwrap();
    assert!(
        stop_pos < disarm_pos,
        "TonoService stopped before --emergency-disarm: {mutations:?}"
    );
    assert!(mutations.contains(&"disable TonoService".to_owned()));
    assert!(mutations.contains(&"disable TonoRelease".to_owned()));
    assert!(!mutations.iter().any(|m| m.starts_with("run_uninstaller")));

    let w = rig.world.borrow();
    assert_eq!(w.tono.tono_service, ScmState::Disabled);
    assert_eq!(w.tono.tono_release, ScmState::Disabled);
    assert_eq!(
        w.tono.update_json.as_ref(),
        Some(&pending_ledger),
        "ledger kept"
    );
}

#[test]
fn clean_up_by_key_runs_only_when_both_tono_binaries_are_gone() {
    // Subcase A: uninstaller gone, but `tono-service.exe` still exists -> uses `--emergency-disarm`, NOT key cleanup.
    let rig = Rig::new("uninstaller-only-gone");
    {
        let mut w = rig.world.borrow_mut();
        w.install_armed_tono();
        w.tono.service_uninstaller = None;
    }
    let mut svc = rig.start();
    let reply = arm(&mut svc, 1);
    assert_eq!(reply["kind"], "status", "{reply:?}");
    let mutations = rig.take_mutations();
    assert!(
        mutations
            .iter()
            .any(|m| m.starts_with("run_emergency_disarm ")),
        "{mutations:?}"
    );
    assert!(
        !mutations.iter().any(|m| m.starts_with("delete_tono_wfp")),
        "must not clean up by key while tono-service.exe exists: {mutations:?}"
    );

    // Subcase B: both Tono binaries gone -> cleans up WFP and NRPT by key, leaves foreign NRPT and captured DNS files untouched.
    let rig = Rig::new("binary-gone");
    {
        let mut w = rig.world.borrow_mut();
        w.install_armed_tono();
        w.tono.tono_service = ScmState::Stopped;
        w.tono.tono_release = ScmState::Absent;
        w.tono.service_uninstaller = None;
        w.tono.service_binary = None;
        w.tono.captured_dns_files = vec![
            "protected-dns.json".into(),
            "protected-interface-doh.json".into(),
        ];
        w.nrpt.insert(
            "{99999999-0000-4000-8000-000000000001}".into(),
            ObservedNrptRule {
                key: "{99999999-0000-4000-8000-000000000001}".into(),
                names: vec![".corp.example".into()],
                servers: "192.0.2.53".into(),
                config_options: Some(8),
            },
        );
    }
    let mut svc = rig.start();
    let reply = arm(&mut svc, 1);
    assert_eq!(reply["kind"], "status", "{reply:?}");
    assert_eq!(reply["status"]["armed"], true);
    assert_eq!(reply["status"]["held"], true);
    assert_eq!(
        reply["status"]["tono"]["captured_dns_files"],
        serde_json::json!(["protected-dns.json", "protected-interface-doh.json"])
    );

    let mutations = rig.take_mutations();
    assert!(mutations.iter().any(|m| m.starts_with("delete_tono_wfp ")));
    assert_eq!(
        mutations
            .iter()
            .filter(|m| m.starts_with("delete_tono_nrpt "))
            .count(),
        3
    );
    assert!(mutations.contains(&"flush_dns".to_owned()));

    let w = rig.world.borrow();
    assert!(w.tono.wfp.filters.is_empty() && !w.tono.wfp.provider);
    assert!(
        w.nrpt
            .contains_key("{99999999-0000-4000-8000-000000000001}"),
        "foreign NRPT rule untouched"
    );
    assert!(w.tono.state_dir_present, "%ProgramData%\\Tono untouched");
}
