//! The VM rows of lane W3, run against a fake machine and a fake kernel:
//! armed, kill the kernel, kill the service, reboot armed and clear, the
//! reconnect watchdog, disarm order, and Restore network with the service
//! wedged. The fake keeps WFP lifetimes (a session filter dies with the
//! service's engine handle; persistent and boot-time ones survive a reboot)
//! and records every write in order.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use segue_client::seal;
use segue_helper::nrpt::{is_segue_key, GUARD_DNS, KERNEL_DNS};
use segue_helper::wfp::{Lifetime, WfpPlan};
use segue_helper::{Guid, KernelState, NrptRule, ObservedNrptRule};
use segue_service::kernel::{
    KernelChild, KernelControl, KernelLauncher, KernelStatus, LaunchRequest,
};
use segue_service::machine::{Machine, NrptState, WfpState};
use segue_service::paths::Paths;
use segue_service::protocol::decode_request;
use segue_service::release::{Restorer, ServiceControl};
use segue_service::service::Service;
use serde_json::{json, Value};

const LIST: &str =
    "suffix anthropic.com\nsuffix openai.com\ncidr 160.79.104.0/23\ncidr 2607:6bc0::/48\n";
const LUID: u64 = 0x0006_0000_0100_0000;

// ---- fake kernel ----------------------------------------------------------

#[derive(Default)]
struct KernelSim {
    /// The running child's pid, if any.
    pid: Option<u32>,
    launches: u32,
    /// Set by a test to make the running child exit with this code.
    crash: Option<i64>,
    state: Option<KernelState>,
    fail_launch: bool,
    /// `POST /v1/connect` requests the running child received.
    connects: u32,
    /// `POST /v1/wake` requests the running child received.
    wakes: u32,
    /// `POST /v1/ticket` requests the running child took, and whether it
    /// answers them (an older kernel does not).
    renewals: u32,
    old_kernel: bool,
}

type Kernel = Arc<Mutex<KernelSim>>;

struct FakeChild {
    pid: u32,
    sim: Kernel,
}

impl KernelChild for FakeChild {
    fn pid(&self) -> u32 {
        self.pid
    }
    fn try_exit(&mut self) -> Option<i64> {
        let mut sim = self.sim.lock().unwrap();
        let code = sim.crash.take()?;
        sim.pid = None;
        Some(code)
    }
    fn terminate(&mut self) {
        self.sim.lock().unwrap().pid = None;
    }
}

struct FakeLauncher(Kernel);

impl KernelLauncher for FakeLauncher {
    fn launch(&mut self, _: &LaunchRequest) -> io::Result<Box<dyn KernelChild>> {
        let mut sim = self.0.lock().unwrap();
        if sim.fail_launch {
            return Err(io::Error::other("launch"));
        }
        sim.launches += 1;
        let pid = 1000 + sim.launches;
        sim.pid = Some(pid);
        Ok(Box::new(FakeChild {
            pid,
            sim: self.0.clone(),
        }))
    }
}

struct FakeControl(Kernel);

impl KernelControl for FakeControl {
    fn status(&self) -> Option<KernelStatus> {
        let sim = self.0.lock().unwrap();
        sim.pid?;
        let state = sim.state?;
        let name = match state {
            KernelState::Connected => "connected",
            KernelState::Reconnecting => "reconnecting",
            KernelState::Other => "disconnected",
        };
        Some(KernelStatus {
            state,
            luid: Some(LUID),
            raw: format!(r#"{{"state":"{name}","tun_luid":{LUID}}}"#),
        })
    }
    fn select_exit(&self, _: &str) -> Option<String> {
        None
    }
    fn connect(&self) {
        let mut sim = self.0.lock().unwrap();
        if sim.pid.is_some() {
            sim.connects += 1;
        }
    }
    fn wake(&self) {
        let mut sim = self.0.lock().unwrap();
        if sim.pid.is_some() {
            sim.wakes += 1;
        }
    }
    fn renew_ticket(&self) -> bool {
        let mut sim = self.0.lock().unwrap();
        let taken = sim.pid.is_some() && !sim.old_kernel;
        sim.renewals += u32::from(taken);
        taken
    }
}

// ---- fake machine ---------------------------------------------------------

#[derive(Default)]
struct World {
    /// key -> lifetime
    filters: BTreeMap<Guid, Lifetime>,
    provider: bool,
    nrpt: BTreeMap<String, ObservedNrptRule>,
    policy_rules: usize,
    guard: bool,
    guard_taken: bool,
    log: Vec<String>,
    fail_wfp: bool,
    fail_nrpt_delete: bool,
    /// WFP enumerations plus NRPT registry walks.
    reads: usize,
    /// No usable physical route yet (just after a default route appears).
    route_unusable: bool,
    /// What `Machine::conflicts` finds, and how often it was asked.
    conflicts: Vec<segue_helper::Conflict>,
    conflict_scans: usize,
}

#[derive(Clone)]
struct FakeMachine {
    world: Rc<RefCell<World>>,
    kernel: Kernel,
}

impl FakeMachine {
    fn log(&self, entry: String) {
        self.world.borrow_mut().log.push(entry);
    }
}

impl Machine for FakeMachine {
    fn wfp_read(&mut self) -> io::Result<WfpState> {
        self.world.borrow_mut().reads += 1;
        let w = self.world.borrow();
        Ok(WfpState {
            filters: w.filters.keys().copied().collect(),
            provider: w.provider,
        })
    }
    fn wfp_apply(&mut self, plan: &WfpPlan) -> io::Result<()> {
        if self.world.borrow().fail_wfp {
            return Err(io::Error::other("bfe"));
        }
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
        w.log.push(format!(
            "wfp +{} -{}{}",
            plan.install.len(),
            plan.remove.len(),
            if plan.remove_provider {
                " provider"
            } else {
                ""
            }
        ));
        Ok(())
    }
    fn nrpt_read(&mut self) -> io::Result<NrptState> {
        self.world.borrow_mut().reads += 1;
        let w = self.world.borrow();
        Ok(NrptState {
            local: w.nrpt.values().cloned().collect(),
            policy_rules: w.policy_rules,
        })
    }
    fn nrpt_write(&mut self, rule: &NrptRule) -> io::Result<()> {
        self.world
            .borrow_mut()
            .nrpt
            .insert(rule.key.clone(), ObservedNrptRule::of(rule));
        self.log(format!("nrpt write {} {}", rule.suffix, rule.server));
        Ok(())
    }
    fn nrpt_delete(&mut self, key: &str) -> io::Result<()> {
        assert!(is_segue_key(key), "deleted a foreign key {key}");
        if self.world.borrow().fail_nrpt_delete {
            return Err(io::Error::other("registry"));
        }
        self.world.borrow_mut().nrpt.remove(key);
        self.log(format!("nrpt delete {key}"));
        Ok(())
    }
    fn flush_resolver_cache(&mut self) -> io::Result<()> {
        self.log("flush".into());
        Ok(())
    }
    fn tunnel_luid(&mut self) -> Option<u64> {
        self.kernel.lock().unwrap().pid.map(|_| LUID)
    }
    fn physical_route_ready(&mut self) -> bool {
        !self.world.borrow().route_unusable
    }
    fn conflicts(&mut self, _own_luid: Option<u64>) -> Vec<segue_helper::Conflict> {
        let mut w = self.world.borrow_mut();
        w.conflict_scans += 1;
        w.conflicts.clone()
    }
    fn set_guard(&mut self, listen: bool) -> io::Result<()> {
        let mut w = self.world.borrow_mut();
        if listen && w.guard_taken {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        if w.guard != listen {
            w.guard = listen;
            w.log.push(format!("guard {listen}"));
        }
        Ok(())
    }
}

// ---- harness --------------------------------------------------------------

struct Rig {
    paths: Paths,
    dir: PathBuf,
    world: Rc<RefCell<World>>,
    kernel: Kernel,
}

impl Rig {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("segue-w3-{name}-{}", std::process::id()));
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

    fn machine(&self) -> FakeMachine {
        FakeMachine {
            world: self.world.clone(),
            kernel: self.kernel.clone(),
        }
    }

    /// A service process starting (SCM start, recovery, or boot).
    fn start(&self) -> Service<FakeMachine> {
        let mut svc = Service::start(
            self.paths.clone(),
            self.machine(),
            Box::new(FakeLauncher(self.kernel.clone())),
            Box::new(FakeControl(self.kernel.clone())),
            false,
        );
        svc.converge();
        svc
    }

    /// The service process dies: its session filters go with its engine
    /// handle, the kernel dies with its job, the guard stops listening.
    fn kill_service(&self, svc: Service<FakeMachine>) {
        drop(svc);
        let mut w = self.world.borrow_mut();
        w.filters.retain(|_, l| *l != Lifetime::Session);
        w.guard = false;
        self.kernel.lock().unwrap().pid = None;
    }

    fn reboot(&self, svc: Service<FakeMachine>) {
        self.kill_service(svc);
        // Persistent and boot-time filters stay in BFE; NRPT stays in the
        // registry.
    }

    fn connect(&self) {
        self.kernel.lock().unwrap().state = Some(KernelState::Connected);
    }

    fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut self.world.borrow_mut().log)
    }

    fn servers(&self) -> BTreeSet<String> {
        self.world
            .borrow()
            .nrpt
            .values()
            .map(|r| r.servers.clone())
            .collect()
    }

    fn lifetimes(&self) -> BTreeMap<Lifetime, usize> {
        let mut out = BTreeMap::new();
        for l in self.world.borrow().filters.values() {
            *out.entry(*l).or_default() += 1;
        }
        out
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn request(svc: &mut Service<FakeMachine>, line: &str) -> Value {
    let request = decode_request(line.as_bytes()).expect("request decodes");
    let reply = svc.handle(request);
    assert_eq!(reply.last(), Some(&b'\n'));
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

fn disarm(svc: &mut Service<FakeMachine>, generation: u64, reason: &str) -> Value {
    request(
        svc,
        &format!(
            r#"{{"version":1,"kind":"disarm","disarm":{{"schemaVersion":1,"generation":{generation},"intent":"{reason}"}}}}"#
        ),
    )
}

fn status(svc: &mut Service<FakeMachine>) -> Value {
    request(svc, r#"{"version":1,"kind":"status_read"}"#)["status"].clone()
}

/// Signed bundles for a rig's service, whose trust they set up.
struct Bundles {
    seed: [u8; 32],
    now: u64,
}

impl Bundles {
    fn new(rig: &Rig) -> Self {
        let seed = seal::seed_from_label("segue-windows-scenario");
        let key = json!([{"key_id": 1, "public_key": STANDARD.encode(seal::public_key(&seed))}]);
        let cloud = json!({
            "api_urls": ["https://cloud.example"],
            "catalog_public_keys": key,
            "policy_public_keys": key,
            "ticket_public_keys": key,
        });
        std::fs::write(rig.paths.cloud_config(), cloud.to_string()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Self { seed, now }
    }

    /// `install_bundle` with this policy version and the `serial`-th ticket.
    fn install(&self, svc: &mut Service<FakeMachine>, policy: u64, serial: u64) -> Value {
        let day = 86_400;
        let policy = json!({"version": policy, "expires_at": self.now + day, "rules": []});
        let ticket = json!({
            "v": 1, "key_id": 1, "device_id": 2, "exit_classes": ["overseas", "ai"],
            "not_before": self.now - 10, "not_after": self.now + day + serial,
        });
        let kernel = json!({
            "dns": {"listen": "127.0.0.1:5353"},
            "exits": [],
            "policy": {"ai_route": "ai", "public_keys": []},
            "segue": {"ai": {"exit_class": "ai", "role": "home"}},
        });
        let body = json!({
            "schemaVersion": 1,
            "kernel_config_json": kernel.to_string(),
            "policy_bundle_json": String::from_utf8(seal::policy_document(&self.seed, 1, &policy)).unwrap(),
            "device_ticket": String::from_utf8(seal::ticket(&self.seed, ticket.to_string().as_bytes())).unwrap(),
            "ai_lock_extra_text": "",
        });
        let reply = request(
            svc,
            &json!({"version": 1, "kind": "install_bundle", "install_bundle": body}).to_string(),
        );
        assert_eq!(reply["kind"], "status", "{reply}");
        reply
    }
}

/// 2 loopback + 2 DHCP/NDP v6 + 1 DHCP v4 = 5 permits, 2 CIDR blocks, each
/// as a persistent and a boot-time object.
const DURABLE: usize = 14;

// ---- rows -----------------------------------------------------------------

#[test]
fn armed_holds_on_the_guard_then_moves_names_to_the_kernel_once_connected() {
    let rig = Rig::new("armed");
    let mut svc = rig.start();
    assert_eq!(status(&mut svc)["ai_layer"], "system");
    rig.take_log();

    let reply = arm(&mut svc, 1);
    let s = &reply["status"];
    assert_eq!(s["armed"], true);
    assert_eq!(s["held"], true);
    assert_eq!(s["ai_layer"], "guard", "kernel not connected yet");
    assert_eq!(s["dns_mode"], "guard");
    assert_eq!(s["guard_listening"], true);
    assert!(
        s.get("tun_luid").is_none(),
        "no permit before the kernel answers"
    );
    let log = rig.take_log();
    let pos = |p: &str| log.iter().position(|l| l.starts_with(p)).unwrap();
    assert!(
        pos("wfp") < pos("nrpt write"),
        "CIDRs before names: {log:?}"
    );
    assert!(pos("nrpt write") < pos("guard true"), "{log:?}");
    assert_eq!(rig.kernel.lock().unwrap().launches, 1);
    assert_eq!(rig.servers(), BTreeSet::from([GUARD_DNS.to_string()]));
    assert_eq!(
        rig.lifetimes(),
        BTreeMap::from([
            (Lifetime::Persistent, DURABLE / 2),
            (Lifetime::BootTime, DURABLE / 2)
        ])
    );

    // A started kernel waits for traffic until asked to connect.
    rig.kernel.lock().unwrap().state = Some(KernelState::Reconnecting);
    svc.tick(500);
    assert_eq!(rig.kernel.lock().unwrap().connects, 1, "POST /v1/connect");

    rig.connect();
    let s = svc.tick(1_000);
    // The first converge after connect adds the permit and rewrites names.
    assert_eq!(s.ai_layer, segue_helper::AiLayer::Tunnel);
    assert!(s.held);
    assert_eq!(s.tun_luid, Some(LUID));
    assert_eq!(rig.servers(), BTreeSet::from([KERNEL_DNS.to_string()]));
    assert_eq!(
        rig.lifetimes()[&Lifetime::Session],
        2,
        "tunnel permit v4 and v6"
    );
    let log = rig.take_log();
    assert!(
        !log.iter().any(|l| l.starts_with("nrpt delete")),
        "a target switch rewrites in place: {log:?}"
    );
}

#[test]
fn idle_ticks_skip_wfp_and_nrpt_until_drift_repair_or_a_kernel_change() {
    let rig = Rig::new("idleticks");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    rig.connect();
    svc.tick(1_000);
    assert_eq!(rig.servers(), BTreeSet::from([KERNEL_DNS.to_string()]));

    rig.world.borrow_mut().reads = 0;
    for now in [2_000, 3_000, 4_000, 5_000] {
        let s = svc.tick(now);
        assert!(s.held, "{s:?}");
    }
    assert_eq!(rig.world.borrow().reads, 0, "nothing moved");

    // A foreign edit is repaired on the drift tick, 5 s after the last.
    rig.world.borrow_mut().nrpt.clear();
    svc.tick(5_999);
    assert!(rig.servers().is_empty());
    svc.tick(6_000);
    assert_eq!(rig.servers(), BTreeSet::from([KERNEL_DNS.to_string()]));

    // A carrier drop moves names to the guard on the next tick.
    rig.kernel.lock().unwrap().state = Some(KernelState::Reconnecting);
    svc.tick(7_000);
    assert_eq!(rig.servers(), BTreeSet::from([GUARD_DNS.to_string()]));
}

#[test]
fn killing_the_kernel_drops_the_permit_and_returns_names_to_the_guard() {
    let rig = Rig::new("killkernel");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    rig.connect();
    svc.tick(1_000);
    assert_eq!(rig.lifetimes()[&Lifetime::Session], 2);

    // Killed from outside (Task Manager): exit code 1 from TerminateProcess.
    rig.kernel.lock().unwrap().crash = Some(1);
    rig.kernel.lock().unwrap().state = None;
    let s = svc.tick(2_000);
    assert!(s.armed && s.held, "{s:?}");
    assert_eq!(s.ai_layer, segue_helper::AiLayer::Guard);
    assert!(
        !rig.lifetimes().contains_key(&Lifetime::Session),
        "permit gone"
    );
    assert_eq!(rig.servers(), BTreeSet::from([GUARD_DNS.to_string()]));
    assert_eq!(rig.kernel.lock().unwrap().launches, 2, "crash restarted");
}

#[test]
fn the_restart_budget_ends_in_kernel_failed_with_the_layer_held() {
    let rig = Rig::new("budget");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    let mut s = None;
    for i in 0..11u64 {
        rig.kernel.lock().unwrap().crash = Some(4);
        s = Some(svc.tick(1_000 + i));
    }
    let s = s.unwrap();
    assert_eq!(s.kernel.state, "kernel_failed");
    assert_eq!(s.last_error.as_deref(), Some("kernel_failed"));
    assert!(s.armed && s.held);
    assert_eq!(rig.kernel.lock().unwrap().launches, 11);
    // A user's arm (next generation) starts it again.
    arm(&mut svc, 2);
    assert_eq!(rig.kernel.lock().unwrap().launches, 12);
}

#[test]
fn the_watchdog_stops_a_kernel_reconnecting_for_12_s_and_keeps_intent() {
    let rig = Rig::new("watchdog");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    rig.connect();
    svc.tick(1_000);
    rig.kernel.lock().unwrap().state = Some(KernelState::Reconnecting);
    svc.tick(2_000);
    let before = svc.tick(13_999);
    assert!(before.kernel.pid.is_some(), "11.999 s is inside the window");
    let after = svc.tick(14_000);
    assert!(after.kernel.pid.is_none(), "stopped at 12 s");
    assert_eq!(
        after.last_error.as_deref(),
        Some("kernel_reconnect_timeout")
    );
    assert!(after.armed && after.held);
    assert_eq!(after.ai_layer, segue_helper::AiLayer::Guard);
    // Stays stopped through the backoff until the next arm or network recovery.
    svc.tick(20_000);
    assert_eq!(rig.kernel.lock().unwrap().launches, 1);
    let intent = rig.paths.intent_store().load().unwrap().unwrap();
    assert!(intent.armed, "rule 1: the watchdog never writes intent");

    // A wake or a new default route starts it again, intent untouched.
    svc.network_may_have_recovered();
    let back = svc.tick(21_000);
    assert_eq!(rig.kernel.lock().unwrap().launches, 2);
    assert!(back.kernel.pid.is_some());
    assert_eq!(back.last_error, None);
    assert!(back.armed && back.held);
    svc.network_may_have_recovered();
    svc.tick(22_000);
    assert_eq!(
        rig.kernel.lock().unwrap().launches,
        2,
        "a running kernel is left alone"
    );

    // After a wake the reconnect window starts over, and the running
    // kernel is told at once.
    svc.tick(30_000);
    svc.system_woke();
    assert_eq!(rig.kernel.lock().unwrap().wakes, 1, "POST /v1/wake");
    svc.tick(43_000);
    assert_eq!(rig.kernel.lock().unwrap().launches, 2);
    assert!(
        svc.tick(54_999).kernel.pid.is_some(),
        "inside the fresh window"
    );
    assert!(
        svc.tick(55_000).kernel.pid.is_none(),
        "the fresh window still ends"
    );

    // Disarmed: recovery starts nothing.
    disarm(&mut svc, 2, "user_disconnect");
    svc.network_may_have_recovered();
    svc.tick(60_000);
    assert_eq!(rig.kernel.lock().unwrap().launches, 2);
}

/// The node failed and came back while this machine's network never changed:
/// no wake, no route change, and nobody presses Connect.
#[test]
fn a_kernel_the_watchdog_stopped_is_retried_with_backoff() {
    let rig = Rig::new("retry");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    rig.connect();
    svc.tick(0);
    let armed = rig.paths.intent_store().load().unwrap();
    let launches = || rig.kernel.lock().unwrap().launches;
    let set = |state| rig.kernel.lock().unwrap().state = Some(state);

    // Each failed attempt gets the full 12 s window, then a longer wait.
    set(KernelState::Reconnecting);
    svc.tick(1_000);
    let mut stopped = 13_000;
    for (i, wait) in [30_000, 60_000, 120_000, 300_000, 300_000]
        .into_iter()
        .enumerate()
    {
        let n = i as u32 + 1;
        let s = svc.tick(stopped);
        assert!(s.kernel.pid.is_none(), "stop {n}");
        assert_eq!(s.last_error.as_deref(), Some("kernel_reconnect_timeout"));
        // The AI layer never lets go while the kernel is down.
        assert!(s.armed && s.held, "stop {n}: {s:?}");
        assert_eq!(s.ai_layer, segue_helper::AiLayer::Guard);
        assert_eq!(rig.servers(), BTreeSet::from([GUARD_DNS.to_string()]));

        svc.tick(stopped + wait - 1);
        assert_eq!(launches(), n, "still waiting after stop {n}");
        let s = svc.tick(stopped + wait);
        assert_eq!(launches(), n + 1, "retry {n}");
        assert!(s.armed && s.held, "retry {n}: {s:?}");
        assert_eq!(s.ai_layer, segue_helper::AiLayer::Guard);
        // The next tick is the first to see the new kernel reconnecting.
        set(KernelState::Reconnecting);
        svc.tick(stopped + wait + 1_000);
        stopped += wait + 13_000;
    }
    assert_eq!(rig.paths.intent_store().load().unwrap(), armed);

    // A short connection does not reset the backoff; a minute of it does.
    let mut now = stopped - 1_000;
    set(KernelState::Connected);
    svc.tick(now);
    set(KernelState::Reconnecting);
    svc.tick(now + 1_000);
    now += 13_000;
    assert!(svc.tick(now).kernel.pid.is_none());
    let n = launches();
    svc.tick(now + 299_999);
    assert_eq!(launches(), n, "a flapping path keeps the long wait");
    now += 300_000;
    svc.tick(now);
    assert_eq!(launches(), n + 1);
    set(KernelState::Connected);
    svc.tick(now + 1_000);
    svc.tick(now + 61_000);
    set(KernelState::Reconnecting);
    svc.tick(now + 62_000);
    now += 74_000;
    assert!(svc.tick(now).kernel.pid.is_none());

    // No usable route: stay due, start once there is one.
    rig.world.borrow_mut().route_unusable = true;
    svc.tick(now + 30_000);
    assert_eq!(launches(), n + 1, "no route, no start");
    rig.world.borrow_mut().route_unusable = false;
    svc.tick(now + 31_000);
    assert_eq!(launches(), n + 2, "the wait started over at 30 s");
}

/// The machine starts, or wakes, before Wi-Fi is up: the kernel finds no
/// physical route and exits until its restart budget is spent.
#[test]
fn a_kernel_that_spent_its_restart_budget_starts_again() {
    let rig = Rig::new("budgetretry");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    let launches = || rig.kernel.lock().unwrap().launches;
    let spend_budget = |svc: &mut Service<_>, at: u64| {
        // The first crash after a recovery or a retry is free.
        let mut s = svc.tick(at);
        for _ in 0..12 {
            if s.kernel.state != "kernel_failed" {
                rig.kernel.lock().unwrap().crash = Some(4);
                s = svc.tick(at);
            }
        }
        assert_eq!(s.kernel.state, "kernel_failed");
        // The wait starts at the next tick.
        svc.tick(at);
        assert!(s.armed && s.held, "{s:?}");
        assert_eq!(s.ai_layer, segue_helper::AiLayer::Guard);
    };

    rig.world.borrow_mut().route_unusable = true;
    spend_budget(&mut svc, 0);
    let n = launches();
    svc.tick(100_000);
    assert_eq!(launches(), n, "no route, no start");

    // Wi-Fi comes up.
    rig.world.borrow_mut().route_unusable = false;
    svc.network_may_have_recovered();
    let s = svc.tick(101_000);
    assert_eq!(launches(), n + 1, "the network is back: started");
    assert_eq!(s.last_error, None);

    // Crashes with a working network: retried after the backoff.
    spend_budget(&mut svc, 102_000);
    let n = launches();
    svc.tick(131_999);
    assert_eq!(launches(), n, "still waiting");
    svc.tick(132_000);
    assert_eq!(launches(), n + 1, "retried after 30 s");

    // A disconnect cancels the retry.
    spend_budget(&mut svc, 133_000);
    let n = launches();
    disarm(&mut svc, 2, "user_disconnect");
    svc.network_may_have_recovered();
    svc.tick(1_000_000);
    assert_eq!(launches(), n);
}

/// A renewed ticket reaches the running kernel without a restart, since a
/// restart cuts every connection. New kernel files, or a kernel that does not
/// take the ticket, still restart it.
#[test]
fn a_renewed_ticket_does_not_restart_the_kernel() {
    let rig = Rig::new("renew");
    let bundles = Bundles::new(&rig);
    let mut svc = rig.start();
    bundles.install(&mut svc, 1, 1);
    arm(&mut svc, 1);
    rig.connect();
    svc.tick(1_000);
    let launches = || rig.kernel.lock().unwrap().launches;
    assert_eq!(launches(), 1);

    let reply = bundles.install(&mut svc, 1, 2);
    assert_eq!(reply["status"]["ai_layer"], "tunnel", "{reply}");
    assert_eq!(launches(), 1, "only the ticket changed");
    assert_eq!(rig.kernel.lock().unwrap().renewals, 1);

    bundles.install(&mut svc, 2, 2);
    assert_eq!(launches(), 2, "a new policy restarts it");
    assert_eq!(rig.kernel.lock().unwrap().renewals, 1);

    rig.kernel.lock().unwrap().old_kernel = true;
    bundles.install(&mut svc, 2, 3);
    assert_eq!(launches(), 3, "a kernel that refuses it restarts");
}

/// The ticket ran out, the relay refused the kernel and the watchdog stopped
/// it: a renewed ticket starts it without waiting for the backoff.
#[test]
fn a_renewed_ticket_starts_a_kernel_the_watchdog_stopped() {
    let rig = Rig::new("renewdown");
    let bundles = Bundles::new(&rig);
    let mut svc = rig.start();
    bundles.install(&mut svc, 1, 1);
    arm(&mut svc, 1);
    rig.kernel.lock().unwrap().state = Some(KernelState::Reconnecting);
    svc.tick(1_000);
    svc.tick(13_000);
    assert!(rig.kernel.lock().unwrap().pid.is_none());

    bundles.install(&mut svc, 1, 2);
    svc.tick(14_000);
    assert_eq!(rig.kernel.lock().unwrap().launches, 2);
}

#[test]
fn a_disconnect_during_the_backoff_stays_disconnected() {
    let rig = Rig::new("retrydisarm");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    rig.kernel.lock().unwrap().state = Some(KernelState::Reconnecting);
    svc.tick(1_000);
    assert!(svc.tick(13_000).kernel.pid.is_none());

    disarm(&mut svc, 2, "user_disconnect");
    for at in [43_000, 100_000, 1_000_000] {
        let s = svc.tick(at);
        assert!(!s.armed && s.kernel.pid.is_none(), "{at}: {s:?}");
    }
    assert_eq!(rig.kernel.lock().unwrap().launches, 1);
}

#[test]
fn recovery_waits_for_a_usable_route_and_its_first_crash_is_free() {
    let rig = Rig::new("recoveryroute");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    rig.kernel.lock().unwrap().state = Some(KernelState::Reconnecting);
    svc.tick(1_000);
    assert!(svc.tick(13_000).kernel.pid.is_none(), "watchdog stop");

    // The link is back but Windows cannot route yet: wait.
    rig.world.borrow_mut().route_unusable = true;
    svc.network_may_have_recovered();
    svc.tick(14_000);
    svc.tick(16_000);
    assert_eq!(rig.kernel.lock().unwrap().launches, 1, "no route, no start");
    rig.world.borrow_mut().route_unusable = false;
    assert!(
        svc.tick(17_000).kernel.pid.is_some(),
        "route usable: started"
    );
    assert_eq!(rig.kernel.lock().unwrap().launches, 2);

    // The relaunch's first crash is free: 11 crashes restart, the 12th
    // spends the budget (without the free one, the 11th would).
    for i in 0..11u64 {
        rig.kernel.lock().unwrap().crash = Some(4);
        let s = svc.tick(18_000 + i);
        assert_eq!(s.kernel.state, "running", "crash {i}: {s:?}");
    }
    assert_eq!(rig.kernel.lock().unwrap().launches, 13);
    rig.kernel.lock().unwrap().crash = Some(4);
    assert_eq!(svc.tick(18_100).kernel.state, "kernel_failed");

    // A route that never becomes usable delays the start by at most 5 s.
    arm(&mut svc, 2);
    svc.tick(19_000);
    assert!(svc.tick(31_000).kernel.pid.is_none(), "watchdog stop");
    rig.world.borrow_mut().route_unusable = true;
    let launches = rig.kernel.lock().unwrap().launches;
    svc.network_may_have_recovered();
    svc.tick(32_000);
    assert!(svc.tick(36_999).kernel.pid.is_none());
    assert!(svc.tick(37_000).kernel.pid.is_some(), "started after 5 s");
    assert_eq!(rig.kernel.lock().unwrap().launches, launches + 1);
}

#[test]
fn killing_the_service_keeps_the_durable_layer_and_the_restart_converges() {
    let rig = Rig::new("killservice");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    rig.connect();
    svc.tick(1_000);
    rig.kill_service(svc);

    // Between the kill and the SCM's 5 s restart: CIDRs blocked, names at a
    // guard address nobody answers on (fails fast, never leaks).
    assert_eq!(rig.lifetimes().get(&Lifetime::Session), None);
    assert_eq!(rig.world.borrow().filters.len(), DURABLE);
    assert_eq!(rig.servers(), BTreeSet::from([KERNEL_DNS.to_string()]));
    assert!(!rig.world.borrow().guard);

    rig.kernel.lock().unwrap().state = None;
    let mut svc = rig.start();
    let s = status(&mut svc);
    assert_eq!(s["armed"], true);
    assert_eq!(s["held"], true);
    assert_eq!(s["ai_layer"], "guard");
    assert_eq!(rig.servers(), BTreeSet::from([GUARD_DNS.to_string()]));
    assert_eq!(
        rig.kernel.lock().unwrap().launches,
        2,
        "kernel started from intent"
    );
}

#[test]
fn reboot_armed_holds_from_the_first_packet_and_reboot_clear_holds_nothing() {
    let rig = Rig::new("reboot");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    rig.reboot(svc);
    // Before the service starts: boot-time and persistent filters, NRPT on
    // the guard address.
    assert_eq!(rig.lifetimes()[&Lifetime::BootTime], DURABLE / 2);
    assert_eq!(rig.servers(), BTreeSet::from([GUARD_DNS.to_string()]));
    let mut svc = rig.start();
    assert_eq!(status(&mut svc)["held"], true);
    assert_eq!(
        rig.kernel.lock().unwrap().launches,
        2,
        "re-armed from intent"
    );

    disarm(&mut svc, 2, "user_disconnect");
    rig.reboot(svc);
    assert!(rig.world.borrow().filters.is_empty());
    assert!(rig.world.borrow().nrpt.is_empty());
    let mut svc = rig.start();
    let s = status(&mut svc);
    assert_eq!(s["armed"], false);
    assert_eq!(s["ai_layer"], "system");
    assert_eq!(
        rig.kernel.lock().unwrap().launches,
        2,
        "no kernel when clear"
    );
}

#[test]
fn disarm_releases_names_before_cidrs_and_quit_is_refused() {
    let rig = Rig::new("disarm");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    rig.take_log();

    let refused = disarm(&mut svc, 2, "quit");
    assert_eq!(refused["error"]["code"], "disarm_reason_refused");
    let stale = disarm(&mut svc, 1, "user_disconnect");
    assert_eq!(stale["error"]["code"], "stale_generation");
    assert!(rig.take_log().is_empty(), "refusals change nothing");

    let s = disarm(&mut svc, 2, "user_disconnect");
    assert_eq!(s["status"]["ai_layer"], "system");
    let log = rig.take_log();
    let last_nrpt = log
        .iter()
        .rposition(|l| l.starts_with("nrpt delete"))
        .unwrap();
    let wfp = log.iter().position(|l| l.starts_with("wfp")).unwrap();
    assert!(last_nrpt < wfp, "{log:?}");
    assert!(log[wfp].ends_with("provider"), "{log:?}");
    assert!(log.contains(&"flush".to_owned()));
    assert!(log.contains(&"guard false".to_owned()));
    assert!(!rig.world.borrow().provider);
    assert!(rig.kernel.lock().unwrap().pid.is_none());
}

#[test]
fn a_disarm_whose_names_do_not_release_keeps_the_cidr_blocks() {
    let rig = Rig::new("stuckname");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    let held = rig.world.borrow().filters.len();
    rig.world.borrow_mut().fail_nrpt_delete = true;
    let reply = disarm(&mut svc, 2, "user_disconnect");
    assert_eq!(reply["error"]["code"], "release_failed");
    let s = status(&mut svc);
    assert_eq!(s["armed"], false);
    assert_eq!(s["ai_layer"], "degraded", "Segue rules left behind");
    assert_eq!(
        rig.world.borrow().filters.len(),
        held,
        "CIDRs wait for names"
    );
    rig.world.borrow_mut().fail_nrpt_delete = false;
    assert_eq!(status(&mut svc)["ai_layer"], "system");
    assert!(rig.world.borrow().filters.is_empty());

    // WFP removal failing after names release also reports `release_failed`.
    arm(&mut svc, 3);
    rig.world.borrow_mut().fail_wfp = true;
    let reply = disarm(&mut svc, 4, "user_disconnect");
    assert_eq!(reply["error"]["code"], "release_failed");
    assert!(rig.world.borrow().nrpt.is_empty());
    rig.world.borrow_mut().fail_wfp = false;
    assert_eq!(status(&mut svc)["ai_layer"], "system");
}

#[test]
fn foreign_rules_policy_tables_and_a_taken_guard_port_are_not_held() {
    let rig = Rig::new("foreign");
    rig.world.borrow_mut().nrpt.insert(
        "{0000-other}".into(),
        ObservedNrptRule {
            key: "{0000-other}".into(),
            names: vec![".openai.com".into()],
            servers: "192.0.2.53".into(),
            config_options: Some(8),
        },
    );
    rig.world.borrow_mut().conflicts = vec![segue_helper::Conflict::new(
        "wfp_block",
        Some("Example VPN".into()),
        "1 条拦截规则",
    )];
    let mut svc = rig.start();
    // Named before the arm, with the machine's scan beside it; a second
    // read reuses that scan, and the arm scans again.
    let before = status(&mut svc);
    assert_eq!(
        before["conflicts"],
        serde_json::json!([
            {"kind": "nrpt_rule", "detail": "openai.com"},
            {"kind": "wfp_block", "owner": "Example VPN", "detail": "1 条拦截规则"},
        ])
    );
    status(&mut svc);
    let scans = rig.world.borrow().conflict_scans;
    assert_eq!(scans, 1);
    let s = &arm(&mut svc, 1)["status"];
    assert_eq!(rig.world.borrow().conflict_scans, 2);
    assert_eq!(s["conflicts"][0]["kind"], "nrpt_rule");
    assert_eq!(s["held"], false);
    assert_eq!(s["ai_layer"], "degraded");
    assert_eq!(s["last_error"], "nrpt_rule_foreign");
    assert!(
        rig.world.borrow().nrpt.contains_key("{0000-other}"),
        "left alone"
    );

    let rig = Rig::new("policy");
    rig.world.borrow_mut().policy_rules = 1;
    let mut svc = rig.start();
    assert_eq!(
        arm(&mut svc, 1)["status"]["last_error"],
        "nrpt_overridden_by_policy"
    );

    let rig = Rig::new("port");
    rig.world.borrow_mut().guard_taken = true;
    let mut svc = rig.start();
    let s = &arm(&mut svc, 1)["status"];
    assert_eq!(s["held"], false);
    assert_eq!(s["last_error"], "guard_port_taken");
    assert_eq!(s["guard_listening"], false);
}

#[test]
fn an_unreadable_ai_list_is_never_applied_as_a_narrower_one() {
    let rig = Rig::new("badlist");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    let held = rig.world.borrow().filters.len();
    std::fs::write(rig.paths.ai_lock_extra(), "cidr 10.0.0.1/8\n").unwrap();
    let s = status(&mut svc);
    assert_eq!(s["held"], false);
    assert_eq!(s["last_error"], "ai_list_invalid");
    assert_eq!(rig.world.borrow().filters.len(), held, "old set kept");
}

// ---- Restore network --------------------------------------------------------

struct Wedged {
    /// The main service ignores SCM stop; only a forced kill works.
    forced: bool,
    started: bool,
    world: Rc<RefCell<World>>,
    kernel: Kernel,
}

impl ServiceControl for Wedged {
    fn stop_service(&mut self) -> bool {
        self.forced = true;
        self.world
            .borrow_mut()
            .filters
            .retain(|_, l| *l != Lifetime::Session);
        true
    }
    fn stop_kernel(&mut self) -> bool {
        self.kernel.lock().unwrap().pid = None;
        true
    }
    fn start_service(&mut self) {
        self.started = true;
    }
}

#[test]
fn restore_with_the_service_wedged_clears_everything_and_reads_back() {
    let rig = Rig::new("restore");
    let mut svc = rig.start();
    arm(&mut svc, 5);
    rig.connect();
    svc.tick(1_000);
    // A foreign rule must survive.
    rig.world.borrow_mut().nrpt.insert(
        "{other}".into(),
        ObservedNrptRule {
            key: "{other}".into(),
            names: vec![".example.com".into()],
            servers: "192.0.2.53".into(),
            config_options: Some(8),
        },
    );
    // The service is wedged: it never answers again. Restore does not ask it.
    std::mem::forget(svc);

    let services = Wedged {
        forced: false,
        started: false,
        world: rig.world.clone(),
        kernel: rig.kernel.clone(),
    };
    let mut restorer = Restorer::new(rig.paths.clone(), rig.machine(), services);
    let report = restorer.restore();
    assert_eq!(report.outcome, "restored", "{report:?}");
    assert!(report.intent_cleared && !report.anchor_loaded);
    assert_eq!(report.resolver_files_removed.len(), 2);
    assert!(report.resolver_files_remaining.is_empty());
    assert!(rig.world.borrow().filters.is_empty());
    assert!(rig.world.borrow().nrpt.contains_key("{other}"));
    let intent = rig.paths.intent_store().load().unwrap().unwrap();
    assert!(!intent.armed);
    assert_eq!(intent.generation, 6, "a fenced disarm, one past the arm");

    // The restarted service converges to clear and an old app's arm is stale.
    let mut svc = rig.start();
    assert_eq!(status(&mut svc)["ai_layer"], "system");
    assert_eq!(arm(&mut svc, 5)["error"]["code"], "stale_generation");

    // Twice is a no-op that still reads back clean.
    rig.take_log();
    let again = restorer.restore();
    assert_eq!(again.outcome, "restored");
    assert!(again.resolver_files_removed.is_empty());
    assert!(!rig
        .take_log()
        .iter()
        .any(|l| l.starts_with("wfp") || l.starts_with("nrpt")));
}

#[test]
fn restore_that_cannot_remove_filters_is_partial_and_records_why() {
    let rig = Rig::new("partial");
    let mut svc = rig.start();
    arm(&mut svc, 1);
    rig.kill_service(svc);
    rig.world.borrow_mut().fail_wfp = true;
    let services = Wedged {
        forced: false,
        started: false,
        world: rig.world.clone(),
        kernel: rig.kernel.clone(),
    };
    let report = Restorer::new(rig.paths.clone(), rig.machine(), services).restore();
    assert_eq!(report.outcome, "partial");
    assert!(report.anchor_loaded);
    assert_eq!(report.failures, vec!["wfp_remove_failed".to_owned()]);
    let failure = rig.paths.failures("release").read().unwrap();
    assert_eq!(failure.reason.as_str(), "wfp_remove_failed");
}

#[test]
fn kernel_failed_publishes_redacted_last_stderr_tail_only_when_failed() {
    let rig = Rig::new("last-stderr");
    std::fs::create_dir_all(rig.paths.logs_dir()).unwrap();
    let stderr_path = rig.paths.logs_dir().join("kernel.stderr.log");
    let early = format!("EARLY-MARK\n{}", "padding line\n".repeat(400));
    let tail = "wintun failed at C:\\Users\\alice\\Segue Bearer 0123456789abcdef\n";
    std::fs::write(&stderr_path, format!("{early}{tail}")).unwrap();

    let mut svc = rig.start();
    assert!(status(&mut svc)["kernel"].get("last_stderr").is_none());
    arm(&mut svc, 1);
    assert!(status(&mut svc)["kernel"].get("last_stderr").is_none());

    for step in 0..=10 {
        rig.kernel.lock().unwrap().crash = Some(4);
        svc.tick(step * 1_000);
    }
    let failed = status(&mut svc);
    assert_eq!(failed["kernel"]["state"], "kernel_failed");
    let reported = failed["kernel"]["last_stderr"].as_str().unwrap();
    assert!(!reported.contains("EARLY-MARK"), "{reported}");
    assert!(!reported.contains("alice"), "{reported}");
    assert!(!reported.contains("0123456789abcdef"), "{reported}");
    assert!(reported.contains("<home>\\Segue"), "{reported}");
    assert!(reported.contains("Bearer <redacted>"), "{reported}");
}

#[test]
fn diagnostics_read_returns_redacted_logs_failures_and_build_without_secrets() {
    let rig = Rig::new("diag-read");
    std::fs::create_dir_all(rig.paths.logs_dir()).unwrap();
    std::fs::create_dir_all(rig.paths.config_dir()).unwrap();
    std::fs::create_dir_all(rig.paths.kernel_state_dir()).unwrap();
    std::fs::write(rig.paths.current_pointer(), "2026.12.10-1\r\n").unwrap();

    let ctrl_secret = "ctrl_secret_token_9876543210";
    std::fs::write(
        rig.paths.control_token(),
        format!(r#"{{"addr":"127.0.0.1:19191","token":"{ctrl_secret}"}}"#),
    )
    .unwrap();
    std::fs::write(
        rig.paths.kernel_config(),
        r#"{"outbounds":{"ny":{"password":"outbound-keep-out-secret"}}}"#,
    )
    .unwrap();
    std::fs::write(rig.paths.allowed_sid(), "S-1-5-21-1000-2000-3000-1001\n").unwrap();

    rig.paths.failures("service").record_at(
        segue_helper::FailureStage::Converge,
        segue_helper::FailureReason::GuardPortTaken,
        1_700_000_111,
    );
    rig.paths.failures("release").record_at(
        segue_helper::FailureStage::Restore,
        segue_helper::FailureReason::WfpRemoveFailed,
        1_700_000_222,
    );
    std::fs::write(
        rig.paths.daemon_stderr_log("service"),
        format!("SegueService started for C:\\Users\\alice\\Desktop secret={ctrl_secret}\n"),
    )
    .unwrap();
    std::fs::write(
        rig.paths.daemon_stderr_log("release"),
        "SegueRelease clean\n",
    )
    .unwrap();
    std::fs::write(
        rig.paths.logs_dir().join("kernel.log"),
        r#"{"private_key":"raw-private-key-secret"} SGT1.eyJ2IjoxfQ.ticket_sig_secret"#,
    )
    .unwrap();

    // WER minidumps: two of Segue's, one of another program's.
    let dumps = rig.paths.dumps_dir();
    std::fs::create_dir_all(&dumps).unwrap();
    let older = minidump(0xc000_0005);
    let newer = minidump(0xc000_0409);
    for (name, bytes, at) in [
        ("segue-kernel.exe.4242.dmp", &older, 1_700_000_100),
        ("SegueService.exe.900.dmp", &newer, 1_700_000_300),
        ("notepad.exe.77.dmp", &newer, 1_700_000_400),
    ] {
        let path = dumps.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(at))
            .unwrap();
    }

    let mut svc = rig.start();
    let req = decode_request(br#"{"version":1,"kind":"diagnostics_read"}"#).unwrap();
    let reply: Value = serde_json::from_slice(&svc.handle(req)).unwrap();
    assert_eq!(reply["kind"], "diagnostics");
    let diag = &reply["diagnostics"];
    let listed: Vec<String> = diag["dumps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            assert!(d.get("data").is_none(), "bytes only on request: {d}");
            format!("{}:{}:{}", d["process"], d["exception"], d["at"])
        })
        .collect();
    assert_eq!(
        listed,
        [
            r#""SegueService":"0xc0000409":1700000300"#,
            r#""segue-kernel":"0xc0000005":1700000100"#,
        ]
    );
    // `include_dumps` bytes go only to a caller who may read them: an
    // elevated administrator for the service's and kernel's dumps.
    let reader = |admin| segue_service::diagnostics::DumpReader {
        sid: "S-1-5-21-1000-2000-3000-1001".into(),
        admin,
    };
    let user = segue_service::diagnostics::collect(&rig.paths, Some(&reader(false)));
    assert!(user.dumps.iter().all(|d| d.data.is_none()));
    let admin = segue_service::diagnostics::collect(&rig.paths, Some(&reader(true)));
    use base64::Engine;
    let sent = base64::engine::general_purpose::STANDARD
        .decode(admin.dumps[1].data.as_deref().unwrap())
        .unwrap();
    assert_eq!(sent, older);
    assert_eq!(diag["installed_build"], "2026.12.10-1");
    assert!(!diag["service_version"].as_str().unwrap().is_empty());

    let failures = diag["last_failures"].as_array().unwrap();
    let failure_names: Vec<&str> = failures
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        failure_names,
        vec!["release.last-failure.json", "service.last-failure.json"]
    );

    let logs = diag["logs"].as_array().unwrap();
    let log_names: Vec<&str> = logs.iter().map(|f| f["name"].as_str().unwrap()).collect();
    assert_eq!(
        log_names,
        vec!["kernel.log", "release.stderr.log", "service.stderr.log"]
    );
    let raw = serde_json::to_string(&reply).unwrap();
    for forbidden in [
        ctrl_secret,
        "outbound-keep-out-secret",
        "raw-private-key-secret",
        "ticket_sig_secret",
        "alice",
        "S-1-5-21-1000-2000-3000-1001",
    ] {
        assert!(!raw.contains(forbidden), "leaked {forbidden} in {raw}");
    }
}

/// A minimal minidump: header, a two-entry stream directory, and an
/// exception stream whose record starts with `code`.
fn minidump(code: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for word in [u32::from_le_bytes(*b"MDMP"), 0xa793, 2, 16] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    // ThreadListStream (3), empty; then ExceptionStream (6) at offset 40.
    for word in [3, 0, 0, 6, 168, 40] {
        out.extend_from_slice(&u32::to_le_bytes(word));
    }
    out.extend_from_slice(&7u32.to_le_bytes()); // thread id
    out.extend_from_slice(&0u32.to_le_bytes()); // alignment
    out.extend_from_slice(&code.to_le_bytes());
    out.resize(40 + 168, 0);
    out
}
