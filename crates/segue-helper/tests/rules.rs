//! Runs `vectors/rules.json` against the helper core with a real state
//! directory on disk.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use segue_helper::nrpt::ObservedNrptRule;
use segue_helper::{
    AiLockList, ArmIntent, ArmRequest, Desired, DisarmReason, DisarmRequest, FailureReason,
    FailureStage, Fence, Guid, HelperCore, IntentStore, KernelState, LastFailureStore, Observation,
    TunnelIdentity, INTENT_FILE_NAME,
};
use serde_json::{json, Value};

struct Rig {
    dir: PathBuf,
    list: AiLockList,
    core: Option<HelperCore>,
    tunnel: TunnelIdentity,
    connected: bool,
    wfp_mode: String,
    nrpt_mode: String,
    last_fence: Option<Result<Fence, String>>,
    last_stop: Option<bool>,
}

impl Rig {
    fn new(id: &str, list: AiLockList) -> Self {
        let dir =
            std::env::temp_dir().join(format!("segue-helper-rules-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            list,
            core: None,
            tunnel: TunnelIdentity::default(),
            connected: false,
            wfp_mode: "exact".into(),
            nrpt_mode: "exact".into(),
            last_fence: None,
            last_stop: None,
        }
    }

    fn intent_path(&self) -> PathBuf {
        self.dir.join(INTENT_FILE_NAME)
    }

    fn core(&mut self) -> &mut HelperCore {
        self.core.as_mut().expect("step before start")
    }

    fn start(&mut self) {
        // Dropping the old core is the old process exiting.
        self.core = Some(HelperCore::start(
            IntentStore::in_dir(&self.dir),
            LastFailureStore::in_dir(&self.dir, LastFailureStore::SERVICE_DAEMON),
        ));
    }

    fn desired(&mut self) -> Desired {
        let (list, tunnel, connected) = (self.list.clone(), self.tunnel, self.connected);
        self.core().desired(&list, &tunnel, connected)
    }

    fn observation(&self, desired: &Desired) -> Observation {
        let mut observed = Observation::of(desired);
        match self.wfp_mode.as_str() {
            "exact" => {}
            "none" => observed.filter_keys.clear(),
            "missing_one" => {
                let first = *observed.filter_keys.iter().next().unwrap();
                observed.filter_keys.remove(&first);
            }
            "extra_one" => {
                observed
                    .filter_keys
                    .insert(Guid::derived("stale", b"permit"));
            }
            other => panic!("wfp mode {other}"),
        }
        match self.nrpt_mode.as_str() {
            "exact" => {}
            "none" => observed.nrpt_local.clear(),
            "missing_one" => {
                observed.nrpt_local.remove(0);
            }
            "stale_target" => observed.nrpt_local[0].servers = "127.83.0.9".into(),
            "foreign" => observed.nrpt_local.push(ObservedNrptRule {
                key: "{6a0e1c52-0000-4000-8000-000000000001}".into(),
                names: vec![".Anthropic.com".into()],
                servers: "192.0.2.53".into(),
                config_options: Some(8),
            }),
            "policy" => observed.nrpt_policy_rules = 1,
            other => panic!("nrpt mode {other}"),
        }
        observed
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn read_opt(path: &Path) -> Option<Vec<u8>> {
    fs::read(path).ok()
}

fn str_field<'a>(step: &'a Value, key: &str) -> &'a str {
    step[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} missing in {step}"))
}

fn run_step(rig: &mut Rig, step: &Value) {
    rig.last_fence = None;
    rig.last_stop = None;
    match str_field(step, "do") {
        "write_intent" => {
            let bytes = match step.get("raw") {
                Some(raw) => raw.as_str().unwrap().as_bytes().to_vec(),
                None => serde_json::to_vec(&step["intent"]).unwrap(),
            };
            fs::write(rig.intent_path(), bytes).unwrap();
        }
        "start" => rig.start(),
        "arm" => {
            let request = ArmRequest {
                generation: step["generation"].as_u64().unwrap(),
                intent: ArmIntent::UserConnect,
            };
            rig.last_fence = Some(rig.core().arm(request).map_err(|c| c.as_str().to_owned()));
        }
        "disarm" => {
            let intent: DisarmReason = serde_json::from_value(step["intent"].clone()).unwrap();
            let request = DisarmRequest {
                generation: step["generation"].as_u64().unwrap(),
                intent,
            };
            rig.last_fence = Some(
                rig.core()
                    .disarm(request)
                    .map_err(|c| c.as_str().to_owned()),
            );
        }
        "tunnel" => {
            rig.tunnel = TunnelIdentity {
                kernel_alive: step["kernel_alive"].as_bool().unwrap(),
                published_luid: step["published_luid"].as_u64(),
                live_luid: step["live_luid"].as_u64(),
            };
            rig.connected = step["connected"].as_bool().unwrap();
        }
        "kernel" => {
            let state = match str_field(step, "state") {
                "connected" => KernelState::Connected,
                "reconnecting" => KernelState::Reconnecting,
                _ => KernelState::Other,
            };
            let at = step["at_ms"].as_u64().unwrap();
            rig.last_stop = Some(rig.core().kernel_tick(state, at));
        }
        "kernel_failed" => rig.core().kernel_failed(),
        "machine" => {
            rig.wfp_mode = str_field(step, "wfp").into();
            rig.nrpt_mode = str_field(step, "nrpt").into();
        }
        "status_read" => {}
        "block_intent_writes" => {
            fs::create_dir_all(rig.dir.join(format!("{INTENT_FILE_NAME}.tmp"))).unwrap();
        }
        "unblock_intent_writes" => {
            fs::remove_dir_all(rig.dir.join(format!("{INTENT_FILE_NAME}.tmp"))).unwrap();
        }
        "write_update_state" => {
            let update = rig.dir.join("update");
            fs::create_dir_all(&update).unwrap();
            fs::write(update.join("plan.json"), "{ not json").unwrap();
            fs::write(
                update.join("result.json"),
                r#"{"stage":"replacing","code":"in_progress"}"#,
            )
            .unwrap();
        }
        "layer_failure" => {
            let stage: FailureStage = serde_json::from_value(step["stage"].clone()).unwrap();
            let reason = match step.get("release_step") {
                Some(label) => FailureReason::from_release_step(label.as_str().unwrap()),
                None => FailureReason::from_layer_code(str_field(step, "code")),
            };
            let at = step["at"].as_u64().unwrap();
            rig.core().failures().record_at(stage, reason, at);
        }
        other => panic!("unknown step {other}"),
    }
}

fn check(rig: &mut Rig, step: &Value, before: &Option<Vec<u8>>, at: &str) {
    let Some(expect) = step.get("expect") else {
        return;
    };
    for (key, want) in expect.as_object().unwrap() {
        let what = format!("{at}: {key}");
        match key.as_str() {
            "refusal" => {
                let got = rig
                    .last_fence
                    .clone()
                    .expect("refusal on a non-request step");
                assert_eq!(
                    got.err().map(Value::from).unwrap_or(Value::Null),
                    *want,
                    "{what}"
                );
            }
            "fence" => {
                let got = match rig.last_fence.clone().expect("fence on a non-request step") {
                    Ok(Fence::Apply) => "apply",
                    Ok(Fence::Replay) => "replay",
                    Err(_) => "refused",
                };
                assert_eq!(got, want, "{what}");
            }
            "stop_kernel" => assert_eq!(Value::from(rig.last_stop.unwrap()), *want, "{what}"),
            "intent_file" => {
                let now = read_opt(&rig.intent_path());
                match want {
                    Value::String(s) if s == "unchanged" => assert_eq!(&now, before, "{what}"),
                    Value::String(s) if s == "absent" => assert_eq!(now, None, "{what}"),
                    Value::String(raw) => {
                        assert_eq!(now.as_deref(), Some(raw.as_bytes()), "{what}")
                    }
                    object => {
                        let parsed: Value =
                            serde_json::from_slice(&now.expect("intent file")).unwrap();
                        assert_eq!(parsed, *object, "{what}");
                    }
                }
            }
            "intent_keys" => {
                let parsed: Value =
                    serde_json::from_slice(&fs::read(rig.intent_path()).unwrap()).unwrap();
                let keys: BTreeSet<&str> = parsed
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(|k| k.as_str())
                    .collect();
                let wanted: BTreeSet<&str> = want
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|k| k.as_str().unwrap())
                    .collect();
                assert_eq!(keys, wanted, "{what}");
            }
            "kernel_want" => {
                let desired = rig.desired();
                assert_eq!(
                    serde_json::to_value(desired.kernel).unwrap(),
                    *want,
                    "{what}"
                );
            }
            "dns_target" => {
                let desired = rig.desired();
                assert_eq!(
                    serde_json::to_value(desired.dns_target).unwrap(),
                    *want,
                    "{what}"
                );
            }
            "tunnel_permit" => {
                let desired = rig.desired();
                let has = desired.filters.iter().any(|f| f.tag.starts_with("tunnel-"));
                assert_eq!(Value::from(has), *want, "{what}");
            }
            "wfp_filters" => {
                let desired = rig.desired();
                assert_eq!(Value::from(desired.filters.len()), *want, "{what}");
            }
            "nrpt_rules" => {
                let desired = rig.desired();
                assert_eq!(Value::from(desired.nrpt.len()), *want, "{what}");
            }
            "status" => {
                let desired = rig.desired();
                let observed = rig.observation(&desired);
                let status = rig.core().status(&desired, &observed);
                let mut got = serde_json::to_value(&status).unwrap();
                let got = got.as_object_mut().unwrap();
                got.retain(|k, _| want.get(k).is_some());
                assert_eq!(Value::Object(got.clone()), *want, "{what}");
            }
            "last_failure" => {
                let got = rig.core().failures().read();
                match want {
                    Value::Null => assert_eq!(got, None, "{what}"),
                    _ => {
                        let mut got =
                            serde_json::to_value(got.expect("a last-failure file")).unwrap();
                        let got = got.as_object_mut().unwrap();
                        got.retain(|k, _| want.get(k).is_some());
                        assert_eq!(Value::Object(got.clone()), *want, "{what}");
                    }
                }
            }
            "last_failure_excludes" => {
                let path = rig.core().failures().path().to_owned();
                let raw = fs::read_to_string(path).unwrap();
                for word in want.as_array().unwrap() {
                    assert!(!raw.contains(word.as_str().unwrap()), "{what}: {raw}");
                }
            }
            other => panic!("{at}: unknown expectation {other}"),
        }
    }
}

#[test]
fn rules_1_2_4_5_8() {
    let vectors: Value =
        serde_json::from_str(include_str!("../vectors/rules.json")).expect("rules.json parses");
    assert_eq!(vectors["version"], json!(1));
    let suffixes: Vec<String> =
        serde_json::from_value(vectors["list"]["suffixes"].clone()).unwrap();
    let cidrs: Vec<String> = serde_json::from_value(vectors["list"]["cidrs"].clone()).unwrap();
    let list = AiLockList::default().merging(&suffixes, &cidrs).unwrap();

    let mut rules_seen = BTreeSet::new();
    for scenario in vectors["scenarios"].as_array().unwrap() {
        let id = str_field(scenario, "id");
        rules_seen.insert(scenario["rule"].as_u64().unwrap());
        let mut rig = Rig::new(id, list.clone());
        for (index, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{id} step {index} ({})", str_field(step, "do"));
            let before = read_opt(&rig.intent_path());
            run_step(&mut rig, step);
            check(&mut rig, step, &before, &at);
        }
    }
    assert_eq!(rules_seen, BTreeSet::from([1, 2, 4, 5, 8]));
}

/// Rule 8, structurally: no source file in this crate names the update
/// directory, so nothing here can read it.
#[test]
fn rule8_no_source_reads_update_state() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in fs::read_dir(src).unwrap() {
        let path = entry.unwrap().path();
        let text = fs::read_to_string(&path).unwrap();
        for needle in ["\"update", "update/", "result.json", "plan.json"] {
            assert!(
                !text.contains(needle),
                "{} mentions {needle}",
                path.display()
            );
        }
    }
}

/// Unix permissions match the macOS helper: intent 0600 in a 0700 directory
/// it created, last-failure 0644.
#[cfg(unix)]
#[test]
fn rule5_file_modes() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("segue-helper-modes-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let dir = root.join("Segue");
    let mut core = HelperCore::start(
        IntentStore::in_dir(&dir),
        LastFailureStore::in_dir(&dir, LastFailureStore::SERVICE_DAEMON),
    );
    core.arm(ArmRequest {
        generation: 1,
        intent: ArmIntent::UserConnect,
    })
    .unwrap();
    core.failures()
        .record_at(FailureStage::Converge, FailureReason::IoFailed, 1);
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join(INTENT_FILE_NAME)), 0o600);
    assert_eq!(mode(core.failures().path()), 0o644);
    fs::remove_dir_all(&root).unwrap();
}
