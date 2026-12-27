//! `install_bundle`: the `/bootstrap` artifacts the app hands the service.
//! The macOS helper's shape checks and refusal codes, plus what the service
//! checks itself because it does not trust the app (`docs/design/windows.md`
//! §3):
//!
//! - the policy envelope through `segue-client`'s `admit_policy`: Ed25519
//!   signature against the keys in `cloud.json` beside the service binary,
//!   expiry, no rollback below the last installed version, and rule 9 (no
//!   `direct` rule covers an AI name or prefix);
//! - the ticket through `admit_ticket`: signature and validity window;
//! - the extra AI list must name every `ai_domains` and `ai_cidrs` entry of
//!   the signed policy, so the app cannot narrow the lock;
//! - the kernel config's trust fields are the service's: `dns.listen`, the
//!   policy keys, and the policy and ticket file names.
//!
//! Everything is checked before anything is written. Each file is written to
//! a temp name and renamed over the old one; the policy floor moves last.
//! Installing never disarms; while armed the service restarts the kernel on
//! the new files.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use segue_client::{
    admit_policy, admit_ticket, PolicyError, SequenceFloor, TrustedKey,
    DEFAULT_TICKET_REFRESH_MARGIN_SECS,
};
use segue_helper::nrpt::KERNEL_DNS;
use segue_helper::{AiLockList, RefusalCode};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::paths::Paths;
use crate::protocol::InstallBundle;

const MAX_KERNEL_CONFIG: usize = 2 * 1024 * 1024;
const MAX_CLOUD_CONFIG: u64 = 256 * 1024;

/// File names the kernel config names, relative to `config\`.
pub const POLICY_BUNDLE: &str = "policy.bundle";
pub const POLICY_INSTALLED: &str = "policy.installed";
pub const DEVICE_TICKET: &str = "device.ticket";
/// `{version} {digest}` of the last installed policy.
const POLICY_FLOOR: &str = "policy.floor";

/// Why a bundle was refused: the wire code and a message naming the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: RefusalCode,
    pub message: String,
}

pub fn refuse(code: RefusalCode, message: impl Into<String>) -> Refusal {
    Refusal {
        code,
        message: message.into(),
    }
}

#[derive(Deserialize)]
struct KeyJson {
    key_id: u32,
    public_key: String,
}

/// The parts of `cloud.json` the service reads. The installer ships the
/// same file the app reads, next to `SegueService.exe`.
#[derive(Deserialize)]
struct CloudKeys {
    policy_public_keys: Vec<KeyJson>,
    ticket_public_keys: Vec<KeyJson>,
}

struct Trust {
    /// As written in `cloud.json`, for the kernel config.
    policy_json: Vec<Value>,
    policy: Vec<TrustedKey>,
    ticket: Vec<TrustedKey>,
}

fn trusted(raw: &[KeyJson]) -> Option<Vec<TrustedKey>> {
    raw.iter()
        .map(|key| {
            let bytes = STANDARD.decode(key.public_key.trim()).ok()?;
            Some(TrustedKey {
                key_id: key.key_id,
                public_key: bytes.try_into().ok()?,
            })
        })
        .collect::<Option<Vec<_>>>()
        .filter(|keys| !keys.is_empty())
}

fn load_trust(paths: &Paths) -> Result<Trust, Refusal> {
    let not_configured = || {
        refuse(
            RefusalCode::BundleNotConfigured,
            "cloud.json with policy and ticket keys is missing beside the service",
        )
    };
    let path = paths.cloud_config();
    let fits = fs::metadata(&path).is_ok_and(|m| m.len() <= MAX_CLOUD_CONFIG);
    let text = fits
        .then(|| fs::read_to_string(&path).ok())
        .flatten()
        .ok_or_else(not_configured)?;
    let keys: CloudKeys = serde_json::from_str(&text).map_err(|_| not_configured())?;
    Ok(Trust {
        policy_json: keys
            .policy_public_keys
            .iter()
            .map(|k| serde_json::json!({"key_id": k.key_id, "public_key": k.public_key.trim()}))
            .collect(),
        policy: trusted(&keys.policy_public_keys).ok_or_else(not_configured)?,
        ticket: trusted(&keys.ticket_public_keys).ok_or_else(not_configured)?,
    })
}

/// The policy keys in the service's own `cloud.json`, which also sign the
/// release feed (under their own context). `None` when missing or invalid.
pub fn policy_keys(paths: &Paths) -> Option<Vec<TrustedKey>> {
    load_trust(paths).ok().map(|trust| trust.policy)
}

/// The kernel config as the service writes it. The app's object, with the
/// fields that decide what the kernel trusts set by the service:
/// `dns.listen` is the kernel's NRPT address (`127.83.0.2:53`), the policy
/// keys are the service's, and the policy and ticket files are the ones this
/// install writes. A `dns`, `policy` or `segue` route that is not an object
/// is refused.
fn kernel_config(text: &str, trust: &Trust) -> Result<String, Refusal> {
    let invalid = |what: &str| refuse(RefusalCode::BundleKernelConfigInvalid, what);
    if text.is_empty() || text.len() > MAX_KERNEL_CONFIG {
        return Err(invalid("kernel config is empty or too large"));
    }
    let Ok(Value::Object(mut config)) = serde_json::from_str::<Value>(text) else {
        return Err(invalid("kernel config is not a JSON object"));
    };
    let Value::Object(dns) = config
        .entry("dns")
        .or_insert_with(|| Value::Object(Map::new()))
    else {
        return Err(invalid("kernel config dns is not an object"));
    };
    dns.insert("listen".into(), Value::String(format!("{KERNEL_DNS}:53")));
    let Some(Value::Object(policy)) = config.get_mut("policy") else {
        return Err(invalid("kernel config has no policy object"));
    };
    policy.insert("bundle".into(), POLICY_BUNDLE.into());
    policy.insert("installed".into(), POLICY_INSTALLED.into());
    policy.insert(
        "public_keys".into(),
        Value::Array(trust.policy_json.clone()),
    );
    let Some(Value::Object(routes)) = config.get_mut("segue") else {
        return Err(invalid("kernel config has no segue routes"));
    };
    for route in routes.values_mut() {
        let Value::Object(route) = route else {
            return Err(invalid("kernel config segue route is not an object"));
        };
        route.insert("ticket_file".into(), DEVICE_TICKET.into());
    }
    serde_json::to_string(&config).map_err(|_| invalid("kernel config could not be encoded"))
}

fn policy_refusal(error: PolicyError) -> Refusal {
    refuse(
        RefusalCode::BundlePolicyInvalid,
        format!("policy refused: {}", error.code()),
    )
}

fn read_floor(paths: &Paths) -> Result<Option<SequenceFloor>, Refusal> {
    let corrupt = || {
        refuse(
            RefusalCode::BundlePolicyInvalid,
            "policy floor is unreadable",
        )
    };
    let text = match fs::read_to_string(paths.config_dir().join(POLICY_FLOOR)) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(corrupt()),
    };
    let (sequence, digest) = text.trim().split_once(' ').ok_or_else(corrupt)?;
    Ok(Some(SequenceFloor {
        sequence: sequence.parse().map_err(|_| corrupt())?,
        digest: digest.to_owned(),
    }))
}

/// The signed policy's `ai_domains` and `ai_cidrs`. The envelope was
/// verified by `admit_policy`; this only reads its body.
fn policy_ai_list(envelope: &[u8]) -> Option<AiLockList> {
    let envelope: Value = serde_json::from_slice(envelope).ok()?;
    let body = STANDARD
        .decode(envelope.get("body")?.as_str()?.trim())
        .ok()?;
    let body: Value = serde_json::from_slice(&body).ok()?;
    let strings = |key: &str| -> Vec<String> {
        body.get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    AiLockList::default()
        .merging(&strings("ai_domains"), &strings("ai_cidrs"))
        .ok()
}

/// What an accepted bundle changed on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Installed {
    /// At most the device ticket: a running kernel can take it as it runs.
    TicketOnly,
    /// The kernel config, the policy or the AI list: read only at a start.
    KernelFiles,
}

/// Validates every part before writing any of them. `now` is unix seconds.
pub fn install(paths: &Paths, request: &InstallBundle, now: u64) -> Result<Installed, Refusal> {
    let trust = load_trust(paths)?;
    let kernel = kernel_config(&request.kernel_config_json, &trust)?;

    let floor = read_floor(paths)?;
    let policy = admit_policy(
        request.policy_bundle_json.as_bytes(),
        now,
        0,
        &trust.policy,
        floor.as_ref(),
    )
    .map_err(policy_refusal)?;

    admit_ticket(
        request.device_ticket.as_bytes(),
        now,
        DEFAULT_TICKET_REFRESH_MARGIN_SECS,
        &trust.ticket,
        None,
        None,
    )
    .map_err(|e| {
        refuse(
            RefusalCode::BundleTicketInvalid,
            format!("ticket refused: {}", e.code()),
        )
    })?;

    let ai_invalid = |what: &str| refuse(RefusalCode::BundleAiListInvalid, what);
    let extra = AiLockList::parse(&request.ai_lock_extra_text)
        .map_err(|_| ai_invalid("extra AI list is malformed"))?;
    let signed = policy_ai_list(&policy.bytes)
        .ok_or_else(|| ai_invalid("signed policy AI list is malformed"))?;
    let covered = signed
        .suffixes()
        .iter()
        .all(|s| extra.suffixes().contains(s))
        && signed.cidrs().iter().all(|c| extra.cidrs().contains(c));
    if !covered {
        return Err(ai_invalid(
            "extra AI list leaves out names or prefixes the signed policy adds",
        ));
    }

    let config = paths.config_dir();
    let holds = |path: &Path, text: &str| fs::read(path).is_ok_and(|b| b == text.as_bytes());
    let installed = if holds(&config.join(POLICY_BUNDLE), &request.policy_bundle_json)
        && holds(&paths.kernel_config(), &kernel)
        && holds(&paths.ai_lock_extra(), &request.ai_lock_extra_text)
    {
        Installed::TicketOnly
    } else {
        Installed::KernelFiles
    };
    let written = fs::create_dir_all(&config)
        .and_then(|()| write_atomic(&config.join(POLICY_BUNDLE), &request.policy_bundle_json))
        .and_then(|()| write_atomic(&config.join(DEVICE_TICKET), &request.device_ticket))
        .and_then(|()| write_atomic(&paths.kernel_config(), &kernel))
        .and_then(|()| write_atomic(&paths.ai_lock_extra(), &request.ai_lock_extra_text))
        .and_then(|()| {
            write_atomic(
                &config.join(POLICY_FLOOR),
                &format!("{} {}", policy.version, policy.digest),
            )
        });
    written.map(|()| installed).map_err(|_| {
        refuse(
            RefusalCode::BundleWriteFailed,
            "bundle files could not be written",
        )
    })
}

/// Writes a temp name, syncs it, and renames it over `path`.
pub fn write_atomic(path: &Path, text: &str) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let mut file = fs::File::create(&tmp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use segue_client::seal;
    use serde_json::json;

    use super::*;

    const NOW: u64 = 1_767_225_605;
    const DAY: u64 = 86_400;

    struct Keys {
        policy: [u8; 32],
        ticket: [u8; 32],
    }

    fn keys() -> Keys {
        Keys {
            policy: seal::seed_from_label("segue-windows-service-test-policy"),
            ticket: seal::seed_from_label("segue-windows-service-test-ticket"),
        }
    }

    fn cloud_json(k: &Keys) -> String {
        let key = |seed: &[u8; 32]| json!([{"key_id": 1, "public_key": STANDARD.encode(seal::public_key(seed))}]);
        json!({
            "api_urls": ["https://cloud.example"],
            "catalog_public_keys": key(&k.policy),
            "policy_public_keys": key(&k.policy),
            "ticket_public_keys": key(&k.ticket),
        })
        .to_string()
    }

    fn policy(k: &Keys, version: u64, rules: Value) -> String {
        let body = json!({
            "version": version,
            "expires_at": NOW + DAY,
            "ai_domains": ["example-ai.example"],
            "ai_cidrs": ["192.0.2.0/24"],
            "rules": rules,
        });
        String::from_utf8(seal::policy_document(&k.policy, 1, &body)).unwrap()
    }

    fn ticket(k: &Keys, not_after: u64) -> String {
        let claims = json!({
            "v": 1, "key_id": 1, "device_id": 2, "exit_classes": ["overseas", "ai"],
            "not_before": NOW - 10, "not_after": not_after,
        });
        String::from_utf8(seal::ticket(&k.ticket, claims.to_string().as_bytes())).unwrap()
    }

    fn kernel() -> String {
        json!({
            "dns": {"listen": "127.0.0.1:5353", "upstream": ["192.0.2.53"]},
            "exits": [],
            "policy": {"ai_route": "ai", "bundle": "C:\\Users\\Public\\evil.bundle",
                       "installed": "policy.installed",
                       "public_keys": [{"key_id": 9, "public_key": "AAAA"}]},
            "segue": {"ai": {"exit_class": "ai", "role": "home", "ticket_file": "x.ticket"},
                      "overseas": {"exit_class": "overseas", "role": "proxy"}},
        })
        .to_string()
    }

    fn request(k: &Keys) -> InstallBundle {
        InstallBundle {
            schema_version: 1,
            kernel_config_json: kernel(),
            policy_bundle_json: policy(k, 5, json!([])),
            device_ticket: ticket(k, NOW + DAY),
            ai_lock_extra_text: "suffix example-ai.example\ncidr 192.0.2.0/24\n".into(),
        }
    }

    fn dir(name: &str) -> (std::path::PathBuf, Paths) {
        let dir = std::env::temp_dir().join(format!("segue-bundle-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let paths = Paths::new(dir.join("state"), &dir);
        (dir, paths)
    }

    #[test]
    fn refuses_each_bad_part_and_writes_nothing() {
        let k = keys();
        let (dir, paths) = dir("refuse");
        assert_eq!(
            install(&paths, &request(&k), NOW).unwrap_err().code,
            RefusalCode::BundleNotConfigured,
            "no cloud.json, no trust"
        );
        fs::write(paths.cloud_config(), cloud_json(&k)).unwrap();

        let stranger = Keys {
            policy: seal::seed_from_label("someone-else"),
            ticket: seal::seed_from_label("someone-else-ticket"),
        };
        type Spoil = Box<dyn Fn(&mut InstallBundle)>;
        let cases: Vec<(Spoil, RefusalCode, &str)> = vec![
            (
                Box::new(|r| r.kernel_config_json = "[]".into()),
                RefusalCode::BundleKernelConfigInvalid,
                "",
            ),
            (
                Box::new(|r| r.kernel_config_json = r#"{"dns":{}}"#.into()),
                RefusalCode::BundleKernelConfigInvalid,
                "",
            ),
            (
                Box::new(|r| r.policy_bundle_json = r#"{"v":1}"#.into()),
                RefusalCode::BundlePolicyInvalid,
                "malformed",
            ),
            (
                Box::new(move |r| r.policy_bundle_json = policy(&stranger, 5, json!([]))),
                RefusalCode::BundlePolicyInvalid,
                "bad_signature",
            ),
            (
                // Rule 9: a correctly signed policy whose direct rule covers
                // a built-in AI name.
                Box::new(|r| {
                    r.policy_bundle_json = policy(
                        &keys(),
                        5,
                        json!([{"action": {"type": "direct"}, "domain_suffix": "api.openai.com"}]),
                    )
                }),
                RefusalCode::BundlePolicyInvalid,
                "direct_rule_covers_ai",
            ),
            (
                // Rule 9 against the policy's own ai_cidrs.
                Box::new(|r| {
                    r.policy_bundle_json = policy(
                        &keys(),
                        5,
                        json!([{"action": {"type": "direct"}, "ip_cidr": "192.0.2.128/25"}]),
                    )
                }),
                RefusalCode::BundlePolicyInvalid,
                "direct_rule_covers_ai",
            ),
            (
                Box::new(|r| r.device_ticket = "SGT1.abc".into()),
                RefusalCode::BundleTicketInvalid,
                "",
            ),
            (
                Box::new(|r| r.device_ticket = ticket(&keys(), NOW)),
                RefusalCode::BundleTicketInvalid,
                "expired",
            ),
            (
                Box::new(|r| r.ai_lock_extra_text = "cidr 192.0.2.1/24".into()),
                RefusalCode::BundleAiListInvalid,
                "",
            ),
            (
                Box::new(|r| r.ai_lock_extra_text = "suffix example-ai.example\n".into()),
                RefusalCode::BundleAiListInvalid,
                "leaves out",
            ),
        ];
        for (spoil, code, says) in cases {
            let mut bad = request(&k);
            spoil(&mut bad);
            let refusal = install(&paths, &bad, NOW).unwrap_err();
            assert_eq!(refusal.code, code, "{}", refusal.message);
            assert!(refusal.message.contains(says), "{}", refusal.message);
        }
        assert!(!paths.state_dir().exists(), "a refusal writes nothing");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn writes_the_service_trust_fields_and_refuses_an_older_policy() {
        let k = keys();
        let (dir, paths) = dir("install");
        fs::write(paths.cloud_config(), cloud_json(&k)).unwrap();
        install(&paths, &request(&k), NOW).unwrap();

        let written: Value =
            serde_json::from_str(&fs::read_to_string(paths.kernel_config()).unwrap()).unwrap();
        assert_eq!(written["dns"]["listen"], "127.83.0.2:53");
        assert_eq!(
            written["dns"]["upstream"][0], "192.0.2.53",
            "other dns keys kept"
        );
        assert_eq!(written["policy"]["bundle"], "policy.bundle");
        assert_eq!(written["policy"]["ai_route"], "ai");
        assert_eq!(
            written["policy"]["public_keys"],
            json!([{"key_id": 1, "public_key": STANDARD.encode(seal::public_key(&k.policy))}]),
            "the app's keys are replaced by the service's"
        );
        assert_eq!(written["segue"]["ai"]["ticket_file"], "device.ticket");
        assert_eq!(written["segue"]["overseas"]["ticket_file"], "device.ticket");
        assert_eq!(
            fs::read_to_string(paths.config_dir().join(POLICY_BUNDLE)).unwrap(),
            request(&k).policy_bundle_json
        );

        // The same bundle again is idempotent; a renewed ticket leaves the
        // kernel's files as they are; a newer policy is admitted; an older
        // one, correctly signed, is a rollback.
        let mut renewed = request(&k);
        renewed.device_ticket = ticket(&k, NOW + 2 * DAY);
        for same in [request(&k), renewed.clone()] {
            assert_eq!(install(&paths, &same, NOW).unwrap(), Installed::TicketOnly);
        }
        assert_eq!(
            fs::read_to_string(paths.config_dir().join(DEVICE_TICKET)).unwrap(),
            renewed.device_ticket
        );
        let mut newer = request(&k);
        newer.policy_bundle_json = policy(&k, 6, json!([]));
        assert_eq!(
            install(&paths, &newer, NOW).unwrap(),
            Installed::KernelFiles
        );
        let refusal = install(&paths, &request(&k), NOW).unwrap_err();
        assert_eq!(refusal.code, RefusalCode::BundlePolicyInvalid);
        assert!(refusal.message.contains("rollback"), "{}", refusal.message);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn admits_the_cloud_worker_vectors() {
        let vectors = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../crates/segue-client/vectors/cloud");
        let read = |name: &str| fs::read_to_string(vectors.join(name)).unwrap();
        let fixture: Value = serde_json::from_str(&read("keys.json")).unwrap();
        let (dir, paths) = dir("vectors");
        fs::write(paths.cloud_config(), read("keys.json")).unwrap();
        let policy = read("policy.envelope.json");
        let body: Value = serde_json::from_slice(
            &STANDARD
                .decode(
                    serde_json::from_str::<Value>(&policy).unwrap()["body"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        let mut extra = String::new();
        for name in body["ai_domains"].as_array().unwrap() {
            extra.push_str(&format!("suffix {}\n", name.as_str().unwrap()));
        }
        for cidr in body["ai_cidrs"].as_array().unwrap() {
            extra.push_str(&format!("cidr {}\n", cidr.as_str().unwrap()));
        }
        let request = InstallBundle {
            schema_version: 1,
            kernel_config_json: kernel(),
            policy_bundle_json: policy.trim().into(),
            device_ticket: read("device.ticket").trim().into(),
            ai_lock_extra_text: extra,
        };
        install(&paths, &request, fixture["now"].as_u64().unwrap()).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }
}
