//! Cross-language contract test: verifies artifacts emitted by the
//! `services/cloud` Worker (`vectors/cloud/`) are admitted by `segue-client`
//! and produce a valid `segue-kernel` `PrepareInput` config.

use std::fs;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use segue_client::{
    admit_catalog, admit_policy, admit_ticket, prepare, ExitClass, PolicyKeyRef, PrepareInput,
    TrustedKey, DEFAULT_TICKET_REFRESH_MARGIN_SECS,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct KeyJson {
    key_id: u32,
    public_key: String,
}

#[derive(Deserialize)]
struct KeysFixture {
    catalog_public_keys: Vec<KeyJson>,
    policy_public_keys: Vec<KeyJson>,
    ticket_public_keys: Vec<KeyJson>,
    now: u64,
    active_device_id: u64,
    account_id: u64,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/cloud")
}

fn to_trusted_keys(raw: &[KeyJson]) -> Vec<TrustedKey> {
    raw.iter()
        .map(|entry| {
            let decoded = STANDARD
                .decode(entry.public_key.trim())
                .expect("valid base64 key in fixture");
            let public_key: [u8; 32] = decoded.try_into().expect("32-byte Ed25519 key");
            TrustedKey {
                key_id: entry.key_id,
                public_key,
            }
        })
        .collect()
}

#[test]
fn worker_generated_artifacts_pass_segue_client_admission_and_prepare() {
    let dir = vectors_dir();
    let keys_text = fs::read_to_string(dir.join("keys.json")).expect("read keys.json");
    let keys: KeysFixture = serde_json::from_str(&keys_text).expect("parse keys.json");

    let catalog_bytes = fs::read(dir.join("catalog.envelope.json")).expect("catalog envelope");
    let policy_bytes = fs::read(dir.join("policy.envelope.json")).expect("policy envelope");
    let ticket_text = fs::read_to_string(dir.join("device.ticket")).expect("device.ticket");

    let catalog_keys = to_trusted_keys(&keys.catalog_public_keys);
    let policy_keys = to_trusted_keys(&keys.policy_public_keys);
    let ticket_keys = to_trusted_keys(&keys.ticket_public_keys);

    let installed_catalog = admit_catalog(&catalog_bytes, keys.now, &catalog_keys, None)
        .expect("segue-client must admit Worker catalog");
    assert_eq!(installed_catalog.revision, 12);
    assert_eq!(installed_catalog.ai_route, "ai");
    assert_eq!(installed_catalog.nodes.len(), 1);
    assert_eq!(installed_catalog.nodes[0].name, "la-1");

    let installed_policy = admit_policy(&policy_bytes, keys.now, keys.now, &policy_keys, None)
        .expect("segue-client must admit Worker policy");
    assert_eq!(installed_policy.version, 1);

    let admitted_ticket = admit_ticket(
        ticket_text.trim().as_bytes(),
        keys.now,
        DEFAULT_TICKET_REFRESH_MARGIN_SECS,
        &ticket_keys,
        None,
        Some(keys.active_device_id),
    )
    .expect("segue-client must admit Worker SGT1 ticket");
    assert_eq!(admitted_ticket.view.device_id, keys.active_device_id);
    assert_eq!(admitted_ticket.view.account_id, keys.account_id);
    assert_eq!(admitted_ticket.view.plan, "beta");
    assert_eq!(
        admitted_ticket.view.exit_classes,
        vec![ExitClass::Overseas, ExitClass::Ai]
    );

    let plan = prepare(&PrepareInput {
        listen: "127.0.0.1:1080".to_owned(),
        dns_listen: "127.0.0.1:5353".to_owned(),
        dns_domestic: vec!["223.5.5.5:53".to_owned()],
        nodes: installed_catalog.nodes.clone(),
        policy_bundle_path: "/var/db/segue/policy.bundle".to_owned(),
        policy_installed_path: "/var/db/segue/policy.installed".to_owned(),
        public_keys: keys
            .policy_public_keys
            .iter()
            .map(|k| PolicyKeyRef {
                key_id: k.key_id,
                public_key: k.public_key.clone(),
            })
            .collect(),
        ticket_path: "/var/db/segue/device.ticket".to_owned(),
        ai_route: installed_catalog.ai_route.clone(),
        control_listen: Some("127.0.0.1:9090".to_owned()),
        control_token_file: Some("/var/db/segue/control.token".to_owned()),
        fake_ip_state: "/var/db/segue/fakeip.state".to_owned(),
        enable_tun: false,
    })
    .expect("prepare kernel config from Worker catalog");

    let config: serde_json::Value =
        serde_json::from_str(&plan.config_json).expect("valid kernel config json");
    assert_eq!(config["policy"]["ai_route"], "ai");
    assert_eq!(config["exits"][0]["name"], "la-1");
    assert_eq!(config["segue"]["overseas"]["exit_class"], "overseas");
    assert_eq!(config["segue"]["ai"]["exit_class"], "ai");
    assert!(config.get("tun").is_none());

    let tun_plan = prepare(&PrepareInput {
        listen: "127.0.0.1:1080".to_owned(),
        dns_listen: "127.0.0.1:15353".to_owned(),
        dns_domestic: vec!["223.5.5.5:53".to_owned()],
        nodes: installed_catalog.nodes,
        policy_bundle_path: "policy.bundle".to_owned(),
        policy_installed_path: "policy.installed".to_owned(),
        public_keys: keys
            .policy_public_keys
            .iter()
            .map(|k| PolicyKeyRef {
                key_id: k.key_id,
                public_key: k.public_key.clone(),
            })
            .collect(),
        ticket_path: "device.ticket".to_owned(),
        ai_route: installed_catalog.ai_route,
        control_listen: Some("127.0.0.1:0".to_owned()),
        control_token_file: Some("control.json".to_owned()),
        fake_ip_state: "fakeip.state".to_owned(),
        enable_tun: true,
    })
    .expect("prepare kernel config with tun enabled");
    let tun_config: serde_json::Value =
        serde_json::from_str(&tun_plan.config_json).expect("valid tun kernel config json");
    assert_eq!(tun_config["tun"], serde_json::json!({}));
}
