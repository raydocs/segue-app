//! Cross-language contract test: verifies artifacts emitted by the
//! `services/cloud` Worker (`vectors/cloud/`) are admitted by `segue-client`
//! and produce a valid `segue-kernel` `PrepareInput` config.

use std::fs;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use segue_client::{
    admit_catalog, admit_policy, admit_release, admit_ticket, prepare, CatalogError, ExitClass,
    PolicyError, PolicyKeyRef, PrepareInput, ReleaseError, SequenceFloor, TicketError, TrustedKey,
    DEFAULT_TICKET_REFRESH_MARGIN_SECS,
};
use serde::Deserialize;
use serde_json::Value;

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
    revoked_device_id: u64,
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
    assert_eq!(
        config["exits"][0]["fallbacks"],
        serde_json::json!(["la-1#1", "la-1#2"]),
        "the worker's three-carrier node"
    );
    assert_eq!(config["outbounds"]["la-1#1"]["protocol"], "hysteria");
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

/// Flip one bit inside the signed body of an envelope and re-encode it, so the
/// signature no longer covers the bytes. The envelope stays well-formed.
fn tamper_body(envelope: &[u8]) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(envelope).expect("envelope json");
    let body_b64 = value["body"].as_str().expect("body string");
    let mut body = STANDARD.decode(body_b64).expect("decodable body");
    body[0] ^= 0x01;
    value["body"] = Value::String(STANDARD.encode(body));
    serde_json::to_vec(&value).expect("re-encode envelope")
}

#[test]
fn worker_artifacts_fail_closed_on_tamper_rollback_and_wrong_device() {
    let dir = vectors_dir();
    let keys_text = fs::read_to_string(dir.join("keys.json")).expect("read keys.json");
    let keys: KeysFixture = serde_json::from_str(&keys_text).expect("parse keys.json");
    let catalog_bytes = fs::read(dir.join("catalog.envelope.json")).expect("catalog envelope");
    let policy_bytes = fs::read(dir.join("policy.envelope.json")).expect("policy envelope");
    let ticket_text = fs::read_to_string(dir.join("device.ticket")).expect("device.ticket");
    let ticket_bytes = ticket_text.trim().as_bytes();

    let catalog_keys = to_trusted_keys(&keys.catalog_public_keys);
    let policy_keys = to_trusted_keys(&keys.policy_public_keys);
    let ticket_keys = to_trusted_keys(&keys.ticket_public_keys);

    // A body byte flip is a bad signature under the same key, not a parse error.
    assert_eq!(
        admit_catalog(&tamper_body(&catalog_bytes), keys.now, &catalog_keys, None),
        Err(CatalogError::BadSignature)
    );
    assert_eq!(
        admit_policy(
            &tamper_body(&policy_bytes),
            keys.now,
            keys.now,
            &policy_keys,
            None
        ),
        Err(PolicyError::BadSignature)
    );

    // No trusted key, and a key id the Worker never published.
    assert_eq!(
        admit_catalog(&catalog_bytes, keys.now, &[], None),
        Err(CatalogError::NoKey)
    );
    assert_eq!(
        admit_policy(&policy_bytes, keys.now, keys.now, &[], None),
        Err(PolicyError::NoKey)
    );
    let unknown = vec![TrustedKey {
        key_id: 9,
        public_key: catalog_keys[0].public_key,
    }];
    assert_eq!(
        admit_catalog(&catalog_bytes, keys.now, &unknown, None),
        Err(CatalogError::UnknownKey)
    );

    // The committed floor: same revision/version with another digest is a
    // conflict; a newer floor makes the served artifact a rollback.
    let installed_catalog = admit_catalog(&catalog_bytes, keys.now, &catalog_keys, None)
        .expect("admit catalog for floor");
    let same_catalog_floor = SequenceFloor {
        sequence: installed_catalog.revision,
        digest: installed_catalog.digest.clone(),
    };
    assert!(
        admit_catalog(
            &catalog_bytes,
            keys.now,
            &catalog_keys,
            Some(&same_catalog_floor)
        )
        .expect("re-admitting the same catalog is idempotent")
        .idempotent
    );
    let other_catalog_digest = SequenceFloor {
        sequence: installed_catalog.revision,
        digest: "00".repeat(32),
    };
    assert_eq!(
        admit_catalog(
            &catalog_bytes,
            keys.now,
            &catalog_keys,
            Some(&other_catalog_digest)
        ),
        Err(CatalogError::DigestConflict)
    );
    let newer_catalog_floor = SequenceFloor {
        sequence: installed_catalog.revision + 1,
        digest: "00".repeat(32),
    };
    assert_eq!(
        admit_catalog(
            &catalog_bytes,
            keys.now,
            &catalog_keys,
            Some(&newer_catalog_floor)
        ),
        Err(CatalogError::Rollback)
    );

    let installed_policy = admit_policy(&policy_bytes, keys.now, keys.now, &policy_keys, None)
        .expect("admit policy for floor");
    let other_policy_digest = SequenceFloor {
        sequence: installed_policy.version,
        digest: "00".repeat(32),
    };
    assert_eq!(
        admit_policy(
            &policy_bytes,
            keys.now,
            keys.now,
            &policy_keys,
            Some(&other_policy_digest)
        ),
        Err(PolicyError::DigestConflict)
    );
    let newer_policy_floor = SequenceFloor {
        sequence: installed_policy.version + 1,
        digest: "00".repeat(32),
    };
    assert_eq!(
        admit_policy(
            &policy_bytes,
            keys.now,
            keys.now,
            &policy_keys,
            Some(&newer_policy_floor)
        ),
        Err(PolicyError::Rollback)
    );

    // Expiry is decided by the artifact's own window, not by trust.
    assert_eq!(
        admit_catalog(
            &catalog_bytes,
            installed_catalog.expires_at,
            &catalog_keys,
            None
        ),
        Err(CatalogError::Expired)
    );
    assert_eq!(
        admit_policy(
            &policy_bytes,
            installed_policy.expires_at,
            0,
            &policy_keys,
            None
        ),
        Err(PolicyError::Expired)
    );

    // The Worker mints a ticket for one device. A different device (the one the
    // repo's eviction fixture revoked) must be refused, as must a ticket used
    // before its window or after it expires.
    let admitted = admit_ticket(
        ticket_bytes,
        keys.now,
        DEFAULT_TICKET_REFRESH_MARGIN_SECS,
        &ticket_keys,
        None,
        Some(keys.active_device_id),
    )
    .expect("admit ticket");
    assert_eq!(
        admit_ticket(
            ticket_bytes,
            keys.now,
            DEFAULT_TICKET_REFRESH_MARGIN_SECS,
            &ticket_keys,
            None,
            Some(keys.revoked_device_id)
        ),
        Err(TicketError::DeviceMismatch)
    );
    assert_eq!(
        admit_ticket(
            ticket_bytes,
            admitted.view.not_before - 1,
            DEFAULT_TICKET_REFRESH_MARGIN_SECS,
            &ticket_keys,
            None,
            None
        ),
        Err(TicketError::NotYetValid)
    );
    assert_eq!(
        admit_ticket(
            ticket_bytes,
            admitted.view.not_after,
            DEFAULT_TICKET_REFRESH_MARGIN_SECS,
            &ticket_keys,
            None,
            None
        ),
        Err(TicketError::Expired)
    );

    // A ticket older than the installed not_after is a rollback; the same one
    // re-admitted is idempotent.
    let same_ticket_floor = SequenceFloor {
        sequence: admitted.view.not_after,
        digest: admitted.digest.clone(),
    };
    assert!(
        admit_ticket(
            ticket_bytes,
            keys.now,
            DEFAULT_TICKET_REFRESH_MARGIN_SECS,
            &ticket_keys,
            Some(&same_ticket_floor),
            None
        )
        .expect("re-admitting the same ticket is idempotent")
        .view
        .idempotent
    );
    let newer_ticket_floor = SequenceFloor {
        sequence: admitted.view.not_after + 1,
        digest: "00".repeat(32),
    };
    assert_eq!(
        admit_ticket(
            ticket_bytes,
            keys.now,
            DEFAULT_TICKET_REFRESH_MARGIN_SECS,
            &ticket_keys,
            Some(&newer_ticket_floor),
            None
        ),
        Err(TicketError::Rollback)
    );

    // A flipped signature byte is a refusal too.
    let mut raw = ticket_text.trim().to_owned();
    let last = raw.pop().expect("ticket is not empty");
    raw.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(
        admit_ticket(
            raw.as_bytes(),
            keys.now,
            DEFAULT_TICKET_REFRESH_MARGIN_SECS,
            &ticket_keys,
            None,
            None
        ),
        Err(TicketError::BadSignature)
    );
}

#[test]
fn bootstrap_and_revocation_snapshot_match_the_served_artifacts() {
    let dir = vectors_dir();
    let keys: KeysFixture =
        serde_json::from_str(&fs::read_to_string(dir.join("keys.json")).expect("keys.json"))
            .expect("parse keys.json");
    let bootstrap: Value =
        serde_json::from_slice(&fs::read(dir.join("bootstrap.json")).expect("bootstrap.json"))
            .expect("parse bootstrap.json");

    // `/bootstrap` must carry the exact envelope bytes stored beside it, so a
    // client can admit each artifact straight out of the bootstrap response.
    let catalog_env: Value = serde_json::from_slice(
        &fs::read(dir.join("catalog.envelope.json")).expect("catalog envelope"),
    )
    .expect("parse catalog envelope");
    let policy_env: Value = serde_json::from_slice(
        &fs::read(dir.join("policy.envelope.json")).expect("policy envelope"),
    )
    .expect("parse policy envelope");
    assert_eq!(bootstrap["catalog"], catalog_env);
    assert_eq!(bootstrap["policy"], policy_env);
    assert_eq!(Some(keys.now), bootstrap["server_time"].as_u64());
    assert_eq!(
        Some(keys.active_device_id),
        bootstrap["device"]["device_id"].as_u64()
    );

    let ticket_text = fs::read_to_string(dir.join("device.ticket")).expect("device.ticket");
    assert_eq!(
        bootstrap["ticket"].as_str().expect("ticket string"),
        ticket_text.trim()
    );
    assert_eq!(bootstrap["not_before"], bootstrap["server_time"]);

    // The relay revocation snapshot is the text form segue-relay parses:
    // `seq`, `synced_at`, one device id per line, then `end <count>`.
    let snapshot = fs::read_to_string(dir.join("revocations.txt")).expect("revocations.txt");
    let lines: Vec<&str> = snapshot.lines().collect();
    let synced_at = format!("synced_at {}", keys.now);
    assert_eq!(lines.first().copied(), Some("seq 2"));
    assert_eq!(lines.get(1).copied(), Some(synced_at.as_str()));
    let end = lines.last().copied().expect("end trailer");
    let count: usize = end
        .strip_prefix("end ")
        .expect("end trailer")
        .parse()
        .expect("end count");
    assert_eq!(count, lines.len() - 3);
    let ids: Vec<u64> = lines[2..lines.len() - 1]
        .iter()
        .map(|line| line.parse().expect("device id"))
        .collect();
    assert_eq!(ids, vec![keys.revoked_device_id]);
}

#[test]
fn worker_release_feed_is_admitted_under_the_policy_key_and_only_that_context() {
    let dir = vectors_dir();
    let keys: KeysFixture =
        serde_json::from_str(&fs::read_to_string(dir.join("keys.json")).unwrap()).unwrap();
    let policy_keys = to_trusted_keys(&keys.policy_public_keys);
    let release_bytes = fs::read(dir.join("release.envelope.json")).expect("release envelope");

    let release = admit_release(&release_bytes, &policy_keys).expect("Worker release admits");
    assert_eq!(release.build, 42);
    assert_eq!(release.minimum_build, 40);
    assert_eq!(release.version, "0.2.0");
    assert_eq!(release.url, "https://downloads.example.test/Segue-42.zip");
    assert!(release.update_available(41) && !release.update_available(42));

    // The same envelope is not a policy or a catalog.
    assert!(admit_policy(&release_bytes, keys.now, keys.now, &policy_keys, None).is_err());

    let mut tampered: Value = serde_json::from_slice(&release_bytes).unwrap();
    tampered["sig"] = Value::from("A".repeat(86) + "==");
    assert_eq!(
        admit_release(&serde_json::to_vec(&tampered).unwrap(), &policy_keys),
        Err(ReleaseError::BadSignature)
    );
}
