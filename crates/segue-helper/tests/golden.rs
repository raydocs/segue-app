//! WFP and NRPT golden sets, plus the invariants each set must keep.
//!
//! Regenerate the files after an intended change with
//! `SEGUE_HELPER_BLESS=1 cargo test -p segue-helper --test golden`, then
//! review the diff: a changed filter key means every machine reinstalls that
//! filter on its next converge.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use segue_helper::nrpt::{self, ObservedNrptRule};
use segue_helper::wfp::{self, PROVIDER_KEY};
use segue_helper::{
    Action, AiLockList, Condition, DnsTarget, FilterSpec, Guid, Lifetime, TunnelIdentity,
};
use serde::Serialize;
use serde_json::Value;

const LUID: u64 = 0x0006_0000_0100_0000;

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/golden")
}

fn list() -> AiLockList {
    AiLockList::parse(&fs::read_to_string(golden_dir().join("ai-lock.txt")).unwrap()).unwrap()
}

fn live() -> TunnelIdentity {
    TunnelIdentity {
        kernel_alive: true,
        published_luid: Some(LUID),
        live_luid: Some(LUID),
    }
}

/// Compares parsed JSON, so a checkout with CRLF line endings still matches.
fn assert_golden<T: Serialize>(name: &str, value: &T) {
    let path = golden_dir().join(name);
    let rendered = serde_json::to_value(value).unwrap();
    if std::env::var_os("SEGUE_HELPER_BLESS").is_some() {
        let mut text = serde_json::to_string_pretty(&rendered).unwrap();
        text.push('\n');
        fs::write(&path, text).unwrap();
    }
    let stored: Value = serde_json::from_str(
        &fs::read_to_string(&path).unwrap_or_else(|_| panic!("{} missing", path.display())),
    )
    .unwrap();
    assert_eq!(rendered, stored, "{name} differs from the golden file");
}

#[test]
fn wfp_golden_sets() {
    let list = list();
    let guard = wfp::expected_filters(true, &list, &TunnelIdentity::default());
    let tunnel = wfp::expected_filters(true, &list, &live());
    assert_golden("wfp-armed-guard.json", &guard);
    assert_golden("wfp-armed-tunnel.json", &tunnel);
    assert!(wfp::expected_filters(false, &list, &live()).is_empty());

    // A stale identity renders exactly the guard set.
    for stale in [
        TunnelIdentity {
            kernel_alive: false,
            ..live()
        },
        TunnelIdentity {
            live_luid: Some(LUID + 1),
            ..live()
        },
        TunnelIdentity {
            published_luid: None,
            ..live()
        },
    ] {
        assert_eq!(wfp::expected_filters(true, &list, &stale), guard);
    }
}

#[test]
fn wfp_invariants() {
    let list = list();
    let filters = wfp::expected_filters(true, &list, &live());

    let keys: BTreeSet<Guid> = filters.iter().map(|f| f.key).collect();
    assert_eq!(keys.len(), filters.len(), "keys are unique");
    assert!(!keys.contains(&PROVIDER_KEY));

    for f in &filters {
        match f.action {
            // No block-all: every block names one AI prefix and nothing else.
            Action::Block => {
                assert_eq!(f.weight, wfp::WEIGHT_AI_BLOCK, "{}", f.tag);
                assert!(!f.hard, "{}", f.tag);
                assert!(
                    matches!(f.conditions.as_slice(), [Condition::RemoteAddress(c)] if list.cidrs().contains(c)),
                    "{}",
                    f.tag
                );
            }
            // Every permit outweighs every block.
            Action::Permit => assert!(f.weight > wfp::WEIGHT_AI_BLOCK, "{}", f.tag),
        }
        assert!(!f.conditions.is_empty(), "{} has no condition", f.tag);
        let is_tunnel = f.tag.starts_with("tunnel-");
        assert_eq!(f.lifetime == Lifetime::Session, is_tunnel, "{}", f.tag);
        assert_eq!(f.hard, f.tag.starts_with("loopback-"), "{}", f.tag);
    }

    // Every durable filter is a persistent and a boot-time pair.
    let durable: Vec<&FilterSpec> = filters
        .iter()
        .filter(|f| f.lifetime != Lifetime::Session)
        .collect();
    let tags: BTreeSet<&str> = durable.iter().map(|f| f.tag.as_str()).collect();
    for tag in &tags {
        let lifetimes: BTreeSet<Lifetime> = durable
            .iter()
            .filter(|f| f.tag == *tag)
            .map(|f| f.lifetime)
            .collect();
        assert_eq!(
            lifetimes,
            BTreeSet::from([Lifetime::Persistent, Lifetime::BootTime]),
            "{tag}"
        );
    }
    let blocks = filters.iter().filter(|f| f.action == Action::Block).count();
    assert_eq!(blocks, 2 * list.cidrs().len());
}

#[test]
fn wfp_keys_follow_content_and_install_comes_before_remove() {
    let list = list();
    let guard = wfp::expected_filters(true, &list, &TunnelIdentity::default());
    let present: BTreeSet<Guid> = guard.iter().map(|f| f.key).collect();

    // Tunnel up: add the two session permits, remove nothing.
    let up = wfp::plan(&wfp::expected_filters(true, &list, &live()), &present);
    assert_eq!(up.install.len(), 2);
    assert!(up.remove.is_empty() && up.ensure_provider && !up.remove_provider);

    // A prefix changes: the new block gets a new key, so it is installed and
    // the old one removed in the same plan, never adopted in place.
    let changed = AiLockList::new(
        list.suffixes().to_vec(),
        vec![
            "160.79.104.0/24".parse().unwrap(),
            list.cidrs()[1],
            list.cidrs()[2],
        ],
    );
    let next = wfp::expected_filters(true, &changed, &TunnelIdentity::default());
    let step = wfp::plan(&next, &present);
    assert_eq!(step.install.len(), 2);
    assert_eq!(step.remove.len(), 2);
    assert!(step.install.iter().all(|f| f.tag == "ai-block-0"));
    assert!(step
        .remove
        .iter()
        .all(|k| !next.iter().any(|f| f.key == *k)));

    // Same content, same keys: a re-render is a no-op plan.
    assert!(wfp::plan(&guard, &present).install.is_empty());
    assert!(wfp::plan(&guard, &present).remove.is_empty());

    // Verify needs the exact set: one extra permit is a mismatch.
    let mut extra = present.clone();
    extra.insert(Guid::derived("stale", b"permit"));
    let mismatch = wfp::verify(&guard, &extra).unwrap_err();
    assert_eq!(mismatch.unexpected.len(), 1);
    assert!(mismatch.missing.is_empty());
    assert!(wfp::verify(&guard, &present).is_ok());

    // Disarm removes every filter under the provider, then the provider.
    let off = wfp::plan(&[], &extra);
    assert_eq!(off.remove.len(), extra.len());
    assert!(off.install.is_empty() && off.remove_provider && !off.ensure_provider);
}

#[derive(Serialize)]
struct RenderedRule<'a> {
    key: &'a str,
    values: Vec<(&'static str, nrpt::RegValue)>,
}

fn rendered(rules: &[nrpt::NrptRule]) -> Vec<RenderedRule<'_>> {
    rules
        .iter()
        .map(|r| RenderedRule {
            key: &r.key,
            values: r.values(),
        })
        .collect()
}

#[test]
fn nrpt_golden_sets() {
    let list = list();
    let guard = nrpt::render(true, &list, DnsTarget::Guard);
    let kernel = nrpt::render(true, &list, DnsTarget::Kernel);
    assert_golden("nrpt-guard.json", &rendered(&guard));
    assert_golden("nrpt-kernel.json", &rendered(&kernel));
    assert!(nrpt::render(false, &list, DnsTarget::Kernel).is_empty());
}

#[test]
fn nrpt_invariants() {
    let list = list();
    let guard = nrpt::render(true, &list, DnsTarget::Guard);
    let kernel = nrpt::render(true, &list, DnsTarget::Kernel);

    // One rule per suffix, apex and dotted, Segue key, no catch-all.
    assert_eq!(guard.len(), list.suffixes().len());
    for (rule, suffix) in guard.iter().zip(list.suffixes()) {
        assert!(nrpt::is_segue_key(&rule.key), "{}", rule.key);
        assert_eq!(rule.names, [format!(".{suffix}"), suffix.clone()]);
        assert!(rule.server.is_loopback());
    }
    assert!(guard
        .iter()
        .flat_map(|r| &r.names)
        .all(|n| n.trim_matches('.').contains('.')));

    // Guard → kernel rewrites each key in place and deletes nothing.
    let observed: Vec<ObservedNrptRule> = guard.iter().map(ObservedNrptRule::of).collect();
    let switch = nrpt::check(&kernel, &observed, 0);
    assert_eq!(switch.plan.write.len(), guard.len());
    assert!(switch.plan.delete.is_empty());
    let keys = |rules: &[nrpt::NrptRule]| rules.iter().map(|r| r.key.clone()).collect::<Vec<_>>();
    assert_eq!(keys(&switch.plan.write), keys(&guard));

    // Read-back of a correct write holds every name.
    assert!(nrpt::check(&guard, &observed, 0).names_held());

    // Disarm deletes Segue keys only; a foreign rule is never touched, and
    // reported only while armed.
    let mut with_foreign = observed.clone();
    with_foreign.push(ObservedNrptRule {
        key: "{6a0e1c52-0000-4000-8000-000000000001}".into(),
        names: vec!["OpenAI.com".into()],
        servers: "192.0.2.53".into(),
        config_options: Some(8),
    });
    let off = nrpt::check(&[], &with_foreign, 0);
    assert_eq!(off.plan.delete, keys(&guard));
    assert_eq!(off.problem, None);
    let armed = nrpt::check(&guard, &with_foreign, 0);
    assert_eq!(armed.problem.map(|c| c.as_str()), Some("nrpt_rule_foreign"));
    assert!(armed.plan.delete.is_empty() && armed.plan.write.is_empty());
    let policy = nrpt::check(&guard, &observed, 3);
    assert_eq!(
        policy.problem.map(|c| c.as_str()),
        Some("nrpt_overridden_by_policy")
    );

    // A key differing only in case is still ours and still matches.
    let mut upper = observed.clone();
    upper[0].key = upper[0].key.to_ascii_uppercase();
    assert!(nrpt::check(&guard, &upper, 0).names_held());
}
