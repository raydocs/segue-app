//! The macOS helper is the contract. These tests read its Swift sources and
//! JSON fixtures in place under `apps/macos` and fail when the two drift.

use std::fs;
use std::path::PathBuf;

use segue_helper::{
    AiLockList, ArmIntent, ArmRequest, DisarmReason, DisarmRequest, FailureReason, FailureStage,
    RefusalCode, StatusError,
};
use serde_json::Value;

fn macos(path: &str) -> String {
    let full = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../apps/macos")
        .join(path);
    fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

/// The body of `enum <name> {` up to its closing brace at the same indent.
fn swift_enum<'a>(source: &'a str, name: &str) -> &'a str {
    let header = format!("enum {name}");
    let start = source
        .find(&header)
        .unwrap_or_else(|| panic!("{name} not found"));
    let body = &source[start..];
    let open = body.find('{').unwrap() + 1;
    let mut depth = 1;
    for (i, ch) in body[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &body[open..open + i];
                }
            }
            _ => {}
        }
    }
    panic!("{name} is not closed")
}

fn quoted(line: &str) -> Option<String> {
    let start = line.find('"')? + 1;
    let end = start + line[start..].find('"')?;
    Some(line[start..end].to_owned())
}

/// `public static let x = "y"` values, in order.
fn static_strings(body: &str) -> Vec<String> {
    body.lines()
        .map(str::trim)
        .filter(|l| l.starts_with("public static let ") && !l.contains('['))
        .filter_map(quoted)
        .collect()
}

/// `case x = "y"` or `case x` raw values, in order.
fn case_values(body: &str) -> Vec<String> {
    body.lines()
        .map(str::trim)
        .filter_map(|l| l.strip_prefix("case "))
        .filter_map(|rest| {
            let (name, raw) = match rest.split_once(" = ") {
                Some((name, raw)) => (name, Some(raw)),
                None => (rest, None),
            };
            if !name.chars().all(|c| c.is_ascii_alphanumeric()) {
                return None; // a `switch` arm inside a method, not a declaration
            }
            match raw {
                Some(raw) => quoted(raw),
                None => Some(name.to_owned()),
            }
        })
        .collect()
}

#[test]
fn refusal_codes_match_helper_error_code() {
    let source = macos("Sources/SegueHelperProtocol/HelperProtocol.swift");
    let mac = static_strings(swift_enum(&source, "HelperErrorCode"));
    let ours: Vec<&str> = RefusalCode::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(mac.len(), RefusalCode::SHARED_WITH_MACOS);
    assert_eq!(ours[..mac.len()], mac);
    let mut unique = ours.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), ours.len(), "codes are unique");
    for code in RefusalCode::ALL {
        assert_eq!(code.as_str().parse::<RefusalCode>(), Ok(*code));
    }
}

#[test]
fn status_errors_match_helper_status_error() {
    let source = macos("Sources/SegueHelperProtocol/HelperProtocol.swift");
    let mac = static_strings(swift_enum(&source, "HelperStatusError"));
    let ours = [
        StatusError::KernelFailed,
        StatusError::KernelReconnectTimeout,
    ]
    .map(|e| e.as_str());
    assert_eq!(mac, ours);
}

#[test]
fn failure_stages_and_reasons_extend_the_macos_sets() {
    let source = macos("Sources/SegueHelperCore/LastFailure.swift");
    let stages = case_values(swift_enum(&source, "FailureStage"));
    let ours: Vec<&str> = FailureStage::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(ours, stages);

    let reasons = case_values(swift_enum(&source, "FailureReason"));
    let ours: Vec<&str> = FailureReason::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        ours[..reasons.len()],
        reasons,
        "macOS reasons first, same order"
    );
}

#[test]
fn arm_and_disarm_fixtures_decode_into_the_fence_fields() {
    let arm: Value =
        serde_json::from_str(&macos("Tests/SegueKitTests/Fixtures/helper-arm.json")).unwrap();
    let arm: ArmRequest = serde_json::from_value(arm["arm"].clone()).unwrap();
    assert_eq!(
        arm,
        ArmRequest {
            generation: 4,
            intent: ArmIntent::UserConnect
        }
    );

    let disarm: Value =
        serde_json::from_str(&macos("Tests/SegueKitTests/Fixtures/helper-disarm.json")).unwrap();
    let disarm: DisarmRequest = serde_json::from_value(disarm["disarm"].clone()).unwrap();
    assert_eq!(
        disarm,
        DisarmRequest {
            generation: 4,
            intent: DisarmReason::UserDisconnect
        }
    );

    // The status fixture's `armed`/`generation` are the intent file's fields.
    let status: Value =
        serde_json::from_str(&macos("Tests/SegueKitTests/Fixtures/helper-status.json")).unwrap();
    assert_eq!(status["status"]["generation"], 4);
    assert_eq!(status["status"]["armed"], true);
}

/// The full built-in list the macOS tests carry parses here and renders one
/// NRPT rule per suffix and a persistent and boot-time block per prefix.
#[test]
fn macos_ai_list_fixture_renders() {
    let list = AiLockList::parse(&macos("Tests/SegueAILayerTests/Fixtures/ai-lock.txt")).unwrap();
    assert!(list.suffixes().len() >= 42, "{}", list.suffixes().len());
    assert_eq!(list.cidrs().len(), 3);
    let rules = segue_helper::nrpt::render(true, &list, segue_helper::DnsTarget::Guard);
    assert_eq!(rules.len(), list.suffixes().len());
    let filters =
        segue_helper::wfp::expected_filters(true, &list, &segue_helper::TunnelIdentity::default());
    let blocks = filters
        .iter()
        .filter(|f| f.action == segue_helper::Action::Block)
        .count();
    assert_eq!(blocks, 6);
}
