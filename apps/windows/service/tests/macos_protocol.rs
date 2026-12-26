//! The pipe speaks the macOS helper's envelopes. These tests read the Swift
//! fixtures in place and fail when the two drift.

use std::path::PathBuf;

use segue_helper::RefusalCode;
use segue_service::protocol::{
    decode_release_request, decode_request, error_reply, EgressTransport, Request,
};
use serde_json::Value;

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../macos/Tests/SegueKitTests/Fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn macos_requests_decode() {
    let Ok(Request::Arm(arm)) = decode_request(&fixture("helper-arm.json")) else {
        panic!("arm");
    };
    assert_eq!(arm.generation, 4);
    assert_eq!(arm.egress[0].port, 443);
    assert_eq!(arm.egress[0].transport, EgressTransport::Tcp);
    assert_eq!(arm.egress[1].transport, EgressTransport::Udp);
    let Ok(Request::Disarm(disarm)) = decode_request(&fixture("helper-disarm.json")) else {
        panic!("disarm");
    };
    assert_eq!(disarm.generation, 4);
    assert_eq!(
        decode_request(&fixture("helper-status-read.json")),
        Ok(Request::StatusRead)
    );
    assert_eq!(
        decode_request(&fixture("helper-version-2.json")),
        Err(RefusalCode::UnsupportedVersion)
    );
}

#[test]
fn shapes_the_swift_decoder_rejects_are_malformed_here() {
    for bad in [
        r#"{"version":1,"kind":"status_read","arm":{}}"#,
        r#"{"version":1,"kind":"arm"}"#,
        r#"{"version":1,"kind":"status"}"#,
        r#"{"version":1,"kind":"nope"}"#,
        r#"{"kind":"status_read"}"#,
        r#"{"version":"1","kind":"status_read"}"#,
        r#"[1]"#,
    ] {
        assert_eq!(
            decode_request(bad.as_bytes()),
            Err(RefusalCode::Malformed),
            "{bad}"
        );
    }
    let wrong_schema = String::from_utf8(fixture("helper-disarm.json"))
        .unwrap()
        .replace("\"schemaVersion\": 1", "\"schemaVersion\": 2");
    assert_eq!(
        decode_request(wrong_schema.as_bytes()),
        Err(RefusalCode::UnsupportedVersion)
    );
    assert_eq!(
        decode_release_request(br#"{"version":1,"kind":"restore"}"#),
        Ok(())
    );
    assert!(decode_release_request(br#"{"version":1,"kind":"status_read"}"#).is_err());
}

/// Every key the macOS status fixture carries, with the same JSON type, is
/// in what the Windows service sends.
#[test]
fn status_reply_has_the_macos_keys() {
    let mac: Value = serde_json::from_slice(&fixture("helper-status.json")).unwrap();
    let ours = windows_status();
    for (key, value) in mac["status"].as_object().unwrap() {
        if key == "tun_interface" {
            continue; // a utun name; Windows reports `tun_luid` instead.
        }
        let theirs = &ours["status"][key];
        assert!(!theirs.is_null() || value.is_null(), "missing {key}");
        if !value.is_null() {
            assert_eq!(
                std::mem::discriminant(value),
                std::mem::discriminant(theirs),
                "{key}"
            );
        }
    }
    assert!(ours["status"]
        .as_object()
        .unwrap()
        .contains_key("last_error"));
    let err: Value = serde_json::from_slice(&error_reply(RefusalCode::Unauthorized, "x")).unwrap();
    assert_eq!(err["kind"], "error");
    assert_eq!(err["error"]["code"], "unauthorized");
}

fn windows_status() -> Value {
    use segue_service::protocol::{
        status_reply, KernelReport, ProcessReport, StatusBody, StatusEvidence,
    };
    let body = StatusBody {
        armed: true,
        generation: 4,
        held: true,
        rules_digest: "abc".into(),
        evidence: StatusEvidence {
            tcp_proof_ms: Some(12),
            dns_readback: true,
        },
        last_error: None,
        ai_layer: segue_helper::AiLayer::Tunnel,
        helper: ProcessReport {
            state: "running".into(),
        },
        kernel: KernelReport {
            state: "running".into(),
            pid: Some(4),
            last_exit: None,
            last_stderr: None,
        },
        guard_listening: true,
        dns_mode: segue_helper::DnsMode::Kernel,
        ai_list_error: None,
        kernel_status_json: None,
        filters_exact: true,
        names_held: true,
        tun_luid: Some(1),
        build: Some("42".into()),
        conflicts: Vec::new(),
    };
    serde_json::from_slice(&status_reply(&body)).unwrap()
}
