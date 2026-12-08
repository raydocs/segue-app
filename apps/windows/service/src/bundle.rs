//! `install_bundle`: the verified `/bootstrap` artifacts the app hands the
//! service. Same checks and refusal codes as the macOS helper; each file is
//! written to a temp name and renamed over the old one. Installing never
//! disarms; while armed the service restarts the kernel on the new files.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use segue_helper::{AiLockList, RefusalCode};

use crate::paths::Paths;
use crate::protocol::InstallBundle;

const MAX_KERNEL_CONFIG: usize = 2 * 1024 * 1024;
const MAX_POLICY: usize = 8 * 1024 * 1024;
const MAX_TICKET: usize = 2048;

fn json_object(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && matches!(
            serde_json::from_str::<serde_json::Value>(text),
            Ok(serde_json::Value::Object(_))
        )
}

fn ticket_valid(ticket: &str) -> bool {
    !ticket.is_empty()
        && ticket.len() <= MAX_TICKET
        && ticket.starts_with("SGT1.")
        && ticket.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Validates every part before writing any of them.
pub fn install(paths: &Paths, request: &InstallBundle) -> Result<(), RefusalCode> {
    if !json_object(&request.kernel_config_json, MAX_KERNEL_CONFIG) {
        return Err(RefusalCode::BundleKernelConfigInvalid);
    }
    if !json_object(&request.policy_bundle_json, MAX_POLICY) {
        return Err(RefusalCode::BundlePolicyInvalid);
    }
    if !ticket_valid(&request.device_ticket) {
        return Err(RefusalCode::BundleTicketInvalid);
    }
    if AiLockList::parse(&request.ai_lock_extra_text).is_err() {
        return Err(RefusalCode::BundleAiListInvalid);
    }
    let config = paths.config_dir();
    let written = fs::create_dir_all(&config)
        .and_then(|()| write_atomic(&config.join("policy.bundle"), &request.policy_bundle_json))
        .and_then(|()| write_atomic(&config.join("device.ticket"), &request.device_ticket))
        .and_then(|()| write_atomic(&paths.kernel_config(), &request.kernel_config_json))
        .and_then(|()| write_atomic(&paths.ai_lock_extra(), &request.ai_lock_extra_text));
    written.map_err(|_| RefusalCode::BundleWriteFailed)
}

fn write_atomic(path: &Path, text: &str) -> io::Result<()> {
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
    use super::*;

    fn request() -> InstallBundle {
        InstallBundle {
            schema_version: 1,
            kernel_config_json: r#"{"exits":[]}"#.into(),
            policy_bundle_json: r#"{"v":1}"#.into(),
            device_ticket: "SGT1.abc".into(),
            ai_lock_extra_text: "suffix example.com\ncidr 192.0.2.0/24\n".into(),
        }
    }

    #[test]
    fn refuses_each_bad_part_and_writes_nothing() {
        let dir = std::env::temp_dir().join(format!("segue-bundle-{}", std::process::id()));
        let paths = Paths::new(&dir, &dir);
        type Spoil = fn(&mut InstallBundle);
        let cases: [(Spoil, RefusalCode); 5] = [
            (
                |r| r.kernel_config_json = "[]".into(),
                RefusalCode::BundleKernelConfigInvalid,
            ),
            (
                |r| r.policy_bundle_json = String::new(),
                RefusalCode::BundlePolicyInvalid,
            ),
            (
                |r| r.device_ticket = "SGT1.a b".into(),
                RefusalCode::BundleTicketInvalid,
            ),
            (
                |r| r.device_ticket = "SGT2.ab".into(),
                RefusalCode::BundleTicketInvalid,
            ),
            (
                |r| r.ai_lock_extra_text = "cidr 192.0.2.1/24".into(),
                RefusalCode::BundleAiListInvalid,
            ),
        ];
        for (spoil, code) in cases {
            let mut bad = request();
            spoil(&mut bad);
            assert_eq!(install(&paths, &bad), Err(code));
        }
        assert!(!dir.exists());
        install(&paths, &request()).unwrap();
        assert_eq!(
            fs::read_to_string(paths.kernel_config()).unwrap(),
            r#"{"exits":[]}"#
        );
        assert!(fs::read_to_string(paths.ai_lock_extra())
            .unwrap()
            .contains("192.0.2.0/24"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
