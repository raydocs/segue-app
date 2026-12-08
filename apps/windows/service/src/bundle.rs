//! `install_bundle`: the verified `/bootstrap` artifacts the app hands the
//! service. Same checks and refusal codes as the macOS helper; each file is
//! written to a temp name and renamed over the old one. Installing never
//! disarms; while armed the service restarts the kernel on the new files.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use segue_helper::nrpt::KERNEL_DNS;
use segue_helper::{AiLockList, RefusalCode};
use serde_json::{Map, Value};

use crate::paths::Paths;
use crate::protocol::InstallBundle;

const MAX_KERNEL_CONFIG: usize = 2 * 1024 * 1024;
const MAX_POLICY: usize = 8 * 1024 * 1024;
const MAX_TICKET: usize = 2048;

fn json_object(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && matches!(serde_json::from_str::<Value>(text), Ok(Value::Object(_)))
}

/// The kernel config as the service writes it: the app's object with
/// `dns.listen` set to the kernel's NRPT address, `127.83.0.2:53`. NRPT
/// sends armed names there, so a config that names another address would
/// leave them unanswered; the service's value wins. A `dns` that is not an
/// object is refused.
fn kernel_config(text: &str) -> Result<String, RefusalCode> {
    if text.is_empty() || text.len() > MAX_KERNEL_CONFIG {
        return Err(RefusalCode::BundleKernelConfigInvalid);
    }
    let Ok(Value::Object(mut config)) = serde_json::from_str::<Value>(text) else {
        return Err(RefusalCode::BundleKernelConfigInvalid);
    };
    let dns = config
        .entry("dns")
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(dns) = dns else {
        return Err(RefusalCode::BundleKernelConfigInvalid);
    };
    dns.insert("listen".into(), Value::String(format!("{KERNEL_DNS}:53")));
    serde_json::to_string(&config).map_err(|_| RefusalCode::BundleKernelConfigInvalid)
}

fn ticket_valid(ticket: &str) -> bool {
    !ticket.is_empty()
        && ticket.len() <= MAX_TICKET
        && ticket.starts_with("SGT1.")
        && ticket.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Validates every part before writing any of them.
pub fn install(paths: &Paths, request: &InstallBundle) -> Result<(), RefusalCode> {
    let kernel = kernel_config(&request.kernel_config_json)?;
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
        .and_then(|()| write_atomic(&paths.kernel_config(), &kernel))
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
        let written: Value =
            serde_json::from_str(&fs::read_to_string(paths.kernel_config()).unwrap()).unwrap();
        assert_eq!(written["exits"], serde_json::json!([]));
        assert_eq!(written["dns"]["listen"], "127.83.0.2:53");
        assert!(fs::read_to_string(paths.ai_lock_extra())
            .unwrap()
            .contains("192.0.2.0/24"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn kernel_dns_listens_on_the_nrpt_kernel_address() {
        let config: Value = serde_json::from_str(
            &kernel_config(
                r#"{"dns":{"listen":"127.0.0.1:5353","upstream":["192.0.2.53"]},"x":1}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            config["dns"]["listen"], "127.83.0.2:53",
            "the app's value is replaced"
        );
        assert_eq!(
            config["dns"]["upstream"][0], "192.0.2.53",
            "other dns keys kept"
        );
        assert_eq!(config["x"], 1);
        assert_eq!(
            kernel_config(r#"{"dns":"127.0.0.1"}"#),
            Err(RefusalCode::BundleKernelConfigInvalid)
        );
    }
}
