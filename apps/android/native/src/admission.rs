use super::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use segue_client::{
    admit_catalog, admit_policy, admit_ticket, prepare, ExitClass, PolicyKeyRef, PrepareInput,
    SequenceFloor, TrustedKey,
};
use segue_kernel::config::KernelConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::{fs::OpenOptionsExt, io::AsRawFd},
    path::PathBuf,
};

#[derive(Deserialize)]
struct Key {
    key_id: u32,
    public_key: String,
}

fn keys(raw: &[Key]) -> Result<Vec<TrustedKey>> {
    raw.iter()
        .map(|k| {
            Ok(TrustedKey {
                key_id: k.key_id,
                public_key: STANDARD
                    .decode(&k.public_key)?
                    .try_into()
                    .map_err(|_| "key length")?,
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct Trust {
    catalog_public_keys: Vec<Key>,
    policy_public_keys: Vec<Key>,
    ticket_public_keys: Vec<Key>,
}

#[derive(Deserialize)]
struct Bootstrap {
    device: Device,
    server_time: u64,
    catalog: Value,
    policy: Value,
    ticket: String,
}

#[derive(Deserialize)]
struct Device {
    device_id: u64,
    install_id: String,
    platform: String,
}

#[derive(Deserialize)]
struct Input {
    trust: Trust,
    bootstrap: Bootstrap,
    installation: String,
    device: u64,
    account: u64,
    floors: Option<[(u64, String); 3]>,
    directory: PathBuf,
    exit: String,
    v4: String,
    v6: String,
    mtu: usize,
    resolvers: Vec<String>,
}

pub struct Plan {
    pub view: Value,
    pub until: u64,
    pub exit: String,
    pub v4: String,
    pub v6: String,
    pub mtu: usize,
    directory: PathBuf,
    input: PrepareInput,
    ticket: String,
    policy: Vec<u8>,
}

pub fn verify(data: &[u8], now: u64) -> Result<Plan> {
    let req: Input = serde_json::from_slice(data)?;
    let b = req.bootstrap;
    let t = req.trust;
    if b.device.device_id != req.device
        || b.device.install_id != req.installation
        || b.device.platform != "android"
    {
        return Err("wrong installation".into());
    }
    let now = now.max(b.server_time);
    let floors = req
        .floors
        .map(|items| items.map(|(sequence, digest)| SequenceFloor { sequence, digest }));
    let floor = |i: usize| floors.as_ref().map(|f| &f[i]);
    let catalog = admit_catalog(
        &serde_json::to_vec(&b.catalog)?,
        now,
        &keys(&t.catalog_public_keys)?,
        floor(0),
    )?;
    let policy = admit_policy(
        &serde_json::to_vec(&b.policy)?,
        now,
        b.server_time,
        &keys(&t.policy_public_keys)?,
        floor(1),
    )?;
    let ticket = admit_ticket(
        b.ticket.as_bytes(),
        now,
        0,
        &keys(&t.ticket_public_keys)?,
        floor(2),
        Some(req.device),
    )?;
    if ticket.view.account_id != req.account
        || ![ExitClass::Ai, ExitClass::Overseas]
            .iter()
            .all(|c| ticket.view.exit_classes.contains(c))
    {
        return Err("wrong entitlement".into());
    }
    let until = ticket
        .view
        .not_after
        .min(catalog.expires_at)
        .min(policy.view.expires_at.ok_or("expiry")?);
    if now >= until {
        return Err("expired bootstrap".into());
    }
    let view = json!({"nodes": catalog.exits, "until": until, "floors": [
        [catalog.revision,catalog.digest], [policy.version,policy.digest], [ticket.view.not_after,ticket.digest]]});
    let input = PrepareInput {
        listen: "127.0.0.1:1080".into(),
        dns_listen: "127.0.0.1:5353".into(),
        dns_domestic: req.resolvers,
        nodes: catalog.nodes,
        ai_route: catalog.ai_route,
        public_keys: t
            .policy_public_keys
            .into_iter()
            .map(|k| PolicyKeyRef {
                key_id: k.key_id,
                public_key: k.public_key,
            })
            .collect(),
        policy_bundle_path: "candidate".into(),
        policy_installed_path: "installed".into(),
        ticket_path: String::new(),
        fake_ip_state: "bindings".into(),
        control_listen: None,
        control_token_file: None,
        enable_tun: false,
    };
    Ok(Plan {
        view,
        input,
        until,
        directory: req.directory,
        exit: req.exit,
        ticket: b.ticket,
        policy: policy.bytes,
        v4: req.v4,
        v6: req.v6,
        mtu: req.mtu,
    })
}

impl Plan {
    pub fn kernel(&self) -> Result<KernelConfig> {
        let mut input = self.input.clone();
        // Both routes share one ticket snapshot. Unlink before writing the bearer, even on crash.
        let path = self.directory.join("ticket");
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        fs::remove_file(path)?;
        file.write_all(self.ticket.as_bytes())?;
        input.ticket_path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let plan = prepare(&input)?;
        fs::write(self.directory.join("candidate"), &self.policy)?;
        let config = KernelConfig::parse_in(&plan.config_json, &self.directory)?;
        let status = config.policy.status();
        if status.source != "signed"
            || !status.valid
            || status.version != self.view["floors"][1][0].as_u64()
        {
            return Err("policy rejected".into());
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_bootstrap_binds_every_signed_artifact_to_the_session() {
        let keys: Value = serde_json::from_str(include_str!(
            "../../../../crates/segue-client/vectors/cloud/keys.json"
        ))
        .unwrap();
        let mut bundle: Value = serde_json::from_str(include_str!(
            "../../../../crates/segue-client/vectors/cloud/bootstrap.json"
        ))
        .unwrap();
        bundle["device"]["platform"] = json!("android");
        let now = keys["now"].as_u64().unwrap();
        let mut data = json!({
            "installation": bundle["device"]["install_id"], "device": keys["active_device_id"],
            "account": keys["account_id"], "trust": keys, "bootstrap": bundle,
            "directory": ".", "exit": "auto", "resolvers": [], "mtu": 1500, "v4": "192.0.2.1", "v6": "2001:db8::1"
        });
        let admit = |v: &Value, t| verify(&serde_json::to_vec(v).unwrap(), t);
        let plan = admit(&data, now).unwrap();
        data["floors"] = plan.view["floors"].clone();
        assert!(admit(&data, now).is_ok());
        assert!(admit(&data, plan.until).is_err());
        for i in 0..3 {
            let mut rollback = data.clone();
            rollback["floors"][i][0] = json!(rollback["floors"][i][0].as_u64().unwrap() + 1);
            assert!(admit(&rollback, now).is_err());
        }
        for (path, bad) in [
            ("/installation", json!("other")),
            ("/account", json!(99)),
            ("/device", json!(99)),
            ("/bootstrap/device/platform", json!("macos")),
            ("/bootstrap/ticket", json!("invalid")),
            ("/bootstrap/catalog/sig", json!("AA==")),
            ("/bootstrap/policy/sig", json!("AA==")),
        ] {
            let mut tampered = data.clone();
            *tampered.pointer_mut(path).unwrap() = bad;
            assert!(admit(&tampered, now).is_err(), "{path}");
        }
    }
}
