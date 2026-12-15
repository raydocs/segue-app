//! NRPT rules: the counterpart of the macOS `/etc/resolver` files.
//!
//! One rule per armed suffix, under
//! `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`,
//! naming the suffix in its apex and dotted forms (`anthropic.com` and
//! `.anthropic.com`) and one loopback DNS server. The key name carries Segue's
//! GUID prefix, which is the ownership marker: Segue reads, rewrites and
//! deletes only keys with that prefix.
//!
//! NRPT servers have no port, so the guard and the kernel each listen on
//! their own loopback address on port 53. Switching between them rewrites the
//! server value of each rule in place; a rule is never deleted to change it.
//! There is no catch-all rule: other names keep the system's DNS.

use std::net::Ipv4Addr;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::ai_list::{normalize_suffix, AiLockList};
use crate::refusal::RefusalCode;

/// The local NRPT table, relative to `HKEY_LOCAL_MACHINE`.
pub const LOCAL_TABLE: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// The Group Policy NRPT table. When it has rules, Windows ignores the local
/// table.
pub const POLICY_TABLE: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

/// Every Segue rule key starts with this (case-insensitive).
pub const KEY_PREFIX: &str = "{b49cb245-13a2-4cb5-";

/// The service's guard listener: empty NOERROR for armed names, no recursion.
/// With nothing listening the names fail fast instead of leaking.
pub const GUARD_DNS: Ipv4Addr = Ipv4Addr::new(127, 83, 0, 1);
/// The kernel's DNS listener (fake-IP), set in the kernel plan.
pub const KERNEL_DNS: Ipv4Addr = Ipv4Addr::new(127, 83, 0, 2);

/// `ConfigOptions` bit for "use the generic DNS servers below".
pub const CONFIG_OPTIONS_GENERIC_DNS: u32 = 0x8;
pub const RULE_VERSION: u32 = 2;
pub const COMMENT: &str = "managed by segue.ailock";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTarget {
    /// Tunnel down, or the kernel not connected.
    Guard,
    /// Tunnel up and the kernel reports connected.
    Kernel,
}

impl DnsTarget {
    pub fn server(self) -> Ipv4Addr {
        match self {
            DnsTarget::Guard => GUARD_DNS,
            DnsTarget::Kernel => KERNEL_DNS,
        }
    }
}

/// A registry value as the service writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum RegValue {
    #[serde(rename = "REG_SZ")]
    Sz(String),
    #[serde(rename = "REG_MULTI_SZ")]
    MultiSz(Vec<String>),
    #[serde(rename = "REG_DWORD")]
    Dword(u32),
}

/// One NRPT rule key and its values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NrptRule {
    /// Subkey name under [`LOCAL_TABLE`].
    pub key: String,
    pub suffix: String,
    /// The `Name` value: dotted form, then apex.
    pub names: Vec<String>,
    pub server: Ipv4Addr,
}

impl NrptRule {
    fn new(suffix: &str, target: DnsTarget) -> Self {
        Self {
            key: rule_key(suffix),
            suffix: suffix.to_owned(),
            names: vec![format!(".{suffix}"), suffix.to_owned()],
            server: target.server(),
        }
    }

    /// The values to write under the key, in write order.
    pub fn values(&self) -> Vec<(&'static str, RegValue)> {
        vec![
            ("Version", RegValue::Dword(RULE_VERSION)),
            ("Name", RegValue::MultiSz(self.names.clone())),
            ("ConfigOptions", RegValue::Dword(CONFIG_OPTIONS_GENERIC_DNS)),
            ("GenericDNSServers", RegValue::Sz(self.server.to_string())),
            ("IPSECCARestriction", RegValue::Sz(String::new())),
            ("Comment", RegValue::Sz(COMMENT.to_owned())),
        ]
    }
}

/// `{b49cb245-13a2-4cb5-xxxx-xxxxxxxxxxxx}`: the fixed prefix, then 8 bytes
/// of SHA-256 of the suffix. The same suffix always has the same key, so a
/// target switch rewrites one key in place.
pub fn rule_key(suffix: &str) -> String {
    let digest = Sha256::digest(suffix.as_bytes());
    let tail: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("{KEY_PREFIX}{}-{}}}", &tail[..4], &tail[4..])
}

pub fn is_segue_key(key: &str) -> bool {
    key.len() >= KEY_PREFIX.len() && key[..KEY_PREFIX.len()].eq_ignore_ascii_case(KEY_PREFIX)
}

/// The rules Segue must hold. Empty when intent is clear.
pub fn render(armed: bool, list: &AiLockList, target: DnsTarget) -> Vec<NrptRule> {
    if !armed {
        return Vec::new();
    }
    list.suffixes()
        .iter()
        .map(|suffix| NrptRule::new(suffix, target))
        .collect()
}

/// One rule key as the service read it from the local table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObservedNrptRule {
    pub key: String,
    pub names: Vec<String>,
    /// `GenericDNSServers` as stored (semicolon-separated).
    pub servers: String,
    pub config_options: Option<u32>,
}

impl ObservedNrptRule {
    /// What a correct write of `rule` reads back as.
    pub fn of(rule: &NrptRule) -> Self {
        Self {
            key: rule.key.clone(),
            names: rule.names.clone(),
            servers: rule.server.to_string(),
            config_options: Some(CONFIG_OPTIONS_GENERIC_DNS),
        }
    }

    fn matches(&self, rule: &NrptRule) -> bool {
        let mut names: Vec<String> = self.names.iter().map(|n| n.to_ascii_lowercase()).collect();
        let mut wanted = rule.names.clone();
        names.sort();
        wanted.sort();
        names == wanted
            && self.servers.trim() == rule.server.to_string()
            && self.config_options == Some(CONFIG_OPTIONS_GENERIC_DNS)
    }
}

/// The registry writes that turn the observed table into the expected one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NrptPlan {
    /// Keys to create or rewrite in place.
    pub write: Vec<NrptRule>,
    /// Segue keys that are no longer expected.
    pub delete: Vec<String>,
}

/// The read-back of the name layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NrptCheck {
    pub plan: NrptPlan,
    /// A condition Segue cannot write its way out of.
    pub problem: Option<RefusalCode>,
}

impl NrptCheck {
    /// Every armed name is held by a correct Segue rule that Windows obeys.
    pub fn names_held(&self) -> bool {
        self.plan.write.is_empty() && self.plan.delete.is_empty() && self.problem.is_none()
    }
}

/// Compares the expected rules with the local table and the size of the
/// Group Policy table. Keys without Segue's prefix are never written or
/// deleted; one that names an armed suffix is [`RefusalCode::NrptRuleForeign`].
pub fn check(expected: &[NrptRule], local: &[ObservedNrptRule], policy_rules: usize) -> NrptCheck {
    let ours = |key: &str| local.iter().find(|o| o.key.eq_ignore_ascii_case(key));
    let write = expected
        .iter()
        .filter(|rule| !ours(&rule.key).is_some_and(|o| o.matches(rule)))
        .cloned()
        .collect();
    let delete = local
        .iter()
        .filter(|o| is_segue_key(&o.key))
        .filter(|o| !expected.iter().any(|r| r.key.eq_ignore_ascii_case(&o.key)))
        .map(|o| o.key.clone())
        .collect();
    let foreign = local.iter().filter(|o| !is_segue_key(&o.key)).any(|o| {
        o.names.iter().any(|name| {
            normalize_suffix(name).is_some_and(|n| expected.iter().any(|r| r.suffix == n))
        })
    });
    let problem = if expected.is_empty() {
        None
    } else if policy_rules > 0 {
        Some(RefusalCode::NrptOverriddenByPolicy)
    } else if foreign {
        Some(RefusalCode::NrptRuleForeign)
    } else {
        None
    };
    NrptCheck {
        plan: NrptPlan { write, delete },
        problem,
    }
}
