//! The WFP rule model: the counterpart of the macOS `segue.ailock` PF anchor.
//!
//! Segue owns one provider and one sublayer and adds filters at
//! `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` only:
//!
//! | Filter | Weight | Lifetime |
//! | --- | --- | --- |
//! | loopback permit, hard | 8 | persistent + boot-time |
//! | tunnel permit on the WinTun LUID | 8 | session, only while the kernel's identity is live |
//! | DHCP and NDP permits | 7 | persistent + boot-time |
//! | one block per AI CIDR | 1 | persistent + boot-time |
//!
//! There is no block-all: everything else passes by omission. A "persistent +
//! boot-time" filter is two WFP objects, one per lifetime, each with its own
//! key.
//!
//! Filter keys are derived from the filter's whole content (layer, weight,
//! action, lifetime, conditions). A filter whose content changes therefore
//! gets a new key, and the install plan adds it before it removes the old one
//! in the same transaction. No key namespace has to be bumped by hand, so a
//! changed condition can never be mistaken for the filter already installed.
//!
//! `held` needs the exact set: the filters enumerated under
//! [`PROVIDER_KEY`] must equal the expected set, since one stale permit beside
//! the right filters would keep an escape path open.
//!
//! This module has no Windows types. Conditions follow WFP's rule: conditions
//! on the same field are ORed, conditions on different fields are ANDed.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::ai_list::{AiLockList, Cidr};
use crate::guid::Guid;

/// Segue's WFP provider. Every Segue filter and the sublayer name it.
pub const PROVIDER_KEY: Guid = Guid::from_u128(0x99084a9a_c7f7_47e3_8eb8_39f7b9c90461);
/// Segue's sublayer. The filter weights below order filters inside it.
pub const SUBLAYER_KEY: Guid = Guid::from_u128(0xe7d97929_36b1_49fa_817b_276e30fb8466);
/// The sublayer's weight among other providers' sublayers. Confirmed on the
/// Windows VM in lane W3.
pub const SUBLAYER_WEIGHT: u16 = 0x8000;

pub const WEIGHT_LOOPBACK: u8 = 8;
pub const WEIGHT_TUNNEL: u8 = 8;
pub const WEIGHT_LINK_LOCAL: u8 = 7;
pub const WEIGHT_AI_BLOCK: u8 = 1;

const KEY_DOMAIN: &str = "segue.wfp.filter";

const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V4`
    AleAuthConnectV4,
    /// `FWPM_LAYER_ALE_AUTH_CONNECT_V6`
    AleAuthConnectV6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Permit,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifetime {
    /// `FWPM_FILTER_FLAG_PERSISTENT`: kept by BFE across reboots.
    Persistent,
    /// `FWPM_FILTER_FLAG_BOOTTIME`: enforced from boot until BFE starts.
    BootTime,
    /// Neither flag, added in the service's dynamic session: gone when the
    /// service's engine handle closes.
    Session,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    /// `FWPM_CONDITION_FLAGS` has `FWP_CONDITION_FLAG_IS_LOOPBACK`.
    Loopback,
    /// `FWPM_CONDITION_IP_LOCAL_INTERFACE` equals this `NET_LUID` value.
    LocalInterface(u64),
    /// `FWPM_CONDITION_IP_REMOTE_ADDRESS` in this prefix.
    RemoteAddress(Cidr),
    /// `FWPM_CONDITION_IP_PROTOCOL`.
    Protocol(u8),
    /// `FWPM_CONDITION_IP_LOCAL_PORT`.
    LocalPort(u16),
    /// `FWPM_CONDITION_IP_REMOTE_PORT`.
    RemotePort(u16),
    /// `FWPM_CONDITION_ICMP_TYPE`.
    IcmpType(u8),
}

/// One WFP filter object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FilterSpec {
    pub key: Guid,
    /// Stable, human-readable name; also the filter's display name.
    pub tag: String,
    pub layer: Layer,
    pub action: Action,
    pub weight: u8,
    /// `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`: a lower-priority sublayer
    /// cannot override this permit.
    pub hard: bool,
    pub lifetime: Lifetime,
    pub conditions: Vec<Condition>,
}

impl FilterSpec {
    fn new(
        tag: String,
        layer: Layer,
        action: Action,
        weight: u8,
        hard: bool,
        lifetime: Lifetime,
        conditions: Vec<Condition>,
    ) -> Self {
        #[derive(Serialize)]
        struct Content<'a> {
            layer: Layer,
            action: Action,
            weight: u8,
            hard: bool,
            lifetime: Lifetime,
            conditions: &'a [Condition],
        }
        let content = serde_json::to_vec(&Content {
            layer,
            action,
            weight,
            hard,
            lifetime,
            conditions: &conditions,
        })
        .expect("filter content serializes");
        Self {
            key: Guid::derived(KEY_DOMAIN, &content),
            tag,
            layer,
            action,
            weight,
            hard,
            lifetime,
            conditions,
        }
    }
}

/// What the service knows about the tunnel when it renders. The tunnel
/// permit exists only while the supervised kernel process is alive and the
/// adapter LUID it published is the live adapter's LUID. A `NET_LUID`'s index
/// is reused, so a permit on a stale LUID could open whatever device gets it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunnelIdentity {
    pub kernel_alive: bool,
    /// The LUID the kernel reported on its control API.
    pub published_luid: Option<u64>,
    /// The LUID of the Segue WinTun adapter as the service reads it now.
    pub live_luid: Option<u64>,
}

impl TunnelIdentity {
    /// The LUID the tunnel permit may name, or `None` when it must be absent.
    pub fn permitted_luid(&self) -> Option<u64> {
        match (self.kernel_alive, self.published_luid, self.live_luid) {
            (true, Some(published), Some(live)) if published == live => Some(live),
            _ => None,
        }
    }
}

const BOTH_FAMILIES: [(Layer, &str); 2] = [
    (Layer::AleAuthConnectV4, "v4"),
    (Layer::AleAuthConnectV6, "v6"),
];

/// The filters Segue must hold. Empty when intent is clear.
pub fn expected_filters(
    armed: bool,
    list: &AiLockList,
    tunnel: &TunnelIdentity,
) -> Vec<FilterSpec> {
    if !armed {
        return Vec::new();
    }
    let mut filters = Vec::new();
    let mut durable = |tag: String, layer, action, weight, hard, conditions: Vec<Condition>| {
        for lifetime in [Lifetime::Persistent, Lifetime::BootTime] {
            filters.push(FilterSpec::new(
                tag.clone(),
                layer,
                action,
                weight,
                hard,
                lifetime,
                conditions.clone(),
            ));
        }
    };

    for (layer, family) in BOTH_FAMILIES {
        durable(
            format!("loopback-{family}"),
            layer,
            Action::Permit,
            WEIGHT_LOOPBACK,
            true,
            vec![Condition::Loopback],
        );
    }
    durable(
        "dhcp-v4".into(),
        Layer::AleAuthConnectV4,
        Action::Permit,
        WEIGHT_LINK_LOCAL,
        false,
        vec![
            Condition::Protocol(IPPROTO_UDP),
            Condition::LocalPort(68),
            Condition::RemotePort(67),
        ],
    );
    durable(
        "dhcp-v6".into(),
        Layer::AleAuthConnectV6,
        Action::Permit,
        WEIGHT_LINK_LOCAL,
        false,
        vec![
            Condition::Protocol(IPPROTO_UDP),
            Condition::LocalPort(546),
            Condition::RemotePort(547),
        ],
    );
    // Router solicitation and advertisement, neighbor solicitation and
    // advertisement, redirect.
    let mut ndp = vec![Condition::Protocol(IPPROTO_ICMPV6)];
    ndp.extend((133..=137).map(Condition::IcmpType));
    durable(
        "ndp-v6".into(),
        Layer::AleAuthConnectV6,
        Action::Permit,
        WEIGHT_LINK_LOCAL,
        false,
        ndp,
    );
    for (index, cidr) in list.cidrs().iter().enumerate() {
        let layer = if cidr.is_ipv4() {
            Layer::AleAuthConnectV4
        } else {
            Layer::AleAuthConnectV6
        };
        durable(
            format!("ai-block-{index}"),
            layer,
            Action::Block,
            WEIGHT_AI_BLOCK,
            false,
            vec![Condition::RemoteAddress(*cidr)],
        );
    }

    if let Some(luid) = tunnel.permitted_luid() {
        for (layer, family) in BOTH_FAMILIES {
            filters.push(FilterSpec::new(
                format!("tunnel-{family}"),
                layer,
                Action::Permit,
                WEIGHT_TUNNEL,
                false,
                Lifetime::Session,
                vec![Condition::LocalInterface(luid)],
            ));
        }
    }
    filters
}

/// One `FwpmTransaction`: ensure the provider and sublayer, add `install`,
/// then delete `remove`. Install comes first so there is never a moment with
/// neither the old nor the new filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WfpPlan {
    /// Add the provider and sublayer when missing.
    pub ensure_provider: bool,
    pub install: Vec<FilterSpec>,
    /// Filter keys to delete.
    pub remove: Vec<Guid>,
    /// Delete the sublayer and provider after the filters (disarm).
    pub remove_provider: bool,
}

impl WfpPlan {
    pub fn is_empty(&self) -> bool {
        self.install.is_empty() && self.remove.is_empty() && !self.remove_provider
    }
}

/// The transaction that turns `present` (the filter keys enumerated under
/// [`PROVIDER_KEY`]) into `expected`. An empty `expected` is a disarm and
/// removes the provider too.
pub fn plan(expected: &[FilterSpec], present: &BTreeSet<Guid>) -> WfpPlan {
    let wanted: BTreeSet<Guid> = expected.iter().map(|f| f.key).collect();
    WfpPlan {
        ensure_provider: !expected.is_empty(),
        install: expected
            .iter()
            .filter(|f| !present.contains(&f.key))
            .cloned()
            .collect(),
        remove: present.difference(&wanted).copied().collect(),
        remove_provider: expected.is_empty(),
    }
}

/// The enumerated filters differ from the expected set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpMismatch {
    pub missing: Vec<Guid>,
    pub unexpected: Vec<Guid>,
}

/// Set equality between the expected filters and the keys enumerated under
/// the provider. Only this result may become `held`.
pub fn verify(expected: &[FilterSpec], enumerated: &BTreeSet<Guid>) -> Result<(), WfpMismatch> {
    let wanted: BTreeSet<Guid> = expected.iter().map(|f| f.key).collect();
    let missing: Vec<Guid> = wanted.difference(enumerated).copied().collect();
    let unexpected: Vec<Guid> = enumerated.difference(&wanted).copied().collect();
    if missing.is_empty() && unexpected.is_empty() {
        Ok(())
    } else {
        Err(WfpMismatch {
            missing,
            unexpected,
        })
    }
}
