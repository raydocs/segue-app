//! The `Fwpm*` engine.
//!
//! Two engine handles. The durable one is a normal session: persistent and
//! boot-time filters, the provider and the sublayer live in BFE after it
//! closes. The dynamic one (`FWPM_SESSION_FLAG_DYNAMIC`) holds the session
//! tunnel permit, which BFE deletes when the handle closes, so a dead
//! service never leaves a permit on a LUID that may be reused.
//!
//! A plan is applied as one transaction per engine, install before remove.
//! On disarm the dynamic transaction runs first, since the provider cannot
//! be deleted while a filter still names it.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use segue_helper::conflict::{FilterField, ForeignFilter};
use segue_helper::wfp::{
    Action, Condition, FilterSpec, Layer, Lifetime, WfpPlan, PROVIDER_KEY, SUBLAYER_KEY,
    SUBLAYER_WEIGHT,
};
use segue_helper::Guid;

use super::{check, from_guid, guid, wide};
use crate::machine::WfpState;

pub struct Engine {
    handle: HANDLE,
}

// SAFETY: a BFE engine handle is usable from any thread; the service
// serializes calls behind its own lock.
unsafe impl Send for Engine {}

impl Engine {
    pub fn open(dynamic: bool) -> io::Result<Self> {
        let mut session = FWPM_SESSION0::default();
        if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
        let mut handle: HANDLE = null_mut();
        check(unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle)
        })?;
        Ok(Self { handle })
    }

    fn transaction(&self, body: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        check(unsafe { FwpmTransactionBegin0(self.handle, 0) })?;
        match body() {
            Ok(()) => check(unsafe { FwpmTransactionCommit0(self.handle) }),
            Err(error) => {
                unsafe { FwpmTransactionAbort0(self.handle) };
                Err(error)
            }
        }
    }

    fn ensure_provider(&self) -> io::Result<()> {
        let mut provider_key = guid(PROVIDER_KEY);
        let mut name = wide("Segue AI lock");
        let provider = FWPM_PROVIDER0 {
            providerKey: provider_key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: null_mut(),
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..Default::default()
        };
        ok_or_exists(unsafe { FwpmProviderAdd0(self.handle, &provider, null_mut()) })?;
        let mut sub_name = wide("Segue AI lock");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: guid(SUBLAYER_KEY),
            displayData: FWPM_DISPLAY_DATA0 {
                name: sub_name.as_mut_ptr(),
                description: null_mut(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider_key,
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };
        ok_or_exists(unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, null_mut()) })
    }

    fn add(&self, spec: &FilterSpec) -> io::Result<()> {
        let mut owned = OwnedFilter::new(spec);
        let filter = owned.raw();
        ok_or_exists(unsafe { FwpmFilterAdd0(self.handle, &filter, null_mut(), null_mut()) })
    }

    fn delete(&self, key: Guid) -> io::Result<()> {
        let key = guid(key);
        match unsafe { FwpmFilterDeleteByKey0(self.handle, &key) } {
            code if code as i32 == FWP_E_FILTER_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }

    fn remove_provider(&self) -> io::Result<()> {
        let sublayer = guid(SUBLAYER_KEY);
        match unsafe { FwpmSubLayerDeleteByKey0(self.handle, &sublayer) } {
            code if code as i32 == FWP_E_SUBLAYER_NOT_FOUND => {}
            code => check(code)?,
        }
        let provider = guid(PROVIDER_KEY);
        match unsafe { FwpmProviderDeleteByKey0(self.handle, &provider) } {
            code if code as i32 == FWP_E_PROVIDER_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }

    /// Every filter under Segue's provider in both layers, boot-time
    /// filters included, and whether the provider exists.
    pub fn read(&self) -> io::Result<WfpState> {
        let mut filters = BTreeSet::new();
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            self.enumerate(layer, &mut filters)?;
        }
        let key = guid(PROVIDER_KEY);
        let mut provider: *mut FWPM_PROVIDER0 = null_mut();
        let found = match unsafe { FwpmProviderGetByKey0(self.handle, &key, &mut provider) } {
            0 => true,
            code if code as i32 == FWP_E_PROVIDER_NOT_FOUND => false,
            code => return check(code).map(|()| unreachable!()),
        };
        if !provider.is_null() {
            unsafe { FwpmFreeMemory0(&mut provider as *mut _ as *mut *mut _) };
        }
        Ok(WfpState {
            filters,
            provider: found,
        })
    }

    fn enumerate(
        &self,
        layer: windows_sys::core::GUID,
        out: &mut BTreeSet<Guid>,
    ) -> io::Result<()> {
        let mut provider = guid(PROVIDER_KEY);
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider,
            layerKey: layer,
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            flags: FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME,
            actionMask: 0xffff_ffff,
            ..Default::default()
        };
        let mut enum_handle: HANDLE = null_mut();
        check(unsafe { FwpmFilterCreateEnumHandle0(self.handle, &template, &mut enum_handle) })?;
        let result = (|| loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut count = 0u32;
            check(unsafe {
                FwpmFilterEnum0(self.handle, enum_handle, 256, &mut entries, &mut count)
            })?;
            for i in 0..count as usize {
                let filter = unsafe { &**entries.add(i) };
                // The template already scopes by provider; check again so a
                // filter of another provider can never count as ours.
                let ours = !filter.providerKey.is_null()
                    && from_guid(unsafe { &*filter.providerKey }) == PROVIDER_KEY;
                if ours {
                    out.insert(from_guid(&filter.filterKey));
                }
            }
            if !entries.is_null() {
                unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut _) };
            }
            if count < 256 {
                return Ok(());
            }
        })();
        unsafe { FwpmFilterDestroyEnumHandle0(self.handle, enum_handle) };
        result
    }
}

impl Engine {
    /// Every provider's filters at the connect layers, reduced to what
    /// decides whether one can veto Segue's traffic, with the provider's
    /// (else the sublayer's) display name.
    pub fn foreign_filters(&self) -> io::Result<Vec<ForeignFilter>> {
        let mut names: Vec<(windows_sys::core::GUID, Option<String>)> = Vec::new();
        let mut out = Vec::new();
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            let template = FWPM_FILTER_ENUM_TEMPLATE0 {
                layerKey: layer,
                enumType: FWP_FILTER_ENUM_OVERLAPPING,
                actionMask: 0xffff_ffff,
                ..Default::default()
            };
            let mut enum_handle: HANDLE = null_mut();
            check(unsafe {
                FwpmFilterCreateEnumHandle0(self.handle, &template, &mut enum_handle)
            })?;
            let result: io::Result<()> = (|| loop {
                let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
                let mut count = 0u32;
                check(unsafe {
                    FwpmFilterEnum0(self.handle, enum_handle, 256, &mut entries, &mut count)
                })?;
                for i in 0..count as usize {
                    let filter = unsafe { &**entries.add(i) };
                    let provider =
                        (!filter.providerKey.is_null()).then(|| unsafe { *filter.providerKey });
                    let owner_key = provider.unwrap_or(filter.subLayerKey);
                    let owner = match names.iter().find(|(k, _)| same(k, &owner_key)) {
                        Some((_, name)) => name.clone(),
                        None => {
                            let name = match provider {
                                Some(key) => self.provider_name(&key),
                                None => None,
                            }
                            .or_else(|| self.sublayer_name(&filter.subLayerKey));
                            names.push((owner_key, name.clone()));
                            name
                        }
                    };
                    let conditions = (0..filter.numFilterConditions as usize)
                        .map(|c| unsafe { &*filter.filterCondition.add(c) });
                    out.push(ForeignFilter {
                        provider: provider.as_ref().map(from_guid),
                        owner,
                        block: filter.action.r#type == FWP_ACTION_BLOCK,
                        fields: conditions.clone().map(field).collect(),
                        app: conditions.filter_map(app_id).next(),
                    });
                }
                if !entries.is_null() {
                    unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut _) };
                }
                if count < 256 {
                    return Ok(());
                }
            })();
            unsafe { FwpmFilterDestroyEnumHandle0(self.handle, enum_handle) };
            result?;
        }
        Ok(out)
    }

    fn provider_name(&self, key: &windows_sys::core::GUID) -> Option<String> {
        let mut provider: *mut FWPM_PROVIDER0 = null_mut();
        if unsafe { FwpmProviderGetByKey0(self.handle, key, &mut provider) } != 0
            || provider.is_null()
        {
            return None;
        }
        let name = display_name(unsafe { (*provider).displayData.name });
        unsafe { FwpmFreeMemory0(&mut provider as *mut _ as *mut *mut _) };
        name
    }

    fn sublayer_name(&self, key: &windows_sys::core::GUID) -> Option<String> {
        let mut sublayer: *mut FWPM_SUBLAYER0 = null_mut();
        if unsafe { FwpmSubLayerGetByKey0(self.handle, key, &mut sublayer) } != 0
            || sublayer.is_null()
        {
            return None;
        }
        let name = display_name(unsafe { (*sublayer).displayData.name });
        unsafe { FwpmFreeMemory0(&mut sublayer as *mut _ as *mut *mut _) };
        name
    }
}

fn same(a: &windows_sys::core::GUID, b: &windows_sys::core::GUID) -> bool {
    from_guid(a) == from_guid(b)
}

fn display_name(name: windows_sys::core::PWSTR) -> Option<String> {
    if name.is_null() {
        return None;
    }
    let mut len = 0;
    while unsafe { *name.add(len) } != 0 && len < 512 {
        len += 1;
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name, len) });
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// The native path an `ALE_APP_ID` condition holds (UTF-16 with its NUL).
fn app_id(condition: &FWPM_FILTER_CONDITION0) -> Option<String> {
    let value = &condition.conditionValue;
    if !same(&condition.fieldKey, &FWPM_CONDITION_ALE_APP_ID) || value.r#type != FWP_BYTE_BLOB_TYPE
    {
        return None;
    }
    let blob = unsafe { value.Anonymous.byteBlob.as_ref()? };
    if blob.data.is_null() {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) };
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let path = super::from_wide(&units);
    (!path.is_empty()).then_some(path)
}

/// One condition, by field. A remote address is its prefix length; an
/// address range is the width its low and high values share. A remote
/// address or port matched other than by equality is not that value.
fn field(condition: &FWPM_FILTER_CONDITION0) -> FilterField {
    let key = &condition.fieldKey;
    let value = &condition.conditionValue;
    let is = |k: &windows_sys::core::GUID| same(key, k);
    if is(&FWPM_CONDITION_ALE_APP_ID)
        || is(&FWPM_CONDITION_ALE_USER_ID)
        || is(&FWPM_CONDITION_ALE_PACKAGE_ID)
    {
        return FilterField::Caller;
    }
    let remote = is(&FWPM_CONDITION_IP_REMOTE_ADDRESS) || is(&FWPM_CONDITION_IP_REMOTE_PORT);
    if remote && condition.matchType == FWP_MATCH_NOT_EQUAL {
        return FilterField::AllButRemote;
    }
    if remote && ![FWP_MATCH_EQUAL, FWP_MATCH_RANGE].contains(&condition.matchType) {
        return FilterField::Other;
    }
    if is(&FWPM_CONDITION_IP_REMOTE_ADDRESS) {
        return match value.r#type {
            FWP_UINT32 => FilterField::RemoteAddress(32),
            FWP_BYTE_ARRAY16_TYPE => FilterField::RemoteAddress(128),
            FWP_V4_ADDR_MASK => {
                let mask = unsafe { (*value.Anonymous.v4AddrMask).mask };
                FilterField::RemoteAddress(mask.count_ones() as u8)
            }
            FWP_V6_ADDR_MASK => {
                FilterField::RemoteAddress(unsafe { (*value.Anonymous.v6AddrMask).prefixLength })
            }
            FWP_RANGE_TYPE => {
                let range = unsafe { &*value.Anonymous.rangeValue };
                if range.valueLow.r#type == FWP_UINT32 && range.valueHigh.r#type == FWP_UINT32 {
                    let (low, high) = unsafe {
                        (
                            range.valueLow.Anonymous.uint32,
                            range.valueHigh.Anonymous.uint32,
                        )
                    };
                    FilterField::RemoteAddress((low ^ high).leading_zeros() as u8)
                } else {
                    FilterField::Other
                }
            }
            _ => FilterField::Other,
        };
    }
    if is(&FWPM_CONDITION_IP_REMOTE_PORT) {
        return match value.r#type {
            FWP_UINT16 => FilterField::RemotePort(unsafe { value.Anonymous.uint16 }),
            _ => FilterField::Other,
        };
    }
    if is(&FWPM_CONDITION_IP_LOCAL_PORT) {
        return FilterField::LocalPort;
    }
    if is(&FWPM_CONDITION_IP_LOCAL_INTERFACE)
        || is(&FWPM_CONDITION_INTERFACE_INDEX)
        || is(&FWPM_CONDITION_INTERFACE_TYPE)
        || is(&FWPM_CONDITION_SUB_INTERFACE_INDEX)
        || is(&FWPM_CONDITION_IP_LOCAL_ADDRESS)
    {
        return FilterField::Interface;
    }
    if is(&FWPM_CONDITION_IP_PROTOCOL) {
        return FilterField::Protocol;
    }
    FilterField::Other
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.handle) };
    }
}

fn ok_or_exists(code: u32) -> io::Result<()> {
    if code as i32 == FWP_E_ALREADY_EXISTS {
        Ok(())
    } else {
        check(code)
    }
}

/// Both engines and the keys of the session filters this process added.
pub struct Wfp {
    durable: Engine,
    dynamic: Engine,
    session_keys: BTreeSet<Guid>,
}

impl Wfp {
    pub fn open() -> io::Result<Self> {
        Ok(Self {
            durable: Engine::open(false)?,
            dynamic: Engine::open(true)?,
            session_keys: BTreeSet::new(),
        })
    }

    pub fn read(&self) -> io::Result<WfpState> {
        self.durable.read()
    }

    pub fn foreign_filters(&self) -> io::Result<Vec<ForeignFilter>> {
        self.durable.foreign_filters()
    }

    pub fn apply(&mut self, plan: &WfpPlan) -> io::Result<()> {
        let (session_add, durable_add): (Vec<_>, Vec<_>) = plan
            .install
            .iter()
            .partition(|f| f.lifetime == Lifetime::Session);
        let (session_remove, durable_remove): (Vec<Guid>, Vec<Guid>) = plan
            .remove
            .iter()
            .partition(|k| self.session_keys.contains(k));
        let durable = || {
            self.durable.transaction(|| {
                if plan.ensure_provider {
                    self.durable.ensure_provider()?;
                }
                for f in &durable_add {
                    self.durable.add(f)?;
                }
                for k in &durable_remove {
                    self.durable.delete(*k)?;
                }
                if plan.remove_provider {
                    self.durable.remove_provider()?;
                }
                Ok(())
            })
        };
        let dynamic = || {
            if session_add.is_empty() && session_remove.is_empty() {
                return Ok(());
            }
            self.dynamic.transaction(|| {
                for f in &session_add {
                    self.dynamic.add(f)?;
                }
                for k in &session_remove {
                    self.dynamic.delete(*k)?;
                }
                Ok(())
            })
        };
        // A session filter needs the provider and sublayer to exist; the
        // provider cannot go while one still names it.
        if plan.remove_provider {
            dynamic()?;
            durable()?;
        } else {
            durable()?;
            dynamic()?;
        }
        for k in &session_remove {
            self.session_keys.remove(k);
        }
        self.session_keys.extend(session_add.iter().map(|f| f.key));
        Ok(())
    }
}

/// A `FWPM_FILTER0` and everything its pointers point at.
struct OwnedFilter {
    spec: FilterSpec,
    name: Vec<u16>,
    provider: windows_sys::core::GUID,
    v4: Vec<FWP_V4_ADDR_AND_MASK>,
    v6: Vec<FWP_V6_ADDR_AND_MASK>,
    u64s: Vec<u64>,
    conditions: Vec<FWPM_FILTER_CONDITION0>,
}

impl OwnedFilter {
    fn new(spec: &FilterSpec) -> Box<Self> {
        let n = spec.conditions.len();
        Box::new(Self {
            spec: spec.clone(),
            name: wide(format!("segue {}", spec.tag)),
            provider: guid(PROVIDER_KEY),
            v4: Vec::with_capacity(n),
            v6: Vec::with_capacity(n),
            u64s: Vec::with_capacity(n),
            conditions: Vec::with_capacity(n),
        })
    }

    fn raw(&mut self) -> FWPM_FILTER0 {
        // Capacities were reserved up front, so the pointers taken below
        // stay valid while `self` lives.
        for condition in self.spec.conditions.clone() {
            let (field, match_type, value) = match condition {
                Condition::Loopback => (
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_ALL_SET,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                        },
                    },
                ),
                Condition::LocalInterface(luid) => {
                    self.u64s.push(luid);
                    let ptr = self.u64s.last_mut().unwrap() as *mut u64;
                    (
                        FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        FWP_MATCH_EQUAL,
                        FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT64,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: ptr },
                        },
                    )
                }
                Condition::RemoteAddress(cidr) => {
                    let value = match cidr.addr() {
                        IpAddr::V4(addr) => {
                            let prefix = u32::from(cidr.prefix());
                            let mask = if prefix == 0 {
                                0
                            } else {
                                u32::MAX << (32 - prefix)
                            };
                            self.v4.push(FWP_V4_ADDR_AND_MASK {
                                addr: u32::from(addr),
                                mask,
                            });
                            FWP_CONDITION_VALUE0 {
                                r#type: FWP_V4_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v4AddrMask: self.v4.last_mut().unwrap(),
                                },
                            }
                        }
                        IpAddr::V6(addr) => {
                            self.v6.push(FWP_V6_ADDR_AND_MASK {
                                addr: addr.octets(),
                                prefixLength: cidr.prefix(),
                            });
                            FWP_CONDITION_VALUE0 {
                                r#type: FWP_V6_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v6AddrMask: self.v6.last_mut().unwrap(),
                                },
                            }
                        }
                    };
                    (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, value)
                }
                Condition::Protocol(proto) => (
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_MATCH_EQUAL,
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                    },
                ),
                Condition::LocalPort(port) => (
                    FWPM_CONDITION_IP_LOCAL_PORT,
                    FWP_MATCH_EQUAL,
                    u16_value(port),
                ),
                Condition::RemotePort(port) => (
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_MATCH_EQUAL,
                    u16_value(port),
                ),
                // At the ALE layers the ICMP type is carried in the local
                // port field (`FWPM_CONDITION_ICMP_TYPE` is an alias of it).
                Condition::IcmpType(kind) => (
                    FWPM_CONDITION_IP_LOCAL_PORT,
                    FWP_MATCH_EQUAL,
                    u16_value(u16::from(kind)),
                ),
            };
            self.conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: match_type,
                conditionValue: value,
            });
        }
        let mut flags = match self.spec.lifetime {
            Lifetime::Persistent => FWPM_FILTER_FLAG_PERSISTENT,
            Lifetime::BootTime => FWPM_FILTER_FLAG_BOOTTIME,
            Lifetime::Session => 0,
        };
        if self.spec.hard {
            flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        }
        FWPM_FILTER0 {
            filterKey: guid(self.spec.key),
            displayData: FWPM_DISPLAY_DATA0 {
                name: self.name.as_mut_ptr(),
                description: null_mut(),
            },
            flags,
            providerKey: &mut self.provider,
            layerKey: match self.spec.layer {
                Layer::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                Layer::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            },
            subLayerKey: guid(SUBLAYER_KEY),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: self.spec.weight,
                },
            },
            numFilterConditions: self.conditions.len() as u32,
            filterCondition: self.conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: match self.spec.action {
                    Action::Permit => FWP_ACTION_PERMIT,
                    Action::Block => FWP_ACTION_BLOCK,
                },
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

fn u16_value(value: u16) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT16,
        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: value },
    }
}

#[cfg(test)]
mod tests {
    use segue_helper::conflict::{wfp_conflicts, DNS_BLOCK, WFP_BLOCK};

    use super::*;

    fn remote_port(match_type: FWP_MATCH_TYPE, port: u16) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: match_type,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
            },
        }
    }

    fn kinds(condition: &FWPM_FILTER_CONDITION0) -> Vec<String> {
        let filter = ForeignFilter {
            provider: None,
            owner: Some("Corp".into()),
            block: true,
            fields: vec![field(condition)],
            app: None,
        };
        wfp_conflicts(&[filter], |_| None)
            .iter()
            .map(|c| c.kind.clone())
            .collect()
    }

    #[test]
    fn a_block_on_every_port_but_dns_is_not_a_dns_block() {
        assert_eq!(kinds(&remote_port(FWP_MATCH_EQUAL, 53)), [DNS_BLOCK]);
        assert_eq!(kinds(&remote_port(FWP_MATCH_NOT_EQUAL, 53)), [WFP_BLOCK]);
        assert_eq!(
            kinds(&remote_port(FWP_MATCH_EQUAL, 445)),
            Vec::<&str>::new()
        );
        assert_eq!(kinds(&remote_port(FWP_MATCH_NOT_EQUAL, 445)), [WFP_BLOCK]);
    }
}
