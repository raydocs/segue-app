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

use segue_helper::wfp::{
    Action, Condition, FilterSpec, Layer, Lifetime, WfpPlan, PROVIDER_KEY, SUBLAYER_KEY,
    SUBLAYER_WEIGHT,
};
use segue_helper::Guid;

use super::{check, from_guid, guid, wide};
use crate::machine::WfpState;
use crate::migration::{TonoWfpState, TONO_WFP_PROVIDER_KEY, TONO_WFP_SUBLAYER_KEY};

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

    /// Read-only survey of WFP objects carrying Tono's provider key.
    pub fn read_tono(&self) -> io::Result<TonoWfpState> {
        self.durable.read_tono()
    }

    /// Deletes Tono's filters, sublayers, and provider by key (step 5, used
    /// only when Tono's binaries are gone).
    pub fn delete_tono(&self, state: &TonoWfpState) -> io::Result<()> {
        self.durable.delete_tono(state)
    }
}

impl Engine {
    fn read_tono(&self) -> io::Result<TonoWfpState> {
        let mut filters = BTreeSet::new();
        // Enumerate across every layer in BFE first, then include boot-time
        // filters at the four ALE layers Tono uses.
        self.enumerate_all_for_provider(TONO_WFP_PROVIDER_KEY, &mut filters)?;
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            self.enumerate_for_provider(TONO_WFP_PROVIDER_KEY, layer, &mut filters)?;
        }
        let sublayers = self.enumerate_sublayers(TONO_WFP_PROVIDER_KEY)?;
        let key = guid(TONO_WFP_PROVIDER_KEY);
        let mut provider: *mut FWPM_PROVIDER0 = null_mut();
        let found = match unsafe { FwpmProviderGetByKey0(self.handle, &key, &mut provider) } {
            0 => true,
            code if code as i32 == FWP_E_PROVIDER_NOT_FOUND => false,
            code => return check(code).map(|()| unreachable!()),
        };
        if !provider.is_null() {
            unsafe { FwpmFreeMemory0(&mut provider as *mut _ as *mut *mut _) };
        }
        Ok(TonoWfpState {
            filters,
            sublayers,
            provider: found,
        })
    }

    fn delete_tono(&self, state: &TonoWfpState) -> io::Result<()> {
        self.transaction(|| {
            for &filter_key in &state.filters {
                self.delete(filter_key)?;
            }
            let mut sublayers = state.sublayers.clone();
            sublayers.insert(TONO_WFP_SUBLAYER_KEY);
            for sub_key in sublayers {
                let raw = guid(sub_key);
                match unsafe { FwpmSubLayerDeleteByKey0(self.handle, &raw) } {
                    code if code as i32 == FWP_E_SUBLAYER_NOT_FOUND => {}
                    code => check(code)?,
                }
            }
            let provider = guid(TONO_WFP_PROVIDER_KEY);
            match unsafe { FwpmProviderDeleteByKey0(self.handle, &provider) } {
                code if code as i32 == FWP_E_PROVIDER_NOT_FOUND => Ok(()),
                code => check(code),
            }
        })
    }

    fn enumerate_all_for_provider(&self, target: Guid, out: &mut BTreeSet<Guid>) -> io::Result<()> {
        let mut enum_handle: HANDLE = null_mut();
        check(unsafe { FwpmFilterCreateEnumHandle0(self.handle, null(), &mut enum_handle) })?;
        let result = self.collect_filters(enum_handle, target, out);
        unsafe { FwpmFilterDestroyEnumHandle0(self.handle, enum_handle) };
        result
    }

    fn enumerate_for_provider(
        &self,
        target: Guid,
        layer: windows_sys::core::GUID,
        out: &mut BTreeSet<Guid>,
    ) -> io::Result<()> {
        let mut provider = guid(target);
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
        let result = self.collect_filters(enum_handle, target, out);
        unsafe { FwpmFilterDestroyEnumHandle0(self.handle, enum_handle) };
        result
    }

    fn collect_filters(
        &self,
        enum_handle: HANDLE,
        target: Guid,
        out: &mut BTreeSet<Guid>,
    ) -> io::Result<()> {
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut count = 0u32;
            check(unsafe {
                FwpmFilterEnum0(self.handle, enum_handle, 256, &mut entries, &mut count)
            })?;
            for i in 0..count as usize {
                let filter = unsafe { &**entries.add(i) };
                let matches = !filter.providerKey.is_null()
                    && from_guid(unsafe { &*filter.providerKey }) == target;
                if matches {
                    out.insert(from_guid(&filter.filterKey));
                }
            }
            if !entries.is_null() {
                unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut _) };
            }
            if count < 256 {
                return Ok(());
            }
        }
    }

    fn enumerate_sublayers(&self, target: Guid) -> io::Result<BTreeSet<Guid>> {
        let mut provider = guid(target);
        let template = FWPM_SUBLAYER_ENUM_TEMPLATE0 {
            providerKey: &mut provider,
        };
        let mut enum_handle: HANDLE = null_mut();
        check(unsafe { FwpmSubLayerCreateEnumHandle0(self.handle, &template, &mut enum_handle) })?;
        let mut out = BTreeSet::new();
        let result = (|| loop {
            let mut entries: *mut *mut FWPM_SUBLAYER0 = null_mut();
            let mut count = 0u32;
            check(unsafe {
                FwpmSubLayerEnum0(self.handle, enum_handle, 64, &mut entries, &mut count)
            })?;
            for i in 0..count as usize {
                let sublayer = unsafe { &**entries.add(i) };
                let matches = !sublayer.providerKey.is_null()
                    && from_guid(unsafe { &*sublayer.providerKey }) == target;
                if matches {
                    out.insert(from_guid(&sublayer.subLayerKey));
                }
            }
            if !entries.is_null() {
                unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut _) };
            }
            if count < 64 {
                return Ok(());
            }
        })();
        unsafe { FwpmSubLayerDestroyEnumHandle0(self.handle, enum_handle) };
        result.map(|()| out)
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
