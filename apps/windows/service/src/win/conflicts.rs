//! What other programs did to this machine's network, read for
//! [`segue_helper::conflict`]: every provider's WFP filters at the connect
//! layers, routes through virtual adapters, adapter DNS servers, and the
//! process behind a local DNS listener. Read-only.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetExtendedUdpTable, GetIfEntry2, GetIpForwardTable2,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    MIB_IF_ROW2, MIB_IPFORWARD_TABLE2, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

use segue_helper::conflict::{
    dns_conflicts, program_name, tun_conflicts, wfp_conflicts, AdapterDns, RouteEntry,
};
use segue_helper::Conflict;

use super::{from_wide, wfp::Wfp};

/// `IF_TYPE_PPP`, `IF_TYPE_PROP_VIRTUAL` (WinTun), `IF_TYPE_TUNNEL`.
const VIRTUAL_TYPES: [u32; 3] = [23, 53, 131];
const IF_TYPE_ETHERNET: u32 = 6;
const IF_OPER_STATUS_UP: i32 = 1;

pub fn scan(wfp: &Wfp, own_luid: Option<u64>) -> Vec<Conflict> {
    let mut found = Vec::new();
    if let Ok(filters) = wfp.foreign_filters() {
        found.extend(wfp_conflicts(&filters));
    }
    let tuns = tun_conflicts(&routes(), own_luid);
    let tun_owner = tuns.first().and_then(|c| c.owner.clone());
    found.extend(tuns);
    let resolver = local_resolver();
    found.extend(dns_conflicts(
        &adapter_dns(),
        own_luid,
        Some(&resolver),
        tun_owner.as_deref(),
    ));
    found
}

fn routes() -> Vec<RouteEntry> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
    if unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) } != NO_ERROR || table.is_null() {
        return Vec::new();
    }
    let mut interfaces: BTreeMap<u64, Option<(String, String, bool)>> = BTreeMap::new();
    let mut out = Vec::new();
    let count = unsafe { (*table).NumEntries } as usize;
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
    for row in rows {
        let luid = unsafe { row.InterfaceLuid.Value };
        let Some(destination) = inet(&row.DestinationPrefix.Prefix) else {
            continue;
        };
        let info = interfaces.entry(luid).or_insert_with(|| interface(luid));
        let Some((alias, description, virtual_adapter)) = info.clone() else {
            continue;
        };
        out.push(RouteEntry {
            luid,
            destination,
            prefix: row.DestinationPrefix.PrefixLength,
            alias,
            description,
            virtual_adapter,
        });
    }
    unsafe { FreeMibTable(table as *const _) };
    out
}

/// Alias, description and whether it is virtual, for an interface that is up.
fn interface(luid: u64) -> Option<(String, String, bool)> {
    // SAFETY: plain data, filled in by GetIfEntry2.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceLuid.Value = luid;
    if unsafe { GetIfEntry2(&mut row) } != NO_ERROR || row.OperStatus != IF_OPER_STATUS_UP {
        return None;
    }
    let alias = from_wide(&row.Alias);
    let description = from_wide(&row.Description);
    let hardware = row.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
    // A non-hardware Ethernet adapter is TAP-style, except Hyper-V's
    // virtual switch, which carries the host's own default route.
    let virtual_adapter = VIRTUAL_TYPES.contains(&row.Type)
        || (row.Type == IF_TYPE_ETHERNET && !hardware && !description.contains("Hyper-V"));
    Some((alias, description, virtual_adapter))
}

fn adapter_dns() -> Vec<AdapterDns> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 16 * 1024u32;
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..3 {
        buffer = vec![0u64; size as usize / 8 + 1];
        let first = buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        match unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, flags, null(), first, &mut size) } {
            NO_ERROR => break,
            ERROR_BUFFER_OVERFLOW => {
                buffer.clear();
                continue;
            }
            _ => return Vec::new(),
        }
    }
    if buffer.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !adapter.is_null() {
        let a = unsafe { &*adapter };
        if a.OperStatus == IF_OPER_STATUS_UP {
            let mut servers = Vec::new();
            let mut dns = a.FirstDnsServerAddress;
            while !dns.is_null() {
                let entry = unsafe { &*dns };
                if let Some(addr) = sockaddr(entry.Address.lpSockaddr) {
                    servers.push(addr);
                }
                dns = entry.Next;
            }
            out.push(AdapterDns {
                luid: unsafe { a.Luid.Value },
                alias: wide_ptr(a.FriendlyName),
                servers,
            });
        }
        adapter = a.Next;
    }
    out
}

/// Whether something other than Segue answers DNS on a loopback address,
/// and who.
fn local_resolver() -> (bool, Option<String>) {
    let mut size = 0u32;
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..3 {
        let rc = unsafe {
            GetExtendedUdpTable(
                buffer.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        match rc {
            NO_ERROR if !buffer.is_empty() => break,
            ERROR_INSUFFICIENT_BUFFER | NO_ERROR => buffer = vec![0u64; size as usize / 8 + 1],
            _ => return (false, None),
        }
    }
    if buffer.is_empty() {
        return (false, None);
    }
    let table = buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
    let count = unsafe { (*table).dwNumEntries } as usize;
    let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
    for row in rows {
        let port = u16::from_be(row.dwLocalPort as u16);
        let addr = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        if port != 53 || !(addr.is_loopback() || addr.is_unspecified()) {
            continue;
        }
        let owner = process_path(row.dwOwningPid).map(|p| program_name(&p));
        if owner
            .as_deref()
            .is_some_and(|o| o.eq_ignore_ascii_case("segue"))
        {
            continue;
        }
        return (true, owner);
    }
    (false, None)
}

fn process_path(pid: u32) -> Option<String> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) } != 0;
    unsafe { CloseHandle(handle) };
    ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

fn inet(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    match unsafe { addr.si_family } {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(unsafe {
            addr.Ipv4.sin_addr.S_un.S_addr
        })))),
        AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(unsafe {
            addr.Ipv6.sin6_addr.u.Byte
        }))),
        _ => None,
    }
}

fn sockaddr(addr: *const SOCKADDR) -> Option<IpAddr> {
    if addr.is_null() {
        return None;
    }
    match unsafe { (*addr).sa_family } {
        AF_INET => {
            let v4 = unsafe { &*(addr as *const SOCKADDR_IN) };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(unsafe {
                v4.sin_addr.S_un.S_addr
            }))))
        }
        AF_INET6 => {
            let v6 = unsafe { &*(addr as *const SOCKADDR_IN6) };
            Some(IpAddr::V6(Ipv6Addr::from(unsafe { v6.sin6_addr.u.Byte })))
        }
        _ => None,
    }
}

fn wide_ptr(text: windows_sys::core::PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut len = 0;
    while unsafe { *text.add(len) } != 0 && len < 512 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) })
}
