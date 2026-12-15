//! What other programs did to this machine's network, read for
//! [`segue_helper::conflict`]: every provider's WFP filters at the connect
//! layers, routes through virtual adapters and the process that created
//! each adapter, adapter DNS servers, and the process behind a local DNS
//! listener. Read-only.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_PropertyW, CM_Locate_DevNodeW, CM_LOCATE_DEVNODE_NORMAL, CR_SUCCESS,
};
use windows_sys::Win32::Devices::Properties::{
    DEVPKEY_Device_CreatorProcessId, DEVPKEY_Device_LastArrivalDate, DEVPROPTYPE,
    DEVPROP_TYPE_FILETIME, DEVPROP_TYPE_UINT32,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, DEVPROPKEY, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, FILETIME,
    INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, FreeMibTable, GetAdaptersAddresses, GetExtendedUdpTable,
    GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

use segue_helper::conflict::{
    dns_conflicts, program_name, tun_conflicts, wfp_conflicts, AdapterDns, RouteEntry,
};
use segue_helper::Conflict;

use super::{from_guid, from_wide, wfp::Wfp, wide};

/// `IF_TYPE_PPP`, `IF_TYPE_PROP_VIRTUAL` (WinTun), `IF_TYPE_TUNNEL`.
const VIRTUAL_TYPES: [u32; 3] = [23, 53, 131];
const IF_TYPE_ETHERNET: u32 = 6;
const IF_OPER_STATUS_UP: i32 = 1;

pub fn scan(wfp: &Wfp, own_luid: Option<u64>) -> Vec<Conflict> {
    let mut found = Vec::new();
    if let Ok(filters) = wfp.foreign_filters() {
        found.extend(wfp_conflicts(&filters, |path| {
            file_path(path).map(|p| program_name(&p))
        }));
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
    let mut interfaces: BTreeMap<u64, Option<Interface>> = BTreeMap::new();
    let mut out = Vec::new();
    let count = unsafe { (*table).NumEntries } as usize;
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
    for row in rows {
        if row.ValidLifetime == 0 || row.DestinationPrefix.PrefixLength > 8 {
            continue;
        }
        let luid = unsafe { row.InterfaceLuid.Value };
        let Some(destination) = inet(&row.DestinationPrefix.Prefix) else {
            continue;
        };
        let info = interfaces.entry(luid).or_insert_with(|| interface(luid));
        let Some(Interface {
            alias,
            description,
            virtual_adapter,
            tunnel,
            program,
        }) = info.clone()
        else {
            continue;
        };
        // SAFETY: GetIpInterfaceEntry reads Family and InterfaceLuid and
        // fills the rest of this plain data row on success.
        let mut ip: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        ip.Family = if destination.is_ipv4() {
            AF_INET
        } else {
            AF_INET6
        };
        ip.InterfaceLuid = row.InterfaceLuid;
        let cost = if unsafe { GetIpInterfaceEntry(&mut ip) } == NO_ERROR {
            if ip.Connected == 0 {
                continue;
            }
            Some(u64::from(ip.Metric) + u64::from(row.Metric))
        } else {
            None
        };
        out.push(RouteEntry {
            luid,
            tunnel,
            cost,
            destination,
            prefix: row.DestinationPrefix.PrefixLength,
            alias,
            description,
            virtual_adapter,
            program,
        });
    }
    unsafe { FreeMibTable(table as *const _) };
    out
}

#[derive(Clone)]
struct Interface {
    alias: String,
    description: String,
    virtual_adapter: bool,
    tunnel: bool,
    /// For a virtual adapter, the program that created it.
    program: Option<String>,
}

/// An interface that is up, with its program when it is virtual.
fn interface(luid: u64) -> Option<Interface> {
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
    Some(Interface {
        alias,
        description,
        virtual_adapter,
        tunnel: row.Type == 53,
        program: virtual_adapter.then(|| creator(luid)).flatten(),
    })
}

/// The program whose process created this adapter's device, while it still
/// runs: PnP keeps `DEVPKEY_Device_CreatorProcessId` for software devices
/// such as WinTun's. A process that started after the adapter arrived only
/// reused the PID.
fn creator(luid: u64) -> Option<String> {
    let mut guid: windows_sys::core::GUID = unsafe { std::mem::zeroed() };
    let net_luid = NET_LUID_LH { Value: luid };
    if unsafe { ConvertInterfaceLuidToGuid(&net_luid, &mut guid) } != NO_ERROR {
        return None;
    }
    let key = format!(
        r"SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{{{}}}\Connection",
        from_guid(&guid)
    );
    let mut buf = [0u16; 512];
    let mut size = std::mem::size_of_val(&buf) as u32;
    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(&key).as_ptr(),
            wide("PnPInstanceId").as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if read != NO_ERROR {
        return None;
    }
    let mut node = 0u32;
    if unsafe { CM_Locate_DevNodeW(&mut node, buf.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) }
        != CR_SUCCESS
    {
        return None;
    }
    let pid: u32 = device_property(node, &DEVPKEY_Device_CreatorProcessId, DEVPROP_TYPE_UINT32)?;
    let arrived: FILETIME =
        device_property(node, &DEVPKEY_Device_LastArrivalDate, DEVPROP_TYPE_FILETIME)?;
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut times: [FILETIME; 4] = unsafe { std::mem::zeroed() };
    let [created, exited, kernel, user] = &mut times;
    let timed = unsafe { GetProcessTimes(handle, created, exited, kernel, user) } != 0;
    unsafe { CloseHandle(handle) };
    let ticks = |t: &FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
    if !timed || ticks(&times[0]) > ticks(&arrived) {
        return None;
    }
    process_path(pid).map(|p| program_name(&p))
}

/// One fixed-size device property of the expected type.
fn device_property<T: Copy>(node: u32, key: &DEVPROPKEY, expected: DEVPROPTYPE) -> Option<T> {
    let mut value = std::mem::MaybeUninit::<T>::uninit();
    let mut kind: DEVPROPTYPE = 0;
    let mut size = std::mem::size_of::<T>() as u32;
    let read = unsafe {
        CM_Get_DevNode_PropertyW(
            node,
            key,
            &mut kind,
            value.as_mut_ptr().cast(),
            &mut size,
            0,
        )
    };
    (read == CR_SUCCESS && kind == expected && size as usize == std::mem::size_of::<T>())
        .then(|| unsafe { value.assume_init() })
}

/// A WFP app ID (`\device\harddiskvolume3\program files\...`, lowercase)
/// as the file's real path with its real case, when the file exists.
fn file_path(native: &str) -> Option<String> {
    let path = wide(format!(r"\\?\GLOBALROOT{native}"));
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = [0u16; 1024];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    };
    unsafe { CloseHandle(handle) };
    let len = len as usize;
    (len > 0 && len < buf.len()).then(|| String::from_utf16_lossy(&buf[..len]))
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
/// and who. An adapter may point at `::1`, so both UDP tables count.
fn local_resolver() -> (bool, Option<String>) {
    for (addr, port, pid) in udp_listeners(AF_INET)
        .into_iter()
        .chain(udp_listeners(AF_INET6))
    {
        if port != 53 || !(addr.is_loopback() || addr.is_unspecified()) {
            continue;
        }
        let owner = process_path(pid).map(|p| program_name(&p));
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

/// Local address, port and owning process of every UDP socket of `family`.
fn udp_listeners(family: u16) -> Vec<(IpAddr, u16, u32)> {
    let mut size = 0u32;
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..3 {
        let rc = unsafe {
            GetExtendedUdpTable(
                buffer.as_mut_ptr() as *mut _,
                &mut size,
                0,
                u32::from(family),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        match rc {
            NO_ERROR if !buffer.is_empty() => break,
            ERROR_INSUFFICIENT_BUFFER | NO_ERROR => buffer = vec![0u64; size as usize / 8 + 1],
            _ => return Vec::new(),
        }
    }
    if buffer.is_empty() {
        return Vec::new();
    }
    let port = |dw: u32| u16::from_be(dw as u16);
    if family == AF_INET6 {
        let table = buffer.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
        let count = unsafe { (*table).dwNumEntries } as usize;
        let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
        rows.iter()
            .map(|r| {
                let addr = IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr));
                (addr, port(r.dwLocalPort), r.dwOwningPid)
            })
            .collect()
    } else {
        let table = buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
        let count = unsafe { (*table).dwNumEntries } as usize;
        let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
        rows.iter()
            .map(|r| {
                let addr = IpAddr::V4(Ipv4Addr::from(u32::from_be(r.dwLocalAddr)));
                (addr, port(r.dwLocalPort), r.dwOwningPid)
            })
            .collect()
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resolver_listening_only_on_ipv6_loopback_is_found() {
        // Port 53 may be taken on a runner; nothing to prove then.
        let Ok(_socket) = std::net::UdpSocket::bind("[::1]:53") else {
            eprintln!("[::1]:53 is in use; skipped");
            return;
        };
        let exe = std::env::current_exe().unwrap();
        let ours = program_name(&exe.to_string_lossy());
        assert_eq!(local_resolver(), (true, Some(ours)));
    }
}
