//! The real [`Machine`]: BFE, the registry, the resolver cache, the WinTun
//! adapter's LUID, and the guard DNS thread.

use std::io;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};

use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceGuidToLuid, GetBestRoute2, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use segue_helper::wfp::WfpPlan;
use segue_helper::{Guid, NrptRule};

use segue_helper::Conflict;

use super::{conflicts, guid, nrpt, wfp::Wfp};
use crate::guard_dns::{guard_addr, GuardRunner};
use crate::machine::{Machine, NrptState, WfpState};
use crate::paths::WINTUN_ADAPTER_GUID;

/// How the tunnel adapter is found.
enum Adapter {
    Guid(Guid),
    Alias(Vec<u16>),
}

pub struct WinMachine {
    adapter: Adapter,
    wfp: Wfp,
    guard: GuardRunner,
}

impl WinMachine {
    pub fn open() -> io::Result<Self> {
        Self::with_adapter(Adapter::Guid(WINTUN_ADAPTER_GUID))
    }

    /// For a core that names its adapter instead of fixing its GUID.
    pub fn open_for_alias(alias: &str) -> io::Result<Self> {
        Self::with_adapter(Adapter::Alias(super::wide(alias)))
    }

    fn with_adapter(adapter: Adapter) -> io::Result<Self> {
        Ok(Self {
            adapter,
            wfp: Wfp::open()?,
            guard: GuardRunner::default(),
        })
    }
}

/// The LUID of the live adapter with this connection name.
pub fn interface_luid(alias: &str) -> Option<u64> {
    alias_luid(&super::wide(alias))
}

/// `alias` ends in NUL, as [`super::wide`] writes it.
fn alias_luid(alias: &[u16]) -> Option<u64> {
    let mut luid = NET_LUID_LH::default();
    // SAFETY: `alias` is NUL-terminated and outlives the call.
    let code = unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) };
    live(code, luid)
}

fn live(code: u32, luid: NET_LUID_LH) -> Option<u64> {
    // SAFETY: every bit pattern is a valid `Value`.
    let value = unsafe { luid.Value };
    (code == 0 && value != 0).then_some(value)
}

impl Machine for WinMachine {
    fn wfp_read(&mut self) -> io::Result<WfpState> {
        self.wfp.read()
    }

    fn wfp_apply(&mut self, plan: &WfpPlan) -> io::Result<()> {
        self.wfp.apply(plan)
    }

    fn nrpt_read(&mut self) -> io::Result<NrptState> {
        nrpt::read()
    }

    fn nrpt_write(&mut self, rule: &NrptRule) -> io::Result<()> {
        nrpt::write(rule)
    }

    fn nrpt_delete(&mut self, key: &str) -> io::Result<()> {
        nrpt::delete(key)
    }

    /// `DnsFlushResolverCache` has no import library binding, so the
    /// documented command does the same thing.
    fn flush_resolver_cache(&mut self) -> io::Result<()> {
        let system = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let status = Command::new(std::path::Path::new(&system).join(r"System32\ipconfig.exe"))
            .arg("/flushdns")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("ipconfig /flushdns failed"))
        }
    }

    fn tunnel_luid(&mut self) -> Option<u64> {
        let guid = match &self.adapter {
            Adapter::Guid(id) => guid(*id),
            Adapter::Alias(alias) => return alias_luid(alias),
        };
        let mut luid = NET_LUID_LH::default();
        // SAFETY: both pointers are valid for the call.
        let code = unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) };
        live(code, luid)
    }

    fn conflicts(&mut self, own_luid: Option<u64>) -> Vec<Conflict> {
        conflicts::scan(&self.wfp, own_luid)
    }

    fn set_guard(&mut self, listen: bool) -> io::Result<()> {
        self.guard.set(guard_addr(), listen)
    }

    /// The lookup `segue-kernel` makes before it adds any route
    /// (`GetBestRoute2` for 1.1.1.1), which fails with error 1232 for a few
    /// seconds after a link comes back.
    fn physical_route_ready(&mut self) -> bool {
        let mut target = SOCKADDR_INET::default();
        target.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes([1, 1, 1, 1]),
                },
            },
            sin_zero: [0; 8],
        };
        // SAFETY: plain data, written by GetBestRoute2.
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        let mut source = SOCKADDR_INET::default();
        // SAFETY: a null LUID and zero index ask for the best route over
        // every interface; `target`, `row` and `source` are live for the call.
        let rc = unsafe {
            GetBestRoute2(
                std::ptr::null(),
                0,
                std::ptr::null(),
                &target,
                0,
                &mut row,
                &mut source,
            )
        };
        rc == NO_ERROR
            && row.InterfaceIndex != 0
            && Some(unsafe { row.InterfaceLuid.Value }) != self.tunnel_luid()
    }
}
