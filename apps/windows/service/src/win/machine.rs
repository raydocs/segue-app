//! The real [`Machine`]: BFE, the registry, the resolver cache, the WinTun
//! adapter's LUID, and the guard DNS thread.

use std::io;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceGuidToLuid, GetBestRoute2, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use segue_helper::wfp::WfpPlan;
use segue_helper::NrptRule;

use super::{guid, nrpt, tono::WinTonoHost, wfp::Wfp};
use crate::guard_dns::{guard_addr, GuardRunner};
use crate::machine::{Machine, NrptState, WfpState};
use crate::migration::{self, MigrationRefusal, TonoSurvey};
use crate::paths::WINTUN_ADAPTER_GUID;

pub struct WinMachine {
    wfp: Wfp,
    guard: GuardRunner,
    allowed_sid: Option<PathBuf>,
}

impl WinMachine {
    pub fn open() -> io::Result<Self> {
        Ok(Self {
            wfp: Wfp::open()?,
            guard: GuardRunner::default(),
            allowed_sid: None,
        })
    }

    pub fn open_with_sid(allowed_sid: PathBuf) -> io::Result<Self> {
        Ok(Self {
            wfp: Wfp::open()?,
            guard: GuardRunner::default(),
            allowed_sid: Some(allowed_sid),
        })
    }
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
        let adapter = guid(WINTUN_ADAPTER_GUID);
        let mut luid = NET_LUID_LH { Value: 0 };
        let code = unsafe { ConvertInterfaceGuidToLuid(&adapter, &mut luid) };
        let value = unsafe { luid.Value };
        (code == 0 && value != 0).then_some(value)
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

    fn tono_survey(&mut self) -> TonoSurvey {
        let mut host = WinTonoHost::new(&self.wfp, self.allowed_sid.as_deref());
        migration::survey(&mut host).unwrap_or_else(|e| {
            let mut fallback = TonoSurvey::clean();
            fallback.last_refusal = Some(format!("tono survey failed: {e}"));
            fallback
        })
    }

    fn tono_prepare_arm(&mut self) -> Result<TonoSurvey, MigrationRefusal> {
        let mut host = WinTonoHost::new(&self.wfp, self.allowed_sid.as_deref());
        migration::prepare_for_arm(&mut host)
    }
}
