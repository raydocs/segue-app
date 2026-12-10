//! The real [`Machine`]: BFE, the registry, the resolver cache, the WinTun
//! adapter's LUID, and the guard DNS thread.

use std::io;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceGuidToLuid;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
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
