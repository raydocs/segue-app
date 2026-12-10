//! Everything the services read from and write to the machine outside their
//! own files: WFP through BFE, the NRPT tables in the registry, the resolver
//! cache, and the WinTun adapter's identity. `win::machine::WinMachine` is
//! the real one; tests use a fake that records the order of writes.

use std::collections::BTreeSet;
use std::io;

use segue_helper::wfp::WfpPlan;
use segue_helper::{Guid, NrptRule, ObservedNrptRule};

use crate::migration::{MigrationRefusal, TonoSurvey};

/// What BFE holds under Segue's provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WfpState {
    /// Keys of every filter under the provider, boot-time ones included.
    pub filters: BTreeSet<Guid>,
    /// The provider object itself exists.
    pub provider: bool,
}

/// The NRPT as Windows will apply it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NrptState {
    /// Every rule key in the local table, Segue's and others'.
    pub local: Vec<ObservedNrptRule>,
    /// Rules in the Group Policy table.
    pub policy_rules: usize,
}

pub trait Machine {
    fn wfp_read(&mut self) -> io::Result<WfpState>;
    /// One transaction for durable filters, install before remove; session
    /// filters in the service's dynamic session.
    fn wfp_apply(&mut self, plan: &WfpPlan) -> io::Result<()>;
    fn nrpt_read(&mut self) -> io::Result<NrptState>;
    /// Creates the key or rewrites its values in place.
    fn nrpt_write(&mut self, rule: &NrptRule) -> io::Result<()>;
    /// Deletes one Segue key. Callers pass only keys with Segue's prefix.
    fn nrpt_delete(&mut self, key: &str) -> io::Result<()>;
    fn flush_resolver_cache(&mut self) -> io::Result<()>;
    /// The live LUID of the Segue WinTun adapter, `None` when it is absent.
    fn tunnel_luid(&mut self) -> Option<u64>;
    /// Starts or stops the guard DNS responder. Starting an already running
    /// guard is a no-op; an error means something else holds the address.
    fn set_guard(&mut self, listen: bool) -> io::Result<()>;
    /// Windows can route to the internet outside the tunnel. Right after a
    /// default route appears it often cannot yet, and a kernel started then
    /// fails its physical route lookup and exits.
    fn physical_route_ready(&mut self) -> bool {
        true
    }

    /// Read-only survey of Tono services, update state, WFP/NRPT keys, and proxy.
    fn tono_survey(&mut self) -> TonoSurvey {
        TonoSurvey::clean()
    }

    /// Ensures Tono is not mid-update, hands off or cleans up by key when its
    /// binaries are gone, and verifies by observation before Segue arms.
    fn tono_prepare_arm(&mut self) -> Result<TonoSurvey, MigrationRefusal> {
        Ok(TonoSurvey::clean())
    }
}
