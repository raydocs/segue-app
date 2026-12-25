//! `SegueService` and `SegueRelease`, the two LocalSystem services that hold
//! Segue's AI lock on Windows (`docs/design/windows.md` §2 and §3).
//!
//! The crate splits along the OS boundary so most of it runs on the Linux CI:
//!
//! - Portable, tested on any host: the pipe envelopes ([`protocol`]), the
//!   caller check ([`caller`]), the guard DNS responder ([`guard_dns`]), the
//!   kernel supervisor and its control client ([`supervisor`], [`kernel`]),
//!   the service core that turns intent into WFP and NRPT writes
//!   ([`service`]), Restore network ([`release`]), bundle install
//!   ([`bundle`]), the SCM settings ([`spec`]) and the file layout
//!   ([`paths`]). Everything that touches the machine goes through the
//!   [`machine::Machine`] and [`kernel`] traits, so tests use fakes.
//! - Windows only ([`win`]): the `Fwpm*` engine, the NRPT registry writer,
//!   the named pipe and its caller facts, Authenticode, the job object the
//!   kernel runs in, and the SCM glue.
//! - macOS only (`mac`): the same service core on a PF anchor and
//!   `/etc/resolver` files. Segue's own Mac helper is still the Swift one
//!   (`apps/macos`); products that share this crate use this instead.
//!
//! The policy decisions themselves (intent, generations, the WFP and NRPT
//! sets, status) live in `segue-helper`; this crate only applies them.

#![deny(unsafe_code)]

pub mod bundle;
pub mod caller;
pub mod diagnostics;
pub mod guard_dns;
pub mod kernel;
pub mod machine;
pub mod paths;
pub mod pf;
pub mod protocol;
pub mod release;
pub mod service;
pub mod setup_run;
pub mod spec;
pub mod status_feed;
pub mod supervisor;
pub mod updater;

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub mod mac;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod win;
