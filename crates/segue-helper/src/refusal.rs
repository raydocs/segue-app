//! Refusal codes (rule 6). Each is a wire string the app maps to exactly one
//! action, so renaming one is a protocol break. The first seventeen are the
//! macOS helper's `HelperErrorCode` table, unchanged; a test reads that table
//! from the Swift source and fails on drift. The rest are new for Windows.

macro_rules! codes {
    ($name:ident { $($(#[$doc:meta])* $variant:ident => $wire:literal,)* }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($(#[$doc])* $variant,)* }

        impl $name {
            /// Every code, in table order.
            pub const ALL: &'static [$name] = &[$($name::$variant,)*];

            pub const fn as_str(self) -> &'static str {
                match self { $($name::$variant => $wire,)* }
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = ();
            fn from_str(raw: &str) -> Result<Self, ()> {
                match raw { $($wire => Ok($name::$variant),)* _ => Err(()) }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let raw = <String as ::serde::Deserialize>::deserialize(d)?;
                raw.parse().map_err(|_| serde::de::Error::custom("unknown code"))
            }
        }
    };
}
pub(crate) use codes;

codes!(RefusalCode {
    // macOS `HelperErrorCode`, same order.
    UnsupportedVersion => "unsupported_version",
    Malformed => "malformed",
    Unauthorized => "unauthorized",
    Internal => "internal",
    DevVerbRefused => "dev_verb_refused",
    IntentWriteFailed => "intent_write_failed",
    BundleNotConfigured => "bundle_not_configured",
    BundleKernelConfigInvalid => "bundle_kernel_config_invalid",
    BundlePolicyInvalid => "bundle_policy_invalid",
    BundleTicketInvalid => "bundle_ticket_invalid",
    BundleAiListInvalid => "bundle_ai_list_invalid",
    BundleWriteFailed => "bundle_write_failed",
    ExitInvalid => "exit_invalid",
    ExitSelectFailed => "exit_select_failed",
    DisarmReasonRefused => "disarm_reason_refused",
    /// An arm or disarm older than the stored generation, or a different
    /// request reusing it. Nothing changed; the app reads status and retries
    /// with the stored generation plus one.
    StaleGeneration => "stale_generation",
    /// Intent is clear; the layer release failed and is being retried.
    ReleaseFailed => "release_failed",
    // Windows.
    /// Another program's NRPT rule names an armed suffix; that name is not held.
    NrptRuleForeign => "nrpt_rule_foreign",
    /// A Group Policy NRPT table exists, so Windows ignores local rules.
    NrptOverriddenByPolicy => "nrpt_overridden_by_policy",
    /// Something else listens on the guard DNS address.
    GuardPortTaken => "guard_port_taken",
    /// The WinTun adapter could not be created or opened.
    WintunFailed => "wintun_failed",
    /// Tono is armed or mid-update; Segue will not arm beside it.
    TonoActive => "tono_active",
    /// `update_run`: the feed, the build, the bytes or the publisher did not
    /// check out. Nothing ran.
    SetupRejected => "setup_rejected",
    /// `update_run`: a setup the service started is still running.
    SetupBusy => "setup_busy",
});

impl RefusalCode {
    /// The codes shared with the macOS helper (`HelperErrorCode.all`).
    pub const SHARED_WITH_MACOS: usize = 17;
}

/// `last_error` values in a status read-back that are not refusals. Same
/// strings as macOS `HelperStatusError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusError {
    /// The supervisor spent its restart budget.
    KernelFailed,
    /// The watchdog stopped a kernel stuck in reconnect. Intent is still armed.
    KernelReconnectTimeout,
}

impl StatusError {
    pub const fn as_str(self) -> &'static str {
        match self {
            StatusError::KernelFailed => "kernel_failed",
            StatusError::KernelReconnectTimeout => "kernel_reconnect_timeout",
        }
    }
}
