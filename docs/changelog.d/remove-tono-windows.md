- Windows: Segue no longer handles Tono (owner decision, 2026-12-10).
  Removed the service's Tono survey, handoff, key cleanup and `tono-survey`
  command (`src/migration`, `src/win/tono.rs`), the `tono_active` refusal and
  failure reason, the tray updater's Tono gate, the Tono banner, uninstall
  button and account notice, `tono_present` and `migration` telemetry, and
  the W7 matrix's Tono rows. A PC with Tono gets Segue's normal checks, such
  as `nrpt_rule_foreign`. The dead loopback WinINet proxy button stays for
  any app (`loopback_proxy.rs`) and records `repair` step `clear_dead_proxy`.
