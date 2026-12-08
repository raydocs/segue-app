- Windows, lane W2: new portable crate `crates/segue-helper`, the core the
  Windows service links. It holds the intent file (same three fields as
  macOS) with a generation fence (`stale_generation` refuses a late arm or
  disarm), the WFP filter model (loopback, tunnel, DHCP/NDP permits, one block
  per AI prefix, keys derived from filter content, exact-set verify), the NRPT
  renderer (one rule per suffix, guard or kernel loopback server, rewrite in
  place, foreign and Group Policy detection), last-failure files, and the
  refusal codes (the macOS table plus `stale_generation`, `nrpt_rule_foreign`,
  `nrpt_overridden_by_policy`, `guard_port_taken`, `wintun_failed`,
  `tono_active`). Rules 1, 2, 4, 5 and 8 are data in
  `crates/segue-helper/vectors/rules.json`; WFP and NRPT golden sets are in
  `vectors/golden/`. Tests read the macOS refusal, status and failure tables
  and fixtures in place and fail on drift. The `rust` CI job type-checks the
  crate for `x86_64-pc-windows-msvc`.
