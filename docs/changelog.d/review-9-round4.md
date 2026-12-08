## review-9-round4

Fourth review of #9 (`91d3c8d`).

- The taken-guard-port sinkhole is `127.0.0.2`. `192.0.2.1` routes out the
  default gateway, so armed lookups could leave the Mac. A failed rewrite is
  an error.
- PF anchor: no unconditional `pass quick` on `lo0` or the utun. Each CIDR
  gets a scoped, stateless `lo0` pass and a `block drop out quick`, `on ! <utun>` when a
  tunnel is up.
- `held` is proved, not cached: PF enabled, the `com.apple/*` call, every CIDR
  blocked and every state kill done, rechecked at most 5 s apart. Armed but
  not held shows the menu as degraded.
- Arm and disarm are ordered by generation. A stale disarm is refused
  (`stale_generation`) and the app retries once with the current generation.
  An unfinished release stays pending, stops the kernel, and answers
  `release_failed`, which falls back to Restore network; a failed Restore
  stays on screen.
- `pf.reference` lists every token that may be held. A token leaves the record
  only once its release is proved; Restore keeps an unreadable record.
- Restore flushes the legacy top-level `segue.ailock` anchor if it still has
  rules, and stops only a `segue-kernel` running from Segue's `bin/`.
- Installer: work directory is a fresh root-owned 0700 directory in
  `/private/tmp`, the kernel stop matches by path instead of `pkill`, PF tokens
  it cannot release are kept, the legacy anchor is flushed, the extra AI list
  migrates before `bin/` is touched, and a dead mkdir lock is cleared.
- Packaging and the app refuse an `ai-lock.txt` without the product floor.
  The matrix `leak-rules` probe always requires the floor CIDRs, and the
  Restore row checks that STOP and CONT took effect and that old PF tokens
  are gone.
- A queued logout never overwrites another session's record, and a late
  error never drops a newer session.
- ops-cli `--approve-server-additions` takes the exact comma list of the
  server-added entries.
- Worker: release URL hosts follow the client's label grammar (`_` and a
  leading `-` are refused); only a uniqueness conflict on release publish is
  `RELEASE_ROLLBACK`, and only when the latest build is not lower.
