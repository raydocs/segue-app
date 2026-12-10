## review-9-round3

Third review of #9 (`93e4300`).

- PF anchor is `com.apple/segue.ailock`. Stock `pf.conf` already calls
  `com.apple/*`, so the helper no longer edits or reloads `pf.conf`; a reload
  dropped a VPN's runtime anchor on a test Mac. The VM matrix fails if
  `/etc/pf.conf` changes during arm.
- The helper repairs drift on its own 5 s timer. The anchor counts as loaded
  only when it blocks every listed CIDR, `held` needs both layers, and a
  CIDR's states count as killed only after `pfctl -k` succeeds.
- A taken guard port rewrites Segue's resolver files to `192.0.2.1`, so armed
  names fail closed.
- Restore writes a disarmed intent when the file is missing or unreadable,
  releases the helper's `pfctl -E` token, and only stops a `segue-kernel`
  that runs from `/Library/Application Support/Segue/bin/`; an unreadable
  process table is a failed stop. The helper retries a release it adopted
  from Restore, and a failed fallback is always shown.
- PF token: a failed References query keeps the token, a failed record write
  is an error, and the record goes only once the token is released.
- A late 401 or offline error on a queued logout keeps a newer session.
- Installer: pinned publisher (team, bundle ID, Developer ID Application),
  installs from a verified root-owned copy, `flock` instead of a mkdir lock,
  a downgrade floor that survives an interrupted repair, and the extra AI
  list migrates and survives uninstall while the policy and intent remain.
- Release packaging requires `ai-lock.txt` and `cloud.json`; a packaged app
  missing either fails closed.
- ops-cli signs its own canonical bytes, requires an explicit `version`,
  checks the `ttl_hours` window, `ai_processes` and the default ECH name,
  and refuses server-added AI entries without `--approve-server-additions`.
- Worker: release URLs refuse port 0; a database error on release publish is
  a 500, not `RELEASE_ROLLBACK`.
- Matrix: a missing product list fails instead of using the fixture,
  `leak-rules` requires every product CIDR, and the Restore row fails on a
  PF read error or a kernel or `pf.reference` that survives the resume.
