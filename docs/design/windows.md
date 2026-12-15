# Segue Windows app

Status: design, revised 2026-12-08. Second platform, built alongside the
macOS beta on the same Rust core. The product is the owner's.

Windows is a second front-end on the portable crates, not a port of the
macOS app. A LocalSystem service written fresh in Rust links `segue-client`,
runs `segue-kernel` with a new WinTun mode, and holds the AI lock in
persistent WFP filters and NRPT rules. The headline is the Mac's: AI traffic
leaves only through the connected IDC exit, other traffic keeps working, and
that holds when Segue is dead. This is not a block-everything kill switch
(segue-core's `docs/design/ai-lock.md`).

Read with `docs/design/macos.md` (rules 1–9, the process model this mirrors,
the Tono decisions), `docs/design/segue-client.md` (the portable client) and
`docs/research/kill-switch-survey.md` (the Windows WFP comparison).

Tono for Windows (Tauri + React app, `TonoService` and `TonoRelease`, WFP +
NRPT, NSIS installer) is shipping. Segue does not detect, migrate or take
over a Tono install (§9). Its service is
GPL-licensed and itself a fork of Clash Verge Rev's service, so it cannot be
relicensed into Segue's crates even by its owner. Segue takes Tono's lessons
(its decision log, its WFP weight-ladder bug) and never its code, exactly as
on the Mac. The same holds for every other clone named here: `sing-tun` and
WireGuard's Windows client are cited for behaviour, not copied.

## What exists today

| Piece | State | Source |
| --- | --- | --- |
| `segue-client` (catalog, policy, rule 9, release admission, connect FSM) | Ready. Pure Rust, `#![forbid(unsafe_code)]`, no OS calls; a Windows service links it unchanged | `crates/segue-client/src/lib.rs` |
| `services/cloud` | Login already accepts `client_platform: "windows"`. The release feed has one record and no platform | `services/cloud/src/login.ts`, `release.ts` |
| `segue-kernel` tun mode | macOS only; tun routes are `cfg(target_os = "macos")` | segue-core |
| Windows TUN | None. `tun_fd.rs` returns `Unsupported` off Unix; Windows interface binding in `socket_options.rs` is a stub | segue-core |
| macOS helper, release daemon, AI layer | Swift. Reused as contract (JSON fixtures, refusal codes, rules), not as code | `apps/macos/Sources` |

## Rules

Rules 1–9 are `macos.md`'s, unchanged. Each has a Windows test.

| Rule | Windows form |
| --- | --- |
| 1 Only a user action clears intent | Same intent file and generation fence. SCM recovery, service start, update and watchdog never write `armed=false`. |
| 2 No process owns protection | Persistent WFP objects live in BFE and NRPT lives in the registry. A starting service converges from `ai-lock.intent`. |
| 3 Never write proxy or per-adapter DNS | Segue writes only its own WFP provider and its own NRPT keys: no adapter DNS, no WinINet proxy, no DoH flags. |
| 4 No stored "verified" flag | Status reads WFP enumeration, NRPT keys, the adapter LUID and kernel control on each request. |
| 5 Last-failure files, logs never discarded | `%ProgramData%\Segue\<service>.last-failure.json`; stdout and stderr to `%ProgramData%\Segue\logs\`; both in the diagnostics zip. Windows Error Reporting writes a minidump of a crashing `SegueService.exe`, `segue-kernel.exe` or `Segue.exe` to `%ProgramData%\Segue\dumps\` (the installer's `LocalDumps` keys, 3 per process); the newest the exporting user may read go in the zip (their own `Segue.exe` dumps; every dump for an elevated administrator), and telemetry sends only a `crash` event with the process and exception code. |
| 6 One refusal code, one action | Same `HelperErrorCode` table, plus `nrpt_rule_foreign`, `nrpt_overridden_by_policy`, `guard_port_taken`, `wintun_failed`. |
| 7 An update consumes nothing | Same `admit_release` with no floor; the same build reinstalls. |
| 8 An update never gates IPC | The pipe handler never reads update files. |
| 9 No direct rule covers AI | Already in `segue-client` and the cloud compiler. The service calls the same admission; nothing is Windows-specific. |

## 1. Tunnel host

### 1.1 Where it lives

```
crates/segue-wintun/         (segue-core) wintun.dll bindings + ring I/O
crates/segue-kernel/         (segue-core) Windows tun mode: adapter, addresses, routes
crates/segue-helper/         intent, generations, WFP rule model, NRPT renderer,
                             last-failure; portable, tested on Linux
apps/windows/service/        SegueService, SegueRelease, segue-update
apps/windows/ui/             Native Shell window and tray, unprivileged
apps/windows/installer/      setup .exe
apps/windows/scripts/vm/     VM matrix
```

`segue-wintun` is a new crate: the WinTun call set (create/open adapter,
start session, receive/release, allocate/send, read-wait event, LUID and
driver-version queries) and the ring bookkeeping, with no policy and no
config. A packet is at most 65535 bytes, the driver buffer is valid only
until release, and send packets are allocated at their exact length.
`wintun.dll` 0.14.1 ships next to the binary and is loaded by full path,
never from `PATH`. It is a separate crate rather than another `tun_fd`
backend because `tun_fd` attaches a descriptor someone else opened, while on
Windows the kernel opens the adapter itself and receives from a
shared-memory ring with a wait event. The ring arithmetic (size bounds,
wrap, shutdown) is tested on Linux against a fake ring.

WinTun's driver is WireGuard LLC's signed driver, so Segue needs no
kernel-mode signing.

### 1.2 Adapter lifecycle

`segue-kernel` gains a `tun` config section, honoured on Windows:

1. Create the adapter "Segue" with a fixed GUID, or open it if it exists. A
   fixed GUID keeps one network identity; a random one makes Windows ask
   about network discovery on every launch.
2. Start a session with an 8 MiB ring.
3. Assign `172.19.0.1/32` and `fd00:5e9e::1/128`, the netstack defaults,
   outside the fake-IP range `198.18.0.0/15`.
4. Set MTU 1500, no DAD transmits, router discovery off, automatic metric
   off with metric 0, DNS registration off.
5. Install routes (§1.4).
6. Publish the adapter LUID and alias on the control API, so the service
   renders the tunnel permit without guessing (§2.1).

On stop: delete the routes, end the session, close the adapter. A crashed
kernel leaves no adapter behind (it disappears with its last handle; the
driver stays installed), so "kernel dead" is observable as "LUID gone",
never as a stale permit.

### 1.3 Ring I/O

One task waits on the read event and copies each received packet into
`Bytes` for the netstack; the copy is required because the driver buffer is
released right after. The send path drains `poll_outbound_batch_into` and
allocates, copies and sends each packet. A full ring is a retry with the
same backoff the fd writer uses, never a busy loop and never fatal unless the
session closed. Nothing above `PacketIo` changes: the rule table, fake-IP DNS
hijack, QUIC refusal, sniffing and AI tier are the same code as on macOS.

### 1.4 Routing

Full tunnel while connected, exit endpoints excluded, as on macOS.

- IPv4 `0.0.0.0/1` and `128.0.0.0/1`, IPv6 `::/1` and `8000::/1` via the
  adapter (`CreateIpForwardEntry2`). Half-routes win against the physical
  adapter's `/0` on prefix length rather than competing on metric.
- Every exit and relay address gets a `/32` or `/128` host route on the
  physical interface and gateway, installed before the half-routes.
- Fake-IP `198.18.0.0/15` is inside both half-routes by construction.
- Direct dials bind to the physical interface with `IP_UNICAST_IF` /
  `IPV6_UNICAST_IF` (the Windows branch of `socket_options.rs`). Binding is
  unreliable with weak-host send, so the kernel turns weak-host send off on
  the physical interface while the tunnel is up and restores it on teardown.
  The direct outbound's interface comes from `segue-client`'s plan.
- `SocketProtector` stays `None`; Windows has no `protect()` equivalent. The
  loop is broken by host routes and binding, and the WFP tunnel permit is
  keyed on the adapter LUID, so an unbound direct dial still cannot carry AI
  traffic off the tunnel.
- Kernel DNS listens on its own loopback address (`127.83.0.2:53`), which
  the existing "`dns.listen` must be loopback" check already accepts.

Kernel exit code 4 (`macos.md` appendix: utun, address, MTU or route
install failed) also covers WinTun adapter, address and route failures on
Windows; the service reports it as `wintun_failed`.

## 2. AI lock outside the process

### 2.1 CIDR layer: WFP replaces the PF anchor

One Segue WFP provider and one sublayer with new GUIDs (never Tono's).
Filters at `ALE_AUTH_CONNECT_V4` and `_V6`:

| Filter | Weight | Lifetime |
| --- | --- | --- |
| Loopback permit, hard (`CLEAR_ACTION_RIGHT`) | 8 | persistent + boot-time |
| Tunnel permit, `IP_LOCAL_INTERFACE` = WinTun LUID | 8 | session only; rendered only while the supervised kernel is alive and its published LUID matches the live adapter |
| DHCP and NDP permits | 7 | persistent + boot-time |
| Block, one per AI CIDR (built-in plus bundle `ai_cidrs`) | 1 | persistent + boot-time |

There is no block-all, so everything else passes by omission. This is the
Mac anchor ("pass on lo0, pass on utun, block each AI CIDR with its own
label") in WFP form. Install is one `FwpmTransaction`, install before
remove; then the service enumerates every filter under its provider key and
requires set equality with the rendered set before reporting `held`.

### 2.2 Name layer: NRPT replaces `/etc/resolver`

One NRPT rule per armed suffix (apex and dotted form) under
`Dnscache\Parameters\DnsPolicyConfig`. Segue's GUID-prefixed key name is the
ownership marker, the counterpart of `# managed by segue.ailock`. NRPT
servers are IP-only with no port, so the guard and the kernel each get their
own loopback address on port 53. Windows answers on all of `127.0.0.0/8`,
which avoids most port-53 conflicts.

| State | NRPT server for armed suffixes | Answer |
| --- | --- | --- |
| Tunnel up, kernel reports connected | Kernel address `127.83.0.2` | Fake-IP |
| Armed, tunnel down | Guard address `127.83.0.1`, served by the service | Empty NOERROR with RA set (Windows reads RA clear as a server failure); never forwards |
| Service dead, or boot before the service | Whichever Segue loopback address was last written, usually the kernel's `127.83.0.2` after shutdown or power loss; both are closed at boot | Fails fast (port unreachable), never leaks |
| Intent clear | No Segue rules | Normal |

Switching between kernel and guard rewrites each rule's server value in
place; Segue never deletes a rule to change it.

- **No NRPT catch-all.** Other names keep system DNS, as on the Mac. With
  the tunnel up, packets to the system resolver already enter the TUN and
  `hijack_dns` sees them.
- **No DoH flag capture or restore.** Windows auto-upgrades only known public
  resolvers, and Segue's NRPT servers are loopback addresses, so armed names
  cannot be upgraded. That removes Tono's snapshot and restore subsystem and
  its "lost original" bugs.
- A foreign NRPT rule for an armed suffix gives `nrpt_rule_foreign`; that
  name is not held. A Group Policy NRPT table (under
  `SOFTWARE\Policies\…\DnsPolicyConfig`, where Windows ignores local rules)
  gives `nrpt_overridden_by_policy`.
- If something else holds port 53 on a Segue loopback address, the service
  reports `guard_port_taken`.

The catch-all removal, the DoH behaviour and the Group Policy behaviour are
confirmed on the VM in stage W3 before the beta.

### 2.3 Boot: Windows holds from the first packet

Persistent and boot-time WFP filters drop AI CIDRs before BFE and the
service start. The NRPT rules survive reboot pointing at whichever Segue
loopback address was last written; both are closed at boot, so armed names
fail fast until the service starts and re-arms. Where the Mac holds "after launchd starts the helper", Windows holds
from the first packet. Re-arm comes from `ai-lock.intent` exactly as on the
Mac. A block-all is never persisted.

### 2.4 Arm, disarm, watchdog

- **Arm:** check competing routes → persist intent → WFP → NRPT → start the kernel.
- **Disarm** (user action only): clear intent → delete Segue NRPT rules and
  read back → delete Segue WFP objects by provider key → flush the resolver
  cache. Names are released before CIDRs.
- **Watchdog:** stops the kernel 12 s after it loses its exit
  (`WAIT_DEADLINE`) and never touches intent.

The Windows service compares active IPv4 and IPv6 defaults and split defaults,
excluding Segue by LUID. Longest prefix wins, then route plus interface metric.
Only a type 53 virtual interface winning both halves of one family triggers
`tun_default`. A tie, unknown cost, a single broad route, system proxy or PAC
is advisory. Tailnet and subnet routes alone do not block. This heuristic does
not prove reachability or cover arbitrary partitions, policy routing or filters.

Arm rescans before writing intent. Route changes through /8, wake and a status
read after a route or DNS conflict invalidate the ten-second scan cache. The
tray offers Recheck instead of Connect for a competing default. It reports
adapter and rule observations in connection details without assigning blame.
A connected tunnel alone cannot confirm AI protection: unresolved conflicts or
missing tunnel and DNS evidence keep that claim out of the window and tray.

An armed takeover withdraws
the tunnel permit, returns names to Guard and stops our child without clearing
intent. When the conflict clears, normal supervision resumes. Forced termination
can leave physical exit host routes; never delete a pre-existing row on restart.
New Windows TUN bundles use an ephemeral loopback proxy port instead of 1080;
older bundles need a sync. DNS and the control API keep their existing addresses.

### 2.5 Stated leaks

The Mac's stated leaks carry over word for word: CDN-fronted vendors, app
DoH to a resolver that is not armed, literal IPs outside the AI CIDRs, and
QUIC to unlisted IPs. The VM matrix asserts each as an expected leak, so it
turns red only on a leak this design does not admit.

## 3. Processes

```
Segue.exe          Native Shell UI, logged-in user, medium integrity
   |  named pipe \\.\pipe\segue-service   (same JSON envelopes as service.sock)
   v
SegueService.exe   LocalSystem, SCM auto-start, depends on BFE, recovery 5/10/30 s
   |  spawns in a job object, supervises, 12 s reconnect watchdog
   v
segue-kernel.exe   LocalSystem child; WinTun adapter, half-routes, DNS, control API
   ^
   |  \\.\pipe\segue-release        (Restore network only)
SegueRelease.exe   second LocalSystem service; Restore without the main service
```

| macOS | Windows |
| --- | --- |
| `segue-core-helper` LaunchDaemon, `KeepAlive` | `SegueService`, SCM auto-start, recovery actions |
| `segue-release` LaunchDaemon | `SegueRelease`, own pipe; kills the main service's job first |
| Unix socket, `getpeereid`, `LOCAL_PEERTOKEN`, code requirement | Pipe DACL (SYSTEM, Administrators, the installing user's SID) and `PIPE_REJECT_REMOTE_CLIENTS`; then `GetNamedPipeClientProcessId`, hold the process handle, token SID equals the `allowed-sid` file, image path equals the installed `Segue.exe`, `WinVerifyTrust` publisher equals the service's own |
| `kern.bootsessionuuid` for long-lived rights | Boot ID from a volatile registry key |
| `/Library/Application Support/Segue/`, 0700 | `%ProgramData%\Segue\`: SYSTEM and Administrators write; Users read only `*.last-failure.json`, and may add crash dumps to `dumps\` but read only their own |
| `/Library/Logs/Segue/*.log` | `%ProgramData%\Segue\logs\*.log` |
| utun, `PF_ROUTE`, `IP_BOUND_IF` | WinTun (fixed GUID), `CreateIpForwardEntry2`, `IP_UNICAST_IF` |

Both link `segue-client`. The UI signs in as the user (refresh token in
Credential Manager), admits `/bootstrap` (catalog, policy, ticket, rule 9),
prepares the kernel plan and sends it as `install_bundle`, as the Mac app
does. The service trusts none of it: before writing anything it checks the
policy and ticket again with the keys in the `cloud.json` shipped beside it
(signature, expiry, rollback floor, rule 9), requires the extra AI list to
name everything the signed policy adds, and sets the kernel config's DNS
address, policy keys and policy and ticket files itself. Before every spawn
the service checks that `segue-kernel.exe` carries its own Authenticode
publisher.

The pipe envelopes and verbs are the Mac's, read in place from
`apps/macos/Tests/SegueKitTests/Fixtures/helper-*.json`, so a protocol
change shows up as a failing test on both platforms.

## 4. Installer and updater

Windows cannot overwrite a running `.exe`, and a directory junction cannot be
swapped atomically the way `rename(2)` swaps a symlink. The Mac's property
("the installed set is entirely old or entirely new") is reached this way:

1. Every privileged binary goes to `%ProgramFiles%\Segue\bin\<build>\` and
   the UI to `%ProgramFiles%\Segue\app\<build>\`. Old folders stay until the
   next successful update, so a running process is never replaced under
   itself.
2. The pointer is `%ProgramData%\Segue\current`, a one-line file written
   with write-temp then `MoveFileEx(REPLACE_EXISTING | WRITE_THROUGH)`,
   atomic on NTFS. Both services' SCM `ImagePath` and the Start-menu
   shortcut follow it. `segue-update` sets them and reads them back; at boot
   a one-shot check repairs any that disagree with `current`, the
   counterpart of the Mac's `RunAtLoad` commit-or-rollback.
3. `segue-update.exe` is the installed copy, run by the service as a
   one-shot child outside the service's job. It writes `update\result.json`
   before and after each step. It stops both services (WFP and NRPT stay),
   places the new folder, swaps `current`, rewrites `ImagePath`, starts the
   services, and waits 60 s for `status_read` to report the new build with
   the AI layer matching intent; otherwise it points back.
4. The installer is a small signed setup `.exe` (the NSIS shell Tauri
   already builds) that ships `wintun.dll` 0.14.1 and runs the same
   `segue-update` primitive behind one UAC prompt. A reinstall takes the same
   path, so a manual repair always works. MSI only if an enterprise customer
   asks; Windows Installer's component rules fight versioned folders.
5. **Release feed.** macOS clients decode the release body with
   `deny_unknown_fields`, so adding a `platform` field would break them.
   Windows gets its own route, `GET /api/v1/release/windows`, with the same
   five-field body, the same signing key and context, published with
   `publish-release --platform windows`. The Mac route is untouched.

6. **In the tray app.** `Segue.exe` reads the Windows feed at launch and
   every 6 hours and admits it with `admit_release` under the policy keys in
   its `cloud.json`. A newer build shows 更新并重启, with a stronger notice
   below `minimumBuild`. Right after a check finds it, in the background,
   the app downloads the setup into `%LOCALAPPDATA%\Segue\updates\<build>\`
   (a feed URL on the cloud's `/downloads/` path comes from each
   `cloud.json` entry in turn, 6 s per entry like API calls, until one
   serves the signed sha256), reopens it shared for reading only and keeps
   that handle, checks the sha256 and that its Authenticode publisher equals
   the running `Segue.exe`'s, and removes other build folders. Nothing runs
   until the click. On click the app sends `update_run` on the service pipe with the signed release envelope
   and the open file handle; a service too old for `update_run` makes it fall
   back to running the setup elevated. Setup does the swap, health check and
   rollback above. The app
   starts `app\<build>\Segue.exe` and quits only when `current` names the
   new build. A copy outside `%ProgramFiles%\Segue\app\<build>\` or an
   unsigned one never offers an update.

Updates install on click; automatic after a month (Mac decision 7).

7. **`update_run`: no UAC on update.** `SegueService` runs as SYSTEM, so it
   runs the setup itself (`setup_run.rs`, `win/setup.rs`). Only the
   installed `Segue.exe` of an allowed user reaches the verb (the caller
   check), and nothing it sends is trusted. The service admits the release
   under the policy keys of its own `cloud.json` and requires a build above
   its own before it reads any bytes; duplicates the caller's file handle
   with the caller's own access (`DUPLICATE_SAME_ACCESS`, disk files only),
   never opening a path the caller names; copies it, capped at 512 MiB, into
   `%ProgramData%\Segue\setup\` (SYSTEM and Administrators only); and
   checks the sha256 and the Authenticode publisher (the service's own) of
   that copy through a handle that denies writes and deletes until the
   process exists. The setup runs with `/S` only, TEMP inside that folder,
   one at a time (`setup_busy`); `segue-update` refuses a lower build again.
   Refusals are `setup_rejected`. The service hands back a wait-only
   process handle; the app reads the exit code and `current` as before. A
   first install still runs behind UAC.

## 5. Signing

Authenticode is load-bearing. The pipe's caller check and the check before
every kernel spawn both compare publishers, so dev builds need a test
certificate and release builds a real one. Since 2024, EV no longer grants
instant SmartScreen reputation: every new publisher sees warnings until
reputation builds, and Windows 11 Smart App Control blocks unsigned
executables outright.

| Option | Cost | Who qualifies |
| --- | --- | --- |
| Azure Artifact Signing (formerly Trusted Signing) | $9.99/month plus a paid Azure subscription | Organizations in the US, Canada, EU, UK; individuals only in the US and Canada. Signs from GitHub Actions, no USB token |
| OV certificate (DigiCert, Sectigo, …) | $150–300/year | Worldwide; key on a hardware token or cloud HSM |
| EV certificate | $400+/year | No SmartScreen advantage any more |

Tono's Windows releases carry no Authenticode signature (only Tauri updater
signatures), so there is no publisher reputation to inherit. The publisher
is in the US, so Segue signs with Azure Artifact Signing from GitHub
Actions (§8).

## 6. Tests

**On the existing Linux CI.** `crates/segue-helper` holds the rule vectors
for rules 1, 2, 4, 5 and 8, the WFP filter golden sets (built-in CIDRs, a
bundle that adds CIDRs, tunnel permit present and absent) and the NRPT
golden sets (kernel, guard, clear, foreign rule). `segue-wintun`'s ring and
the route arithmetic (half-routes, exit exclusions) are tested against
fakes. The AI list drift test compares `ai-lock.txt` with the Mac fixture.
The `rust` job adds `cargo check --target x86_64-pc-windows-msvc` for the
Windows crates so `cfg(windows)` code compiles on every PR.

**On the owner's Windows machine on Instabox** (§8). The reboot and
uninstall rows need a real machine with Administrator rights, which
GitHub-hosted runners cannot give. The reboot rows ran with a plain restart;
whether the uninstall rows need snapshot and restore is still to confirm.
The matrix is the Mac's table with Windows commands:

- connected: ordinary traffic and AI traffic use the fixture exit;
- kill the kernel: ordinary traffic goes direct, an armed name fails fast,
  an AI CIDR is dropped;
- kill the service, and wedge it then press Restore network;
- reboot armed (held from the first packet) and reboot clear (nothing held),
  both passed on Instabox on 2026-12-09 (segue-core `ccf7749`, segue-app
  `30e7e60`): armed, AI CIDRs were dropped and `api.anthropic.com` failed
  fast from the first probe, 11 s after boot, until the service re-armed from
  intent; clear, no Segue filters or NRPT rules and every name resolved
  normally;
- install, reinstall the same build, and kill an update at each step;
- the stated leaks of §2.5 as expected leaks.

## 7. Stages

Lanes branch from `feat/segue-windows` (whose macOS rebuild base is now on
`main`), so Windows work integrates on `feat/segue-windows` before landing on
`main`. No lane touches `apps/macos`. Sizes are one person, estimated.

| Lane | Files | Starts | Done when | Size |
| --- | --- | --- | --- | --- |
| W0 Design doc | `docs/design/windows.md` | now | merged | 1 day |
| W1 Kernel on Windows | segue-core: `segue-wintun`, `segue-kernel` tun mode, `socket_options.rs` | now | On a Windows VM traffic uses the fixture exit while the kernel lives and goes direct when it dies; ring and route arithmetic tested on Linux | 3–4 weeks |
| W2 Portable helper core | `crates/segue-helper` (new), CI `--target` check | now | Rules 1, 2, 4, 5, 8 vectors and WFP/NRPT golden sets green on Linux | 1.5 weeks |
| W3 Windows service | `apps/windows/service` | after W2's types (about 1 week in) | VM rows: armed, kill kernel, kill service, reboot armed and clear, Restore with the service wedged | 3 weeks |
| W4 Install, update, signing | `apps/windows/installer`, `segue-update`, CI signing job; `services/cloud/src/release.ts` route and `ops-cli.ts` | signing account now; code after the W3 skeleton; cloud change after the Mac release-feed work merges | A clean VM installs with one UAC prompt; the same build twice is a no-op; an update killed at each step ends on one whole build | 2 weeks |
| W5 UI | `apps/windows/ui` (Tauri, fresh) | now, against the protocol fixtures | The owner connects, kills the UI, ordinary traffic works, an armed name does not resolve | 1.5 weeks |
| W7 VM matrix | `apps/windows/scripts/vm` | after W3 | Nightly red on a real leak, green on the expected leaks | 1 week |

W1, W2 and W5 touch disjoint files. With three or four people the critical
path is W1 (about four weeks) plus W7; one person, about 13 weeks.

Out of this list, on purpose: ARM64, Microsoft Store, per-app filtering,
block-everything modes, MSI.

## 8. Decisions

Settled by the owner, 2026-12-08:

1. **Fresh service.** The Windows service is written fresh in Rust; no Tono
   code.
2. **Start now.** W0, W1, W2 and W5 start now. W4's cloud change waits for
   the Mac release feed to merge.
3. **Tauri UI**, written fresh.
4. **No Tono handling** (owner, 2026-12-10). Segue for Windows is a
   separate app and does not detect, migrate, take over or uninstall Tono.
5. **Signing.** The publisher is in the US, so Segue for Windows signs with
   Azure Artifact Signing ($9.99/month plus a paid Azure subscription),
   from GitHub Actions (§5).

6. **Test machine.** The VM matrix (§6) runs on the owner's own Windows
   machine on Instabox, not an Azure VM. The reboot rows passed there with a
   plain restart; whether the uninstall rows need snapshot and restore is
   still to confirm.

Assumed without asking: x64 only, Windows 10 22H2 and Windows 11, no
Microsoft Store, no per-app filtering.

## 9. Dead loopback proxy, and a PC that still has Tono

An app that sets a loopback WinINet proxy and quits without undoing it leaves
web pages unable to load. The tray app, running as the user, reads the
proxy; when every entry is loopback and nothing listens on any listed port,
it offers a button that turns `ProxyEnable` off after checking again
(`apps/windows/app-core/src/loopback_proxy.rs`). A proxy with a
listener, such as Clash Verge, is left alone. `SegueService` never writes
WinINet settings (rule 3).

Segue has no Tono-specific code. Tono's WFP filters and NRPT rules are
foreign objects to Segue's normal checks: an NRPT rule Segue does not own for
an armed AI name is `nrpt_rule_foreign`, and Tono's block-all sublayer, while
Tono is armed, can veto Segue's tunnel permit. The user uninstalls Tono
themselves.
