# Segue macOS app

Status: design, revised 2026-12-08 for the Tono merge. First platform to
ship. The product is the owner's.
The core scenario is Claude Code, Codex, ChatGPT and Claude desktop on a Mac
on a censored network. The headline is the AI lock: AI traffic leaves only
through the connected IDC exit, and other traffic keeps working. This is not
a block-everything kill switch (`docs/design/ai-lock.md`).

Tono is the same owner's product, and Segue replaces it. Segue is the
product; Tono's users move to it (§8). Segue keeps the helper, AI lock and
release daemon already in `apps/macos`, which were written fresh for this
repository, and takes only ideas from Tono, never its code. Tono file names
below (`KillSwitchPF.swift` and so on) are Tono's, cited for the lesson
they taught; nothing here is a copy. Other apps are the clones named in
`docs/research/kill-switch-survey.md`.

The beta is a notarized Developer ID app the owner can hand out. It is not an
App Store app, and it does not wait on the mobile FFI kernel mode
(`docs/design/ffi-kernel-embedding.md` stages 2–7).

## Rules

Each rule removes a state that one of Tono's update and recovery bugs
needed, so no guard has to catch it later. Every rule has a test that fails
when it breaks (stage 1, §6).

1. **Only a user action clears intent:** Disconnect, Restore network, or
   Sign out. No watchdog, timer, startup step, crash, update or failed
   request writes `armed=false`. A watchdog may stop the kernel and nothing
   else. (Tono's Core-down watchdog released the kill switch in the middle
   of an update.)
2. **No process owns protection.** The AI layer is kernel state: the PF
   anchor and the `/etc/resolver` files, tied to the intent file. A helper
   that starts reads the intent file and converges. Replacing the helper
   hands nothing over. (Tono's update executor failed when the protection
   it expected to inherit had been released.)
3. **Segue never writes system proxy settings or per-service DNS.** With
   nothing of its own there, it never has to decide whether a setting is
   its own. (Tono judged a loopback system proxy "ours" from a `/var/run`
   config that is gone after reboot, and then refused recovery for as long
   as another tool's proxy stayed set.)
4. **Nothing stores a "verified" flag.** Every status field is read from the
   system when someone asks. (Tono recorded a disconnect as verified without
   proof.)
5. **Every daemon writes the stage and an allowlisted reason code of its last
   failure** to a root-owned file before it exits, and launchd output goes to
   a log file, never `/dev/null`. Diagnostics export both. (Tono's executor
   failure reason was never recorded.)
6. **Each refusal code maps to one action in the UI, and a button is shown
   only when the current read-back says its action can succeed.** (Tono told
   the user to repeat a button that could not succeed.)
7. **An update consumes nothing.** A downgrade is refused by comparing with
   the installed build, so reinstalling or retrying the same build always
   works. (A consumed release sequence blocked reinstalling the same Tono
   version.)
8. **An update never gates helper IPC.** (Tono's pending-update gate blocked
   the updated app from reconnecting.)
9. **No direct rule may cover an AI name or AI CIDR**, whether it comes from
   the user or the catalog. "Cover" means a domain rule equal to, a parent
   of, or a child of an AI suffix, or a CIDR that overlaps an AI CIDR. The
   policy compiler refuses such a rule, and `segue-client` refuses a bundle
   that carries one, so a bad publish cannot reach a Mac. A catch-all
   direct rule is allowed only after the AI tier. (The leak the owner
   reported in Tono started with user-added direct rules.) The check
   reads the bundle's `rules` array and the `direct` actions in it; a
   `default` of `direct` is the catch-all and is not a rule. It compares
   against the kernel's built-in list plus the bundle's own `ai_domains`
   and `ai_cidrs`, so a bundle that leaves a name out cannot make it
   routable. A domain keyword covers any AI suffix that contains it.
   Refusals are stable codes, never a silent drop:

   | Where | Code |
   | --- | --- |
   | `services/cloud` preview and publish (HTTP 400) | `POLICY_DIRECT_RULE_COVERS_AI` |
   | `segue-client` bundle admission (`PolicyError`) | `direct_rule_covers_ai` |
   | The Mac, `AILockList.firstDirectRuleConflict(rules:)` | returns a `DirectRuleConflict` (rule index, rule text, the AI entry it covers) |

   The Mac function is the check for `BootstrapAdmission`, which must call
   it on the bundle's rules (stage 4 wiring).

## What comes from Tono

| Tono part | In Segue |
| --- | --- |
| Update transaction (`UpdateTransaction`, `UpdateExecutor`, `UpdateStorage`, `UpdatePackage`, `UpdateRuntime`) and the app's updater and recovery screens | Dropped. §4's symlink swap replaces it. |
| Socket server and HTTP layer | Dropped. `HelperSocketServer` exists. |
| Kill-switch manager and PF renderer | Dropped; Segue has no block-everything mode. Kept as lessons: one `label` per rule, no `load anchor … from` in `pf.conf`, and kill states only for the armed CIDRs. |
| Protected DNS manager | Dropped (rule 3). Migration only reads per-service DNS. |
| Selective fail-open layer | Dropped. Its 25 AI suffixes join the built-in list (§2). |
| Core manager, release worker | Already rewritten as `KernelSupervisor` and `segue-release`. |
| Sleep/wake gate | Ported only if the VM sleep row fails. |
| Peer check, install script | Same peer checks and versioned installer written fresh (`PeerAuthorization.swift`, `install-helper.sh`), invoked in-app through an `SMAppService.daemon`-verified Mach-O launcher (`segue-installer`, §3) instead of `osascript`. |
| Account client and email sign-in | Same flow, written fresh (`CloudClient`, `AccountSessionModel`). |
| Routing modes, config pipeline, subscriptions, system proxy, views, telemetry, uploaders, crash reporter, sing-box, mihomo, tailscale | Dropped. |

## 1. Tunnel host

Three ways to hold a packet path on macOS:

| | System Extension `NEPacketTunnelProvider` (Developer ID) | App Store app extension | Root helper + utun (Tono) |
| --- | --- | --- | --- |
| Who ships it | Proton Mac: `NEProvider.startSystemExtensionMode()` in `proton-ios-mac-app` `apps/macos/ProTUN-Extension-Desktop/main.swift:40`. sing-box standalone: `Variant.useSystemExtension = true` in `sing-box-for-apple/SFM.System/StandaloneApplicationDelegate.swift:9`, provider in `SystemExtension/PacketTunnelProvider.swift`. | WireGuard: `PacketTunnelProvider: NEPacketTunnelProvider` in `wireguard-apple/Sources/WireGuardNetworkExtension/PacketTunnelProvider.swift:8`, no kill switch. sing-box also builds this shape (`Extension/PacketTunnelProvider.swift`). | Mullvad desktop: LaunchDaemon `net.mullvad.daemon` (`mullvadvpn-app/dist-assets/uninstall_macos.sh:32`), userspace tun via `gotatun::open_tun` (`talpid-wireguard/src/lib.rs:482`, `talpid-wireguard/src/gotatun/mod.rs:265`), pf anchor `"mullvad"` (`talpid-core/src/firewall/macos.rs:24`). Tono: LaunchDaemon, sing-box opens the tun, helper owns PF. |
| AI lock while our process is dead | Extension death removes the tunnel routes. `includeAllNetworks` then blocks **everything** (Proton sets it from `WireguardConfigurator.swift:94-98` in that clone). A split route for AI prefixes just disappears, and AI goes direct. Proton's extra layer is `NEFilterPacketProvider`, and it drops packets that are not for the tunnel (`ProTUNPacketFilterProvider.swift:25-27`) — again everything, not AI only. | Same route behaviour, and a sandboxed appex cannot install PF or a LaunchDaemon. No way to leave an AI-only hold behind. | utun and its routes die with the process, so ordinary traffic falls back to the physical network. PF rules and `/etc/resolver` files are kernel state and survive the process. That is the only one of the three that can drop AI and pass everything else while Segue is dead. |
| App quit | NE stops unless on-demand reconnects it. Proton's always-on zero-peer tunnel does **not** re-arm at boot (`WireguardConfigurator.swift:307` sets `isOnDemandEnabled = false`; see `docs/research/kill-switch-survey.md` §5). | Same. | Helper is `KeepAlive` + `RunAtLoad` (`apps/macos/Tono/Resources/tono-core-helper.plist:16-19`). Quit stops the kernel and keeps the narrow hold (Tono decision `docs/decisions/073-2026-10-07-normal-quit-retains-ai-floor.md`). |
| Crash | System extension is restarted by sysextd only if the OS still wants the tunnel. There is no separate AI hold. | Same, plus jetsam. The ~50 MB cap is documented for the iOS tunnel (`tono` `apps/ios/PacketTunnel/PacketTunnelProvider.swift:204-205`). Neither Proton's nor sing-box's macOS provider sets a budget; a root process has no NE cap. | launchd restarts the helper. PF and resolver files stay. Tono's idle loop releases a **full** block after ~30 s (`KillSwitchManager.swift` as cited in `docs/research/kill-switch-survey.md` §5); Segue must not release the narrow layer on that timer. |
| Reboot | No macOS product in the survey blocks before launchd. Mullvad documents the window (`mullvadvpn-app/docs/known-issues.md:45-70`). | Same. | Helper starts at load. Tono **refuses** to re-arm a full block (`docs/decisions/035-2026-09-30-boot-does-not-rearm-kill-switch.md`) because a leftover block is an unrequested lockdown. A narrow AI layer is safe to re-arm from persisted intent. See §2. |
| Sleep / network change | NE gets `NWPath` updates inside the provider. | Same. | Segue does not port Tono's sleep/wake gate unless the VM sleep row fails. The utun's routes vanish if the interface does; the AI layer does not. On wake the helper reads the kernel control API and reconnects, and does not clear intent. |
| Update | Replacing a system extension needs another user approval and drops the tunnel for the swap. | App Store delivers it; still drops the tunnel. | One symlink rename swaps helper, kernel and release daemon (§4). The AI layer stays in PF and `/etc/resolver` across it; nothing is handed over. |
| Install | System Settings approval, Developer ID, notarization. Not accepted by the Mac App Store. sing-box's standalone build **also** registers a root helper (`HelperServiceManager.swift:10-22`, `SMAppService.daemon`) for neighbour-table / NAT work, not for the tunnel. | App Store, or Developer ID with a one-time VPN approval. Least friction. Cannot do the lock. | `SMAppService.daemon` registers `com.segue.installer` (`segue-installer`), approved once in System Settings > Login Items ("Allow in the Background"); `segue-installer` verifies the app bundle and runs `install-helper.sh` into `bin/<build>` + `bin/current` (§3). CLI `sudo install-helper.sh --apply` remains available. |
| Entitlements | Network Extension system-extension entitlement, `packet-tunnel-provider`. Filter needs a second extension (Proton's packet filter). | App-extension Network Extension entitlement. Sandbox. | No Network Extension entitlement. Hardened runtime, no `com.apple.security.get-task-allow` (the peer requirement rejects it: `PeerAuthorization.swift:30-47`). Developer ID + notarization. |
| Memory | No 50 MB jetsam in these macOS providers. The process is still a NE the OS can kill, and sing-box keeps an OOM reporter (`Library/Shared/OOMReportManager.swift`). | The iOS cap is real; macOS appex limits are tighter than a normal process and are not something to bet the kernel on. | Ordinary root process. `segue-kernel`'s budget (`docs/design/ffi-kernel-embedding.md` §5.2, ~17 MiB before TLS) is irrelevant as a cap. |

**Use the root helper and a utun.** The lock has to keep working when the GUI,
the kernel, or both are dead, and it must not take the rest of the Mac
offline. NE can do "block everything" or "block nothing" at that moment. It
cannot do "block AI, pass the rest" without a second privileged mechanism,
which is the helper again. Proton and sing-box are the wrong shape for this
product: they are full-tunnel VPNs. Mullvad's desktop and Tono are the right
shape, and Tono's code is already the AI-scoped one (`renderAIHomeRules`,
`SelectiveFailOpen`).

The kernel is not linked into the helper. `CoreManager` execs `segue-kernel`,
the way it execs sing-box today. FFI `proprietary-kernel` stays the mobile
plan.

While the tunnel is healthy the kernel takes the **default route** (exit
address excluded, so the carrier does not loop). That is what makes DNS,
SNI and the QUIC drop in `docs/design/ai-lock.md` apply to apps that ignore
the system proxy. "Other traffic keeps working" is the dead-tunnel case: the
utun closes, its routes go with it, and only the AI layer remains. A
split-tunnel default would let hard-coded DoH and QUIC-to-a-real-IP bypass
the kernel the whole time the user is connected.

## 2. AI lock outside the process

Two different layers, both owned by the helper, neither of them
`block drop all`:

1. **PF anchor `com.apple/segue.ailock`.** Stock `/etc/pf.conf` already
   calls every `com.apple` child through `anchor "com.apple/*"`, so Segue
   never edits or reloads `pf.conf`. A reload replaces the main ruleset and
   drops anchors other products loaded at runtime (a VPN's top-level anchor
   was lost this way on a test Mac). Nothing Segue owns is loaded at boot,
   including Safe Mode, where this daemon does not run
   (`docs/decisions/034-2026-09-30-pf-conf-does-not-load-rules-at-boot.md`).
   While intent is armed the helper loads the child in one `pfctl -f -`
   transaction. On every arm it checks that the live main ruleset still calls
   `com.apple/*`; if someone replaced Apple's ruleset, the arm reports
   `pf_hook_rejected` instead of reloading. It holds a `pfctl -E` reference
   while armed (`pf.reference`,
   §4) and releases it with `pfctl -X` on disarm. The record lists every
   token that may still be held, newest last; a token leaves it only once
   `pfctl -X` succeeds or `pfctl -s References` no longer lists it, so an
   interrupted release is retried by the next disarm or Restore. On a Mac that never ran PF,
   loaded rules would otherwise match nothing. A CIDR new to the anchor has
   its states killed (`pfctl -k 0.0.0.0/0 -k <cidr>`), never `-F states`. The
   steady-state skip lasts at most 5 s and only while the resolver files on
   disk match; after that the arm re-proves the parent call, the live anchor and the
   PF state, so a flushed anchor or deleted file is repaired. The anchor
   counts as held only when PF is enabled, the main ruleset calls
   `com.apple/*`, the live rules block every listed CIDR, and every CIDR's
   state kill succeeded; a status that is armed but not held shows the menu
   as degraded. Rules, per CIDR: `pass out quick on lo0` to that CIDR with
   `no state` (label `segue-ai-lo-N`; a stateful pass matches only the SYN,
   so the SYN-ACK of a lo0 flow inside the prefix would hit the block), then `block drop out quick` to it, scoped
   `on ! <utun>` when a tunnel is up (label `segue-ai-N`). There is no
   unconditional pass on `lo0` or the utun, because a `quick` pass there
   would also pass traffic another product's later anchor meant to block.
   Each rule has its own `label` so pfctl cannot collapse rules (`HelperProtocolVersion.swift:52-63` is the bug that
   taught that). No `user` match: the kernel reaches the IDC exit by IP, never
   by dialling an AI address (`renderAIHomeRules`, `KillSwitchPF.swift:625-649`).
   The CIDR list is the kernel's list: the 3 CIDRs in segue-core's
   built-in `crates/segue-kernel/data/ai-lock.txt` (`160.79.104.0/23`,
   `153.61.224.0/22`, `2607:6bc0::/48`) plus the signed bundle's
   `ai_cidrs`. The bundle can only add; it cannot remove a built-in entry.
   Shared CDN ranges stay out (OpenAI's published ranges are egress, not
   destinations). The renderer must not grow a second list.

2. **DNS guard.** Not a machine-wide resolver. `networksetup -setdnsservers`
   cannot carry a port, and the kernel's DNS listens on `127.0.0.1:15353`
   (not port 53). Pointing every service at `127.0.0.1` never reaches it, and
   a failed read-back used to remove the resolver files and leave armed names
   on system DNS. That is more open, so tunnel-up does not rewrite per-service
   DNS at all. Other names keep whatever the system already uses.
   - A resolver file without Segue's marker belongs to someone else (Tono,
     a VPN, MDM). The helper neither overwrites nor removes it, and reports
     `resolver_file_foreign`; that name is not held. If the guard listener
     cannot bind its port, another listener there could answer, so Segue's
     own files are rewritten to `nameserver 127.0.0.2` (loopback, nothing
     listens; a TEST-NET address such as `192.0.2.1` routes out the
     default gateway and leaves the Mac) and armed lookups time out
     (`guard_port_taken`). A failed rewrite is an error, not ignored. The next
     converge points them back at the guard once the port is free.
   - The helper's watchdog timer re-converges an armed layer every 5 s, so a
     flushed anchor or a deleted resolver file is repaired without a client
     reading status. The anchor counts as loaded only when its live rules
     block every listed CIDR, and `held` needs both the anchor and the names.
   - While intent is armed, every suffix has an `/etc/resolver/<suffix>` file
     (`resolver(5)`): `nameserver 127.0.0.1` and `port <n>`. Armed names take
     that listener; other names never see it. The built-in list is the
     union of segue-core's `ai-lock.txt` (42 suffixes: Anthropic, OpenAI,
     Cursor, xAI, GitHub Copilot, Gemini) and the 25 AI names the owner
     chose from Tono. Twelve of Tono's names are already in the 42. The
     other 13 are added: `anthropic.ai`, `claude.app`, `claude.site`,
     `clau.de`, `claudestudio.com`, `claudemcpclient.com`, `grok.x.com`
     (a subdomain of `x.com`, which is not on the list), `perplexity.ai`, `perplexity.com`,
     `pplx.ai`, `dashscope-intl.aliyuncs.com`, `dashscope-us.aliyuncs.com`,
     `maas.aliyuncs.com`. The signed bundle's `ai_domains` also carries
     Tono's 25 from day one. The bundle can only add names; a Mac without a
     bundle still holds the whole built-in list. Rule 9 keeps every direct
     rule off all of these names.
   - **The 25 in the signed bundle.** `services/cloud/src/ai-lock.ts` lists
     them (`TONO_AI_SUFFIXES`, identical to Tono's `SelectiveFailOpen.suffixes`).
     Every policy preview puts them first in `ai_domains`; ops adds more
     with `pnpm ops put-ai-list` (or `ai_extra_domains` on a preview), and
     those follow the 25. Publishing a signed policy that omits any of the
     25 fails with `POLICY_AI_FLOOR_MISSING`, so ops can add and can never
     remove. Changing the 25 themselves is a cloud change, not an app
     release. Tono's hard-coded `160.79.104.0/23` is not in the cloud list;
     a prefix reaches the lock through the kernel's built-in CIDRs or the
     bundle's `ai_cidrs`.
   - Tunnel up: the port is the kernel's DNS listen port, read from
     `dns.listen` in the kernel.json the helper owns, and published on the
     kernel snapshot only while `GET /v1/status` reports a connected carrier.
     The kernel returns a fake IPv4 in `198.18.0.0/15` for AI names and an
     empty NOERROR for AAAA (`docs/design/ai-lock.md`). The system resolver
     follows the file, so `dig` of an armed name (no `@`) is that fake-IP,
     and `dig @127.0.0.1 -p <kernel port>` is the same answer.
   - Tunnel down, kernel dead, or the kernel DNS address unknown / not a
     loopback `host:port`: the same files are replaced with the helper's
     guard port. The helper answers those queries with empty NOERROR for A
     and AAAA and does not recurse. Switching ports is an atomic rename of
     each file (`write` then replace). A suffix is never unlinked to change
     its port, so there is no instant with no file.
   - Per-service DNS is never written (rule 3). The legacy snapshot
     restore from an unshipped early helper is deleted in stage 1.
   - Every file Segue writes starts with `# managed by segue.ailock`.
     Segue removes only files that carry that marker, so a file another
     tool wrote for the same suffix is never deleted by a Segue disarm.
   - A failed write does not report `system` while armed. Status stays
     `ai_layer=degraded` (and `dns_mode` `kernel` or `guard`) and the helper
     retries. `dns_mode` is `kernel` when every file names the live kernel
     port, otherwise `guard` when the files name the guard port.
     `ai_layer` is `tunnel`, `guard`, or `degraded`. `resolver_files` is true
     while the suffix files are present.
   - Helper dead too: launchd `KeepAlive` restarts it. For the gap, the
     `/etc/resolver` files still point at a closed port, so those names fail
     instead of leaking. Everything else keeps system DNS.

Tono's sinkhole is `192.0.2.1` with no process (`SelectiveFailOpen.swift:16-18`),
which fails slowly (timeout) and is not empty NOERROR. A helper listener
fails fast and matches the kernel. The files stay, so the hold does not
depend on the listener being up.

**Arm.** The app sends arm over the socket. The helper persists intent, then
installs the anchor and the resolver files, then starts `segue-kernel`. A
lost arm reply keeps the intent (Tono: `KillSwitchService.arm`'s failure
path; `docs/research/tono-and-segue-app-suite.md` §6 item 12). The
kernel being down is not a reason to clear intent.

**Disarm.** Only an explicit user action: Disconnect, or Restore network.
The helper clears intent, deletes every resolver file carrying its marker
(not only the current list's, so a dropped suffix or a list still empty
after a restart is covered; an unreadable file fails the release), then
flushes the anchor and releases its PF token. Arm and disarm carry a
generation: arm stores one above the last, and a disarm older than the
stored generation while armed is refused with `stale_generation`, so a
delayed Disconnect cannot undo a newer Connect (the app rereads the
generation and retries once). If the release does not finish, the helper
keeps it pending, retries it, stops the kernel and answers
`release_failed`; the app then falls back to Restore network, and a failed
Restore stays on screen until the next user action. A lost disarm reply is not a release; the app shows the helper's
read-back. Restore network is the release daemon (§3), so a stuck helper
cannot trap the user. Names are released before the anchor is flushed.

**Reboot.** `ai-lock.md` says do not re-arm a leftover block across reboot
unless the user asked. Persisted intent **is** the user asking, and the
thing re-armed is not a block-all. Helper start, if intent is armed: install
the resolver files and the CIDR anchor, do not start the tunnel until the
user's session is up and the app (or a helper reconnect) asks. If intent is
clear, install nothing, even if rule files are lying around. Safe Mode does
not run the daemon and does not load the anchor
(decision 034). `/etc/resolver` files **do** survive Safe Mode — Tono's
research in `docs/selective-fail-open.md` — so Restore network and the
release daemon must delete them, and the uninstall path must too.

**States.** Rows are the OS, not the kernel. The kernel matrix is
`docs/design/ai-lock.md` and applies only while `segue-kernel` is running
and the flow is inside the utun. "AI name" means a name on the armed suffix
list, asked of the system resolver. "AI CIDR" means a prefix on the armed
list (empty today).

| | AI name | AI CIDR | AI literal IP, not in a CIDR; QUIC to it; hard-coded DoH | Other traffic |
| --- | --- | --- | --- | --- |
| Intent clear (user off, after Restore) | normal | normal | normal | normal |
| Armed, tunnel not up (quit, crash, boot, reconnect not finished, sleep before the utun returns) | empty NOERROR from the helper (resolver files on the guard port), or a timeout if the helper is also down | PF drop, if any CIDR is armed | **not held.** This is the leak. | direct, works |
| Connecting | resolver files stay on the guard port (empty NOERROR) until the kernel publishes a loopback DNS port, then the same files name that port and the system resolver returns a fake-IP. Other names stay on system DNS | PF drop except on the utun | enters the utun only after the default route is installed; until then, not held | direct until the default route moves, then the kernel (`Wait` / direct per policy) |
| Connected | kernel fake-IP via `/etc/resolver` (port on the kernel listener), IDC exit. System DNS for other names is unchanged | through the utun, IDC exit, not a different egress group | inside the utun: QUIC refused, SNI sniffed (`docs/design/ai-lock.md`). DoH to 1.1.1.1 is encrypted; the follow-up is AI only if SNI or a CIDR matches | kernel policy, direct or overseas. Works |
| Reconnecting / Error, kernel still alive | resolver files go back to the guard port unless the control API still reports connected with a DNS port. AI names are empty NOERROR, not system DNS | PF still drops off-utun | kernel refuses; QUIC still dropped on the home route | kernel `Wait` then refuse; the utun still holds the default route so "works" means "held", not "direct" |
| Reconnecting / Error, kernel dead | same as armed, tunnel not up | same | not held | utun is gone, so direct |
| Update swap (§4) | AI layer stays | AI layer stays | not held | direct while the utun is down |
| Safe Mode | resolver files still redirect AI names | anchor not loaded, so not dropped | not held | works |

The awkward row is "kernel alive but reconnecting": ordinary traffic is
inside a tunnel that is not forwarding, so it stalls until the kernel gives
up and exits. That matches the kernel (`Protection::Wait`, then refuse) and
is acceptable only because the helper's watchdog must **exit the kernel**
on a deadline and fall through to "kernel dead", where ordinary traffic is
direct and AI stays locked. Tono's non-strict watchdog releases everything
(`docs/decisions/036`); Segue's watchdog releases the utun only. The deadline
should be segue-core's own `WAIT_DEADLINE` (`killswitch.rs`), not a second policy.

**Limits, said in the product copy:**

- OpenAI, ChatGPT web and anything else on Cloudflare is not a CIDR we can
  block. Blocking `104.18.0.0/16` or AS13335 also blocks other people's
  sites. Tono rejected that (`docs/selective-fail-open.md`, decision 036).
  The name guard is the only hold, and it is bypassed by the next three.
- An app with a hard-coded DoH resolver never asks the system resolver.
  `/etc/resolver` does not see the question.
- A client that already has the address, or connects to a literal, skips
  DNS. With no CIDR, PF does not see an AI flow. ECH hides SNI even inside
  the tunnel; `ai-lock.md` refuses a hidden name to an IP outside `ai_ips`
  locally rather than sending it overseas. Outside the tunnel that refusal
  does not exist.
- QUIC to an IP we do not list is just UDP/443. PF will not drop all QUIC.
- Cached answers and live connections from before the layer was installed
  keep going until they expire. Installing the layer does not flush every
  state on the machine; it kills states to the CIDRs just armed (Tono's
  per-address kill, `HelperProtocolVersion.swift:29-33`), not `pfctl -F states`.
- PF does not match a code signature. A `user` clause is not an app
  boundary (`docs/decisions/086-2026-10-10-h1f5-control-window.md`, cited from
  `docs/research/kill-switch-survey.md` §8).

**Per-app, not in v1.** Proton's packet filter does not know the source app;
the callback is interface, direction and bytes
(`ProTUNPacketFilterProvider.swift:32-38`). Proton's per-app feature is a
different extension and keys off `sourceAppIdentifier`
(`libraries/Core/PlutoniumExtension/.../NEAppProxyFlow+Helpers.swift:22`).
An `NEFilterDataProvider` audit-token match would lock `Claude.app` and let
`curl` and Claude Code's helper processes through, which is the opposite of
the guarantee. It is also a second system extension and a second approval,
and none of it exists in Tono. Destination, not application.

## 3. Processes

```
Segue.app          menu bar, the logged-in user, not sandboxed
    |  unix socket /var/run/segue/service.sock
    v
segue-core-helper  root LaunchDaemon (bin/current), KeepAlive
    |  exec, supervises, restarts
    v
segue-kernel       root child; utun, default route, DNS, loopback control API
    ^
    |  /var/run/segue-release.sock   (only Restore network)
segue-release      second root LaunchDaemon (bin/current); Restore network without the helper

segue-installer    on-demand root LaunchDaemon (SMAppService.daemon, /var/run/segue-installer.sock);
                   OS-verified Mach-O launcher that stages and runs install-helper.sh, then idle-exits
```

The app is not the protection authority. It can ask the helper to arm or
disarm. It cannot flush PF itself. Killing the app does not clear intent
(decision 073). Killing the kernel drops the utun and leaves the AI layer.

**App.** SwiftUI `MenuBarExtra`. New, small: status, connect, restore
network, "open the config folder", export diagnostics. Do not port
`apps/macos/Tono/Views/Sea*`. Status text comes from the helper's read-back,
not from a local "I called connect" flag (Tono's
`TunnelConfirmation` rule, `docs/research/tono-and-segue-app-suite.md`
§6 item 4). Connected means the kernel's control snapshot says `connected`
**and** the helper sees the utun.

**Helper.** Running `segue-core-helper` and `segue-release` themselves
directly from `Segue.app` with `SMAppService.daemon(plistName:)` (the way
standalone sing-box runs its helper in `HelperServiceManager.swift:10-22`) is
the wrong shape here: it would execute daemons straight out of the user-owned
`/Applications/Segue.app` bundle instead of `/Library/Application
Support/Segue/bin/<build>` and `bin/current` (§4), drop `allowed-uid`, drop
the downgrade floor and `.install.lock`, and collide with the command-line
installer and `segue-update`. Instead, `install-helper.sh` owns the on-disk
layout — nothing goes to `/Library/PrivilegedHelperTools` any more, binaries
go to `bin/<build>` (§4), `/Library/LaunchDaemons/com.segue.{core-helper,release}.plist`
name `bin/current/…` (with `AssociatedBundleIdentifiers` set to
`com.raydocs.segue`), and the allowed-uid file is
`/Library/Application Support/Segue/allowed-uid` — while `SMAppService.daemon`
provides the OS-verified privileged entry point that invokes it safely from a
user-owned `/Applications/Segue.app`.
The installer removes the
legacy `/Library/PrivilegedHelperTools/segue-*` files it finds. It verifies
each staged binary with `codesign --verify --strict` before the swap,
treats the same complete build as a no-op only when the installed files
match the app's byte for byte, and refuses a lower build (exit 3). One
installer runs at a time (`flock` on `Application Support/Segue/.install.lock`,
which the kernel drops when the holder dies, so there is no stale lock). A
same-build repair points `current` at the staged copy before it replaces the
build directory, so `current` never dangles; `.stage.<build>.<pid>` still
counts as `<build>` for the downgrade check. A release installer
(`DEV_FLAGS=0`) installs only from inside a signed `Segue.app`: it refuses
`--build` and the source overrides, copies the app into a root-owned
temporary directory, verifies that copy against Segue's pinned publisher
(team `YY57758GS7`, identifier `com.raydocs.segue`, a Developer ID
Application leaf), and installs every binary, plist and `ai-lock.txt` from
the verified copy. The team is never read from the app being installed. An
`ai-lock.extra.txt` that an older build kept in `bin/<build>/` moves beside
the intent, on apply and on uninstall, before `bin/` is touched; uninstall
keeps it while the signed policy remains. Uninstall deletes
`ai-lock.intent`, so a reinstall starts with the AI lock off. The installer works in a fresh
root-owned 0700 directory under `/private/tmp`, signals only a
`segue-kernel` whose path is under `Application Support/Segue/bin/`, keeps
any PF token it cannot prove released, flushes the pre-`com.apple`
top-level `segue.ailock` anchor, and clears the old mkdir lock directory if
its owner is gone. A packaged `ai-lock.txt` must carry the product floor
(every entry of segue-core main's built-in list, in
`apps/macos/scripts/ai-lock.floor.txt`); `package-macos.sh` (whole-line,
fixed-string match) and the app refuse a list without it. The installer
keeps a PF token unless `pfctl -X` succeeded or a References read no
longer lists it.

The menu installs through that same script without ever running a
user-writable file directly as root:
1. `SMAppServiceHelperInstaller` registers
   `Contents/Library/LaunchDaemons/com.segue.installer.plist`
   (`BundleProgram = Contents/Helpers/segue-installer`, socket-activated on
   `/var/run/segue-installer.sock` with no `RunAtLoad` or `KeepAlive`) via
   `SMAppService.daemon(plistName:)`. macOS (`smd`, BackgroundTaskManagement,
   and `amfid`) verifies the notarized app and the signed `segue-installer`
   Mach-O binary before anything executes as root.
2. On first install, macOS transitions the service to `.requiresApproval`;
   Segue opens System Settings > General > Login Items & Extensions
   (`SMAppService.openSystemSettingsLoginItems()`) and watches
   `SMAppService.status`, completing the socket install automatically as soon
   as an administrator toggles Segue on. When a newer `Segue.app` replaces
   the bundle on disk and the socket transaction fails, the installer awaits
   `SMAppService.unregister()` and re-registers so BTM refreshes the Mach-O
   checksum under the existing team approval.
3. Once socket-activated, `segue-installer` authenticates the connecting peer
   before reading any request line: the peer must be non-root, belong to the
   `admin` group or already appear in `allowed-uid` (so another non-admin
   local user cannot rewrite `allowed-uid`), pass `SegueCodeSigning.requirement`
   on its kernel `audit_token_t`, and resolve to an `.app` bundle via
   `SecCodeCopyStaticCode` + `SecCodeCopyPath` (the `install` request carries
   no client-supplied path). `segue-installer` copies that `.app` into a
   fresh root-owned `0700` directory under `/private/tmp`, checks the staged
   copy with `SecStaticCodeCheckValidityWithErrors`
   (`kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate`)
   against `SeguePublisherSigning.requirement` (Apple anchor,
   `com.raydocs.segue`, team `YY57758GS7`, Developer ID Application leaf
   `1.2.840.113635.100.6.1.13`, and `get-task-allow` absent — sealing
   `install-helper.sh`, the plists, `ai-lock.txt`, and nested helpers), and
   executes `install-helper.sh --apply --uid <peer-uid>` from that verified
   copy with a fixed `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin`). It idle-exits
   after 15 s (above launchd's 10 s `ThrottleInterval`) so steady-state memory
   cost is zero.

Because macOS verifies `segue-installer` before launch and `segue-installer`
verifies a root-owned copy of `Segue.app` before running `install-helper.sh`,
a tester's user-owned `/Applications/Segue.app` copy safely offers the in-app
Install and Repair buttons while keeping `bin/<build>` + `bin/current`, the
team pin, `.install.lock` (`flock`), the downgrade floor, and CLI
`sudo …/install-helper.sh --apply` on one code path.
The popover offers Install when the helper socket is missing and Repair
when the helper refuses the app or speaks another protocol version, and
the diagnostics card offers Repair under the same rule
(`HelperInstallModel.canInstall(helper:)`, a complete same build is a
no-op). Rule 6 hides the button after exit 3 until a read-back finds no
helper at all, and after a completed install that the helper still
refuses or speaks another version to, because running it again changes
nothing. An unpackaged run without the bundled plist, Mach-O installer and
script (`swift run`) offers no button and points to the command-line
installer. Restore network with the helper missing is offered only while
the release daemon's socket exists, and a read-back that makes Restore
impossible closes an open confirmation.
Manual testers run `install-helper.sh` as root only from a
copy no other user can write (the one inside `/Applications/Segue.app`, or
their own checkout): its checks run after elevation and cannot vouch for
the script itself. A release
`package-macos.sh` requires `--ai-lock` and `--cloud-json`, and a packaged
app with either file missing neither falls back to the user's `cloud.json`
nor admits a policy against an empty AI list. It clears extended attributes from the staged binaries and the
plists it writes, because files copied out of a downloaded DMG carry
`com.apple.quarantine` and launchd refuses a quarantined plist
(`Bootstrap failed: 5: Input/output error`).

The installer has five test-only flags, used by the VM matrix and by
non-root dry runs: `--helper-arg` and `--release-arg` (each appends one argv
entry to that daemon's `ProgramArguments`), `--allow-root-uid` (accepts uid 0
as the allowed user, because the matrix probes run as root),
`--dev-requirement` (appends `--requirement` to both daemons) and
`--sandbox-root <dir>` (prefixes every system path, stubs `launchctl`, and
refuses to run as root). `package-macos.sh` disables all five in a release
build. A Developer ID `--sign-identity` implies `--release`, and `--release`
can be passed on its own. The copy of `install-helper.sh` inside `Segue.app`
is then written with `DEV_FLAGS=0`, which exits 2 on any of them, and the code
signature seals that edit. Ad-hoc builds keep the flags. The matrix runs
`install-helper.sh` from the source checkout by default, so it is
unaffected. `vm-ailock-matrix.sh --app <Segue.app>` runs it from an ad-hoc
bundle instead, which is how the DMG install is tested.

**Kernel embedding.** Not the FFI. `segue-kernel run` must grow a tun mode:
open a utun, install the default route with the exit address on the physical
interface, run `TunStack` (already in `crates/segue-kernel/src/tun.rs`),
and publish the interface name on the control API the helper already has a
pattern for (`crates/segue-kernel/src/main.rs:98-108`). Direct and domestic
sockets bind the physical interface, which is what Tono's root core does
(`CoreManager.swift` `StrictRuntimeProof`, `bind_interface`). That sidesteps
FFI open question Q3 (the kernel's DNS sockets are unprotected raw sockets):
on a root utun process, binding the physical NIC is the protection. Do not
wait for `xray_kernel_load_config_json`.

**IPC.** Versioned JSON envelopes on the unix socket, one in-flight owner,
the contract version a single constant whose bump the build enforces
(`HelperProtocolVersion.swift:1-22`). Start at `1`. Do not carry Tono's
`4.52.70`. Peer check, unchanged in structure: `getpeereid` against the
allowed-uid file, then `LOCAL_PEERTOKEN`, then
`SecCodeCopyGuestWithAttributes` with `kSecGuestAttributeAudit`, requirement
`anchor apple generic and identifier "<bundle id>" and certificate
leaf[subject.OU] = "<team>" and entitlement["com.apple.security.get-task-allow"]
absent` (`PeerAuthorization.swift:46-79`). UID alone is not a boundary; the
comment in that file says why. Audit-token pid version is only unique within
a boot, so anything that grants a long-lived right also stores
`kern.bootsessionuuid` (`TonoAuthenticatedPeer.bootSession`). The kernel's
own control token stays in a root-only file. The app never sees it; the
helper does.

**State files.** Root-owned, mode `0700` directory, `0600` files, under
`/Library/Application Support/Segue/`. The user's config directory is the
only thing the app writes, and the helper accepts only that path
(`CoreManager.swift` `validateConfigDirectory`).

| File | Writer | Survives reboot | Cleared by Restore |
| --- | --- | --- | --- |
| `ai-lock.intent` | helper | yes; this is the re-arm bit | yes |
| `pf.segue.conf` and the anchor rules | helper | the file yes, the loaded anchor no (decision 034) | yes |
| `bin/<build>/` and the `bin/current` symlink | installer, `segue-update` | yes | no |
| `update/plan.json`, `update/result.json` | helper, `segue-update` | yes; deleting them is always safe | no |
| `allowed-uid` | installer | yes | no |
| `<daemon>.last-failure.json` (stage, allowlisted reason, time), next to `ai-lock.intent`, mode 0644 so the app can read it | each daemon | yes | no |
| `/etc/resolver/<suffix>` | helper | yes, including Safe Mode | yes |
| `pf.reference` (the `pfctl -E` token) | helper | bound to the boot, as Tono's | yes |
| kernel fake-IP journal, control token | kernel, in the helper's runtime dir | journal yes, token no | token no; journal kept so addresses are not reused |
| user config + policy bundle | app | yes | no |

**Logs.** launchd writes each daemon's stdout and stderr to
`/Library/Logs/Segue/<daemon>.{out,err}.log` (for example
`core-helper.err.log`), never `/dev/null` (rule 5). The kernel log stays
under the state directory. Each daemon rotates its own launchd log at
start: a file of 1 MiB or more moves to `<name>.1`, replacing the previous
backup, so a crash-looping daemon cannot grow it without bound. The kernel's
stdout and stderr capture files rotate the same way at each launch. The kernel JSON
and tickets are never written (the FFI plan's rule,
`docs/design/ffi-kernel-embedding.md` §3.4; the kernel's `Debug` for tickets
already redacts). Export is a zip the user asks for: those two logs, the
intent bit, the helper status snapshot, passed through a redaction of home
paths and utun peer addresses. No upload in the beta. Tono's uploader talks
to the control plane (`DiagnosticsLogUploader.swift`); there is nothing to
send to.

**Refusal codes.** These are the input to stage 4's code-to-action map
(rule 6). The source of truth is `HelperErrorCode` in
`SegueHelperProtocol/HelperProtocol.swift`; a shipped code never changes,
and a new refusal gets a new code. The app offers an action only when the
next status read-back says it can succeed.

| `error.code` | Meaning | Action |
| --- | --- | --- |
| `unsupported_version` | envelope version is not the helper's | update the app or helper |
| `malformed` | not a valid envelope for this verb | none; export diagnostics |
| `unauthorized` | peer failed the uid or code-signing check | repair the helper install |
| `internal` | failed with no code of its own | export diagnostics |
| `dev_verb_refused` | `kernel_pause` on a production helper | none |
| `intent_write_failed` | arm or disarm could not persist intent; nothing changed | retry, then Restore network |
| `stale_generation` | disarm is older than the stored arm | read status, then disarm again |
| `release_failed` | disarm could not finish the release; it stays pending and is retried | Restore network |
| `bundle_not_configured` | helper has no bundle directory | repair the helper install |
| `bundle_kernel_config_invalid` | kernel config empty, too large, or not a JSON object | sync the bootstrap again |
| `bundle_policy_invalid` | policy bundle empty, too large, or not a JSON object | sync the bootstrap again |
| `bundle_ticket_invalid` | device ticket empty, too long, or not `SGT1.` printable ASCII | sync the bootstrap again |
| `bundle_ai_list_invalid` | extra AI list does not parse | sync the bootstrap again |
| `bundle_write_failed` | a bundle file could not be written | retry, then export diagnostics |
| `exit_invalid` | exit name is not `auto` or 1–32 of `a-z0-9-` | choose another exit |
| `exit_select_failed` | kernel did not switch exit | reconnect |
| `tono_active` | a Tono update is running, or Tono refused to hand off | wait for Tono or resolve Tono's refusal |

Status `last_error` is a separate set that describes the machine, not a
refused request, and every value keeps the AI lock held: the AI layer's
`command_failed`, `pf_hook_rejected`, `invalid_interface`,
`dns_readback_mismatch` and `io_failed errno N: …`, plus `kernel_failed`
(restart budget spent; action: reconnect) and `kernel_reconnect_timeout`
(the watchdog stopped a kernel that stayed reconnecting past 12 s; intent
is still armed and the AI layer is on the guard; action: reconnect).

**Later cleanup.** `ReleaseRestorer` still restores a leftover per-service
DNS snapshot, because its `ReleaseReport` fields (`snapshotCleared`,
`dns_snapshot_*` codes) are read by SegueKit and the VM scripts. The helper
no longer writes that snapshot (rule 3), so this path only serves an early
unshipped helper. Remove it together with those report fields in a later
PR.

## 4. Updater

**One symlink rename, not a transaction.** Sparkle and
`SMAppService.daemon` cannot replace a root helper. Tono's transaction could,
by handing the protection obligation to a private executor; that handover
is where its watchdog race, its consumed sequence and its blocked reconnect
lived. Under rule 2 there is nothing to hand over, so Segue does not need it.

Every privileged binary (helper, kernel, release daemon, `segue-update`)
lives in `/Library/Application Support/Segue/bin/<build>/`, and
`bin/current` is a symlink. The LaunchDaemon plists name `bin/current/…`.
Moving to a new build is one `rename(2)` of that symlink, so the installed
set is always entirely old or entirely new.

Every swap is a direct `rename(2)` of a temporary symlink onto `current`,
from Swift or `/usr/bin/perl -e 'rename(...)'`. Never `mv -fh`: on macOS
26.5 it is not atomic, and a stress test saw `current` missing 4 to 19 times
in about 4,800 reads under load. `rename(2)` showed none in 6,817. The
installer, `segue-update` and the rollback path all use the same swap.

**What ships now (beta).** The app updates itself and then moves the
daemons through the same `segue-installer` path as Install and Repair (§3),
so there is no `update_stage` verb and no separate root updater yet:

1. `AppUpdateModel` reads the release feed at launch and every 6 hours,
   verifies it with `ReleaseFeedAdmission` (the Swift mirror of
   `admit_release`, checked against the cloud contract vector), and shows
   "更新并重启" when the feed's build is above the running app's
   `CFBundleVersion`, with a stronger notice below `minimumBuild`.
2. Right after a check finds it, in the background, `AppUpdater.prepare`
   streams `url` to a file in `~/Library/Caches/Segue/updates/<build>/`
   (the signed LZMA copy first when `release-lzma.json` offers one, else the
   zip; each from every `cloud.json` entry in turn), checks the sha256 from
   disk, unpacks it (`aa extract` for an `.aar`, else `ditto`),
   requires exactly one app with
   bundle id `com.raydocs.segue` and `CFBundleVersion` equal to the feed's
   build, and checks its static signature
   (`kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate`)
   against `SeguePublisherSigning.requirement`. An ad-hoc or relaxed test
   build updates only when launched with `SEGUE_UPDATE_REQUIREMENT`;
   otherwise it never offers an update. Other `<build>` folders are
   removed. A failed background download records `update` step `prefetch`
   and shows nothing; the click downloads again. Nothing installs until the
   click.
3. On click, unless a Tono update is in flight (`updateRunning`, §8.2),
   `AppUpdater.swap` checks the cached bundle again (the cache is the
   user's; a copy that no longer verifies is downloaded once more), copies
   the app beside the installed one, checks that copy again, and
   swaps them with one `renamex_np(RENAME_SWAP)`, so the app path always
   holds a whole app. The old bundle moves to `updates/previous/`. It writes
   `updates/pending-helper-install` and relaunches.
4. The relaunched build, and only that build, consumes the marker and runs
   the in-app install: `segue-installer` verifies a root-owned copy against
   team `YY57758GS7`, and `install-helper.sh --apply` takes `.install.lock`,
   refuses a lower build (exit 3), settles Tono, and swaps `bin/current`.
   `SMAppServiceHelperInstaller` re-registers the daemon when the changed
   bundle makes BTM's checksum stale.

The feed's `url` points at the cloud's own `/downloads/<platform>/<version>-<build>/`
path, and `AppUpdater` fetches that path from each `cloud.json` entry in
order, 6 s per entry like `LiveCloudClient`, until one serves bytes with the
signed sha256. A URL off that path is fetched as is.

Each release folder also holds `release-lzma.json`: the same release body
(build, version, `minimumBuild`) signed with the same key and context, naming
`Segue-<version>-<build>.aar`, an LZMA Apple Archive about a third smaller
than the zip. Builds that read it fetch it first, through the same entries,
and install the `.aar`; when it is missing, signed for another build, or the
archive fails to download, verify or unpack, they install the zip. Older
builds never look for it. Once `minimumBuild` reaches the first build that
reads LZMA (`LZMA_READER_BUILD` in `release-macos.sh`), the feed itself names
the `.aar`.

A failed check leaves the installed app untouched. The app cannot roll
itself back after a swap; reinstalling from the DMG always works. Publish a
build with `release-macos.sh`, which packages the zip, the `.aar` and the
DMG (LZMA, `ULMO`), uploads them, and signs both releases with
`feed.mjs publish --lzma-json`.
The Windows feed (`/api/v1/release/windows`) uses
the same envelope, context and keys, so one ops key publishes both.

**Later (stage 5).** A root `segue-update` replaces steps 3 and 4 with
health-checked rollback:

1. The app reads the release feed, downloads `Segue-<build>.zip` to the
   user's cache, and sends its path to the helper with `update_stage`.
2. The helper copies the zip into root-owned `update/<build>/`. It checks
   the code signature of every binary and of the app (team, identifiers, no
   `get-task-allow`) and the feed's sha256. It refuses a build below the
   installed one or below the feed's `minimumBuild`; the same build is
   accepted (rule 7). It writes `update/plan.json` and loads a one-shot job,
   `com.raydocs.segue.update`, that runs the **installed** `segue-update`,
   so a broken new updater cannot strand the machine.
3. `segue-update` writes `update/result.json` before and after each step:
   boot out the helper and release daemon (the kernel exits with them; the
   AI layer stays in PF and `/etc/resolver`), place `bin/<new>`, swap
   `current`, swap `/Applications/Segue.app` the same way, bootstrap the
   daemons. It then waits up to 60 s for the new helper's `status_read` to
   report the new build and an AI layer that matches the intent file.
4. If that read-back fails, it points `current` back, restores the app,
   bootstraps the old daemons, and records the failed stage and code
   (rule 5). After a power cut, the job's `RunAtLoad` reruns the same check
   at boot and commits or rolls back by what `current` points at.

`plan.json` and `result.json` never gate anything, including helper IPC
(rule 8); deleting them is always safe. The DMG installer uses the same
primitive, so a manual reinstall always works with no recovery step first.
While the daemons are swapped, AI names fail and other traffic is direct
(the "Update swap" row in §2). `segue-release` stays outside the swap's
critical path, so Restore network works if an update hangs.

**Release feed.** `GET /api/v1/release` on `services/cloud` returns the
newest `{build, version, url, sha256, minimumBuild}` as a signed envelope
`{key_id, body, sig}`. It needs no sign-in, because an update must stay
reachable when a session has expired. It is the same Ed25519 envelope as the
policy bundle and **reuses the policy key**: the same key id and the same
`POLICY_PUBLIC_KEYS_JSON`, with its own signature context
`segue-release-v1\0` in place of `segue-policy-v1\0`, so a policy
signature never verifies as a release and the reverse. There is no new key
or setting. Ops publishes with `pnpm ops publish-release --file
release.json` (the CLI signs offline with the policy key) or
`PUT /api/v1/ops/release`. The server accepts only a higher `build` (the
same envelope again is a no-op; a lower build is `RELEASE_ROLLBACK`, a
different envelope for the same build is `RELEASE_DIGEST_CONFLICT`). The
body must be canonical JSON with exactly those five fields, an `https` URL
without credentials, a lowercase hex sha256 and `minimumBuild <= build`.
`segue-client` verifies it with `admit_release`, which keeps no floor, so
reinstalling the current build always works (rule 7); the app compares
`build` and `minimumBuild` with the installed build through
`Release::update_available` and `Release::forced`. The macOS app applies the
same checks in `ReleaseFeedAdmission`. Updates install when the user clicks;
automatic install waits until the updater has run for a month.

## 5. Tests on macOS CI and throwaway VMs

Automated PR checks run on GitHub-hosted `macos-26` (the `macos` job in
`.github/workflows/ci.yml`), with `macos-xcode27` on the owner's Mac mini
available on demand (`workflow_dispatch` with `run_xcode27=true`). Neither CI
runner installs a LaunchDaemon, loads a system extension, or calls `pfctl`.
Rust and cloud tests run on Linux/hosted CI. The self-hosted Mac mini is not
ephemeral and its work dir is on the external disk; a test that touches `/etc`,
`pfctl` or launchd does not belong there.

**On the mini, every PR:**

- `xcodebuild test` of the pure suites. These already exist on the Tono side
  and do not need root: PF render golden strings (the AI-scoped renderer,
  including "no `block drop all`" and "labels present"), the intent ×
  traffic-class table in §2 encoded as data, protocol-version gate (helper
  sources changed ⇒ version constant changed), peer-requirement string,
  disarm-vs-arm reply rules, diagnostics redaction, update-contract
  decisions with the launchd and pf effects injected (Tono's
  `NativeUpdate*Tests` and `UpdateContractV1Tests` are this shape).
- `bash -n` / a small shell test that the install script refuses a helper
  whose code requirement does not match, without running it as root
  (Tono's `HelperInstallScriptTests`).
- A fixture test that the helper's built-in list contains every suffix and
  CIDR in `crates/segue-kernel/data/ai-lock.txt` plus Tono's 25 names.
  Drift fails the build. The kernel crate's posture tests stay where they are.

**Not on this runner.** A VM (Tart or UTM on the same mini, a different
user, admin) runs the privileged matrix below. Nightly, not per PR. It is allowed to touch PF, resolver
files and launchd because it is a throwaway volume.

That VM runs the AI-lock matrix against packet fixtures, not against live
vendor networks:

| Case | Pass |
| --- | --- |
| Armed, kernel not started | `dig` of an armed name is empty NOERROR; `dig example.com` is a real answer; TCP to a fixture CIDR is dropped; TCP to a non-AI address works |
| Connected | armed name resolves to a fake-IP; a connection's egress is the fixture exit; a non-AI connection is direct or overseas as the bundle says |
| Kill `segue-kernel` only | utun gone; non-AI still resolves and connects; armed name still empty; fixture CIDR still dropped |
| Kill the helper too | within the launchd restart, armed name fails (timeout or empty); non-AI works throughout |
| Reboot with intent armed | before the GUI opens, resolver files and the anchor are back; no `block drop all` |
| Reboot with intent clear | no resolver files, empty anchor |
| Restore network, helper paused in `sleep` | the release daemon clears files and the anchor |
| Update, killed at each `segue-update` step, and a power cut mid-swap | ends on one whole build; intent unchanged; AI layer matches intent; `result.json` names the stage |
| Same build installed twice, and again after a failed update | both succeed (rule 7) |
| Tono migration: clean, armed, stuck ledger, foreign loopback proxy (§8) | ends online; Tono's ledger byte-identical; no Tono label loaded |
| Hard-coded DoH and QUIC to an unlisted IP | **expected leak**, asserted so nobody "fixes" the test by claiming the lock |

The same VM runs the app end to end (`apps/macos/scripts/vm-app-e2e.sh`,
rows in `apps/macos/scripts/vm/README.md`). It installs the ad-hoc DMG and
presses the popover's own buttons for Connect, Disconnect, Quit and Restore
with the helper paused. It then checks intent, resolver files, the anchor
and the kernel. It also checks that the production peer requirement refuses
an app without Segue's Developer ID; the other rows relax only the anchor
and team clauses.

Sleep, Safe Mode and a real notarized signature are manual on that VM, once,
before a beta is handed out. They are not CI.

## 6. Stages

Stages 1 to 3 landed via `feat/segue-rebuild` into `main`; follow-up stages
land as PRs into `main`. Sizes are one person, estimated.

| | What | Done when | Size |
| --- | --- | --- | --- |
| 0 | This document: rules, Tono verdicts, updater, migration, stages. | Merged. | 1 day |
| 1 | Helper rules (lane L1, helper, release and AI-layer sources and tests). A test per rule 1, 2, 4, 5, 8. Durable last-failure files. Kernel-reconnect watchdog at 12 s, `WAIT_DEADLINE` in segue-core's `killswitch.rs` (copied as a constant in the helper, since that crate is not a dependency; change both together), reporting `kernel_reconnect_timeout`, that stops the kernel and never touches intent. Delete the legacy per-service DNS restore. | Tests green; VM matrix still green. | 3 days |
| 2 | Versioned install and DMG (lane L2, scripts, plists, `HelperPaths`, `Package.swift`). `bin/<build>` plus `bin/current` swapped by `rename(2)`; allowed-uid under `Application Support/Segue`; launchd output to `/Library/Logs/Segue`; `vm/lib.sh` moved to the new layout; Developer ID, notarization, DMG. | A Mac that has never seen Segue installs with one prompt; installing the same DMG twice is a no-op. Owner beta. | 4 days |
| 3 | Policy and cloud (lane L3, `segue-client`, `services/cloud`, `AILockList.swift`). The built-in AI list as the union of segue-core's 42 suffixes and 3 CIDRs with Tono's 25 names; rule 9 in the compiler and in bundle admission; the release feed endpoint. | A bundle with a direct rule over an AI name or CIDR is refused at publish and on the Mac. | 4 days |
| 4 | App: refusal-code-to-action map (rule 6), update button, migration screen. | The owner uses it daily. | 1 week |
| 5 | Tono migration (§8) and `segue-update` (§4). | VM rows for updates and migration pass. | 2.5 weeks |
| 6 | Move Tono customers: owner's Macs, then tianqin0414, then everyone. Tono's control plane serves until the last macOS user has moved. | No active Tono macOS installs. | ongoing |

Out of this list, on purpose: per-app filter, system extension, App Store,
Sparkle, running `segue-core-helper` itself as a `BundleProgram` via `SMAppService.daemon` (as opposed to the on-demand `com.segue.installer` launcher in §3), Windows, mobile FFI kernel mode, billing.

## 7. Decisions

Settled by the owner, 2026-12-08:

1. **AI lock only.** Tono's block-everything modes (Stable, Three-tier) do
   not come over.
2. **Separate app.** Segue ships as its own DMG, not through Tono's updater.
3. **Tono.app** is offered for the Trash during migration, on the user's
   click. Tono's data folder and ledger stay.
4. **Accounts.** Tono accounts are not imported into `segue-cloud`; Tono
   users create new Segue accounts, and the app's migration prompts say so.
5. **Exits.** The catalog points at Tono's existing VLESS REALITY nodes
   during the move if `segue-kernel` dials them unchanged; otherwise
   `segue-relay` runs on those hosts first.
6. **AI names.** Tono's 25 join segue-core's built-in list from day one, and the signed bundle carries them too. The bundle can only add (§2).
7. **Updates** install on click; automatic after a month.
8. **No final Tono release** announcing the move; users are told by email.
   Whether Tono's macOS appcast is pulled back to 0.0.88 is the owner's
   call and is not part of this plan.

Still as before: re-arm the narrow layer across reboot from
`ai-lock.intent`, never a full block; full tunnel while healthy; bundle id
`com.raydocs.segue` and team `YY57758GS7`; install in-app through
`SMAppService.daemon` (`com.segue.installer` -> `segue-installer` -> verified
copy of `install-helper.sh`), with CLI `sudo install-helper.sh --apply` kept
on the same layout.

## 8. Moving Tono users

A Mac may still have Tono's three LaunchDaemons
(`com.raydocs.tono.core-helper`, `.release`, `.update-executor`), its
`pf.conf` hook and anchors, `/etc/resolver/<suffix>` files containing
`nameserver 192.0.2.1`, blackhole routes for Tono's Anthropic prefixes, a
DNS snapshot, and a pending update ledger in
`/Library/Application Support/Tono/Updates`. Both helpers write the same
resolver files, so they cannot run at once. Segue settles this once, inside
its install prompt, using Tono's own recovery commands. It never writes
into Tono's directory.

1. **Survey**, read-only: loaded Tono labels, whether the executor process
   runs, the ledger's `execution` and `phase`, loaded `tono` anchors,
   Tono-content resolver files, per-service DNS, system proxies.
2. **Wait** if a Tono update is running (executor alive, or the ledger says
   `replacing` or `rollingBack`). Segue's helper installs but refuses to arm
   with `tono_active`, and the app says Tono is finishing an update.
3. **Hand off to Tono.** No pending attempt: `tono-core-helper
   --emergency-reset`, which releases PF, restores DNS, removes Tono's AI
   layer and hook, and removes its daemons. A pending attempt (such as a
   stuck `consumed / installationUncertain` ledger): `--emergency-disarm`,
   which releases the network before the retire step a proxy check can
   refuse, and keeps the ledger. Then `launchctl bootout` and
   `launchctl disable` all three Tono labels; `disable` persists across
   reboots.
4. **Check by observation.** Arm only when no `tono` anchor is loaded, no
   Tono-content resolver file remains and no Tono label is loaded. If Tono's
   tool reports `refused` or `dnsRestoreFailed`, leave Tono exactly as it
   was, do not arm, and show Tono's reason. The user is no worse off.
5. **Clean up by content** only if Tono's binary is gone: anchors named
   `com.raydocs.tono*`, Tono hook lines in `pf.conf`, resolver files whose
   whole body is `nameserver 192.0.2.1`, and the two blackhole routes.
   Ownership never comes from a config file that may have vanished.
6. **Leave other apps' settings to the user.** A loopback system proxy or
   loopback per-service DNS with nothing listening is broken for every app;
   Segue shows the port and offers a button the user presses to turn it
   off. One with a listener, such as Clash Verge on 7897, belongs to a
   working app and is left alone.
7. **Offer to move `Tono.app` to the Trash, and prompt for a new Segue
   account.** Tono accounts are not imported; the app's Tono prompts tell
   users to sign up for a new Segue account. `/Library/Application
   Support/Tono`, ledger included, stays; Segue only reports it in
   diagnostics.

The user is online at every step: Tono releases before Segue arms, and if
Tono cannot release, Segue does not arm.

## Appendix. `segue-kernel` exit codes

The helper treats these as the process contract (`crates/segue-kernel/src/process.rs`).
A clean shutdown (`SIGTERM`, `SIGINT`, or the listeners closing) flushes the
fake-IP journal and deletes the control token before the process ends. A tun
setup failure removes any route it already added.

| Code | When |
| --- | --- |
| 0 | Clean shutdown, or `--help` |
| 1 | A listener failed after the process was up |
| 2 | The arguments are not a known command |
| 3 | The kernel JSON, `--state-dir` or `--log` path was rejected |
| 4 | macOS utun, address, MTU or route install failed |
