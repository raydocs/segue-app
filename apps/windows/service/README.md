# Segue Windows service (lane W3)

`SegueService.exe` and `SegueRelease.exe`: the two LocalSystem services that
hold the AI lock on Windows. Design: `docs/design/windows.md` §2 and §3.
Written fresh in Rust on `crates/segue-helper`; no Tono code.

| Piece | Where | Tested on Linux |
| --- | --- | --- |
| Pipe envelopes (macOS helper and release contract) | `src/protocol.rs` | `tests/macos_protocol.rs` reads the Swift fixtures in place |
| Caller check: SID in `allowed-sid`, image is the installed `Segue.exe`, publisher equals the service's | `src/caller.rs`, `src/win/pipe.rs`, `src/win/trust.rs` | unit tests |
| Guard DNS on `127.83.0.1:53`, empty NOERROR with RA set, never forwards | `src/guard_dns.rs` | unit tests over real UDP |
| Kernel supervisor (restart budget 10 in 10 min) and 12 s reconnect watchdog | `src/supervisor.rs`, `src/service.rs` | `tests/scenarios.rs` with a fake kernel |
| Converge: WFP → NRPT → guard → kernel; disarm names before CIDRs | `src/service.rs` | `tests/scenarios.rs` with a fake machine |
| Restore network without the main service | `src/release.rs`, `src/win/scm.rs` | `tests/scenarios.rs` |
| `Fwpm*` engine, NRPT registry, job object, SCM | `src/win/` | `cargo check --target x86_64-pc-windows-msvc` only |

## Contract with lane W1 (WinTun kernel)

- The kernel creates the WinTun adapter with GUID
  `64673d17-fba6-42f1-8e2a-306b38a97233` (`paths::WINTUN_ADAPTER_GUID`).
- `GET /v1/status` adds `tun_luid`, the adapter's `NET_LUID` value while it is
  open. The tunnel permit exists only while that equals the live adapter's.
- Kernel DNS listens on `127.83.0.2:53`: `install_bundle` sets `dns.listen` to that
  in the `kernel.json` it writes, replacing any value from the app. It also
  sets `policy.public_keys` from `cloud.json` beside `SegueService.exe`,
  `policy.bundle`/`installed`, and every route's `ticket_file`.
- `install_bundle` is refused unless the policy and ticket pass
  `segue-client`'s `admit_policy` and `admit_ticket` with those keys
  (signature, expiry, rollback against `config\policy.floor`, rule 9's
  `direct_rule_covers_ai`). The refusal codes stay the Mac's
  `bundle_policy_invalid` and `bundle_ticket_invalid`; the message names the
  check. No `cloud.json` gives `bundle_not_configured`.
- Exit code 4 covers WinTun adapter, address and route failures.
- The service ends the kernel with `TerminateProcess` (and the job's
  kill-on-close when the service dies). If W1 needs a graceful stop to remove
  its exit host routes, it adds a control verb and the service calls it first.

## Trying it on the test machine

As Administrator, from the build folder that holds both executables,
`segue-kernel.exe` and `ai-lock.txt`:

```
SegueService.exe install --dev
sc start SegueRelease
sc start SegueService
```

`install` registers both services (LocalSystem, auto start, depends on BFE,
restart after 5/10/30 s), sets `%ProgramData%\Segue` to SYSTEM and
Administrators only, and writes `allowed-sid` with the current user.
`%ProgramData%\Segue\current` (the build folder name under
`%ProgramFiles%\Segue\app`) is written by `segue-update` in W4; write it by
hand until then. Every executable must carry the same Authenticode publisher
(dev builds: the test certificate), or the pipe refuses every caller and the
service refuses to start the kernel.

## Waiting on the Windows machine

These rows have run only against the fakes in `tests/scenarios.rs`:

- armed: filters enumerate as the expected set, armed names resolve to the
  empty answer, ordinary traffic and DNS untouched;
- kill the kernel: permit gone, names back on the guard, AI CIDRs dropped;
- kill the service: kernel dies with the job, names fail fast on the closed
  guard address, SCM restarts the service in 5 s and it converges;
- reboot armed (held from the first packet) and reboot clear (nothing held);
- Restore network with the service wedged.

Also to confirm there: the sublayer weight, the loopback flag condition, ICMP
type matched through the local-port field, boot-time filters naming Segue's
provider, enumeration with `INCLUDE_BOOTTIME`, NRPT changes taking effect
without a DNS Client restart, Group Policy NRPT overriding local rules, and
no DoH upgrade for loopback NRPT servers.
