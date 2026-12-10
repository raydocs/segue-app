# Segue Windows service (lanes W3 and W4)

`SegueService.exe`, `SegueRelease.exe`, and `segue-update.exe`: the two
LocalSystem services that hold the AI lock on Windows and the versioned
installer/updater primitive. Design: `docs/design/windows.md` §2, §3, and §4.
Written fresh in Rust on `crates/segue-helper`; no Tono code.

| Piece | Where | Tested on Linux |
| --- | --- | --- |
| Pipe envelopes (macOS helper and release contract) | `src/protocol.rs` | `tests/macos_protocol.rs` reads the Swift fixtures in place |
| Caller check: SID in `allowed-sid`, image is the installed `Segue.exe`, publisher equals the service's (plus read-only `status_read` for elevated/`SYSTEM` `segue-update.exe`) | `src/caller.rs`, `src/win/pipe.rs`, `src/win/trust.rs` | unit tests |
| Guard DNS on `127.83.0.1:53`, empty NOERROR with RA set, never forwards | `src/guard_dns.rs` | unit tests over real UDP |
| Kernel supervisor (restart budget 10 in 10 min) and 12 s reconnect watchdog | `src/supervisor.rs`, `src/service.rs` | `tests/scenarios.rs` with a fake kernel |
| Converge: WFP → NRPT → guard → kernel; disarm names before CIDRs | `src/service.rs` | `tests/scenarios.rs` with a fake machine |
| Restore network without the main service | `src/release.rs`, `src/win/scm.rs` | `tests/scenarios.rs` |
| Tono survey, handoff (`tono-service-uninstall.exe` / `--emergency-disarm`), observation gate, binary-gone key cleanup | `src/migration/`, `src/win/tono.rs` | `tests/migration.rs` and unit tests |
| Versioned `bin\<build>` & `app\<build>`, atomic `current`, SCM `ImagePath` & `Segue.lnk` read-back, 60 s `status_read` health rollback, boot repair | `src/updater.rs`, `src/win/updater.rs` | `tests/updater_scenarios.rs` + Windows CI DACL/pointer/shortcut tests |
| `Fwpm*` engine, NRPT registry, job object, SCM, `Users`-readable `*.last-failure.json` DACLs | `src/win/` | `cargo clippy --target x86_64-pc-windows-msvc` + `windows-latest` CI |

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

Run as Administrator. Keep `SegueService.exe`, `SegueRelease.exe`,
`segue-kernel.exe`, `wintun.dll` (0.14.1), and `ai-lock.txt` together in the
install folder (for example `%ProgramFiles%\Segue\bin\dev\`), and place the
client `Segue.exe` in `%ProgramFiles%\Segue\app\dev\`.

1. **Fetch and verify `wintun.dll` 0.14.1.** `segue-wintun` loads `wintun.dll`
   from the executable's directory or `System32` only (never `PATH`), so copy
   `wintun\bin\amd64\wintun.dll` next to `segue-kernel.exe` in every run dir:

```powershell
Invoke-WebRequest https://www.wintun.net/builds/wintun-0.14.1.zip -OutFile wintun-0.14.1.zip -UseBasicParsing
# Expected SHA-256: 07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51
(Get-FileHash wintun-0.14.1.zip).Hash
Expand-Archive -Force wintun-0.14.1.zip wintun-0.14.1
```

2. **Create and trust a machine-wide dev Authenticode cert (once).** Both
   services run as `LocalSystem` and check `WinVerifyTrust` + matching leaf
   publisher on every pipe caller and before spawning `segue-kernel.exe`:

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert `
  -Subject 'CN=Segue Dev Test, O=Segue Lab' `
  -CertStoreLocation Cert:\LocalMachine\My `
  -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
  -NotAfter (Get-Date).AddDays(60)
Export-Certificate -Cert $cert -FilePath "$env:TEMP\segue-dev-test.cer" | Out-Null
Import-Certificate -FilePath "$env:TEMP\segue-dev-test.cer" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath "$env:TEMP\segue-dev-test.cer" -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
```

3. **Stop both services before replacing or signing binaries**, then sign all
   four `.exe`s with Windows SDK `signtool.exe` (not on `PATH`):

```powershell
sc.exe stop SegueService | Out-Null
sc.exe stop SegueRelease | Out-Null
Start-Sleep 4
$signtool = (Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' | Sort-Object FullName | Select-Object -Last 1).FullName
& $signtool sign /q /sm /s My /sha1 $cert.Thumbprint /fd SHA256 `
  "$env:ProgramFiles\Segue\bin\dev\SegueService.exe" `
  "$env:ProgramFiles\Segue\bin\dev\SegueRelease.exe" `
  "$env:ProgramFiles\Segue\bin\dev\segue-kernel.exe" `
  "$env:ProgramFiles\Segue\app\dev\Segue.exe"
```

4. **Install in `--dev` mode, write `current`, and start both services:**

```powershell
& "$env:ProgramFiles\Segue\bin\dev\SegueService.exe" install --dev
[IO.File]::WriteAllText("$env:ProgramData\Segue\current", "dev`r`n")
sc.exe start SegueRelease
sc.exe start SegueService
```

`install --dev` registers both services (LocalSystem, auto start, depends on
BFE, restart after 5/10/30 s; `--dev` enables `kernel_pause`), locks down
`%ProgramData%\Segue` to SYSTEM and Administrators, and writes `allowed-sid`
with the current user. `%ProgramData%\Segue\current` (the build folder name
under `%ProgramFiles%\Segue\app`) is owned by `segue-update` in W4; write it
with `[IO.File]::WriteAllText` until then so PowerShell 5.1 does not add a
UTF-16 BOM.

**Windows test gotchas:**

- PowerShell 5.1 `>` writes UTF-16 LE with BOM. Run key, bundle, and ticket
  generators through `cmd /c "... > file"` or write files with
  `[IO.File]::WriteAllText($absPath, $text)`.
- Test NRPT with `Clear-DnsClientCache` followed by `Resolve-DnsName <name>`
  (no `-Server`), `[Net.Dns]::GetHostAddresses()`, or `curl.exe`. `nslookup`
  bypasses the Windows DNS Client and NRPT.
- `netsh wfp show state file=<path>` emits multiple XML root elements; truncate
  at `</wfpstate>` before parsing as XML. For live allow/block verdicts, enable
  `auditpol /set /subcategory:"Filtering Platform Connection" /success:enable /failure:enable`
  and match Security Event IDs 5156/5157 `FilterRTID` against `filterId`.

## Verified and remaining on Windows

Verified on a real Windows machine (Instabox, 2026-12-09): armed steady state
(WFP filter set, sublayer weight, loopback/ICMP/boot-time filters, empty
NOERROR with RA set, ordinary traffic direct), kill kernel (permit gone, names
on guard, AI CIDRs dropped, restart recovery), kill service (job closes kernel,
SCM restarts and converges), reboot armed and reboot clear, Restore network
with `SegueService` suspended, NRPT updates taking effect without restarting
`Dnscache`, and no DoH upgrade for loopback NRPT servers.

Still to confirm on Windows: Group Policy NRPT overriding local rules
(`nrpt_overridden_by_policy`), installer/update rows (W4), Tono migration rows
(W6), and the automated VM matrix (W7).
