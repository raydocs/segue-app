# Windows test matrix (lane W7)

`segue-matrix.ps1` takes a clean Windows machine through the rows of
`docs/design/windows.md` §6 and prints one `PASS`, `FAIL`, or `SKIP` line per
row, then `SUMMARY pass=<n> fail=<n> skip=<n> json=<path>`. It exits 1 when a
row fails. It is the Windows counterpart of `apps/macos/scripts/vm-ailock-matrix.sh`
and `vm-app-e2e.sh`.

It installs services, WFP filters, and NRPT rules, so it refuses to run unless
`SEGUE_WIN_MATRIX=throwaway`, the shell is elevated, and Segue is not
installed yet. It never reboots. Run it in Windows PowerShell
5.1 (`powershell.exe`) or `pwsh`.

## Inputs

- `-SetupExe`: a signed `SegueSetup-<version>-<build>.exe` built with `--allow-dev`
  (see `apps/windows/installer/README.md`).
- `-StageDir`: the `package.py stage` directory behind it. The update rows
  apply its `payload\` as later builds.
- `-PfxPath`: the dev PFX that signed the payload. The matrix signs its
  fixture exes with it so the service accepts them as the same publisher.
- Optional `-BundleDir <dir>` with `install-bundle.json` (one `install_bundle`
  request line for a reachable relay) for `tunnel-connected` and `kill-kernel`,
  plus a real `segue-kernel.exe` and `wintun.dll` in the setup.
- Optional `-Only <wildcards>` to run a subset (setup rows still run first).

## Fixture

`matrix-fixture.cs` compiles with the .NET Framework `csc.exe` that ships with
Windows. Copies of it, under different names, act as the pipe client
(`Segue.exe`, swapped into `app\<current>\` for one call at a time), an
unhealthy `SegueService.exe` for the rollback row, and a `segue-kernel.exe`
that fails fast for `crash-dump`. The unsigned original is
the unsigned setup in `update-run-refuses`.

## Rows

| Row | Checks | Hosted CI |
| --- | --- | --- |
| `install` | `SegueSetup /S`: files, services (auto, BFE, restart), BootRepair, `Segue.lnk`, uninstall key, `status_read.build` | runs |
| `install-state-dacl` | `%ProgramData%\Segue` grants Users nothing | runs |
| `reinstall-noop` | same build again: `result.json` `noop`, PIDs unchanged | runs |
| `reinstall-repairs` | broken `ImagePath`, reinstall repairs it | runs |
| `armed-guard` | arm: held, NRPT on 127.83.0.x, AI name empty, AI CIDR `10013`, example.com resolves | runs |
| `expected-leak-literal-ip`, `expected-leak-doh` | §2.5 stated leaks stay leaks | runs |
| `tunnel-connected`, `kill-kernel` | fixture exit, kernel kill: names fail fast, CIDR dropped, recovery | real box (`-BundleDir`) |
| `kill-service` | held while down, SCM restart, re-armed from intent | runs |
| `conflict-wfp-block` | another provider's block-all sublayer at ALE connect (scoped to a LUID no adapter has): `status_read.conflicts` names `wfp_block` owner `Matrix Fake VPN`, gone after its dynamic session closes | runs |
| `conflict-second-tun` | a second WinTun adapter `MatrixTun` routing `11.0.0.0/8`: `tun_route` for it, never for Segue's adapter, gone after | runs |
| `conflict-live-proxy` | a live listener as this user's WinINet proxy: `Segue.exe --survey` names `system_proxy` with the listening PowerShell as owner, and the proxy stays enabled | runs |
| `diagnostics-pipe` | `diagnostics_read` carries `service.stderr.log` and `release.stderr.log` lines | runs |
| `crash-dump` | `LocalDumps` keys for `SegueService.exe`, `segue-kernel.exe` and `Segue.exe` point at `%ProgramData%\Segue\dumps` (3 minidumps each); a fail-fast stand-in `segue-kernel.exe` leaves a dump Users cannot read; `diagnostics_read` lists its process and exception code and sends its bytes only with `include_dumps` | runs |
| `diagnostics-zip` | 导出诊断包 in the tray app writes a zip with those SegueService and SegueRelease lines | real box (needs a desktop) |
| `restore-service-wedged` | SegueService suspended, Restore network: `restored`, NRPT gone, AI reachable | runs |
| `update` | next build, intent unchanged, held | runs |
| `update-killed-<stage>-<before/after>` | 16 kill points, boot repair, one whole build | runs |
| `rollback-unhealthy` | build that never answers rolls back | runs |
| `reboot-armed`, `reboot-clear` | always SKIP; run by hand | real box |
| `uninstall-armed` | `uninstall.exe /S` while armed releases names and CIDRs, keeps `logs\`, removes the `LocalDumps` keys | runs |

JSON lands at `<WorkDir>\segue-matrix.json`.

## Real machine (Instabox `windowsbox`)

From an elevated Windows PowerShell on a clean snapshot, with a checkout of
this repo, after building, staging, signing, and packing as in
`apps/windows/installer/README.md` (stage dir `target\win-stage`, setup
`target\win-dist\SegueSetup-0.1.0-1.exe`):

```powershell
$env:SEGUE_WIN_MATRIX = "throwaway"
powershell -NoProfile -ExecutionPolicy Bypass -File apps\windows\scripts\vm\segue-matrix.ps1 `
  -SetupExe target\win-dist\SegueSetup-0.1.0-1.exe `
  -StageDir target\win-stage `
  -PfxPath target\win-stage\dev-test.pfx `
  -BundleDir C:\segue-lab\bundle
```

Run it from the desktop session (not over SSH) so `diagnostics-zip` can drive
the tray app. Drop `-BundleDir` to skip those rows. Restore the
snapshot afterwards.
