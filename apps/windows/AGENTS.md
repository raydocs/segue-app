# Segue Windows (`apps/windows`)

- Clean-room Rust implementation (`crates/segue-helper`, `apps/windows/service`, `apps/windows/app-core`, `apps/windows/ui`); never copy Tono code.
- Validation:
  - Helper and service: `cargo test -p segue-helper -p segue-service --locked`; Linux cross-check `cargo check -p segue-helper -p segue-service --all-targets --locked --target x86_64-pc-windows-msvc`.
  - Tray app core (`apps/windows/app-core`, root workspace): `cargo test -p segue-app-core --locked`. Tray UI (`apps/windows/ui`, Native Shell, separate Cargo workspace on its own pinned toolchain, so run cargo from that folder): `cargo clippy --all-targets --locked -- -D warnings && cargo test --locked`; on Linux, `cargo clippy --target x86_64-pc-windows-msvc` (no `--all-targets`: the test-only crates need a C cross-compiler). Without the service, set `SEGUE_FAKE_PIPE=off`.
  - Keep pipe envelopes aligned with `apps/macos/Tests/SegueKitTests/Fixtures/helper-*.json`.
- Real-Windows test runner constraints (Instabox):
  - The Windows test box has no GitHub push credentials or `gh`; commit locally and export patches with `git format-patch` for a thread with push access.
  - Commands run in Windows PowerShell 5.1, where `>` writes UTF-16 LE with BOM. Use `cmd /c "... > file"` or `[IO.File]::WriteAllText($absPath, $text)` for UTF-8 keys, tickets, bundles, and JSON, and pass absolute paths to `.NET` calls.
  - Before starting a full-tunnel WinTun kernel on a remote runner, add `/32` bypass host routes on the physical interface for the runner's control endpoints so the tunnel does not cut off the session.
- Live Windows test setup (full commands in `apps/windows/service/README.md`):
  - Place WireGuard's signed `wintun.dll` 0.14.1 directly next to `segue-kernel.exe` (`segue-wintun` loads from the application directory or `System32` only, never `PATH`).
  - Stop both `SegueService` and `SegueRelease` before replacing or signing binaries (Windows locks running `.exe` files).
  - Sign `SegueService.exe`, `SegueRelease.exe`, `segue-kernel.exe`, and `Segue.exe` with one Authenticode cert trusted in `Cert:\LocalMachine\Root` and `Cert:\LocalMachine\TrustedPublisher` (`signtool.exe` lives under `Windows Kits\10\bin\<ver>\x64\`, not on `PATH`).
  - Run `SegueService.exe install --dev`, write the build folder name to `%ProgramData%\Segue\current` (manual until W4 `segue-update`), then start `SegueRelease` and `SegueService`.
  - Test NRPT with `Clear-DnsClientCache` and `Resolve-DnsName` (without `-Server`), not `nslookup` (which bypasses the Windows DNS Client and NRPT). Truncate `netsh wfp show state` output at `</wfpstate>` before XML parsing.
- References: `docs/design/windows.md`, `apps/windows/service/README.md`, `apps/windows/ui/README.md`.
