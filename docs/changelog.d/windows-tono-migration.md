- Windows, lane W6: Tono migration in `apps/windows/service/src/migration` and
  `apps/windows/service/src/win/tono.rs`, written fresh with no Tono code.
  Read-only survey of `TonoService` / `TonoRelease`, `%ProgramData%\Tono`
  update `state.json` and live update executors, WFP objects under Tono's
  provider key `2f7c9d41-8b3e-4a6c-9d52-1e7f0a4b6c8d`, Tono NRPT keys, captured
  DNS/DoH files, and the user's WinINet loopback proxy. Refuses `arm` with
  `tono_active` while a Tono update runs; hands off via
  `tono-service-uninstall.exe` (or `tono-service.exe --emergency-disarm` plus
  disabling both services while keeping the ledger when an update is pending);
  arms only when observation confirms no Tono filters, NRPT keys, or running
  services remain; and cleans up by key only when Tono's binaries are gone,
  reporting captured DNS files without restoring them. The Tauri app
  (`apps/windows/ui`) adds one-click actions to disable a dead loopback proxy
  (leaving live listeners such as Clash Verge untouched) and launch Tono's
  registered uninstaller, and tells Tono users to sign up for a new Segue
  account (`docs/design/windows.md` §8 and §9).
