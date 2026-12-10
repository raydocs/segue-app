# Segue for Windows: tray app

A Tauri 2 tray app for the logged-in user. It never touches the network
itself. SegueService (LocalSystem) does, and this app talks to it over
`\\.\pipe\segue-service` with the same one-line JSON envelopes the macOS app
sends the helper (`apps/macos/Tests/SegueKitTests/Fixtures/helper-*.json`).
Restore network falls back to `\\.\pipe\segue-release` when the service gives
no answer within 3 seconds, as the Mac menu falls back to `segue-release`.

The window mirrors the Mac Lumina Manta popover: status, the master switch
(Connect sends `arm` with `user_connect`, the switch off sends `disarm` with
`user_disconnect`), the AI lock and ordinary-traffic cards, the exit route,
refusal messages (one action per code), the diagnostics rows, and Restore
network with its confirm step. Closing the window or quitting the tray icon
never disarms.

The app links `segue-client` only for `Phase`. The service, not this app,
owns the kernel plan.

## Layout

| Path | What it holds |
| --- | --- |
| `src/` | The window: plain HTML, CSS, and JS, no bundler |
| `src-tauri/src/protocol.rs` | Envelopes and the release contract; tests read the Mac fixtures in place |
| `src-tauri/src/pipe.rs` | Line-framed named-pipe client, 5 s per request, 1 MiB reply cap |
| `src-tauri/src/app.rs` | Poll, Connect, Disconnect, Restore (service first, then SegueRelease) |
| `src-tauri/src/model.rs` | The window's view, derived from the read-back like the Mac `ConnectionModel` |
| `src-tauri/src/tono.rs` | User-session Tono migration actions: turn off a dead loopback WinINet proxy and launch Tono's registered uninstaller on click |
| `src-tauri/src/fake.rs` | A fixture-backed stand-in for SegueService and SegueRelease |

## Running without the service

`SegueService` and `SegueRelease` live in `apps/windows/service/`. To run the
tray app without installing the services (or on non-Windows hosts), set
`SEGUE_FAKE_PIPE` to a scenario in debug builds on Windows or any build on
other platforms:
`off`, `connected`, `guard`, `kernel_failed`, `degraded`, `not_installed`,
`unauthorized`, `version`, `wedged` (the service never answers, so Restore goes
to SegueRelease), or `refuse:<code>` (the service refuses `arm` with that code,
for example `refuse:tono_active`). Windows release builds always use the real
pipes.

```sh
cd apps/windows/ui/src-tauri
SEGUE_FAKE_PIPE=off cargo run       # then flip the switch
cargo test
cargo clippy --all-targets --target x86_64-pc-windows-msvc -- -D warnings
```

On Linux, Tauri needs `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`,
`libayatana-appindicator3-dev`, and `libxdo-dev`. The Windows cross-check also
needs `llvm-rc`. The app and tray icon are drawn in `src-tauri/src/icon.rs`;
`build.rs` writes them to the gitignored `src-tauri/icons/`.

## Waiting on the service

- The pipe DACL, caller check, and `PIPE_REJECT_REMOTE_CLIENTS` live in the
  service. The app opens the pipe with identification-level impersonation only.
- `install_bundle` (account sign-in and bootstrap sync) and `select_exit` are not
  wired: the Windows account flow and exit picker come with the service.
- The release report on Windows will name WFP filters and NRPT rules, not the
  Mac's PF anchor and resolver files, so the app reads only `outcome` and
  `failures` until that report is defined.
- Installer, Authenticode signing, and start-at-login belong to lane W4.
