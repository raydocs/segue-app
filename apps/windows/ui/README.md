# Segue for Windows: tray app

A Tauri 2 tray app for the logged-in user. It talks to the Segue cloud only
for the account (sign-in and `/bootstrap`); SegueService (LocalSystem) holds
the AI lock and runs the kernel, and this app talks to it over
`\\.\pipe\segue-service` with the same one-line JSON envelopes the macOS app
sends the helper (`apps/macos/Tests/SegueKitTests/Fixtures/helper-*.json`).
Restore network falls back to `\\.\pipe\segue-release` when the service gives
no answer within 3 seconds, as the Mac menu falls back to `segue-release`.

The window mirrors the Mac Lumina Manta popover: status, the master switch
(Connect sends `arm` with `user_connect`, the switch off sends `disarm` with
`user_disconnect`), the AI lock and ordinary-traffic cards, the exit picker
(`select_exit` with `auto` or a kernel exit, while connected), the account
card, refusal messages (one action per code), the diagnostics rows, and Restore
network with its confirm step. Closing the window or quitting the tray icon
never disarms.

## Account

With a `cloud.json` beside `Segue.exe` (the Mac's format; debug builds may
name one in `SEGUE_CLOUD_JSON`), the window signs in by email code with
`client_platform: "windows"`, keeps the refresh token in Credential Manager
and the sync floors in `%LOCALAPPDATA%\Segue\account.json`. A sync fetches
`/bootstrap`, admits it through `segue-client` (catalog, policy and ticket
signatures, expiry, rollback floors, rule 9), prepares the tun-mode kernel
plan, and sends it as `install_bundle`; the floors move only after the
service accepts it, and the service checks the policy and ticket again with
its own keys. Connect is refused while signed out and syncs first when this
PC never synced or the ticket expired. A 401 drops the session, a plan or
quota hold keeps it, and neither disarms; sign-out disarms with `sign_out`
only after the cloud revoked the session.

The cloud client tries `api_urls` then `base_url` in order, starting from the
endpoint that last answered, with the Mac's timeouts: 6 s to connect and per
read (first byte included), 60 s per response. Transport failures and 502,
503 or 504 move to the next endpoint with the same session token. Without a
`cloud.json` there is no account card and Connect is not gated.

## Layout

Everything but the window and tray lives in `segue-app-core`
(`apps/windows/app-core`, in the root Cargo workspace), so another UI toolkit
can draw the same `app::Screen` and call the same `app::App`.

| Path | What it holds |
| --- | --- |
| `src/` | The window: plain HTML, CSS, and JS, no bundler |
| `src-tauri/src/main.rs` | Tauri commands, the tray icon and menu, the status, update, and telemetry loops |
| `../app-core/src/protocol.rs` | Envelopes and the release contract; tests read the Mac fixtures in place |
| `../app-core/src/pipe.rs` | Line-framed named-pipe client, 5 s per request, 1 MiB reply cap |
| `../app-core/src/app.rs` | Poll, Connect, Disconnect, Restore (service first, then SegueRelease), exit picker, sign-in and sync |
| `../app-core/src/account.rs` | Sign-in, `/bootstrap` admission and plan through `segue-client`, Credential Manager |
| `../app-core/src/cloud.rs` | `cloud.json` and the HTTPS transport with endpoint failover |
| `../app-core/src/model.rs` | The window's view, derived from the read-back like the Mac `ConnectionModel` |
| `../app-core/src/update.rs` | Release feed, background download and verification, install through SegueService |
| `../app-core/src/diagnostics.rs` | The diagnostics zip |
| `../app-core/src/telemetry.rs` | Error reports behind the 自动发送错误报告 switch |
| `../app-core/src/tono.rs` | User-session Tono migration actions: turn off a dead loopback WinINet proxy and launch Tono's registered uninstaller on click |
| `../app-core/src/fake.rs` | A fixture-backed stand-in for SegueService and SegueRelease |
| `../app-core/src/icon.rs` | The app and tray icon, drawn in code |

## Running without the service

`SegueService` and `SegueRelease` live in `apps/windows/service/`. To run the
tray app without installing the services (or on non-Windows hosts), set
`SEGUE_FAKE_PIPE` to a scenario in debug builds on Windows or any build on
other platforms:
`off`, `connected`, `guard`, `kernel_failed`, `degraded`, `not_installed`,
`unauthorized`, `version`, `wedged` (the service never answers, so Restore goes
to SegueRelease), or `refuse:<code>` (the service refuses with that code: `bundle_*` codes
refuse `install_bundle`, `exit_*` codes refuse `select_exit`, any other code
refuses `arm`, for example `refuse:tono_active`). Windows release builds always use the real
pipes.

```sh
cd apps/windows/ui/src-tauri
SEGUE_FAKE_PIPE=off cargo run       # then flip the switch
cargo test -p segue-app-core --manifest-path ../../../../Cargo.toml
cargo clippy --all-targets --target x86_64-pc-windows-msvc -- -D warnings
```

On Linux, Tauri needs `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`,
`libayatana-appindicator3-dev`, and `libxdo-dev`. The Windows cross-check also
needs `llvm-rc`. The app and tray icon are drawn in `app-core/src/icon.rs`;
`build.rs` writes them to the gitignored `src-tauri/icons/`.

## Waiting on the service

- The pipe DACL, caller check, and `PIPE_REJECT_REMOTE_CLIENTS` live in the
  service. The app opens the pipe with identification-level impersonation only.
- The release report on Windows will name WFP filters and NRPT rules, not the
  Mac's PF anchor and resolver files, so the app reads only `outcome` and
  `failures` until that report is defined.
- Installer, Authenticode signing, and start-at-login belong to lane W4.
