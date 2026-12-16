# Segue for Windows: tray app

A tray app for the logged-in user, drawn with Native Shell (NSH 0.9, Rust
only: no WebView2, no JS engine; one process). It talks to the Segue cloud only
for the account (sign-in and `/bootstrap`); SegueService (LocalSystem) holds
the AI lock and runs the kernel, and this app talks to it over
`\\.\pipe\segue-service` with the same one-line JSON envelopes the macOS app
sends the helper (`apps/macos/Tests/SegueKitTests/Fixtures/helper-*.json`).
Restore network falls back to `\\.\pipe\segue-release` when the service gives
no answer within 3 seconds, as the Mac menu falls back to `segue-release`.

The switch beside the status connects (`arm` with `user_connect`), cancels
or disconnects (`disarm` with `user_disconnect`). The two retry actions in
the header never overlap the switch or the pond. If a request finishes
while the user holds Cancel, releasing it cannot press Disconnect.

Only a confirmed lock shows both fish. Connecting and automatic retries
use a slow underwater shadow. All other animations settle. Hiding the
window cancels the clock. Reduced motion uses still poses. The pond has
no access to the service. Sign-in and Restore confirmation keep a
compact header. Below are the exit picker (`select_exit` with `auto`
or a kernel exit, while connected), account, devices and settings.
Closing the window or quitting the tray icon never disarms.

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
(`apps/windows/app-core`, in the root Cargo workspace). This crate draws its
`app::Screen` and calls its `app::App` on a tokio runtime of its own, so pipe
calls never block NSH's engine thread.

| Path | What it holds |
| --- | --- |
| `src/lib.rs` | The window (hidden on ✕, `QuitMode::Explicit`) and the tray: icon, state tooltip, 打开 Segue, 退出托盘图标 |
| `src/window.rs` | The sections, top to bottom, as the Mac popover |
| `src/pond.rs` | The native canvas, ASCII fish, pointer reactions and visibility-aware animation clock |
| `src/ui.rs` | Light and dark colors, buttons and sections |
| `src/ime.rs` | Pinyin's default mode on the first field focus |
| `src/backend.rs` | The core's runtime, the status push, update and telemetry loops, `--survey` |
| `tests/app.rs` | The window driven headless over the fixture service |
| `build.rs` | Writes `icons/icon.ico` (gitignored) for the installer and embeds it in `Segue.exe` |

Text fields keep Notepad's behaviour when the focus moves mid-composition:
the uncommitted pinyin is dropped, not committed raw (`ce'shi`).
The first field focused after the window shows starts Microsoft Pinyin in
its default mode (`ime.rs`; 中 unless the user set 英), as a new Notepad
window does.

## Running without the service

`SegueService` and `SegueRelease` live in `apps/windows/service/`. To run the
tray app without installing the services (or on non-Windows hosts), set
`SEGUE_FAKE_PIPE` to a scenario in debug builds on Windows or any build on
other platforms:
`off`, `connected`, `guard`, `kernel_failed`, `degraded`, `not_installed`,
`unauthorized`, `version`, `wedged` (the service never answers, so Restore goes
to SegueRelease), or `refuse:<code>` (the service refuses with that code: `bundle_*` codes
refuse `install_bundle`, `exit_*` codes refuse `select_exit`, any other code
refuses `arm`, for example `refuse:nrpt_rule_foreign`). Windows release builds always use the real
pipes.

Run cargo from this folder: its `rust-toolchain.toml` pins the newer Rust
NSH needs (the rest of the repository stays on 1.96).

```sh
cd apps/windows/ui
cargo test                          # the window, headless
cargo clippy --all-targets -- -D warnings
cargo clippy --target x86_64-pc-windows-msvc -- -D warnings   # from Linux
```

The window itself runs only on Windows (`SEGUE_FAKE_PIPE=off cargo run`).

## Waiting on the service

- The pipe DACL, caller check, and `PIPE_REJECT_REMOTE_CLIENTS` live in the
  service. The app opens the pipe with identification-level impersonation only.
- The release report on Windows will name WFP filters and NRPT rules, not the
  Mac's PF anchor and resolver files, so the app reads only `outcome` and
  `failures` until that report is defined.
- Installer, Authenticode signing, and start-at-login belong to lane W4.
