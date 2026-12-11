# Automatic telemetry

Segue clients report what went wrong on testers' machines without waiting
for a diagnostics zip, so an agent can find a failing code, see which build
and platform it hits, and open one device's timeline. This document is the
contract between the clients (`apps/macos`, `apps/windows`) and the cloud
(`services/cloud/src/telemetry.ts`).

## What is sent, and what never is

Every event is a closed-set code plus a few allowlisted attributes. There is
no free-text field anywhere in the wire format.

| Kind | When | code / step / outcome |
| --- | --- | --- |
| `error`, `refusal` | Any helper, service, kernel, release-daemon or cloud error the app hits; a refusal carries the helper's error code | the error or refusal code |
| `kernel_failure` | The helper/service reports the kernel as `kernel_failed` | the exit text such as `exit_1` (never the stderr tail) |
| `last_failure`, `watchdog` | A new `<daemon>.last-failure` record (watchdog stage gets its own kind) | reason / stage |
| `crash` | The app did not quit cleanly, or the OS wrote a crash report for a Segue process (Windows: a Windows Error Reporting minidump, `source` `wer`) | exception type, such as `0xc0000005` on Windows; `process`, `signal` |
| `update` | Update gate, download, verify, swap, relaunch; Windows also rollback | step and `success` / `failure` / `rollback` |
| `install`, `repair`, `uninstall` | Protection service install or repair, uninstall; `repair` step `clear_dead_loopback` (Mac) or `clear_dead_proxy` (Windows) when the user clears a dead loopback proxy or DNS | outcome and failing step |
| `reconnect` | The kernel leaves and regains `connected` | outcome and `duration_ms` |
| `connect` | Click to the first fully connected read-back, or the failure or 120 s timeout | outcome and `duration_ms`; `reason` is `conflict_<kind>` when another program was in the way |
| `error` with code `conflict_<kind>` | The helper/service first reports another program's network takeover of that kind (`tun_route`, `vpn_service`, `system_proxy`, `pac_proxy`, `dns_override`, `resolver_file`; Windows also `wfp_block`, `dns_block`, `nrpt_rule`) | the kind only: never the program name, interface, port or suffix |
| `carrier` | An exit's carrier ladder moved: down to the next carrier (step `fallback`, outcome `fallback`) or back up after probes (step `recover`, outcome `success`) | the carrier now in use: `reality`, `hy2`, `xhttp_reality` or `other`; `from_carrier` the one before, `attempts` the moves one read-back saw |
| `health` | At launch and every 30 minutes | `protected`, `armed`, `ai_lock_held`, kernel state, policy version, helper availability, `carrier` (the current exit's carrier kind) |

Each batch also carries the platform, app version and build, helper (service)
build, kernel build and OS version string.

Never sent: visited domains, URLs, DNS queries, traffic, user or peer IP
addresses, emails, paths, log text or stderr. Clients pass every code through
a token filter (`[A-Za-z0-9_.-]`, 64 characters, dotted quads become
`redacted`), and the cloud enforces the same shape: an event with a code that
is not a token is rejected whole, an attribute outside `ATTR_TYPES` or with
the wrong type is dropped, and a version string that contains an IPv4
address is refused.

## Clients

Recording never waits on the network. Events go to a bounded queue on disk
(500 events; the oldest go first and the count dropped rides on the next
health sample). A background loop sends batches of up to 100 every minute
with the device session's access token, through the same `cloud.json`
endpoint list and 6 s per-entry failover as every other cloud call. A failed
batch stays queued; event ids make a retry idempotent. The same error or
refusal code is recorded at most once per 10 minutes.

Telemetry is on by default. The settings switch turns it off and deletes the
queue. Signed-out devices queue and send after the next sign-in.

macOS: `SegueKit/Telemetry.swift` (`TelemetryReporter`, `TelemetryScanner`),
hooks in `ConnectionModel`, `AccountSessionModel`, `AppUpdateModel` and
`HelperInstallModel`, wiring in `SegueApp.swift`. The access token comes from
`AccountSessionModel.telemetryAccessToken()`, which shares the account's
single in-flight refresh: the cloud revokes a session family when a refresh
token is used twice.

Windows: `apps/windows/app-core/src/telemetry.rs` (`Telemetry`), on
`feat/segue-windows`. The window model (`model.rs`) collects events as
read-backs and errors arrive; the tray app's background loop moves them to the
queue in `%LOCALAPPDATA%\Segue`, adds the health sample, and sends through
`Account::post_telemetry`, which shares the account's one-at-a-time refresh.
The user cannot read `%ProgramData%\Segue`, so new `service.last-failure.json`
records and `update\result.json` (install, update, rollback and repair steps)
arrive through the service's `diagnostics_read`. So do the Windows Error
Reporting minidumps of `SegueService`, `segue-kernel` and `Segue` in
`%ProgramData%\Segue\dumps`: each new one becomes one `crash` event with the
process and the exception code from the dump, never the dump itself, which
only goes into a diagnostics zip the user exports. The switch sits in the
self-check card. Uninstall runs elevated from Programs and Features after the
app is gone, so it is not reported.

## Cloud

- `POST /api/v1/telemetry` — device session bearer (`requireActiveSession`:
  an expired plan still reports). Body `{platform, app_version, app_build,
  helper_build, kernel_build, os_version, events: [...]}`, at most 200 events
  and 256 KiB. Answers `{accepted, duplicates, rejected}`. 2000 events per
  device per hour.
- Storage: `telemetry_events` (migration `0008`), unique on
  `(device_id, event_id)`. The 5-minute cron deletes rows received more than
  30 days ago.
- Ops queries (ops token): `GET /api/v1/ops/telemetry/summary`, `/builds`,
  `/trend`, `/devices/:id`, each with `since`, `until`, `platform`, `kind`,
  `code`, `build`, `outcome` filters. `pnpm ops telemetry <view>` wraps them.
  The summary shows problems only (failure kinds, or actions whose outcome is
  not `success`/`noop`) unless `--all`, `--kind` or `--outcome` is given.

## Proving it locally

`pnpm telemetry-e2e-cloud --dir <dir>` runs the Node origin on a throwaway
database with fresh keys, allowlists `mac-e2e@example.com` and
`win-e2e@example.com`, writes sign-in codes to `<dir>/otp/<email>`, the ops
token to `<dir>/ops-token`, and a `cloud.json` whose first entry is a dead
loopback port, so a client must fail over to reach it. The macOS test
`TelemetryTests.testLiveCloudReceivesAnInjectedRefusal` signs in, injects an
`intent_write_failed` refusal and sends it when `SEGUE_TELEMETRY_E2E_DIR`
names that directory; `pnpm ops telemetry summary` then finds it. On
Windows the CI `windows-ui` job does the same with
`app::tests::live_cloud_receives_an_injected_refusal` and fails unless the
ops summary lists the refusal for `platform=windows`.
