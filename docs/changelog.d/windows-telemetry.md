- Windows automatic telemetry (`docs/design/telemetry.md`). The tray app
  reports service errors and refusals, kernel failures, service last-failure
  and watchdog records, unclean exits, update, install, rollback and repair
  results, Tono migration steps, reconnects, connect time and a 30-minute
  health sample, queued in `%LOCALAPPDATA%\Segue` and sent through the
  `cloud.json` failover on the device session. No domains, URLs, IPs, emails
  or paths. On by default, with a switch in the self-check card.
