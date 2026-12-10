- Automatic telemetry (`docs/design/telemetry.md`). The macOS app reports
  error and refusal codes, kernel failures, daemon last-failure and watchdog
  records, crashes, update, install, repair, uninstall and Tono migration
  results, reconnects, connect time and a 30-minute health sample to
  `POST /api/v1/telemetry` on the device session, queued on disk and sent
  through the `cloud.json` failover. No domains, URLs, IPs, emails or paths.
  On by default, with a switch in Preferences. The cloud keeps events 30
  days and answers `pnpm ops telemetry summary|builds|trend|device`.
