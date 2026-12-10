- macOS: Segue no longer handles Tono (owner decision, 2026-12-10). Removed
  the Tono survey, handoff, content cleanup and update wait (`TonoMigrator`,
  `--migrate-tono`, the installer's Tono step), the `tono_active` refusal,
  the updater's Tono gate, the Tono prompts and Trash offer in the menu, the
  `tono_present` health attribute, `migration` telemetry events and
  `tonoAppPresent` in diagnostics. A Mac with Tono gets Segue's normal
  checks, such as `resolver_file_foreign`. The dead loopback proxy and DNS
  repair stays for any app: it is now `LoopbackSettings`, reported as
  `loopback` in `status_read`, and records `repair` step
  `clear_dead_loopback`. The installer deletes the leftover
  `tono-handoff.json` from Segue's support folder.
