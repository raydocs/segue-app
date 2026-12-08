- `docs/design/macos.md` records what lanes L1 and L2 built: the
  `bin/<build>` + `bin/current` layout swapped only by a direct `rename(2)`
  (never `mv -fh`, which left `current` missing under load on macOS 26.5),
  `allowed-uid` under `/Library/Application Support/Segue`, launchd logs in
  `/Library/Logs/Segue`, `<daemon>.last-failure.json`, the helper refusal
  codes plus `kernel_failed` and `kernel_reconnect_timeout` as the input to
  stage 4's code-to-action map, and `ReleaseRestorer`'s leftover DNS
  snapshot restore as a later cleanup.
