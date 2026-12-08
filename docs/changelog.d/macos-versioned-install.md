- macOS installs every privileged binary under
  `/Library/Application Support/Segue/bin/<build>/` with a `bin/current`
  symlink that the LaunchDaemon plists name. `install-helper.sh --apply`
  stages and `codesign`-verifies a build, then moves `current` with one
  `rename(2)`. Installing the same build twice is a no-op, a lower build exits
  3, and a failed install is retried by running it again. launchd stdout and
  stderr go to `/Library/Logs/Segue`, never `/dev/null`.
- `package-macos.sh` gained `--build`, `--version`, `--dmg` and
  `--notarize <keychain-profile>`, and fails if a plist does not name
  `bin/current` or logs outside `/Library/Logs/Segue`.
- The VM matrix installs through `install-helper.sh`, so it runs on the same
  layout. It uses the test-only flags `--helper-arg`, `--release-arg` and
  `--allow-root-uid` (plus `--dev-requirement` and `--sandbox-root`). With
  `--release`, or any Developer ID `--sign-identity`, `package-macos.sh`
  bundles an installer that exits 2 on all five.
