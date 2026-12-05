- macOS "Restore network" now stops a lingering `segue-kernel` first. If the
  helper crashed or hung, the kernel keeps the utun default routes and a
  flush-plus-intent-clear would leave the Mac blackholing traffic.
  `ReleaseRestorer` gained an injectable `stopKernel` step (default in `init`,
  so existing test wiring compiles unchanged) and `ReleasePaths.kernelPIDPath`
  (`--kernel-pid`, default `HelperPaths.production.stateDir/kernel.pid`). The
  live stop reads that PID file and signals only a process whose executable
  name is `segue-kernel`: SIGTERM, a short grace wait, then SIGKILL, and the
  stale PID file is removed. A stop that does not prove itself records
  `kernel_stop_failed` and keeps the report `partial`; the remaining cleanup
  still runs.
- `install-helper.sh --uninstall` is a full cleanup, not just a file delete:
  it boots out both LaunchDaemons, stops a verified `segue-kernel` (PID file,
  falling back to `pkill -x`), flushes the `segue.ailock` PF anchor, and
  removes only `/etc/resolver` files whose first line is Segue's
  `# managed by segue.ailock` marker. Foreign resolver files survive.
  `--uninstall --dry-run` previews these steps without root and never runs
  the install path.
- `package-macos.sh` signs Developer ID builds with `--timestamp` instead of
  `--timestamp=none`; Apple's notary service rejects unsigned-timestamp
  signatures. Ad-hoc builds (`SIGN_ID=-`) keep `--sign -`.
