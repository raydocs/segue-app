- Windows crash dumps. The installer turns on Windows Error Reporting
  `LocalDumps` for `SegueService.exe`, `segue-kernel.exe` and `Segue.exe`
  (minidumps, 3 per process, in `%ProgramData%\Segue\dumps`) and uninstall
  removes the keys. The diagnostics zip carries the newest dumps, and
  telemetry reports each new one as a `crash` event with the process and
  exception code only.
