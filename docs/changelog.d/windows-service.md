- Windows, lane W3: new `apps/windows/service` with `SegueService` and
  `SegueRelease`, LocalSystem services (auto start, depend on BFE, restart
  after 5/10/30 s). The main service serves the macOS helper envelopes on
  `\\.\pipe\segue-service` behind a DACL, remote-client rejection and a
  caller check (allowed SID, installed `Segue.exe`, same Authenticode
  publisher). It converges intent into WFP filters through `Fwpm*`, NRPT
  rules in the registry and a guard DNS on `127.83.0.1:53`, supervises
  `segue-kernel.exe` in a kill-on-close job object with a restart budget and
  the 12 s reconnect watchdog, and checks the kernel's publisher before each
  spawn. `SegueRelease` restores the network on `\\.\pipe\segue-release`
  without the main service: it clears intent, stops a wedged service, ends
  the kernel job, removes Segue's WFP objects and NRPT keys, and reports a
  read-back. The kernel sits behind traits, faked in `tests/scenarios.rs`
  until the WinTun kernel (W1) lands. New last-failure reason
  `service_stop_failed`. CI type-checks the service for Windows.
