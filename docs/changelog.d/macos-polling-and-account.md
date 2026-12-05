macOS helper & app:
- Consolidate `ConnectionModel.pollRefresh()` to decode `HelperStatus.kernelStatusJSON` directly instead of firing a second `helper.readStatus()` IPC per 2s poll.
- Reuse a single `/v1/status` read in `KernelSupervisor.snapshotWithStatusJSON()` and `HelperSession.currentStatus()`, and cache converged `AILayerController` / `pfctl -sr` checks (`anchorCacheTTL = 30s`) so steady-state polls fork zero `pfctl` processes.
- Pass `saveState: false` from `AccountSessionModel.syncBootstrap()` to `BootstrapAdmission.installToUserFolder(...)` and persist `BootstrapStateStore` only after `helper.installBundle(...)` succeeds.
