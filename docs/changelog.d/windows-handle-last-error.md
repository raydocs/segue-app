- Windows: `Handle::new` no longer clobbers the failing call's last error.
  It built the handle eagerly and dropped it on a null result, and
  `CloseHandle(NULL)` replaced the error with `ERROR_INVALID_HANDLE`. On a
  real Windows box this made every dead Tono update executor PID look alive,
  so a pending Tono update was refused as `tono_update_in_flight` forever
  instead of being handed off with `--emergency-disarm`. The same fix keeps
  the right OS error in job takeover and the pipe caller check.
