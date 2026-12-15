- Windows: `Handle::new` no longer clobbers the failing call's last error.
  It built the handle eagerly and dropped it on a null result, and
  `CloseHandle(NULL)` replaced the error with `ERROR_INVALID_HANDLE`, so a
  caller could not tell a dead PID from a live one. The fix keeps the right
  OS error in job takeover and the pipe caller check.
