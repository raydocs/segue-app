#!/bin/bash
# Launch smoke check: build the release Segue.app, start it, and fail if it
# exits or leaves a crash report within the wait. Unit tests never launch the
# app, so a crash at every launch otherwise passes CI.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT_DIR="${1:-$ROOT/apps/macos/.build/launch-smoke}"
WAIT_SECONDS="${SEGUE_LAUNCH_SMOKE_WAIT:-10}"
REPORTS="$HOME/Library/Logs/DiagnosticReports"

"$ROOT/apps/macos/scripts/package-macos.sh" --out "$OUT_DIR" --allow-missing-kernel
APP_BIN="$OUT_DIR/Segue.app/Contents/MacOS/Segue"

mkdir -p "$REPORTS"
MARKER="$(mktemp)"
LOG="$OUT_DIR/launch-smoke.log"

"$APP_BIN" >"$LOG" 2>&1 &
PID=$!
sleep "$WAIT_SECONDS"

status=0
if ! kill -0 "$PID" 2>/dev/null; then
  wait "$PID" && code=0 || code=$?
  echo "error: Segue exited within ${WAIT_SECONDS}s (exit $code)" >&2
  status=1
else
  kill "$PID"
  wait "$PID" 2>/dev/null || true
fi

# Crash reports can land a moment after the process dies.
sleep 2
crashes="$(find "$REPORTS" -maxdepth 1 -name 'Segue*' -newer "$MARKER" 2>/dev/null || true)"
rm -f "$MARKER"
if [[ -n "$crashes" ]]; then
  echo "error: Segue left crash reports:" >&2
  while IFS= read -r report; do
    echo "== $report" >&2
    head -c 6000 "$report" >&2 || true
    echo >&2
  done <<<"$crashes"
  status=1
fi

if [[ "$status" -ne 0 ]]; then
  echo "== Segue output" >&2
  tail -n 100 "$LOG" >&2 || true
  exit 1
fi
echo "Segue stayed running for ${WAIT_SECONDS}s with no crash report"
