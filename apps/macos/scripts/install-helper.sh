#!/bin/bash
# Privileged helper & release daemon installer for macOS.
#   --dry-run   Print planned root commands without changing the system.
#   --apply     Install helpers, kernel, ai-lock list, and LaunchDaemons (requires root).
#   --uninstall Bootout LaunchDaemons and remove helper binaries/plists (requires root).
set -euo pipefail

usage() {
  cat <<'EOF'
usage:
  install-helper.sh --dry-run
  install-helper.sh --uninstall --dry-run   # preview the cleanup, no root needed
  sudo install-helper.sh --apply [--app <Segue.app>] [--uid <uid>] [--dev-requirement <req>]
  sudo install-helper.sh --uninstall
EOF
}

MODE=""
APP_PATH=""
TARGET_UID="${SUDO_UID:-}"
DEV_REQUIREMENT=""
# `--uninstall --dry-run` (either order) previews the cleanup, never the
# install, and never touches the system.
DRY_RUN=0
UNINSTALL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run"; DRY_RUN=1; shift ;;
    --apply) MODE="apply"; shift ;;
    --uninstall) MODE="uninstall"; UNINSTALL=1; shift ;;
    --app) APP_PATH="${2:?}"; shift 2 ;;
    --uid) TARGET_UID="${2:?}"; shift 2 ;;
    --dev-requirement) DEV_REQUIREMENT="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$MODE" ]]; then
  echo "usage: install-helper.sh --dry-run" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../.." 2>/dev/null && pwd || true)"

HELPER_DST="/Library/PrivilegedHelperTools/segue-core-helper"
RELEASE_DST="/Library/PrivilegedHelperTools/segue-release"
KERNEL_DST="/Library/PrivilegedHelperTools/segue-kernel"
UID_DST="/Library/PrivilegedHelperTools/segue.allowed-uid"
SUPPORT_DIR="/Library/Application Support/Segue"
AILOCK_DST="$SUPPORT_DIR/ai-lock.txt"
KERNEL_PID_DST="$SUPPORT_DIR/kernel/kernel.pid"
PLIST_DST="/Library/LaunchDaemons/com.segue.core-helper.plist"
RELEASE_PLIST_DST="/Library/LaunchDaemons/com.segue.release.plist"

if [[ -n "$APP_PATH" ]]; then
  HELPER_SRC="${HELPER_SRC:-$APP_PATH/Contents/Helpers/segue-core-helper}"
  RELEASE_SRC="${RELEASE_SRC:-$APP_PATH/Contents/Helpers/segue-release}"
  KERNEL_SRC="${KERNEL_SRC:-$APP_PATH/Contents/Helpers/segue-kernel}"
  PLIST_SRC="${PLIST_SRC:-$APP_PATH/Contents/Resources/com.segue.core-helper.plist}"
  RELEASE_PLIST_SRC="${RELEASE_PLIST_SRC:-$APP_PATH/Contents/Resources/com.segue.release.plist}"
  AILOCK_SRC="${AILOCK_SRC:-$APP_PATH/Contents/Resources/ai-lock.txt}"
elif [[ -f "$SCRIPT_DIR/com.segue.core-helper.plist" && -d "$SCRIPT_DIR/../Helpers" ]]; then
  # Running from inside Segue.app/Contents/Resources/install-helper.sh
  CONTENTS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
  HELPER_SRC="${HELPER_SRC:-$CONTENTS_DIR/Helpers/segue-core-helper}"
  RELEASE_SRC="${RELEASE_SRC:-$CONTENTS_DIR/Helpers/segue-release}"
  KERNEL_SRC="${KERNEL_SRC:-$CONTENTS_DIR/Helpers/segue-kernel}"
  PLIST_SRC="${PLIST_SRC:-$SCRIPT_DIR/com.segue.core-helper.plist}"
  RELEASE_PLIST_SRC="${RELEASE_PLIST_SRC:-$SCRIPT_DIR/com.segue.release.plist}"
  AILOCK_SRC="${AILOCK_SRC:-$SCRIPT_DIR/ai-lock.txt}"
else
  HELPER_SRC="${HELPER_SRC:-$ROOT/apps/macos/.build/debug/segue-core-helper}"
  RELEASE_SRC="${RELEASE_SRC:-$ROOT/apps/macos/.build/debug/segue-release}"
  KERNEL_SRC="${KERNEL_SRC:-$ROOT/apps/macos/.build/dist/Segue.app/Contents/Helpers/segue-kernel}"
  PLIST_SRC="${PLIST_SRC:-$ROOT/apps/macos/Resources/com.segue.core-helper.plist}"
  RELEASE_PLIST_SRC="${RELEASE_PLIST_SRC:-$ROOT/apps/macos/Resources/com.segue.release.plist}"
  AILOCK_SRC="${AILOCK_SRC:-$ROOT/apps/macos/.build/dist/Segue.app/Contents/Resources/ai-lock.txt}"
fi

if [[ "$DRY_RUN" == "1" ]]; then
  # --uninstall is destructive: preview the cleanup only, never the install.
  if [[ "$UNINSTALL" == "1" ]]; then
    echo "launchctl bootout system/com.segue.core-helper || true"
    echo "launchctl bootout system/com.segue.release || true"
    echo "stop segue-kernel if $KERNEL_PID_DST verifies as segue-kernel (SIGTERM, then SIGKILL); else pkill -x segue-kernel"
    echo "pfctl -a segue.ailock -F all 2>/dev/null || true"
    echo "remove /etc/resolver/* whose first line is '# managed by segue.ailock' (foreign files kept)"
    echo "rm -f $PLIST_DST $RELEASE_PLIST_DST $HELPER_DST $RELEASE_DST $KERNEL_DST $UID_DST"
    exit 0
  fi
  echo "copy $HELPER_SRC -> $HELPER_DST"
  echo "chmod 755 $HELPER_DST"
  echo "copy $PLIST_SRC -> $PLIST_DST"
  echo "chmod 644 $PLIST_DST"
  echo "copy allowed-uid -> $UID_DST"
  echo "chmod 644 $UID_DST"
  echo "copy $KERNEL_SRC -> $KERNEL_DST"
  echo "chmod 755 $KERNEL_DST"
  echo "copy $AILOCK_SRC -> $AILOCK_DST"
  echo "chmod 644 $AILOCK_DST"
  echo "launchctl bootstrap system $PLIST_DST"
  # The release daemon checks peers against the same allowed-uid file above;
  # it has no state of its own to install.
  echo "copy $RELEASE_SRC -> $RELEASE_DST"
  echo "chmod 755 $RELEASE_DST"
  echo "copy $RELEASE_PLIST_SRC -> $RELEASE_PLIST_DST"
  echo "chmod 644 $RELEASE_PLIST_DST"
  echo "launchctl bootstrap system $RELEASE_PLIST_DST"
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: --$MODE requires root (run with sudo)" >&2
  exit 1
fi

if [[ "$MODE" == "uninstall" ]] && [[ "$DRY_RUN" != "1" ]]; then
  launchctl bootout system/com.segue.core-helper 2>/dev/null || true
  launchctl bootout system/com.segue.release 2>/dev/null || true

  # A kernel the helper left running still owns the utun default routes and
  # fails the user's names closed. Only a PID verified as segue-kernel is
  # signalled; a bare `pkill -x` is the last resort when no PID file exists.
  if [[ -f "$KERNEL_PID_DST" ]]; then
    KERNEL_PID="$(tr -dc '0-9' < "$KERNEL_PID_DST" || true)"
    if [[ -n "$KERNEL_PID" ]] && kill -0 "$KERNEL_PID" 2>/dev/null \
        && [[ "$(ps -p "$KERNEL_PID" -o comm= 2>/dev/null)" == *segue-kernel* ]]; then
      kill -TERM "$KERNEL_PID" 2>/dev/null || true
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$KERNEL_PID" 2>/dev/null || break
        sleep 0.1
      done
      kill -KILL "$KERNEL_PID" 2>/dev/null || true
    fi
    rm -f "$KERNEL_PID_DST"
  fi
  pkill -x segue-kernel 2>/dev/null || true

  # The anchor and the marked resolver files outlive the daemons; leaving
  # them behind would keep DNS and AI names pointed at a listener that no
  # longer exists. Remove only files Segue wrote.
  pfctl -a segue.ailock -F all 2>/dev/null || true
  if [[ -d /etc/resolver ]]; then
    for f in /etc/resolver/*; do
      [[ -f "$f" ]] || continue
      if [[ "$(head -n 1 "$f" 2>/dev/null || true)" == "# managed by segue.ailock" ]]; then
        rm -f "$f"
      fi
    done
  fi

  rm -f "$PLIST_DST" "$RELEASE_PLIST_DST" "$HELPER_DST" "$RELEASE_DST" "$KERNEL_DST" "$UID_DST"
  echo "Uninstalled Segue launchd helpers, stopped segue-kernel, flushed segue.ailock, removed Segue resolver files."
  exit 0
fi

if [[ ! "$TARGET_UID" =~ ^[0-9]+$ ]] || [[ "$TARGET_UID" -eq 0 ]]; then
  echo "error: pass --uid <non-root-uid> (or invoke via sudo as your desktop user)" >&2
  exit 2
fi

for f in "$HELPER_SRC" "$RELEASE_SRC" "$KERNEL_SRC" "$PLIST_SRC" "$RELEASE_PLIST_SRC" "$AILOCK_SRC"; do
  if [[ ! -e "$f" ]]; then
    echo "missing required install artifact: $f" >&2
    exit 1
  fi
done

install -d -m 755 -o root -g wheel /Library/PrivilegedHelperTools /Library/LaunchDaemons /var/run/segue "$SUPPORT_DIR"
install -m 755 -o root -g wheel "$HELPER_SRC" "$HELPER_DST"
install -m 755 -o root -g wheel "$RELEASE_SRC" "$RELEASE_DST"
install -m 755 -o root -g wheel "$KERNEL_SRC" "$KERNEL_DST"
install -m 644 -o root -g wheel "$AILOCK_SRC" "$AILOCK_DST"
printf '%s\n' "$TARGET_UID" > "$UID_DST"
chown root:wheel "$UID_DST"
chmod 644 "$UID_DST"

install -m 644 -o root -g wheel "$PLIST_SRC" "$PLIST_DST"
install -m 644 -o root -g wheel "$RELEASE_PLIST_SRC" "$RELEASE_PLIST_DST"

if [[ -n "$DEV_REQUIREMENT" ]]; then
  python3 - "$PLIST_DST" "$RELEASE_PLIST_DST" "$DEV_REQUIREMENT" <<'PY'
import plistlib, sys
req = sys.argv[3]
for path in sys.argv[1:3]:
    with open(path, "rb") as f:
        data = plistlib.load(f)
    args = list(data.get("ProgramArguments", []))
    if "--requirement" not in args:
        args.extend(["--requirement", req])
    data["ProgramArguments"] = args
    with open(path, "wb") as f:
        plistlib.dump(data, f, sort_keys=False)
PY
  plutil -lint "$PLIST_DST" "$RELEASE_PLIST_DST"
fi

launchctl bootout system/com.segue.core-helper 2>/dev/null || true
launchctl bootout system/com.segue.release 2>/dev/null || true
launchctl bootstrap system "$PLIST_DST"
launchctl bootstrap system "$RELEASE_PLIST_DST"
echo "Installed and bootstrapped com.segue.core-helper and com.segue.release (allowed uid=$TARGET_UID)."
