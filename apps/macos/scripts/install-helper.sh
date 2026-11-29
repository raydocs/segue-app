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
  sudo install-helper.sh --apply [--app <Segue.app>] [--uid <uid>] [--dev-requirement <req>]
  sudo install-helper.sh --uninstall
EOF
}

MODE=""
APP_PATH=""
TARGET_UID="${SUDO_UID:-}"
DEV_REQUIREMENT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --apply) MODE="apply"; shift ;;
    --uninstall) MODE="uninstall"; shift ;;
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

if [[ "$MODE" == "dry-run" ]]; then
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

if [[ "$MODE" == "uninstall" ]]; then
  launchctl bootout system/com.segue.core-helper 2>/dev/null || true
  launchctl bootout system/com.segue.release 2>/dev/null || true
  rm -f "$PLIST_DST" "$RELEASE_PLIST_DST" "$HELPER_DST" "$RELEASE_DST" "$KERNEL_DST" "$UID_DST"
  echo "Uninstalled Segue launchd helpers."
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
