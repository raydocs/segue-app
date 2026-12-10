#!/bin/bash
# Privileged helper & release daemon installer for macOS.
#   --dry-run   Print planned root commands without changing the system.
#   --apply     Install a build and (re)load the LaunchDaemons (requires root).
#   --uninstall Bootout LaunchDaemons (including com.segue.installer, whose
#               SMAppService record Segue.app unregisters), remove the installed binaries, and clear
#               the AI-lock intent so a reinstall starts with the lock off (requires root).
#
# On-disk layout (the same primitive the stage-5 updater uses):
#   /Library/Application Support/Segue/bin/<build>/   segue-core-helper, segue-release,
#                                                     segue-kernel, ai-lock.txt
#   /Library/Application Support/Segue/bin/current    symlink -> <build>
#   /Library/Application Support/Segue/allowed-uid    uid the daemons admit
#   /Library/LaunchDaemons/com.segue.{core-helper,release}.plist   name bin/current/...
#   /Library/Logs/Segue/                              launchd stdout and stderr
# Switching builds is one rename(2) of `bin/current`, so the installed set is
# always entirely old or entirely new. <build> is CFBundleVersion, an integer.
#
# Test-only flags (--dev-requirement, --helper-arg, --release-arg,
# --allow-root-uid, --sandbox-root) weaken what a production install checks.
# package-macos.sh rewrites the DEV_FLAGS line below to 0 in the copy it puts
# in a Developer ID (release) bundle; that copy refuses them with exit 2.
#
# Exit codes: 0 installed or already installed, 1 failed, 2 usage,
#             3 refused because a higher build is installed.
set -euo pipefail

DEV_FLAGS=1

usage() {
  cat <<'EOF'
usage:
  install-helper.sh --dry-run [--app <Segue.app>] [--build <n>]
  install-helper.sh --uninstall --dry-run   # preview the cleanup, no root needed
  sudo install-helper.sh --apply [--app <Segue.app>] [--uid <uid>] [--build <n>] [--dev-requirement <req>]
    Not in release builds: [--allow-root-uid] [--helper-arg <arg>]... [--release-arg <arg>]...
  sudo install-helper.sh --uninstall

Run it as root only from a copy you trust that no other user can write:
the script inside /Applications/Segue.app (installed from a verified DMG),
or one you checked out and own. Its signature checks happen after sudo
and cannot vouch for the script itself.
EOF
}

MODE=""
APP_PATH=""
TARGET_UID="${SUDO_UID:-}"
DEV_REQUIREMENT=""
BUILD_ARG=""
# VM matrix only: extra daemon flags (each --helper-arg is one argv entry
# appended to ProgramArguments) and a root allowed-uid, because the matrix
# probes run as root. A production install never passes these.
DEV_USED=""
HELPER_ARGS=()
RELEASE_ARGS=()
ALLOW_ROOT_UID=0
# Test only: prefix every system path with this directory, stub launchctl, and
# skip chown and pf. Refused when running as root so it cannot touch the host.
SANDBOX=""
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
    --build) BUILD_ARG="${2:?}"; shift 2 ;;
    --dev-requirement) DEV_USED="$1"; DEV_REQUIREMENT="${2:?}"; shift 2 ;;
    --helper-arg) DEV_USED="$1"; HELPER_ARGS+=("${2:?}"); shift 2 ;;
    --release-arg) DEV_USED="$1"; RELEASE_ARGS+=("${2:?}"); shift 2 ;;
    --allow-root-uid) DEV_USED="$1"; ALLOW_ROOT_UID=1; shift ;;
    --sandbox-root) DEV_USED="$1"; SANDBOX="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -n "$DEV_USED" && "$DEV_FLAGS" != "1" ]]; then
  echo "error: $DEV_USED is not available in release builds" >&2
  exit 2
fi

if [[ -z "$MODE" ]]; then
  echo "usage: install-helper.sh --dry-run" >&2
  exit 2
fi
if [[ "$UNINSTALL" == "1" && "$DRY_RUN" != "1" ]]; then
  MODE="uninstall"
fi
# `--apply --dry-run` is a dry run; `--dry-run` alone previews the install.
if [[ "$DRY_RUN" == "1" ]]; then
  MODE="dry-run"
fi

if [[ -n "$SANDBOX" && "$(id -u)" -eq 0 ]]; then
  echo "error: --sandbox-root is for non-root test runs" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../.." 2>/dev/null && pwd || true)"

SUPPORT_DIR="$SANDBOX/Library/Application Support/Segue"
BIN_DIR="$SUPPORT_DIR/bin"
CURRENT_LINK="$BIN_DIR/current"
UID_DST="$SUPPORT_DIR/allowed-uid"
INTENT="$SUPPORT_DIR/ai-lock.intent"
LOG_DIR="$SANDBOX/Library/Logs/Segue"
DAEMON_DIR="$SANDBOX/Library/LaunchDaemons"
KERNEL_PID_DST="$SUPPORT_DIR/kernel/kernel.pid"
PF_REFERENCE="$SUPPORT_DIR/pf.reference"
# Policy-added AI names and CIDRs. Older builds kept it inside
# bin/<build>/; it now sits beside the intent so a build swap keeps it.
EXTRA_LIST="$SUPPORT_DIR/ai-lock.extra.txt"
RESOLVER_DIR="$SANDBOX/etc/resolver"
HELPER_LABEL="com.segue.core-helper"
RELEASE_LABEL="com.segue.release"
# The in-app installer daemon. Segue.app registers it with SMAppService; a
# test VM may bootstrap it by hand. Uninstall removes it either way.
INSTALLER_LABEL="com.segue.installer"
INSTALLER_SOCK="$SANDBOX/var/run/segue-installer.sock"
PLIST_DST="$DAEMON_DIR/$HELPER_LABEL.plist"
RELEASE_PLIST_DST="$DAEMON_DIR/$RELEASE_LABEL.plist"
# Files an older layout left behind; removed once the new one is running.
LEGACY_TOOLS_DIR="$SANDBOX/Library/PrivilegedHelperTools"
LEGACY_FILES=(
  "$LEGACY_TOOLS_DIR/segue-core-helper" "$LEGACY_TOOLS_DIR/segue-release"
  "$LEGACY_TOOLS_DIR/segue-kernel" "$LEGACY_TOOLS_DIR/segue.allowed-uid"
  "$SUPPORT_DIR/ai-lock.txt"
)
# Binaries every build directory must hold, plus the AI lock list.
BIN_NAMES=(segue-core-helper segue-release segue-kernel)

# A release installer installs only what is inside a signed Segue.app: the
# source overrides below are test-only, like the flags above.
if [[ "$DEV_FLAGS" != "1" ]]; then
  for var in INFO_PLIST HELPER_SRC RELEASE_SRC KERNEL_SRC PLIST_SRC RELEASE_PLIST_SRC AILOCK_SRC; do
    if [[ -n "${!var:-}" ]]; then
      echo "error: $var is not available in release builds" >&2
      exit 2
    fi
  done
  if [[ -n "$BUILD_ARG" ]]; then
    echo "error: --build is not available in release builds; the build is the app's CFBundleVersion" >&2
    exit 2
  fi
fi

if [[ -n "$APP_PATH" ]]; then
  CONTENTS_DIR="$APP_PATH/Contents"
  RES_DIR="$CONTENTS_DIR/Resources"
  INFO_PLIST="${INFO_PLIST:-$CONTENTS_DIR/Info.plist}"
  HELPER_SRC="${HELPER_SRC:-$CONTENTS_DIR/Helpers/segue-core-helper}"
  RELEASE_SRC="${RELEASE_SRC:-$CONTENTS_DIR/Helpers/segue-release}"
  KERNEL_SRC="${KERNEL_SRC:-$CONTENTS_DIR/Helpers/segue-kernel}"
  PLIST_SRC="${PLIST_SRC:-$RES_DIR/com.segue.core-helper.plist}"
  RELEASE_PLIST_SRC="${RELEASE_PLIST_SRC:-$RES_DIR/com.segue.release.plist}"
  AILOCK_SRC="${AILOCK_SRC:-$RES_DIR/ai-lock.txt}"
elif [[ -f "$SCRIPT_DIR/com.segue.core-helper.plist" && -d "$SCRIPT_DIR/../Helpers" ]]; then
  # Running from inside Segue.app/Contents/Resources/install-helper.sh
  CONTENTS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
  INFO_PLIST="${INFO_PLIST:-$CONTENTS_DIR/Info.plist}"
  HELPER_SRC="${HELPER_SRC:-$CONTENTS_DIR/Helpers/segue-core-helper}"
  RELEASE_SRC="${RELEASE_SRC:-$CONTENTS_DIR/Helpers/segue-release}"
  KERNEL_SRC="${KERNEL_SRC:-$CONTENTS_DIR/Helpers/segue-kernel}"
  PLIST_SRC="${PLIST_SRC:-$SCRIPT_DIR/com.segue.core-helper.plist}"
  RELEASE_PLIST_SRC="${RELEASE_PLIST_SRC:-$SCRIPT_DIR/com.segue.release.plist}"
  AILOCK_SRC="${AILOCK_SRC:-$SCRIPT_DIR/ai-lock.txt}"
else
  INFO_PLIST="${INFO_PLIST:-$ROOT/apps/macos/Resources/Info.plist}"
  HELPER_SRC="${HELPER_SRC:-$ROOT/apps/macos/.build/debug/segue-core-helper}"
  RELEASE_SRC="${RELEASE_SRC:-$ROOT/apps/macos/.build/debug/segue-release}"
  KERNEL_SRC="${KERNEL_SRC:-$ROOT/apps/macos/.build/dist/Segue.app/Contents/Helpers/segue-kernel}"
  PLIST_SRC="${PLIST_SRC:-$ROOT/apps/macos/Resources/com.segue.core-helper.plist}"
  RELEASE_PLIST_SRC="${RELEASE_PLIST_SRC:-$ROOT/apps/macos/Resources/com.segue.release.plist}"
  AILOCK_SRC="${AILOCK_SRC:-$ROOT/apps/macos/.build/dist/Segue.app/Contents/Resources/ai-lock.txt}"
fi

fail() {
  echo "error: $*" >&2
  exit 1
}

# Release builds install only what Segue's own publisher signed. The team,
# the bundle ID and the Developer ID Application certificate are pinned here
# (the same team as SegueCodeSigning.requirement), never read from the app
# being installed. The app is first copied into a root-owned directory and
# that copy is verified and installed from, so the user-writable original
# cannot change between the check and the copy: every staged file, the
# plists and ai-lock.txt included, comes from the verified seal.
SEGUE_TEAM_ID="YY57758GS7"
SEGUE_BUNDLE_ID="com.raydocs.segue"
# 1.2.840.113635.100.6.1.13: Developer ID Application leaf.
DEVELOPER_ID_LEAF='certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
TEAM_REQUIREMENT=""
verify_publisher() {
  [[ "$DEV_FLAGS" != "1" ]] || return 0
  local app copy
  [[ -n "${CONTENTS_DIR:-}" ]] || fail "a release installer runs from inside Segue.app"
  app="$(cd "$CONTENTS_DIR/.." && pwd)"
  copy="$WORK/Segue.app"
  /usr/bin/ditto "$app" "$copy" || fail "could not copy $app for verification"
  TEAM_REQUIREMENT="anchor apple generic and certificate leaf[subject.OU] = \"$SEGUE_TEAM_ID\" and $DEVELOPER_ID_LEAF"
  codesign --verify --deep --strict \
      -R="$TEAM_REQUIREMENT and identifier \"$SEGUE_BUNDLE_ID\"" "$copy" 2>/dev/null \
    || fail "$app is not Segue signed by team $SEGUE_TEAM_ID with Developer ID; refusing to install it"
  CONTENTS_DIR="$copy/Contents"
  INFO_PLIST="$CONTENTS_DIR/Info.plist"
  HELPER_SRC="$CONTENTS_DIR/Helpers/segue-core-helper"
  RELEASE_SRC="$CONTENTS_DIR/Helpers/segue-release"
  KERNEL_SRC="$CONTENTS_DIR/Helpers/segue-kernel"
  PLIST_SRC="$CONTENTS_DIR/Resources/com.segue.core-helper.plist"
  RELEASE_PLIST_SRC="$CONTENTS_DIR/Resources/com.segue.release.plist"
  AILOCK_SRC="$CONTENTS_DIR/Resources/ai-lock.txt"
  for f in "$HELPER_SRC" "$RELEASE_SRC" "$KERNEL_SRC" "$PLIST_SRC" "$RELEASE_PLIST_SRC" "$AILOCK_SRC"; do
    [[ -f "$f" ]] || fail "the signed app has no $(basename "$f"); refusing to install it"
  done
}

# One installer at a time. The check of the installed build, the swap and the
# prune all read `current`; two of them interleaved could undo a newer
# install or delete its directory.
# flock(2) on fd 9: the kernel drops the lock when the holder exits or dies,
# so there is no stale lock to reclaim and no window between taking it and
# recording who holds it. bash has no flock builtin; perl takes the lock on
# the shell's own fd, and it stays held while this shell keeps fd 9 open.
LOCK_FILE=""
take_lock() {
  LOCK_FILE="$SUPPORT_DIR/.install.lock"
  local holder
  # Earlier builds locked with a directory of this name. Wait for a live
  # holder; a dead one's directory is removed so the file lock can open.
  for _ in $(seq 1 60); do
    [[ -d "$LOCK_FILE" ]] || break
    holder="$(cat "$LOCK_FILE/pid" 2>/dev/null || true)"
    if [[ -n "$holder" ]] && kill -0 "$holder" 2>/dev/null; then
      sleep 1
      continue
    fi
    rm -rf "$LOCK_FILE"
  done
  [[ ! -d "$LOCK_FILE" ]] || fail "an older install-helper.sh is running (lock $LOCK_FILE)"
  exec 9>>"$LOCK_FILE"
  for _ in $(seq 1 60); do
    if /usr/bin/perl -e 'use Fcntl qw(:flock); open(my $fh, ">&=", 9) or die; flock($fh, LOCK_EX | LOCK_NB) or exit 1'; then
      return 0
    fi
    sleep 1
  done
  exec 9>&-
  fail "another install-helper.sh is running (lock $LOCK_FILE)"
}
release_lock() {
  [[ -z "$LOCK_FILE" ]] || exec 9>&-
}

# install(1) as root:wheel; the sandbox cannot chown.
inst() {
  if [[ -n "$SANDBOX" ]]; then
    install "$@"
  else
    install -o root -g wheel "$@"
  fi
}

# launchctl, or a stub that records state under the sandbox.
lc() {
  if [[ -z "$SANDBOX" ]]; then
    /bin/launchctl "$@"
    return
  fi
  local verb="$1" target="${2:-}" label
  mkdir -p "$SANDBOX/.launchd" "$SANDBOX/.launchd/disabled"
  echo "launchctl $*" >> "$SANDBOX/.launchd/log"
  case "$verb" in
    bootstrap) label="$(basename "${3:-}" .plist)"; : > "$SANDBOX/.launchd/$label" ;;
    bootout) rm -f "$SANDBOX/.launchd/${target#system/}" ;;
    disable) : > "$SANDBOX/.launchd/disabled/${target#system/}" ;;
    print-disabled)
      for d in "$SANDBOX/.launchd/disabled"/*; do
        [[ -e "$d" ]] || continue
        printf '\t\t"%s" => disabled\n' "$(basename "$d")"
      done
      ;;
    print) [[ -e "$SANDBOX/.launchd/${target#system/}" ]] ;;
    *) ;;
  esac
}

daemon_loaded() {
  lc print "system/$1" >/dev/null 2>&1
}

# Only the app that registered com.segue.installer can remove its
# SMAppService (Login Items) record, so ask the Segue.app this script ships
# in, or /Applications/Segue.app, as the desktop user. Best effort, at most
# 10 seconds: the bootout below stops the daemon even if this fails.
unregister_installer_service() {
  [[ -z "$SANDBOX" ]] || return 0
  local uid="${SUDO_UID:-}" app_bin pid i
  [[ "$uid" =~ ^[1-9][0-9]*$ ]] || uid="$(stat -f %u /dev/console 2>/dev/null || true)"
  [[ "$uid" =~ ^[1-9][0-9]*$ ]] || return 0
  for app_bin in "$SCRIPT_DIR/../MacOS/Segue" "/Applications/Segue.app/Contents/MacOS/Segue"; do
    [[ -x "$app_bin" ]] || continue
    /bin/launchctl asuser "$uid" /usr/bin/sudo -u "#$uid" "$app_bin" --unregister-installer \
      >/dev/null 2>&1 &
    pid=$!
    for ((i = 0; i < 100; i++)); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    return 0
  done
}

valid_build() {
  [[ "$1" =~ ^[1-9][0-9]{0,17}$ ]]
}

# Prints the build `bin/current` points at, or nothing (no install, a target
# that is not a build number, or a build directory that is gone). A repair
# interrupted mid-swap leaves `current` on `.stage.<build>.<pid>`; that is
# still <build>, so the downgrade floor holds across the interruption.
installed_build() {
  local target build
  [[ -L "$CURRENT_LINK" ]] || return 0
  target="$(readlink "$CURRENT_LINK")"
  build="$target"
  if [[ "$target" =~ ^\.stage\.([0-9]+)\.[0-9]+$ ]]; then
    build="${BASH_REMATCH[1]}"
  fi
  valid_build "$build" || return 0
  [[ -d "$BIN_DIR/$target" ]] || return 0
  printf '%s' "$build"
}

resolve_build() {
  if [[ -n "$BUILD_ARG" ]]; then
    BUILD="$BUILD_ARG"
  else
    BUILD="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$INFO_PLIST" 2>/dev/null || true)"
    [[ -n "$BUILD" ]] || fail "cannot read CFBundleVersion from $INFO_PLIST (pass --build <n>)"
  fi
  valid_build "$BUILD" || fail "build must be a positive integer without leading zeros, got '$BUILD'"
}

# Stops a kernel the helper left running; it still owns the utun default
# routes, and a new build must not find its ports taken. Only a process whose
# executable runs from Segue's own bin directory is signalled: a stale PID or
# a developer's segue-kernel elsewhere is left alone.
INSTALLED_BIN_PREFIX="/Library/Application Support/Segue/bin/"
is_segue_kernel() {
  local path
  path="$(ps -p "$1" -o comm= 2>/dev/null || true)"
  [[ "$path" == "$INSTALLED_BIN_PREFIX"*"/segue-kernel" ]]
}
stop_one_kernel() {
  local pid="$1"
  is_segue_kernel "$pid" || return 0
  kill -TERM "$pid" 2>/dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.1
  done
  kill -KILL "$pid" 2>/dev/null || true
}
stop_kernel() {
  [[ -z "$SANDBOX" ]] || return 0
  local pid
  if [[ -f "$KERNEL_PID_DST" ]]; then
    pid="$(tr -dc '0-9' < "$KERNEL_PID_DST" || true)"
    [[ -z "$pid" ]] || stop_one_kernel "$pid"
    rm -f "$KERNEL_PID_DST"
  fi
  for pid in $(pgrep -x segue-kernel 2>/dev/null || true); do
    stop_one_kernel "$pid"
  done
}

# Releases every `pfctl -E` token in pf.reference (one per line). The record
# is removed only when each token is released or no longer listed; it may be
# the only handle on a token that keeps PF enabled.
release_pf_reference() {
  [[ -f "$PF_REFERENCE" ]] || return 0
  [[ -z "$SANDBOX" ]] || { rm -f "$PF_REFERENCE"; return 0; }
  local token kept=()
  while IFS= read -r token; do
    token="$(printf '%s' "$token" | tr -d '[:space:]')"
    [[ -n "$token" ]] || continue
    if [[ ! "$token" =~ ^[0-9]+$ ]]; then
      kept+=("$token")
      continue
    fi
    if pfctl -X "$token" >/dev/null 2>&1; then
      continue
    fi
    # Dropped only when References was read and no longer lists it; a
    # failed query proves nothing.
    local refs
    if ! refs=$(pfctl -s References 2>/dev/null) || printf '%s\n' "$refs" | grep -qw -- "$token"; then
      kept+=("$token")
    fi
  done < "$PF_REFERENCE"
  if [[ ${#kept[@]} -eq 0 ]]; then
    rm -f "$PF_REFERENCE"
  else
    printf '%s\n' "${kept[@]}" > "$PF_REFERENCE"
    echo "warning: could not release PF reference(s) ${kept[*]}; kept $PF_REFERENCE" >&2
  fi
}

# An older layout kept the policy-added AI list in bin/<build>/.
migrate_extra_list() {
  local old="$BIN_DIR/current/ai-lock.extra.txt"
  if [[ -f "$old" && ! -e "$EXTRA_LIST" ]]; then
    inst -m 644 "$old" "$EXTRA_LIST"
  fi
}

bootstrap_daemon() {
  local plist="$1" attempt
  # launchd can still be tearing the old job down right after bootout.
  for attempt in 1 2 3 4 5; do
    if lc bootstrap system "$plist"; then
      return 0
    fi
    [[ "$attempt" -lt 5 ]] && sleep 1
  done
  return 1
}

# Source plist with the extra arguments appended (plutil is part of macOS;
# python3 is not on a clean Mac). Each is one argv entry, so a value
# with spaces or quotes stays whole. The first argument is `--requirement`
# for dev builds.
render_plist() {
  local src="$1" dst="$2" arg
  shift 2
  cp "$src" "$dst"
  # cp keeps the DMG's quarantine flag, and launchd refuses a quarantined
  # plist (`Bootstrap failed: 5: Input/output error`).
  xattr -c "$dst" 2>/dev/null || true
  if [[ -n "$DEV_REQUIREMENT" ]]; then
    set -- --requirement "$DEV_REQUIREMENT" "$@"
  fi
  for arg in "$@"; do
    plutil -insert ProgramArguments -string "$arg" -append "$dst"
  done
  plutil -lint "$dst" >/dev/null
}

# True when this exact build, its plists, the uid file and both daemons are in
# place. Anything less takes the full install path, so retrying always works.
install_complete() {
  local name
  [[ "$INSTALLED" == "$BUILD" ]] || return 1
  # An interrupted repair leaves `current` on `.stage.<build>.<pid>`; that is
  # the right build but not a finished install.
  [[ "$(readlink "$CURRENT_LINK" 2>/dev/null || true)" == "$BUILD" ]] || return 1
  # Same bytes as the build being installed, not just present: a damaged
  # payload takes the full path and is replaced.
  cmp -s "$HELPER_SRC" "$BIN_DIR/$BUILD/segue-core-helper" || return 1
  cmp -s "$RELEASE_SRC" "$BIN_DIR/$BUILD/segue-release" || return 1
  cmp -s "$KERNEL_SRC" "$BIN_DIR/$BUILD/segue-kernel" || return 1
  cmp -s "$AILOCK_SRC" "$BIN_DIR/$BUILD/ai-lock.txt" || return 1
  for name in "${BIN_NAMES[@]}"; do
    [[ -x "$BIN_DIR/$BUILD/$name" ]] || return 1
  done
  [[ "$(cat "$UID_DST" 2>/dev/null || true)" == "$TARGET_UID" ]] || return 1
  cmp -s "$WORK/$HELPER_LABEL.plist" "$PLIST_DST" || return 1
  cmp -s "$WORK/$RELEASE_LABEL.plist" "$RELEASE_PLIST_DST" || return 1
  daemon_loaded "$HELPER_LABEL" || return 1
  daemon_loaded "$RELEASE_LABEL" || return 1
}

if [[ "$MODE" == "dry-run" ]]; then
  # --uninstall is destructive: preview the cleanup only, never the install.
  if [[ "$UNINSTALL" == "1" ]]; then
    echo "launchctl bootout system/$HELPER_LABEL || true"
    echo "launchctl bootout system/$RELEASE_LABEL || true"
    echo "Segue.app --unregister-installer as the desktop user (removes the SMAppService record)"
    echo "launchctl bootout system/$INSTALLER_LABEL || true; rm -f $INSTALLER_SOCK"
    echo "stop each segue-kernel whose executable is under $INSTALLED_BIN_PREFIX (SIGTERM, then SIGKILL)"
    echo "rm -f $INTENT (a reinstall starts with the AI lock off)"
    echo "pfctl -a segue.ailock -F all (retire the older top-level anchor)"
    echo "pfctl -X each token in $PF_REFERENCE; keep the record if one does not release"
    echo "pfctl -a com.apple/segue.ailock -F all 2>/dev/null || true"
    echo "remove /etc/resolver/* whose first line is '# managed by segue.ailock' (foreign files kept)"
    echo "rm -f $PLIST_DST $RELEASE_PLIST_DST $UID_DST"
    echo "rm -rf $BIN_DIR (every build and the current symlink; $LOG_DIR is kept)"
    echo "rm -f ${LEGACY_FILES[*]}"
    exit 0
  fi
  resolve_build
  INSTALLED="$(installed_build)"
  if [[ -n "$INSTALLED" ]] && (( BUILD < INSTALLED )); then
    echo "refuse: build $BUILD is lower than installed build $INSTALLED (exit 3)"
    exit 0
  fi
  if [[ "$INSTALLED" == "$BUILD" && -n "$TARGET_UID" && "$(cat "$UID_DST" 2>/dev/null || true)" == "$TARGET_UID" ]]; then
    echo "build $BUILD is already installed: a no-op if both daemons are loaded and the plists match"
  fi
  echo "build $BUILD (installed: ${INSTALLED:-none})"
  echo "install -d $SUPPORT_DIR $BIN_DIR $LOG_DIR (root:wheel 755)"
  echo "stage $BIN_DIR/.stage.$BUILD.<pid>:"
  echo "  copy $HELPER_SRC -> segue-core-helper (755)"
  echo "  copy $RELEASE_SRC -> segue-release (755)"
  echo "  copy $KERNEL_SRC -> segue-kernel (755)"
  echo "  copy $AILOCK_SRC -> ai-lock.txt (644)"
  echo "  codesign --verify --strict on each binary"
  echo "launchctl bootout system/$HELPER_LABEL; launchctl bootout system/$RELEASE_LABEL"
  echo "stop segue-kernel"
  echo "rename $BIN_DIR/.stage.$BUILD.<pid> -> $BIN_DIR/$BUILD"
  echo "rename(2) symlink $BIN_DIR/.current.<pid> -> $BUILD over $CURRENT_LINK"
  echo "copy allowed-uid -> $UID_DST (644)"
  echo "copy $PLIST_SRC -> $PLIST_DST (644)"
  echo "copy $RELEASE_PLIST_SRC -> $RELEASE_PLIST_DST (644)"
  echo "$CURRENT_LINK/segue-core-helper --migrate-tono (settle any prior Tono install; wait if a Tono update is running)"
  echo "launchctl bootstrap system $PLIST_DST"
  echo "launchctl bootstrap system $RELEASE_PLIST_DST"
  echo "prune $BIN_DIR to the new build and the one it replaced; remove legacy files: ${LEGACY_FILES[*]}"
  exit 0
fi

if [[ -z "$SANDBOX" && "$(id -u)" -ne 0 ]]; then
  echo "error: --$MODE requires root (run with sudo)" >&2
  exit 1
fi

[[ -z "$SANDBOX" ]] || mkdir -p "$SANDBOX/Library/Application Support"
[[ -d "$SUPPORT_DIR" ]] || inst -d -m 755 "$SUPPORT_DIR"
take_lock
trap release_lock EXIT

if [[ "$MODE" == "uninstall" ]]; then
  lc bootout "system/$HELPER_LABEL" 2>/dev/null || true
  lc bootout "system/$RELEASE_LABEL" 2>/dev/null || true
  unregister_installer_service
  lc bootout "system/$INSTALLER_LABEL" 2>/dev/null || true
  rm -f "$INSTALLER_SOCK"
  stop_kernel
  # Uninstall turns the AI lock off for good: with the intent gone, a later
  # reinstall starts disarmed instead of re-arming from a stale record. The
  # daemons are already out, so nothing writes it back.
  rm -f "$INTENT"

  # The anchor and the marked resolver files outlive the daemons; leaving
  # them behind would keep DNS and AI names pointed at a listener that no
  # longer exists. Remove only files Segue wrote.
  if [[ -z "$SANDBOX" ]]; then
    pfctl -a com.apple/segue.ailock -F all 2>/dev/null || true
    # Older builds used a top-level anchor of this name.
    pfctl -a segue.ailock -F all 2>/dev/null || true
  fi
  # The helper's `pfctl -E` reference; PF goes back off if nothing else
  # holds one.
  release_pf_reference
  # The policy-added AI list belongs with the signed policy, which uninstall
  # keeps. Dropping it alone would let the next arm use the same policy with
  # a narrower list. An older layout kept it inside bin/<build>/, which is
  # removed below, so it is carried out first.
  if [[ ! -e "$SUPPORT_DIR/policy.bundle" ]]; then
    rm -f "$EXTRA_LIST"
  else
    migrate_extra_list
  fi
  if [[ -d "$RESOLVER_DIR" ]]; then
    for f in "$RESOLVER_DIR"/*; do
      [[ -f "$f" ]] || continue
      if [[ "$(head -n 1 "$f" 2>/dev/null || true)" == "# managed by segue.ailock" ]]; then
        rm -f "$f"
      fi
    done
  fi

  rm -f "$PLIST_DST" "$RELEASE_PLIST_DST" "$UID_DST" "${LEGACY_FILES[@]}"
  rm -rf "$BIN_DIR"
  echo "Uninstalled Segue launchd helpers, the installer service, and every installed build, stopped segue-kernel, cleared the AI-lock intent, flushed com.apple/segue.ailock, removed Segue resolver files."
  exit 0
fi

if [[ ! "$TARGET_UID" =~ ^[0-9]+$ ]] || { [[ "$TARGET_UID" -eq 0 ]] && [[ "$ALLOW_ROOT_UID" -ne 1 ]]; }; then
  echo "error: pass --uid <non-root-uid> (or invoke via sudo as your desktop user)" >&2
  exit 2
fi

for f in "$HELPER_SRC" "$RELEASE_SRC" "$KERNEL_SRC" "$PLIST_SRC" "$RELEASE_PLIST_SRC" "$AILOCK_SRC"; do
  if [[ ! -e "$f" ]]; then
    echo "missing required install artifact: $f" >&2
    exit 1
  fi
done

WORK="$(mktemp -d /private/tmp/segue-install.XXXXXX)"
# `sudo` keeps the caller's $TMPDIR, a directory the desktop user owns; they
# could swap the verified copy after the check. /private/tmp is sticky and
# root-owned, so only root can rename or remove this root-owned 0700 entry.
if [[ -z "$SANDBOX" ]]; then
  [[ "$(stat -f '%u %Lp' "$WORK")" == "0 700" ]] || fail "work directory $WORK is not root-owned 0700"
fi
STAGE=""
cleanup() {
  rm -rf "$WORK"
  [[ -n "$STAGE" ]] || { release_lock; return; }
  # Never the directory `current` points at (a same-build repair moves it
  # there for a moment).
  [[ "$(readlink "$CURRENT_LINK" 2>/dev/null || true)" == "$(basename "$STAGE")" ]] || rm -rf "$STAGE"
  release_lock
}
trap cleanup EXIT

verify_publisher
resolve_build
INSTALLED="$(installed_build)"
if [[ -n "$INSTALLED" ]] && (( BUILD < INSTALLED )); then
  echo "error: build $BUILD is lower than installed build $INSTALLED; refusing to downgrade" >&2
  exit 3
fi
STAGE="$BIN_DIR/.stage.$BUILD.$$"

render_plist "$PLIST_SRC" "$WORK/$HELPER_LABEL.plist" ${HELPER_ARGS[@]+"${HELPER_ARGS[@]}"}
render_plist "$RELEASE_PLIST_SRC" "$WORK/$RELEASE_LABEL.plist" ${RELEASE_ARGS[@]+"${RELEASE_ARGS[@]}"}

run_tono_migration() {
  local helper_bin="$CURRENT_LINK/segue-core-helper"
  [[ -x "$helper_bin" ]] || return 0
  if [[ -n "$SANDBOX" ]]; then
    "$helper_bin" --migrate-tono --paths-root "$SUPPORT_DIR" --resolver-dir "$RESOLVER_DIR" \
      ${HELPER_ARGS[@]+"${HELPER_ARGS[@]}"} || true
  else
    "$helper_bin" --migrate-tono ${HELPER_ARGS[@]+"${HELPER_ARGS[@]}"} || true
  fi
}

if install_complete; then
  run_tono_migration
  echo "Segue build $BUILD is already installed; nothing to do."
  exit 0
fi

# Only Segue's own directories are created or re-owned; /Library and its
# standard subdirectories already exist on a Mac.
[[ -z "$SANDBOX" ]] || mkdir -p "$SANDBOX/Library/Application Support" "$SANDBOX/Library/Logs" "$DAEMON_DIR"
inst -d -m 755 "$SUPPORT_DIR" "$BIN_DIR" "$LOG_DIR"
# Leftovers of an interrupted install, except whatever `current` names.
live_target="$(readlink "$CURRENT_LINK" 2>/dev/null || true)"
for leftover in "$BIN_DIR"/.stage.* "$BIN_DIR"/.old.* "$BIN_DIR"/.current.*; do
  [[ -e "$leftover" || -L "$leftover" ]] || continue
  [[ "$(basename "$leftover")" == "$live_target" ]] && continue
  rm -rf "$leftover"
done

# Everything the build needs is staged and checked before a daemon is touched.
inst -d -m 755 "$STAGE"
inst -m 755 "$HELPER_SRC" "$STAGE/segue-core-helper"
inst -m 755 "$RELEASE_SRC" "$STAGE/segue-release"
inst -m 755 "$KERNEL_SRC" "$STAGE/segue-kernel"
inst -m 644 "$AILOCK_SRC" "$STAGE/ai-lock.txt"
# A quarantine flag from the DMG must not follow the binaries into launchd.
xattr -cr "$STAGE" 2>/dev/null || true
for name in "${BIN_NAMES[@]}"; do
  if [[ -n "$TEAM_REQUIREMENT" ]]; then
    codesign --verify --strict -R="$TEAM_REQUIREMENT" "$STAGE/$name" 2>/dev/null \
      || fail "$name is not signed by team $SEGUE_TEAM_ID with Developer ID; refusing to install it"
  else
    codesign --verify --strict "$STAGE/$name" 2>/dev/null \
      || fail "$name failed codesign --verify --strict; refusing to install it"
  fi
done

lc bootout "system/$HELPER_LABEL" 2>/dev/null || true
lc bootout "system/$RELEASE_LABEL" 2>/dev/null || true
stop_kernel
# Older builds loaded a top-level `segue.ailock` anchor. Nothing calls it
# from the new layout and Restore no longer reads it, so it is retired here
# rather than left filtering behind the new child.
[[ -n "$SANDBOX" ]] || pfctl -a segue.ailock -F all 2>/dev/null || true
# Carry an extra list from an older layout over now that its writer is
# stopped, before the new helper starts; otherwise it would load a narrower
# anchor under the same policy.
migrate_extra_list

# The one switch: a single rename(2) of a fresh symlink over `current`.
# mv(1) is not used; `mv -fh` on macOS leaves a moment with no `current`.
point_current() {
  ln -s "$1" "$BIN_DIR/.current.$$"
  /usr/bin/perl -e 'rename($ARGV[0], $ARGV[1]) or die "rename: $!\n"' "$BIN_DIR/.current.$$" "$CURRENT_LINK"
}

# Reinstalling the current build replaces its directory. `current` names the
# staged copy first, so it never dangles: an interruption leaves a complete
# build behind it, and the next run (no valid build number) reinstalls.
if [[ -e "$BIN_DIR/$BUILD" ]]; then
  point_current "$(basename "$STAGE")"
  mv "$BIN_DIR/$BUILD" "$BIN_DIR/.old.$BUILD.$$"
  cp -Rp "$STAGE" "$BIN_DIR/$BUILD"
  point_current "$BUILD"
  rm -rf "$STAGE" "$BIN_DIR/.old.$BUILD.$$"
else
  mv "$STAGE" "$BIN_DIR/$BUILD"
  point_current "$BUILD"
fi
# The staged copy an interrupted repair left `current` on is no longer live.
if [[ "$live_target" == .stage.* ]]; then
  rm -rf "${BIN_DIR:?}/$live_target"
fi

printf '%s\n' "$TARGET_UID" > "$WORK/allowed-uid"
inst -m 644 "$WORK/allowed-uid" "$UID_DST"
inst -m 644 "$WORK/$HELPER_LABEL.plist" "$PLIST_DST"
inst -m 644 "$WORK/$RELEASE_LABEL.plist" "$RELEASE_PLIST_DST"

# Settle any prior Tono install before the Segue daemon starts (§8). An
# in-flight Tono update is left alone and gated on `tono_active` at arm time.
run_tono_migration

if ! bootstrap_daemon "$PLIST_DST" || ! bootstrap_daemon "$RELEASE_PLIST_DST"; then
  fail "launchctl bootstrap failed; build $BUILD is in place, rerun the installer to retry"
fi
daemon_loaded "$HELPER_LABEL" || fail "$HELPER_LABEL is not loaded after bootstrap"
daemon_loaded "$RELEASE_LABEL" || fail "$RELEASE_LABEL is not loaded after bootstrap"

# Keep the new build and the one it replaced (the updater rolls back to it).
for dir in "$BIN_DIR"/*; do
  name="$(basename "$dir")"
  valid_build "$name" || continue
  [[ "$name" == "$BUILD" || "$name" == "$INSTALLED" ]] && continue
  rm -rf "$dir"
done
rm -f "${LEGACY_FILES[@]}"

echo "Installed Segue build $BUILD (previous: ${INSTALLED:-none}); bootstrapped $HELPER_LABEL and $RELEASE_LABEL (allowed uid=$TARGET_UID)."
