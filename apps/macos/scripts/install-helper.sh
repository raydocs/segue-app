#!/bin/bash
# Privileged helper & release daemon installer for macOS.
#   --dry-run   Print planned root commands without changing the system.
#   --apply     Install a build and (re)load the LaunchDaemons (requires root).
#   --uninstall Bootout LaunchDaemons and remove the installed binaries (requires root).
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
LOG_DIR="$SANDBOX/Library/Logs/Segue"
DAEMON_DIR="$SANDBOX/Library/LaunchDaemons"
KERNEL_PID_DST="$SUPPORT_DIR/kernel/kernel.pid"
PF_REFERENCE="$SUPPORT_DIR/pf.reference"
RESOLVER_DIR="$SANDBOX/etc/resolver"
HELPER_LABEL="com.segue.core-helper"
RELEASE_LABEL="com.segue.release"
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

# Release builds: the app must carry a valid Developer ID signature, and every
# binary installed as root must be signed by the same team. Integrity alone
# (any valid signature, ad-hoc included) is not publisher identity.
TEAM_REQUIREMENT=""
verify_publisher() {
  [[ "$DEV_FLAGS" != "1" ]] || return 0
  local app team
  [[ -n "${CONTENTS_DIR:-}" ]] || fail "a release installer runs from inside Segue.app"
  app="$(cd "$CONTENTS_DIR/.." && pwd)"
  team="$(codesign -dv "$app" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
  if [[ -z "$team" || "$team" == "not set" ]]; then
    fail "$app has no Developer ID team; refusing to install it"
  fi
  TEAM_REQUIREMENT="anchor apple generic and certificate leaf[subject.OU] = \"$team\""
  codesign --verify --deep --strict -R="$TEAM_REQUIREMENT" "$app" 2>/dev/null \
    || fail "$app failed codesign --verify against team $team; refusing to install it"
}

# One installer at a time. The check of the installed build, the swap and the
# prune all read `current`; two of them interleaved could undo a newer
# install or delete its directory.
LOCK_DIR=""
take_lock() {
  LOCK_DIR="$SUPPORT_DIR/.install.lock"
  local holder
  for _ in $(seq 1 60); do
    if mkdir "$LOCK_DIR" 2>/dev/null; then
      echo $$ > "$LOCK_DIR/pid"
      return 0
    fi
    holder="$(cat "$LOCK_DIR/pid" 2>/dev/null || true)"
    if [[ -n "$holder" ]] && ! kill -0 "$holder" 2>/dev/null; then
      rm -rf "$LOCK_DIR"
      continue
    fi
    sleep 1
  done
  LOCK_DIR=""
  fail "another install-helper.sh is running (lock $SUPPORT_DIR/.install.lock)"
}
release_lock() {
  [[ -z "$LOCK_DIR" ]] || rm -rf "$LOCK_DIR"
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
  mkdir -p "$SANDBOX/.launchd"
  echo "launchctl $*" >> "$SANDBOX/.launchd/log"
  case "$verb" in
    bootstrap) label="$(basename "${3:-}" .plist)"; : > "$SANDBOX/.launchd/$label" ;;
    bootout) rm -f "$SANDBOX/.launchd/${target#system/}" ;;
    print) [[ -e "$SANDBOX/.launchd/${target#system/}" ]] ;;
    *) ;;
  esac
}

daemon_loaded() {
  lc print "system/$1" >/dev/null 2>&1
}

valid_build() {
  [[ "$1" =~ ^[1-9][0-9]{0,17}$ ]]
}

# Prints the build `bin/current` points at, or nothing (no install, a target
# that is not a build number, or a build directory that is gone).
installed_build() {
  local target
  [[ -L "$CURRENT_LINK" ]] || return 0
  target="$(readlink "$CURRENT_LINK")"
  valid_build "$target" || return 0
  [[ -d "$BIN_DIR/$target" ]] || return 0
  printf '%s' "$target"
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
# routes, and a new build must not find its ports taken. Only a PID verified
# as segue-kernel is signalled; a bare `pkill -x` is the last resort when no
# PID file exists.
stop_kernel() {
  [[ -z "$SANDBOX" ]] || return 0
  local pid=""
  if [[ -f "$KERNEL_PID_DST" ]]; then
    pid="$(tr -dc '0-9' < "$KERNEL_PID_DST" || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null \
        && [[ "$(ps -p "$pid" -o comm= 2>/dev/null)" == *segue-kernel* ]]; then
      kill -TERM "$pid" 2>/dev/null || true
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
      done
      kill -KILL "$pid" 2>/dev/null || true
    fi
    rm -f "$KERNEL_PID_DST"
  fi
  pkill -x segue-kernel 2>/dev/null || true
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
    echo "stop segue-kernel if $KERNEL_PID_DST verifies as segue-kernel (SIGTERM, then SIGKILL); else pkill -x segue-kernel"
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
  stop_kernel

  # The anchor and the marked resolver files outlive the daemons; leaving
  # them behind would keep DNS and AI names pointed at a listener that no
  # longer exists. Remove only files Segue wrote.
  if [[ -z "$SANDBOX" ]]; then
    pfctl -a com.apple/segue.ailock -F all 2>/dev/null || true
    # The helper's `pfctl -E` reference; PF goes back off if nothing else
    # holds one.
    if [[ -f "$PF_REFERENCE" ]]; then
      pfctl -X "$(tr -dc '0-9' < "$PF_REFERENCE")" 2>/dev/null || true
    fi
  fi
  rm -f "$PF_REFERENCE" "$SUPPORT_DIR/ai-lock.extra.txt"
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
  echo "Uninstalled Segue launchd helpers and every installed build, stopped segue-kernel, flushed com.apple/segue.ailock, removed Segue resolver files."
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

verify_publisher
resolve_build
INSTALLED="$(installed_build)"
if [[ -n "$INSTALLED" ]] && (( BUILD < INSTALLED )); then
  echo "error: build $BUILD is lower than installed build $INSTALLED; refusing to downgrade" >&2
  exit 3
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/segue-install.XXXXXX")"
STAGE="$BIN_DIR/.stage.$BUILD.$$"
cleanup() {
  rm -rf "$WORK"
  # Never the directory `current` points at (a same-build repair moves it
  # there for a moment).
  [[ "$(readlink "$CURRENT_LINK" 2>/dev/null || true)" == "$(basename "$STAGE")" ]] || rm -rf "$STAGE"
  release_lock
}
trap cleanup EXIT

render_plist "$PLIST_SRC" "$WORK/$HELPER_LABEL.plist" ${HELPER_ARGS[@]+"${HELPER_ARGS[@]}"}
render_plist "$RELEASE_PLIST_SRC" "$WORK/$RELEASE_LABEL.plist" ${RELEASE_ARGS[@]+"${RELEASE_ARGS[@]}"}

if install_complete; then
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
      || fail "$name is not signed by the app's team; refusing to install it"
  else
    codesign --verify --strict "$STAGE/$name" 2>/dev/null \
      || fail "$name failed codesign --verify --strict; refusing to install it"
  fi
done

lc bootout "system/$HELPER_LABEL" 2>/dev/null || true
lc bootout "system/$RELEASE_LABEL" 2>/dev/null || true
stop_kernel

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

printf '%s\n' "$TARGET_UID" > "$WORK/allowed-uid"
inst -m 644 "$WORK/allowed-uid" "$UID_DST"
inst -m 644 "$WORK/$HELPER_LABEL.plist" "$PLIST_DST"
inst -m 644 "$WORK/$RELEASE_LABEL.plist" "$RELEASE_PLIST_DST"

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
