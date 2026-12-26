#!/bin/bash
# Segue.app end to end on a throwaway macOS VM: the installed app, driven
# through its menu-bar popover with the Accessibility API, against the
# installed helper and release daemon. See apps/macos/scripts/vm/README.md
# ("App end to end") and docs/design/macos.md §5.
#
# The vm matrix (vm-ailock-matrix.sh) talks to the helper socket with a
# python probe and overrides the peer requirement for it. This script never
# opens a daemon socket itself: every Connect, Disconnect and Restore is a
# click in the app, and every check of the result is read from the system
# (intent file, /etc/resolver, pfctl, processes) or from the popover's text.
#
# Refuses unless SEGUE_VM_MATRIX=throwaway, kern.hv_vmm_present=1 and root.
# The console user must be logged in, and the process that runs this script
# must be trusted for Accessibility (System Settings > Privacy & Security).

set -uo pipefail

SCRIPT_PATH="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
VM_DIR="$(cd "$(dirname "$0")" && pwd)/vm"

usage() {
  cat <<EOF
usage: SEGUE_VM_MATRIX=throwaway sudo $SCRIPT_PATH --fixture-bin DIR
       [--dmg Segue.dmg] [--app /Applications/Segue.app]
       [--work-dir DIR] [--json PATH] [--console-user NAME]

--dmg copies Segue.app out of that disk image into /Applications first,
as a tester does. Without it, --app (default /Applications/Segue.app) must
already be there. It must be an ad-hoc build (package-macos.sh without
--release): the rows after the first need the installer's --dev-requirement.

--fixture-bin holds segue and segue-relay from segue-core
(cargo build --release -p segue-cli -p segue-relay), the fixture Home line
and exit the kernel connects to. They are not part of the product.

Default work dir: /var/tmp/segue-app-e2e
Default JSON: <work-dir>/app-e2e.json
EOF
}

APP_BUNDLE=/Applications/Segue.app
DMG=
FIXTURE_BIN=
WORK=/var/tmp/segue-app-e2e
JSON=
CONSOLE_USER=

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app) APP_BUNDLE="${2:?}"; shift 2 ;;
    --dmg) DMG="${2:?}"; shift 2 ;;
    --fixture-bin) FIXTURE_BIN="${2:?}"; shift 2 ;;
    --work-dir) WORK="${2:?}"; shift 2 ;;
    --json) JSON="${2:?}"; shift 2 ;;
    --console-user) CONSOLE_USER="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "${SEGUE_VM_MATRIX:-}" != "throwaway" ]]; then
  echo "refusing: SEGUE_VM_MATRIX is not set to throwaway. This script installs LaunchDaemons and changes PF and resolver files." >&2
  exit 2
fi
if [[ "$(/usr/sbin/sysctl -n kern.hv_vmm_present 2>/dev/null || true)" != "1" ]]; then
  echo "refusing: this host is not a VM (kern.hv_vmm_present is not 1)." >&2
  exit 2
fi
if [[ "$(id -u)" != "0" ]]; then
  echo "refusing: run as root (sudo)." >&2
  exit 2
fi
if [[ -z "$FIXTURE_BIN" || ! -x "$FIXTURE_BIN/segue" || ! -x "$FIXTURE_BIN/segue-relay" ]]; then
  echo "need --fixture-bin with segue and segue-relay" >&2
  exit 2
fi
if [[ -z "$CONSOLE_USER" ]]; then
  CONSOLE_USER="$(/usr/bin/stat -f '%Su' /dev/console)"
fi
if [[ -z "$CONSOLE_USER" || "$CONSOLE_USER" == "root" || "$CONSOLE_USER" == "loginwindow" ]]; then
  echo "refusing: no user is logged in at the console; the app needs a GUI session." >&2
  exit 2
fi
CONSOLE_UID="$(id -u "$CONSOLE_USER")"
: "${JSON:=${WORK}/app-e2e.json}"

# lib.sh state the shared helpers read.
DRY_RUN=0
PHASE=app-e2e
EXPECT=
HOST_KIND=vm
EXIT_VIA=loopback
SKIP_BUILD=1
ROW_BUDGET="${ROW_BUDGET:-180}"
mkdir -p "${WORK}/state" "${WORK}/logs" "${WORK}/bin"
# shellcheck source=vm/lib.sh
source "${VM_DIR}/lib.sh"

UI="${WORK}/bin/segue_ui"
APP_ID=com.raydocs.segue
# The production requirement (SegueCodeSigning.requirement) with its anchor
# and team clauses removed, because a VM has no Developer ID identity. The
# peer check still runs whole: allowed uid, audit token, code identity,
# bundle identifier and no get-task-allow. The first row proves the
# unmodified requirement refuses this same app.
APP_REQUIREMENT="identifier \"${APP_ID}\" and entitlement[\"com.apple.security.get-task-allow\"] absent"
INSTALLER="${APP_BUNDLE}/Contents/Resources/install-helper.sh"
INSTALLER_BIN="${APP_BUNDLE}/Contents/Helpers/segue-installer"
INSTALLER_BUNDLED_PLIST="${APP_BUNDLE}/Contents/Library/LaunchDaemons/com.segue.installer.plist"
INSTALLER_LABEL=com.segue.installer
INSTALLER_SOCK=/var/run/segue-installer.sock

# Popover text, from SeguePopoverView. A copy change there changes these.
T_REFUSED="保护服务拒绝连接"
T_OFF="保护已关闭"
T_CONNECTED="AI 保护已开启"
T_ON_SWITCH="开启保护"
T_OFF_SWITCH="断开保护"
T_REPAIR_BANNER="修复保护服务"
T_INSTALLER_REFUSED="the installer service refused this app's signature"
T_RECHECK="重新检测"
T_RESTORE_BANNER="急救恢复网络"
T_TOOLS="保护自检与故障工具"
T_RESTORE_TOOL="网络急救"
T_RESTORE_CONFIRM="确认恢复网络"
T_QUIT="退出菜单栏"
T_QUIT_CONFIRM="确认退出"
T_RELEASE_RESTORED="已通过恢复网络守护进程恢复此 Mac 的网络"

as_user() {
  /bin/launchctl asuser "$CONSOLE_UID" /usr/bin/sudo -u "$CONSOLE_USER" -- "$@"
}

ui() {
  as_user "$UI" "$@"
}

# The popover's labels, one per line, for evidence.
ui_texts() {
  ui texts 2>&1 | /usr/bin/head -n 40
}

# What to know when the popover shows nothing. The picture is small enough to
# read back out of a job log.
ui_unreadable() {
  printf -- '--- probe ---\n'
  ui probe 2>&1
  ui open 2>&1
  ui probe 2>&1
  /bin/ps -axo pid,etime,stat,comm | /usr/bin/grep 'MacOS/Segue$' || true
  /bin/ls -t "/Users/${CONSOLE_USER}/Library/Logs/DiagnosticReports" 2>/dev/null | /usr/bin/head -n 5
  as_user /usr/sbin/screencapture -x "/tmp/segue-ui.png" 2>&1
  /usr/bin/sips -Z 900 -s format jpeg -s formatOptions 40 /tmp/segue-ui.png --out /tmp/segue-ui.jpg >/dev/null 2>&1
  printf 'SCREEN %s\n' "$(/usr/bin/base64 -i /tmp/segue-ui.jpg | /usr/bin/tr -d '\n')" >&2
}

ui_has() {
  ui has "$1" >/dev/null 2>&1
}

ui_wait() {
  wait_until "$1" ui_has "$2"
}

# Opens the popover, presses a button by its label, and leaves it open.
ui_press() {
  ui open >/dev/null 2>&1 || return 1
  wait_until 10 ui_has "$1" || return 1
  ui press "$1"
}

app_running() {
  /usr/bin/pgrep -u "$CONSOLE_UID" -f "${APP_BUNDLE}/Contents/MacOS/Segue" >/dev/null 2>&1
}

launch_app() {
  as_user /usr/bin/open -a "$APP_BUNDLE" || return 1
  wait_until 20 app_running || return 1
  sleep 2
  ui open
}

app_gone() {
  ! app_running
}

quit_app() {
  /usr/bin/pkill -u "$CONSOLE_UID" -f "${APP_BUNDLE}/Contents/MacOS/Segue" >/dev/null 2>&1 || true
  wait_until 10 app_gone
}

kernel_running() {
  /usr/bin/pgrep -x segue-kernel >/dev/null 2>&1
}

kernel_gone() {
  ! kernel_running
}

intent_clear() {
  ! intent_is_armed
}

no_marked_resolvers() {
  [[ "$(marked_resolver_count)" == "0" ]]
}

anchor_empty() {
  local rules
  rules=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null) || return 1
  ! anchor_rules_present "$rules"
}

# Everything Connect must leave on the system, read back from the system.
locked_and_connected() {
  intent_is_armed && resolver_kernel_port && anchor_has_fixture && kernel_running
}

released() {
  intent_clear && no_marked_resolvers && anchor_empty && kernel_gone
}

state_text() {
  printf -- '--- intent ---\n'
  /bin/cat "$INTENT" 2>&1 || true
  printf -- '--- %s ---\n' "$RESOLVER_FILE"
  /bin/cat "$RESOLVER_FILE" 2>&1 || true
  printf 'marked_resolver_files=%s\n' "$(marked_resolver_count)"
  printf -- '--- anchor %s ---\n' "$ANCHOR"
  /sbin/pfctl -a "$ANCHOR" -sr 2>&1 | /usr/bin/head -n 20 || true
  printf -- '--- processes ---\n'
  /bin/ps -axo pid,stat,comm | /usr/bin/grep -E 'segue-(kernel|core-helper|release)$' || true
  printf 'utun=%s\n' "$(utun_list)"
  printf -- '--- popover ---\n'
  ui_texts
}

# segue_ui is built here, from the checkout this script runs from, so the
# app under test is the only Segue code on the machine.
build_ui_driver() {
  /usr/bin/xcrun swiftc -O "${VM_DIR}/segue_ui.swift" -o "$UI" >"${WORK}/logs/segue_ui.build.log" 2>&1 || return 1
  /bin/chmod 755 "$UI"
  if ! as_user "$UI" dump >/dev/null 2>"${WORK}/logs/segue_ui.trust.log"; then
    if /usr/bin/grep -q 'not trusted' "${WORK}/logs/segue_ui.trust.log"; then
      return 1
    fi
  fi
}

install_from_dmg() {
  local mount="${WORK}/dmg"
  [[ -n "$DMG" ]] || return 0
  quit_app
  /bin/mkdir -p "$mount"
  /usr/bin/hdiutil attach -nobrowse -readonly -mountpoint "$mount" "$DMG" >/dev/null || return 1
  /bin/rm -rf "$APP_BUNDLE"
  /usr/bin/ditto "${mount}/Segue.app" "$APP_BUNDLE"
  local status=$?
  /usr/bin/hdiutil detach "$mount" >/dev/null 2>&1 || true
  # A tester's copy carries the quarantine flag the DMG gave it. Gatekeeper
  # would ask about an ad-hoc app before first launch; the VM cannot answer.
  /usr/bin/xattr -dr com.apple.quarantine "$APP_BUNDLE" 2>/dev/null || true
  # Match a tester's Finder drag-copy: the bundle in /Applications belongs to
  # the logged-in console user, not root.
  /usr/sbin/chown -R "${CONSOLE_USER}:staff" "$APP_BUNDLE" || return 1
  return "$status"
}

# Bootstraps the app's own segue-installer on /var/run/segue-installer.sock
# from its bundled com.segue.installer.plist (`BundleProgram` is an
# SMAppService-only key, so a throwaway VM without notarization converts it
# to `ProgramArguments`). Extra arguments are appended only when passed.
bootstrap_installer_daemon() {
  local dst="${WORK}/state/${INSTALLER_LABEL}.plist" arg
  /bin/launchctl bootout "system/${INSTALLER_LABEL}" >/dev/null 2>&1 || true
  /bin/rm -f "$INSTALLER_SOCK" "$dst"
  /bin/cp "$INSTALLER_BUNDLED_PLIST" "$dst" || return 1
  /usr/bin/xattr -c "$dst" 2>/dev/null || true
  /usr/bin/plutil -remove BundleProgram "$dst" || return 1
  /usr/bin/plutil -insert ProgramArguments -xml "<array><string>${INSTALLER_BIN}</string></array>" "$dst" || return 1
  for arg in "$@"; do
    /usr/bin/plutil -insert ProgramArguments -string "$arg" -append "$dst" || return 1
  done
  /usr/bin/plutil -lint "$dst" >/dev/null || return 1
  /usr/sbin/chown root:wheel "$dst" || return 1
  /bin/chmod 644 "$dst" || return 1
  local attempt
  for attempt in 1 2 3 4 5; do
    if /bin/launchctl bootstrap system "$dst" >>"${WORK}/logs/installer-bootstrap.log" 2>&1; then
      wait_until 10 test -S "$INSTALLER_SOCK" && return 0
    fi
    sleep 1
  done
  return 1
}

# Production install: the bundled installer with no test-only flag, so the
# daemons run the Developer ID requirement and admit the console user.
install_production() {
  /bin/bash "$INSTALLER" --apply --uid "$CONSOLE_UID" >"${WORK}/logs/install-production.log" 2>&1
}

row_production_refuses() {
  local evidence ok=1
  quit_app
  if ! install_production; then
    record production-requirement-refuses-app FAIL "install-helper.sh --apply failed
$(log_tail "${WORK}/logs/install-production.log")"
    return 0
  fi
  if ! bootstrap_installer_daemon; then
    record production-requirement-refuses-app FAIL "could not bootstrap production segue-installer
$(log_tail "${WORK}/logs/installer-bootstrap.log")"
    return 0
  fi
  wait_until 20 socket_present || ok=0
  launch_app || ok=0
  ui_wait 20 "$T_REFUSED" || ok=0
  # The user-owned /Applications copy offers Repair, and the production
  # segue-installer (no --requirement) refuses the ad-hoc app too.
  ui_has "$T_REPAIR_BANNER" || ok=0
  ui_press "$T_REPAIR_BANNER" >/dev/null 2>&1 || ok=0
  ui_wait 20 "$T_INSTALLER_REFUSED" || ok=0
  sleep 1
  evidence="helper, release and installer daemons run SegueCodeSigning.requirement (no --requirement); the user-owned app is ad-hoc
$(ui dump 2>&1 | /usr/bin/grep -E 'AX(Button|CheckBox|Switch)' || true)
$(state_text)"
  # The switch is disabled, and no Restore is offered: both daemons check
  # the same requirement, so Restore could not succeed (rule 6).
  ui dump 2>/dev/null | /usr/bin/grep -Eqx "AX(CheckBox|Switch)	disabled	${T_ON_SWITCH}" || ok=0
  ui_has "$T_RESTORE_BANNER" && ok=0
  intent_is_armed && ok=0
  [[ "$(marked_resolver_count)" == "0" ]] || ok=0
  if [[ "$ok" == 1 ]]; then
    record production-requirement-refuses-app PASS "$evidence"
  else
    record production-requirement-refuses-app FAIL "$evidence"
  fi
}

# The relaxed requirement still refuses any other program the allowed user
# runs: the matrix's python probe, as the console user, passes the uid
# check and must fail the code-signing one.
foreign_peer_reply() {
  as_user /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock '{"version":1,"kind":"status_read"}' 2>&1 \
    | /usr/bin/head -c 300
}

row_app_admitted() {
  local evidence ok=1
  if ! bootstrap_installer_daemon \
      --requirement "$APP_REQUIREMENT" \
      --helper-arg --kernel-log \
      --helper-arg "${WORK}/logs/kernel.log"; then
    record app-admitted FAIL "could not bootstrap segue-installer with --requirement
$(log_tail "${WORK}/logs/installer-bootstrap.log")"
    return 0
  fi
  # Press Repair in the popover itself: Segue.app talks to segue-installer,
  # which stages a root-owned 0700 copy, verifies its signature, and runs
  # install-helper.sh --apply into bin/<build> + bin/current.
  ui_press "$T_REPAIR_BANNER" || ok=0
  wait_until 30 socket_present || ok=0
  ui_wait 30 "$T_OFF" || ok=0
  backup_pf || true
  copy_fixture_list || ok=0
  if ! prepare_kernel_stack; then
    record app-admitted FAIL "fixture relay, Home line or signed bundle did not start
$(log_tail "${WORK}/logs/relay.pid.log")"
    return 0
  fi
  ui open >/dev/null 2>&1 || ok=0
  if ui_has "$T_RECHECK"; then
    ui press "$T_RECHECK" >/dev/null 2>&1 || true
  fi
  ui_wait 20 "$T_OFF" || ok=0
  ui_has "$T_REFUSED" && ok=0
  local foreign
  foreign=$(foreign_peer_reply)
  printf '%s\n' "$foreign" | /usr/bin/grep -q 'peer denied: code_signing' || ok=0
  evidence="in-app Repair installed build via segue-installer; requirement: ${APP_REQUIREMENT}
python3 status_read as ${CONSOLE_USER}: ${foreign}
$(state_text)"
  if [[ "$ok" == 1 ]]; then
    record app-admitted PASS "$evidence"
  else
    record app-admitted FAIL "$evidence"
  fi
}

connect_from_ui() {
  ui_press "$T_ON_SWITCH" || return 1
  wait_until 60 locked_and_connected || return 1
  ui_wait 30 "$T_CONNECTED"
}

row_connect() {
  local ok=1 resolved non_ai
  connect_from_ui || ok=0
  flush_resolver_cache
  resolved=$(system_resolve "www.${FIXTURE_SUFFIX}")
  resolve_fake_only "$resolved" || ok=0
  # Non-AI names keep resolving while connected. The kernel answers every
  # name it captures on the utun, often with a fake-IP; before segue-core
  # d30f9e2 its upstream queries failed and every non-AI name was SERVFAIL.
  non_ai=$(system_resolve example.com)
  resolve_has_any "$non_ai" || ok=0
  ui_has "$T_OFF_SWITCH" || ok=0
  local evidence="getaddrinfo www.${FIXTURE_SUFFIX}:
${resolved}
getaddrinfo example.com:
${non_ai}
$(state_text)"
  if [[ "$ok" == 1 ]]; then
    record connect PASS "$evidence"
  else
    record connect FAIL "$evidence"
  fi
}

row_disconnect() {
  local ok=1
  ui_has "$T_CONNECTED" || connect_from_ui || true
  ui_press "$T_OFF_SWITCH" || ok=0
  wait_until 30 released || ok=0
  ui_wait 20 "$T_OFF" || ok=0
  local evidence
  evidence="$(state_text)"
  if [[ "$ok" == 1 ]]; then
    record disconnect PASS "$evidence"
  else
    record disconnect FAIL "$evidence"
  fi
}

# Quitting from the popover never clears intent (rule 1); the next launch
# reads the lock back from the helper.
row_quit_keeps_lock() {
  local ok=1 after_quit
  connect_from_ui || ok=0
  ui_press "$T_QUIT" || ok=0
  ui_wait 5 "$T_QUIT_CONFIRM" || ok=0
  # The app terminates inside this press, so AXPress reports a failure;
  # app_gone below is the check.
  ui press "$T_QUIT_CONFIRM" >/dev/null 2>&1 || true
  wait_until 10 app_gone || ok=0
  sleep 3
  intent_is_armed || ok=0
  [[ "$(marked_resolver_count)" != "0" ]] || ok=0
  anchor_has_fixture || ok=0
  after_quit="$(state_text)"
  launch_app || ok=0
  ui_wait 30 "$T_CONNECTED" || ok=0
  local evidence="after quit:
${after_quit}
after relaunch:
$(ui_texts)"
  [[ "$ok" == 1 ]] || evidence="$(ui_unreadable)
${evidence}"
  if [[ "$ok" == 1 ]]; then
    record quit-keeps-lock PASS "$evidence"
  else
    record quit-keeps-lock FAIL "$evidence"
  fi
}

# Restore network from the popover with the helper stopped: the app times
# the helper out and the release daemon clears the lock.
row_restore_helper_paused() {
  local ok=1 pid during after
  ui_has "$T_CONNECTED" || connect_from_ui || ok=0
  pid=$(helper_pid)
  if [[ -z "$pid" ]]; then
    record restore-helper-paused FAIL "no segue-core-helper process
$(state_text)"
    return 0
  fi
  kill -STOP "$pid"
  ui open >/dev/null 2>&1 || ok=0
  ui press "$T_TOOLS" >/dev/null 2>&1 || ok=0
  ui_wait 5 "$T_RESTORE_TOOL" || ok=0
  ui press "$T_RESTORE_TOOL" >/dev/null 2>&1 || ok=0
  ui_wait 5 "$T_RESTORE_CONFIRM" || ok=0
  ui press "$T_RESTORE_CONFIRM" >/dev/null 2>&1 || ok=0
  ui_wait 30 "$T_RELEASE_RESTORED" || ok=0
  wait_until 10 released || ok=0
  during="$(state_text)"
  kill -CONT "$pid" 2>/dev/null || true
  # A resumed helper must not re-arm from what it held in memory.
  sleep 6
  released || ok=0
  ui_wait 30 "$T_OFF" || ok=0
  after="$(state_text)"
  [[ -f "${SUPPORT}/pf.reference" ]] && ok=0
  local evidence="helper pid ${pid} stopped (SIGSTOP) during Restore
while stopped:
${during}
6 s after SIGCONT:
${after}"
  if [[ "$ok" == 1 ]]; then
    record restore-helper-paused PASS "$evidence"
  else
    record restore-helper-paused FAIL "$evidence"
  fi
}

app_cleanup() {
  set +e
  local pid
  pid=$(helper_pid)
  [[ -z "$pid" ]] || kill -CONT "$pid" 2>/dev/null
  quit_app
  /bin/launchctl bootout "system/${INSTALLER_LABEL}" >/dev/null 2>&1
  /bin/rm -f "$INSTALLER_SOCK"
  if [[ -f "$INSTALLER" ]]; then
    /bin/bash "$INSTALLER" --uninstall >/dev/null 2>&1
  fi
  APP_SRC=
  cleanup
}

# Every row the run must record. A row missing from the JSON fails the run.
E2E_ROWS=(production-requirement-refuses-app app-admitted connect disconnect quit-keeps-lock restore-helper-paused)

on_exit() {
  local status=$?
  app_cleanup
  local fails verdict=0
  fails=$(/usr/bin/python3 "$REPORT" fails "$JSON" 2>/dev/null | /usr/bin/tr -cd '0-9')
  printf '\nSUMMARY fails=%s json=%s\n' "${fails:-unreadable}" "$JSON"
  /usr/bin/python3 "$REPORT" dump "$JSON" || true
  /usr/bin/python3 "$REPORT" verdict "$JSON" "${E2E_ROWS[@]}" || verdict=1
  if [[ "$verdict" != 0 || "$EXIT_CODE" != 0 ]]; then
    exit 1
  fi
  exit "$status"
}

/usr/bin/python3 "$REPORT" init "$JSON" 0 "$PHASE" 1 "" "" "$HOST_KIND"
trap on_exit EXIT
rm -rf "${WORK}/state/rows"
/bin/cp "$FIXTURE_BIN/segue" "$SEGUE_DST" && /bin/cp "$FIXTURE_BIN/segue-relay" "$RELAY_DST" && /bin/chmod 755 "$SEGUE_DST" "$RELAY_DST" || exit 1

if ! install_from_dmg; then
  record install FAIL "could not copy Segue.app out of ${DMG}"
  exit 1
fi
if [[ ! -f "$INSTALLER" || ! -x "$INSTALLER_BIN" || ! -f "$INSTALLER_BUNDLED_PLIST" ]]; then
  record install FAIL "${APP_BUNDLE} is missing install-helper.sh, segue-installer, or com.segue.installer.plist"
  exit 1
fi
if /usr/bin/grep -qx 'DEV_FLAGS=0' "$INSTALLER"; then
  record install FAIL "${APP_BUNDLE} is a release build; its installer refuses --dev-requirement. Package with package-macos.sh without --release."
  exit 1
fi
if ! build_ui_driver; then
  record ui-driver FAIL "segue_ui did not build or is not trusted for Accessibility
$(/bin/cat "${WORK}/logs/segue_ui.build.log" "${WORK}/logs/segue_ui.trust.log" 2>/dev/null)"
  exit 1
fi
save_dns || true

run_row production-requirement-refuses-app row_production_refuses
run_row app-admitted row_app_admitted
run_row connect row_connect
run_row disconnect row_disconnect
run_row quit-keeps-lock row_quit_keeps_lock
run_row restore-helper-paused row_restore_helper_paused
exit 0
