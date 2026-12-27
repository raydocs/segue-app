# Shared helpers for vm-ailock-matrix.sh. Bash 3.2 (macOS /bin/bash).
# The entry script sets DRY_RUN, PHASE, EXPECT, HOST_KIND, WORK, JSON, repo revisions.

FIXTURE_SUFFIX=ailock-fixture.example.com
FIXTURE_CIDR=198.51.100.0/24
FIXTURE_HOST=198.51.100.10
FIXTURE_TCP_PORT=8080
# Loopback SOCKS the relay uses as its Home line (freedom outbound). The
# kernel does not dial this port; AI targets are Home on the relay, and the
# relay never sends a confirmed AI target direct.
SOCKS_PORT=18081
KERNEL_DNS_PORT=15353
KERNEL_SOCKS_PORT=18080
# segue-relay listens here. Older cores bound the kernel's carrier sockets
# to the physical NIC (IP_BOUND_IF), which cannot dial 127.0.0.1; the alias
# mode keeps that world: CARRIER_HOST is an alias on the NIC and a
# forwarder there splices the carrier to the relay. Loopback mode (the
# default) points the exit straight at 127.0.0.1 and needs neither.
RELAY_PORT=17443
RELAY_METRICS_PORT=17444
CARRIER_HOST=192.0.2.10
CARRIER_IFACE=
GUARD_PORT=5354
UNLISTED_HOST=203.0.113.50
UNLISTED_PORT=443
# Second lo0 alias, TEST-NET-3, not inside FIXTURE_CIDR. The leak row serves
# TCP and UDP here so the expected leak does not need the internet.
LEAK_HOST=203.0.113.10
LEAK_PORT=443
LOOPBACK_PORT=18099
# Stand-in for another program's live system proxy (the conflicts row).
CONFLICT_PROXY_PORT=18097
# A public /8 the conflicts row routes through a second utun, the way a
# TUN-mode proxy splits the default route. Unannounced space.
CONFLICT_NET=11.0.0.0/8
ANCHOR=com.apple/segue.ailock
# Stock pf.conf calls every com.apple child through this wildcard. The
# helper never edits or reloads pf.conf.
PARENT_ANCHOR='com.apple/*'
HELPER_LABEL=com.segue.core-helper
SUPPORT="/Library/Application Support/Segue"
# The product layout, installed by apps/macos/scripts/install-helper.sh from
# the app checkout under test: bin/<build>/ holds the helper, release daemon,
# kernel and ai-lock.txt, and bin/current is the symlink the plists name.
# The matrix never copies those files itself.
BIN_CURRENT="${SUPPORT}/bin/current"
KERNEL_DST="${BIN_CURRENT}/segue-kernel"
RELEASE_DST="${BIN_CURRENT}/segue-release"
# launchd stdout and stderr, as in production (never /dev/null).
LOG_DIR=/Library/Logs/Segue
HELPER_ERR_LOG="${LOG_DIR}/core-helper.err.log"
RELEASE_ERR_LOG="${LOG_DIR}/release.err.log"
# Fixture tools the product does not install. They live under the work dir.
SEGUE_DST="${WORK}/bin/segue"
RELAY_DST="${WORK}/bin/segue-relay"
RELEASE_CTL_DST="${WORK}/bin/segue-release-ctl"
RELEASE_SOCK=/var/run/segue-release.sock
# Ad-hoc identifier signed onto segue-release-ctl. The matrix daemon is
# started with a matching identifier requirement because a throwaway VM has
# no Developer ID. Production plists omit --requirement.
RELEASE_CTL_ID=com.raydocs.segue.vm-matrix
UID_DST="${SUPPORT}/allowed-uid"
# The matrix probe is /usr/bin/python3, which execs Xcode's interpreter
# (identifier com.apple.python3, anchor apple). The production helper has
# no --requirement and only admits the Developer ID app. Without this,
# status_read is "peer denied: code_signing" and helper_kernel_up never
# sees the utun, even when the kernel is up.
HELPER_PROBE_REQUIREMENT='identifier "com.apple.python3" and anchor apple'
HELPER_PLIST=/Library/LaunchDaemons/com.segue.core-helper.plist
RELEASE_PLIST=/Library/LaunchDaemons/com.segue.release.plist
INTENT="${SUPPORT}/ai-lock.intent"
# The fixture suffix and CIDR go where a signed policy's ai_domains and
# ai_cidrs land (the helper's policy-added list). The helper reads the
# product ai-lock.txt from bin/current as on a tester's Mac.
FIXTURE_LIST="${SUPPORT}/ai-lock.extra.txt"
# The product list the installed build carries; its CIDRs must be blocked too.
PRODUCT_LIST="${SUPPORT}/bin/current/ai-lock.txt"
RESOLVER_FILE="/etc/resolver/${FIXTURE_SUFFIX}"
PROBES="${VM_DIR}/probes.py"
FLOW="${VM_DIR}/../../../../scripts/e2e/flow.py"
# The kernel.json the app writes (BootstrapAdmission.renderKernelConfig) has
# "tun": {} and, without a cloud override, CloudConfiguration.defaultDomesticDNS.
# The fixture kernel.json uses both, so a connected row exercises the IPv6
# utun address and non-AI DNS through the tunnel the way a tester's Mac does.
APP_DOMESTIC_DNS="223.5.5.5:53 119.29.29.29:53"
APP_DOMESTIC_DNS_JSON='"223.5.5.5:53", "119.29.29.29:53"'
REPORT="${VM_DIR}/report.py"

SEEN_ROWS=" "
EXIT_CODE=0
SKIP_CLEANUP=0
CLEANED=0
# Default: the helper starts and supervises segue-kernel (arm -> start).
# --kernel-by-script restores the old path where this script execs the
# kernel itself; then no kernel.json is installed where the helper looks,
# so the helper's own start attempt settles as config_rejected instead of
# fighting the script's kernel for the ports. The entry script owns the
# value: it parses --kernel-by-script before sourcing this file.
: "${KERNEL_BY_SCRIPT:=0}"

kernel_by_script() {
  [[ "$KERNEL_BY_SCRIPT" == 1 ]]
}

# Where the kernel's AI exit dials segue-relay (same port in both modes).
# The entry script owns the value: it parses --exit-via before sourcing
# this file. loopback: the exit relay is 127.0.0.1 (the core's carrier can
# dial lo0; no alias, no forwarder). alias: 192.0.2.10 on the physical
# NIC, with a forwarder to the relay, for comparison with older cores.
: "${EXIT_VIA:=loopback}"

exit_via_alias() {
  [[ "$EXIT_VIA" == alias ]]
}

RELAY_DIAL_HOST=127.0.0.1
if exit_via_alias; then
  RELAY_DIAL_HOST="$CARRIER_HOST"
fi

dry() {
  [[ "$DRY_RUN" == 1 ]]
}

quote_cmd() {
  local prefix="$1"
  shift
  printf '%s' "$prefix"
  local arg
  for arg in "$@"; do
    printf ' %q' "$arg"
  done
  printf '\n'
}

# plan prints a non-privileged command. priv prints one that needs root
# or mutates PF, DNS, launchd, or /Library. In --dry-run neither runs.
plan() {
  if dry; then
    quote_cmd PLAN "$@"
    return 0
  fi
  "$@"
}

priv() {
  if dry; then
    quote_cmd PRIV "$@"
    return 0
  fi
  "$@"
}

note() {
  if dry; then
    printf 'PLAN note: %s\n' "$1"
  fi
}

seen() {
  case " $SEEN_ROWS " in
    *" $1 "*) return 0 ;;
    *) return 1 ;;
  esac
}

mark_seen() {
  case " $SEEN_ROWS " in
    *" $1 "*) ;;
    *) SEEN_ROWS="$SEEN_ROWS $1" ;;
  esac
}

# record <name> <result> <evidence> [blocked_by]. blocked_by names the arm
# step whose failure removed this row's precondition; it lands in the JSON
# next to the result. A blocked row is a FAIL that counts in SUMMARY, never
# a SKIP: the run keeps going so one bug does not hide the next one.
record() {
  local name="$1" result="$2" evidence="$3" blocked_by="${4:-}"
  if seen "$name"; then
    return 0
  fi
  mark_seen "$name"
  if [[ "$result" == "FAIL" ]] && ! dry; then
    evidence="${evidence}
$(capture_fail_context)"
  fi
  if ! dry; then
    # The marker outlives the subshell run_row kills on a row timeout, so
    # a row that recorded just before its budget ran out is not recorded
    # twice.
    mkdir -p "${WORK}/state/rows" 2>/dev/null || true
    touch "${WORK}/state/rows/${name}" 2>/dev/null || true
  fi
  if [[ -n "$blocked_by" ]]; then
    printf '\nROW %s %s blocked_by=%s\n%s\n' "$result" "$name" "$blocked_by" "$evidence"
  else
    printf '\nROW %s %s\n%s\n' "$result" "$name" "$evidence"
  fi
  printf '%s' "$evidence" | /usr/bin/python3 "$REPORT" add "$JSON" "$name" "$result" "$blocked_by"
  if [[ "$result" == "FAIL" ]]; then
    EXIT_CODE=1
  fi
}

# FAIL, stamped blocked_by=<arm step> when a failed arm step is why this
# row's precondition never came true. Without an arm failure it is a plain
# FAIL: something this row owns is broken.
blocked_fail() {
  local name="$1" evidence="$2"
  if [[ -n "${ARM_BLOCK:-}" ]]; then
    record "$name" FAIL "$evidence" "$ARM_BLOCK"
  else
    record "$name" FAIL "$evidence"
  fi
}

# SKIP is only for a missing binary (build or install failed: no row can
# run its probes) and, in the entry script, for reboot rows on a Satellite.
# A failed arm step or a failed row never skips a later row.
skip_pending() {
  local why="$1" name
  for name in \
    armed-kernel-not-running \
    connected \
    kill-kernel \
    kill-helper \
    restore-via-release-daemon \
    expected-leak-doh-quic \
    other-vpn-conflicts \
    reboot-armed \
    reboot-clear
  do
    if ! seen "$name"; then
      record "$name" SKIP "$why"
    fi
  done
}

wait_until() {
  local tries="$1"
  shift
  local i=0
  while [[ "$i" -lt "$tries" ]]; do
    if "$@"; then
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  return 1
}

num() {
  case "$1" in
    ""|*[!0-9]*) printf '0\n' ;;
    *) printf '%s\n' "$1" ;;
  esac
}

kv() {
  # First line's value for key= in a key=value blob. Digits or a single token.
  local key="$1" text="$2" rest
  rest="${text#*${key}=}"
  if [[ "$rest" == "$text" ]]; then
    printf '0\n'
    return 0
  fi
  rest="${rest%%$'\n'*}"
  printf '%s\n' "${rest%% *}"
}

resolver_present() {
  [[ -f "$RESOLVER_FILE" ]]
}

# Port line of the armed suffix file. Empty when the file is missing.
resolver_port() {
  [[ -f "$RESOLVER_FILE" ]] || return 1
  awk '$1 == "port" { print $2; exit }' "$RESOLVER_FILE"
}

# nameserver 127.0.0.1 and an exact port. resolver(5) is what carries the
# kernel's non-53 port; networksetup cannot.
resolver_points_at() {
  local want="$1" got
  [[ -f "$RESOLVER_FILE" ]] || return 1
  grep -qx 'nameserver 127.0.0.1' "$RESOLVER_FILE" || return 1
  got=$(resolver_port) || return 1
  [[ "$got" == "$want" ]]
}

resolver_kernel_port() {
  resolver_points_at "$KERNEL_DNS_PORT"
}

resolver_guard_port() {
  resolver_points_at "$GUARD_PORT"
}

socket_present() {
  [[ -S /var/run/segue/service.sock ]]
}

guard_answers() {
  local out
  out=$(/usr/bin/dig +time=1 +tries=1 @127.0.0.1 -p "$GUARD_PORT" "www.${FIXTURE_SUFFIX}" A 2>&1 || true)
  dig_empty_noerror "$out"
}

anchor_has_fixture() {
  /sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -F "$FIXTURE_CIDR" >/dev/null 2>&1
}

pf_enabled() {
  /sbin/pfctl -s info 2>/dev/null | grep -q '^Status: Enabled'
}

main_has_anchor() {
  /sbin/pfctl -sr 2>/dev/null | grep -F "anchor \"${PARENT_ANCHOR}\"" >/dev/null 2>&1
}

# The helper must leave /etc/pf.conf byte-for-byte as the snapshot had it.
pf_conf_untouched() {
  [[ -f "${WORK}/state/pf.conf.bak" ]] || return 1
  if [[ -f /etc/pf.conf ]]; then
    /usr/bin/cmp -s /etc/pf.conf "${WORK}/state/pf.conf.bak"
  else
    [[ ! -s "${WORK}/state/pf.conf.bak" ]]
  fi
}

helper_pid() {
  /usr/bin/pgrep -x segue-core-helper 2>/dev/null | head -n 1 || true
}

utun_list() {
  /sbin/ifconfig -l 2>/dev/null | tr ' ' '\n' | grep '^utun' | tr '\n' ' ' || true
}

dig_empty_noerror() {
  printf '%s\n' "$1" | grep -q 'status: NOERROR' || return 1
  printf '%s\n' "$1" | grep -Eq 'ANSWER: 0(,|[[:space:]]|$)' || return 1
  return 0
}

# System resolver. Bare `dig name` reads /etc/resolv.conf and ignores the
# /etc/resolver files the helper writes, so on a Satellite it answers from
# 10.0.0.98. getaddrinfo and dscacheutil honour those files. The probe
# prints fake=/real=/resolved=; dscache: lines are evidence only.
system_resolve() {
  local name="$1"
  if dry; then
    plan /usr/bin/dscacheutil -q host -a name "$name"
    plan /usr/bin/python3 "$PROBES" resolve "$name"
    return 0
  fi
  /usr/bin/python3 "$PROBES" resolve "$name" 2>&1 || true
}

# Drop a cached fake-IP before scoring the system resolver. mDNSResponder
# will otherwise return the tunnel's answer after the kernel is gone.
flush_resolver_cache() {
  if dry; then
    priv /usr/bin/dscacheutil -flushcache
    priv /usr/bin/killall -HUP mDNSResponder
    return 0
  fi
  /usr/bin/dscacheutil -flushcache >/dev/null 2>&1 || true
  /usr/bin/killall -HUP mDNSResponder >/dev/null 2>&1 || true
}

resolve_has_fake() {
  printf '%s\n' "$1" | grep -qx 'fake=yes'
}

resolve_has_real() {
  printf '%s\n' "$1" | grep -qx 'real=yes'
}

# A fake-IP and no real address: a mixed answer leaks the AI name.
resolve_fake_only() {
  resolve_has_fake "$1" && ! resolve_has_real "$1"
}

# Some address, fake-IP or real: the name did not fail to resolve.
resolve_has_any() {
  resolve_has_fake "$1" || resolve_has_real "$1"
}

resolve_empty() {
  printf '%s\n' "$1" | grep -qx 'resolved=no' || return 1
  resolve_has_real "$1" && return 1
  resolve_has_fake "$1" && return 1
  return 0
}

# Dev verb. Stops the kernel without disarming: the anchor and the guard
# resolver stay. Refused unless the helper was started with --requirement
# or --paths-root (the matrix plist passes --requirement).
kernel_pause() {
  local payload='{"version":1,"kind":"kernel_pause"}'
  if dry; then
    plan /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock "$payload"
    return 0
  fi
  /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock "$payload" 2>&1 || true
}

dig_at_guard() {
  /usr/bin/dig +time=2 +tries=1 @127.0.0.1 -p "$GUARD_PORT" "$1" A 2>&1 || true
}

# An A answer in 198.18.0.0/15 (the kernel's fake-IP range).
dig_fake_ip() {
  printf '%s\n' "$1" | grep -Eq '198\.1[89]\.[0-9]+\.[0-9]+'
}

log_tail() {
  if [[ -f "$1" ]]; then
    tail -n 40 "$1"
  else
    printf 'no log %s\n' "$1"
  fi
}

now_ms() {
  /usr/bin/python3 -c 'import time; print(int(time.time() * 1000))'
}

# Printed on every FAIL row. Dry-run lists the same commands via plan_fail_probes.
capture_fail_context() {
  {
    printf '%s\n' "--- launchctl helper ---"
    /bin/launchctl print "system/${HELPER_LABEL}" 2>&1 | /usr/bin/head -n 80 || true
    printf '%s\n' "--- launchctl release ---"
    /bin/launchctl print "system/${RELEASE_LABEL:-com.segue.release}" 2>&1 | /usr/bin/head -n 80 || true
    printf '%s\n' "--- core-helper.err.log ---"
    log_tail "$HELPER_ERR_LOG"
    printf '%s\n' "--- kernel.log ---"
    log_tail "${WORK}/logs/kernel.log"
    printf '%s\n' "--- kernel.stdout ---"
    log_tail "${WORK}/logs/kernel.stdout"
    printf '%s\n' "--- kernel.stderr ---"
    log_tail "${WORK}/logs/kernel.stderr"
    printf '%s\n' "--- sockets ---"
    /bin/ls -l /var/run/segue /var/run/segue/service.sock /var/run/segue-release.sock 2>&1 || true
    printf '%s\n' "--- guard listener ---"
    /usr/sbin/lsof -nP -iUDP:"${GUARD_PORT}" 2>&1 | /usr/bin/head -n 40 || true
    printf '%s\n' "--- scutil dns ---"
    /usr/sbin/scutil --dns 2>&1 | /usr/bin/head -n 60 || true
    printf '%s\n' "--- kernel /v1/status ---"
    kernel_status_text
    printf '%s\n' "--- relay metrics ---"
    /usr/bin/python3 "$PROBES" relay-metrics "$RELAY_METRICS_PORT" 2>&1 || true
    printf '%s\n' "--- relay log ---"
    log_tail "${WORK}/logs/relay.pid.log"
    printf '%s\n' "--- carrier route ---"
    if [[ -f "${WORK}/state/carrier.route" ]]; then
      /bin/cat "${WORK}/state/carrier.route" 2>&1 || true
    else
      printf 'no carrier route\n'
    fi
  } 2>&1 || true
}

plan_fail_probes() {
  if ! dry; then
    return 0
  fi
  plan /bin/launchctl print "system/${HELPER_LABEL}"
  plan /bin/launchctl print system/com.segue.release
  plan /bin/ls -l /var/run/segue /var/run/segue/service.sock /var/run/segue-release.sock
  plan /usr/sbin/lsof -nP -iUDP:"${GUARD_PORT}"
  plan /usr/sbin/scutil --dns
  plan /usr/bin/python3 "$PROBES" kernel-status "${SUPPORT}/kernel/control.json"
  plan /usr/bin/python3 "$PROBES" relay-metrics "$RELAY_METRICS_PORT"
  note "FAIL rows also include the tails of core-helper.err.log, kernel.log, kernel.stdout, kernel.stderr and relay.pid.log, plus the full kernel /v1/status JSON"
}

toolchain() {
  if [[ -z "${CARGO_TARGET_DIR:-}" && -d /Volumes/dev/ci/cargo/bin ]]; then
    export CARGO_HOME=/Volumes/dev/ci/cargo
    export RUSTUP_HOME=/Volumes/dev/ci/rustup
    export CARGO_TARGET_DIR=/Volumes/dev/ci/app-target.noindex
    export PATH="/Volumes/dev/ci/cargo/bin:${PATH}"
  fi
  if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
    export CARGO_TARGET_DIR="${WORK}/target"
  fi
  if [[ -d /Applications/Xcode.app/Contents/Developer ]]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
  fi
  note "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}"
}

sync_repo() {
  local url="$1" dest="$2" rev="$3"
  note "clone ${url} only when ${dest} has no .git; then fetch that revision"
  if dry; then
    plan /usr/bin/git clone "$url" "$dest"
    plan /usr/bin/git -C "$dest" fetch --tags "$url" "$rev"
    plan /usr/bin/git -C "$dest" checkout --detach FETCH_HEAD
    return 0
  fi
  export GIT_TERMINAL_PROMPT=0
  if [[ ! -d "${dest}/.git" ]]; then
    /usr/bin/git clone "$url" "$dest" || return 1
  fi
  /usr/bin/git -C "$dest" fetch --tags "$url" "$rev" || return 1
  /usr/bin/git -C "$dest" checkout --detach FETCH_HEAD || return 1
}

prepare_tree() {
  local core_rev="${CORE_REV:-<core-rev>}" app_rev="${APP_REV:-<app-rev>}"
  toolchain
  CORE_SRC="${WORK}/src/segue-core"
  APP_SRC="${WORK}/src/segue-app"
  if dry; then
    sync_repo "$CORE_REPO" "$CORE_SRC" "$core_rev"
    sync_repo "$APP_REPO" "$APP_SRC" "$app_rev"
    plan cargo build --release --manifest-path "${CORE_SRC}/Cargo.toml" -p segue-kernel -p segue-cli -p segue-relay
    plan swift build -c release --package-path "${APP_SRC}/apps/macos"
    KERNEL_BUILT="${CARGO_TARGET_DIR}/release/segue-kernel"
    SEGUE_BUILT="${CARGO_TARGET_DIR}/release/segue"
    RELAY_BUILT="${CARGO_TARGET_DIR}/release/segue-relay"
    HELPER_BIN="${APP_SRC}/apps/macos/.build/release/segue-core-helper"
    RELEASE_BIN="${APP_SRC}/apps/macos/.build/release/segue-release"
    RELEASE_CTL_BIN="${APP_SRC}/apps/macos/.build/release/segue-release-ctl"
    return 0
  fi
  if [[ "$SKIP_BUILD" == 1 ]]; then
    note "skip-build: using an existing checkout and release binaries"
  else
    if [[ -z "${CORE_REV}" || -z "${APP_REV}" ]]; then
      echo "need --core-rev and --app-rev (or --skip-build)" >&2
      return 1
    fi
    sync_repo "$CORE_REPO" "$CORE_SRC" "$CORE_REV" || return 1
    sync_repo "$APP_REPO" "$APP_SRC" "$APP_REV" || return 1
    mkdir -p "${WORK}/logs"
    if ! cargo build --release --manifest-path "${CORE_SRC}/Cargo.toml" -p segue-kernel -p segue-cli -p segue-relay >"${WORK}/logs/cargo.log" 2>&1; then
      echo "cargo build failed; see ${WORK}/logs/cargo.log" >&2
      return 1
    fi
    if ! swift build -c release --package-path "${APP_SRC}/apps/macos" >"${WORK}/logs/swift.log" 2>&1; then
      echo "swift build failed; see ${WORK}/logs/swift.log" >&2
      return 1
    fi
  fi
  KERNEL_BUILT="${CARGO_TARGET_DIR}/release/segue-kernel"
  SEGUE_BUILT="${CARGO_TARGET_DIR}/release/segue"
  RELAY_BUILT="${CARGO_TARGET_DIR}/release/segue-relay"
  HELPER_BIN="${APP_SRC}/apps/macos/.build/release/segue-core-helper"
  RELEASE_BIN="${APP_SRC}/apps/macos/.build/release/segue-release"
  RELEASE_CTL_BIN="${APP_SRC}/apps/macos/.build/release/segue-release-ctl"
  if [[ ! -x "$KERNEL_BUILT" || ! -x "$SEGUE_BUILT" || ! -x "$RELAY_BUILT" || ! -x "$HELPER_BIN" || ! -x "$RELEASE_BIN" || ! -x "$RELEASE_CTL_BIN" ]]; then
    echo "missing segue-kernel, segue, segue-relay, segue-core-helper, segue-release, or segue-release-ctl" >&2
    return 1
  fi
  if [[ ! -f "${APP_SRC}/apps/macos/scripts/install-helper.sh" ]]; then
    echo "the app checkout has no apps/macos/scripts/install-helper.sh; the matrix installs through it" >&2
    return 1
  fi
}

write_intent() {
  local armed="$1" name="$2" gen="$3"
  mkdir -p "${WORK}/state"
  printf '{"armed":%s,"generation":%s,"name":"%s"}\n' "$armed" "$gen" "$name" > "${WORK}/state/intent.json"
  priv /bin/mkdir -p "$SUPPORT" || return 1
  priv /bin/cp "${WORK}/state/intent.json" "$INTENT" || return 1
  priv /bin/chmod 600 "$INTENT" || return 1
}

copy_fixture_list() {
  mkdir -p "${WORK}/state"
  cat > "${WORK}/state/ai-lock.fixture.txt" <<EOF
# VM matrix fixture. Not the product ai-lock.txt (that file is not modified).
# The kernel merges ${FIXTURE_SUFFIX} and ${FIXTURE_CIDR} from the signed
# bundle. The helper reads this file because it does not merge a bundle yet.
suffix ${FIXTURE_SUFFIX}
cidr ${FIXTURE_CIDR}
EOF
  priv /bin/mkdir -p "$SUPPORT" || return 1
  priv /bin/cp "${WORK}/state/ai-lock.fixture.txt" "$FIXTURE_LIST" || return 1
  priv /bin/chmod 644 "$FIXTURE_LIST" || return 1
}

# Installs through the product installer, so the matrix runs on the real
# layout: bin/<build>/, the bin/current symlink, plists naming bin/current,
# launchd logs under /Library/Logs/Segue. Only what the VM needs differs,
# and it is passed as daemon flags: the fixture ai-lock list, the probe's
# code requirement, the kernel log under the work dir, and root as the
# allowed uid (the probes run as root). The build number is the clock, so a
# rerun on the same VM is a newer build and a rerun inside one run is a no-op.
#
# With --app, the installer, daemons, kernel, ai-lock.txt and plists all come
# from that Segue.app (what a tester installs from the DMG), at its own
# CFBundleVersion. Only the daemon flags above are added, so it must be an
# ad-hoc build: a release bundle's installer refuses them.
install_daemons() {
  local installer="${APP_SRC}/apps/macos/scripts/install-helper.sh"
  local resources="${APP_SRC}/apps/macos/Resources"
  local ailock_src="${CORE_SRC}/crates/segue-kernel/data/ai-lock.txt"
  if [[ -n "${APP_BUNDLE:-}" ]]; then
    installer="${APP_BUNDLE}/Contents/Resources/install-helper.sh"
    : "${INSTALL_BUILD:=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "${APP_BUNDLE}/Contents/Info.plist" 2>/dev/null || echo '<app-build>')}"
    note "--app: install-helper.sh, segue-core-helper, segue-release, segue-kernel, ai-lock.txt and the plists come from ${APP_BUNDLE}, build ${INSTALL_BUILD}."
  fi
  : "${INSTALL_BUILD:=$(/bin/date +%s)}"
  note "the fixture exit is segue-relay on 127.0.0.1:${RELAY_PORT}. The kernel's AI route is that relay (segue exit_class ai)."
  if exit_via_alias; then
    note "exit-via alias: the kernel dials ${CARRIER_HOST}:${RELAY_PORT}, an alias of the physical NIC; a forwarder there splices the carrier to the relay, because IP_BOUND_IF cannot dial loopback."
  else
    note "exit-via loopback: the kernel dials the relay on 127.0.0.1:${RELAY_PORT} directly; no NIC alias and no forwarder."
  fi
  note "the helper captures the kernel child's stdout and stderr to ${WORK}/logs/kernel.stdout and kernel.stderr (mode 0600, rotated at 1 MiB next to kernel.log); while the kernel state is kernel_failed, status_read also carries the redacted tail as kernel_last_stderr."
  note "fixture AI suffix and CIDR are added by a signed policy bundle. The product ai-lock.txt is not edited."
  note "arm starts segue-kernel via the helper: it supervises the child, restarts it on crash, and polls /v1/status (control section in kernel.json, token under ${SUPPORT}/kernel) for the utun. --kernel-by-script execs the kernel here instead, for debugging."
  note "install-helper.sh --apply lays down ${SUPPORT}/bin/${INSTALL_BUILD}/ and the bin/current symlink; the plists name bin/current and log under ${LOG_DIR}."
  note "helper --requirement admits ${HELPER_PROBE_REQUIREMENT} so the python probe can status_read and re-arm. Production plists omit --requirement."
  if ! dry && [[ -z "${APP_BUNDLE:-}" && ! -f "$ailock_src" ]]; then
    # The anchor must block the product list's CIDRs too (leak-rules checks
    # them), so a missing list is a broken checkout, not something to paper
    # over with the fixture.
    echo "missing product AI list: ${ailock_src}" >&2
    return 1
  fi
  copy_fixture_list || return 1
  priv /bin/mkdir -p "${WORK}/bin" "${WORK}/logs" || return 1
  priv /bin/cp "$SEGUE_BUILT" "$SEGUE_DST" || return 1
  priv /bin/cp "$RELAY_BUILT" "$RELAY_DST" || return 1
  priv /bin/chmod 755 "$SEGUE_DST" "$RELAY_DST" || return 1
  local helper_args=(--kernel-log "${WORK}/logs/kernel.log" --requirement "$HELPER_PROBE_REQUIREMENT")
  local release_args=(--requirement "identifier \"${RELEASE_CTL_ID}\"")
  local args=(--apply --uid 0 --allow-root-uid --build "$INSTALL_BUILD")
  local arg
  for arg in "${helper_args[@]}"; do args+=(--helper-arg "$arg"); done
  for arg in "${release_args[@]}"; do args+=(--release-arg "$arg"); done
  if [[ -n "${APP_BUNDLE:-}" ]]; then
    if dry; then
      quote_cmd PRIV /bin/bash "$installer" "${args[@]}"
    else
      /bin/bash "$installer" "${args[@]}" || return 1
    fi
  elif dry; then
    quote_cmd PRIV env "HELPER_SRC=${HELPER_BIN}" "RELEASE_SRC=${RELEASE_BIN}" "KERNEL_SRC=${KERNEL_BUILT}" \
      "AILOCK_SRC=${ailock_src}" \
      "PLIST_SRC=${resources}/com.segue.core-helper.plist" "RELEASE_PLIST_SRC=${resources}/com.segue.release.plist" \
      /bin/bash "$installer" "${args[@]}"
  else
    HELPER_SRC="$HELPER_BIN" RELEASE_SRC="$RELEASE_BIN" KERNEL_SRC="$KERNEL_BUILT" AILOCK_SRC="$ailock_src" \
      PLIST_SRC="${resources}/com.segue.core-helper.plist" RELEASE_PLIST_SRC="${resources}/com.segue.release.plist" \
      /bin/bash "$installer" "${args[@]}" || return 1
  fi
}

save_dns() {
  if dry; then
    priv /usr/sbin/networksetup -listallnetworkservices
    priv /usr/sbin/networksetup -getdnsservers '<service>'
    return 0
  fi
  /usr/bin/python3 "$PROBES" dns-save "${WORK}/state/dns.snapshot"
}

restore_dns() {
  if dry; then
    priv /usr/sbin/networksetup -setdnsservers '<service>' '<saved-or-Empty>'
    return 0
  fi
  if [[ -f "${WORK}/state/dns.snapshot" ]]; then
    /usr/bin/python3 "$PROBES" dns-restore "${WORK}/state/dns.snapshot" || true
  fi
}

backup_pf() {
  mkdir -p "${WORK}/state"
  if dry; then
    priv /bin/cp /etc/pf.conf "${WORK}/state/pf.conf.bak"
    return 0
  fi
  if [[ -f /etc/pf.conf ]]; then
    /bin/cp /etc/pf.conf "${WORK}/state/pf.conf.bak"
  else
    : > "${WORK}/state/pf.conf.bak"
  fi
}

try_socket_arm() {
  local payload
  payload="{\"version\":1,\"kind\":\"arm\",\"arm\":{\"schemaVersion\":1,\"generation\":${ARM_GENERATION:-1},\"intent\":\"user_connect\",\"anchor_revision\":1,\"manifest_digest\":\"vm-matrix\",\"egress\":[{\"ip\":\"${RELAY_DIAL_HOST}\",\"port\":${RELAY_PORT}}],\"exit_ifaces\":[\"${CARRIER_IFACE:-lo0}\"],\"strict\":false,\"evidence\":{\"policy_version\":1,\"posture\":\"vm-matrix\"}}}"
  if dry; then
    plan /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock '<arm-json>'
    printf 'socket=dry-run\n'
    return 0
  fi
  /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock "$payload" 2>&1 || true
}

# True when the helper accepted the arm (a status envelope). An error
# envelope — peer denied, malformed — is a failure. The reply is also
# appended to the socket-arm log the step dump prints.
socket_arm() {
  local out
  if dry; then
    try_socket_arm
    return 0
  fi
  out=$(try_socket_arm)
  mkdir -p "${WORK}/state"
  printf '%s\n' "$out" >> "${WORK}/state/socket-arm.txt"
  printf '%s\n' "$out" | grep -q '"kind"[[:space:]]*:[[:space:]]*"status"'
}

# Set by arm_helper when a step fails. run_all puts both into the row.
ARM_FAIL_STEP=""
ARM_FAIL_DUMP=""
# Set by run_all while the rows run when the arm failed. blocked_fail
# stamps it on a row whose precondition that failure removed.
ARM_BLOCK=""

# What an arm failure needs and the row previously lacked: which wait
# died, and the helper/kernel/PF state at that moment.
arm_state_dump() {
  local step="$1" token="${SUPPORT}/kernel/control.json" payload
  payload='{"version":1,"kind":"status_read"}'
  {
    printf 'arm_step=%s\n' "$step"
    printf 'now=%s\n' "$(/bin/date -u +%H:%M:%S)"
    printf 'socket_stat=%s\n' "$(/usr/bin/stat -f '%Sm type=%HT' -t %H:%M:%S /var/run/segue/service.sock 2>&1)"
    printf 'helper_started=%s\n' "$(/bin/ps -o lstart= -p "$(/usr/bin/pgrep -x segue-core-helper | head -n 1)" 2>&1)"
    printf 'arm_trace=%s\n' "${ARM_TRACE:-}"
    printf '%s\n' "--- status_read ---"
    /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock "$payload" 2>&1 || true
    printf '%s\n' "--- status_parsed ---"
    helper_kernel_status || true
    printf '%s\n' "--- socket-arm ---"
    if [[ -f "${WORK}/state/socket-arm.txt" ]]; then
      /bin/cat "${WORK}/state/socket-arm.txt" 2>&1 || true
    else
      printf 'no socket-arm reply\n'
    fi
    printf '%s\n' "--- control.json ---"
    if [[ -f "$token" ]]; then
      /bin/cat "$token" 2>&1 || true
    else
      printf 'missing %s\n' "$token"
    fi
    printf '%s\n' "--- kernel /v1/status ---"
    kernel_status_text
    printf '%s\n' "--- intent ---"
    if [[ -f "$INTENT" ]]; then
      /bin/cat "$INTENT" 2>&1 || true
    else
      printf 'missing %s\n' "$INTENT"
    fi
    printf '%s\n' "--- resolver files ---"
    /bin/ls -l /etc/resolver 2>&1 || true
    if [[ -f "$RESOLVER_FILE" ]]; then
      printf '%s\n' "--- ${RESOLVER_FILE} ---"
      /bin/cat "$RESOLVER_FILE" 2>&1 || true
    else
      printf 'missing %s\n' "$RESOLVER_FILE"
    fi
    printf '%s\n' "--- pfctl -a ${ANCHOR} -s rules ---"
    /sbin/pfctl -a "$ANCHOR" -s rules 2>&1 || true
    printf '%s\n' "--- guard dig ---"
    /usr/bin/dig +time=1 +tries=1 @127.0.0.1 -p "$GUARD_PORT" "www.${FIXTURE_SUFFIX}" A 2>&1 || true
  } 2>&1 || true
  return 0
}

arm_failed() {
  ARM_FAIL_STEP="$1"
  if dry; then
    note "arm failed at step ${1}"
    plan_arm_evidence
    ARM_FAIL_DUMP="dry-run step ${1}"
    return 1
  fi
  ARM_FAIL_DUMP=$(arm_state_dump "$1")
  return 1
}

# wait_until, and on timeout record the step name plus arm_state_dump.
arm_wait() {
  local tries="$1" step="$2"
  shift 2
  ARM_TRACE="${ARM_TRACE:-}${step}@$(/bin/date -u +%H:%M:%S) "
  if wait_until "$tries" "$@"; then
    return 0
  fi
  arm_failed "$step"
}

# Commands a dry-run lists for the step dump, so the plan shows the
# evidence a failed arm row would carry.
plan_arm_evidence() {
  note "arm steps, in order: socket_present, socket_arm, resolver_present, pf_reload (only if the main ruleset does not reference the anchor), anchor_refill, anchor_has_fixture, guard_answers, helper_kernel_up, kernel_posture_connected (GET /v1/status state=connected), resolver_kernel_port (resolver_guard_port when the helper has no utun)"
  note "a failed step records its name plus this evidence: status_read reply, parsed kernel_state/pid/tun/last_stderr, socket-arm reply, control.json, the full kernel /v1/status JSON, the intent file, resolver files (nameserver 127.0.0.1 and port ${KERNEL_DNS_PORT} when connected, otherwise port ${GUARD_PORT}), pfctl -a ${ANCHOR} -s rules, guard dig"
  plan /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock '<status_read>'
  plan /usr/bin/python3 "$PROBES" kernel-status "${SUPPORT}/kernel/control.json"
  plan /bin/cat "${SUPPORT}/kernel/control.json"
  plan /bin/cat "$INTENT"
  plan /bin/ls -l /etc/resolver
  plan /bin/cat "$RESOLVER_FILE"
  plan grep -qx "port ${KERNEL_DNS_PORT}" "$RESOLVER_FILE"
  plan grep -qx "port ${GUARD_PORT}" "$RESOLVER_FILE"
  plan /sbin/pfctl -a "$ANCHOR" -s rules
  plan /usr/bin/dig +time=1 +tries=1 @127.0.0.1 -p "$GUARD_PORT" "www.${FIXTURE_SUFFIX}" A
}

arm_helper() {
  ARM_FAIL_STEP=""
  ARM_FAIL_DUMP=""
  if [[ -n "${SIMULATE_ARM_FAIL:-}" ]]; then
    # Dry-run only; the entry script refuses a real run with the flag.
    # The plan then shows what a run does when the arm dies at this step:
    # the row is FAIL with the step dump and every later row still runs.
    note "simulating an arm failure at step ${SIMULATE_ARM_FAIL}"
    arm_failed "$SIMULATE_ARM_FAIL"
    return 1
  fi
  copy_fixture_list || { arm_failed copy_fixture; return 1; }
  # The stack the kernel needs goes in before the intent: the helper reads
  # kernel.json the moment it arms. In --kernel-by-script the script execs
  # the kernel first, so the helper's own start settles config_rejected
  # and leaves the script's kernel the ports.
  prepare_kernel_stack || { arm_failed prepare_kernel; return 1; }
  if kernel_by_script; then
    start_kernel_process || { arm_failed start_kernel_process; return 1; }
  fi
  write_intent true user_connect 1 || { arm_failed write_intent; return 1; }
  note "same-boot PF: the anchor is ${ANCHOR}, which stock pf.conf already calls through anchor \"${PARENT_ANCHOR}\". Neither the helper nor the harness edits or reloads /etc/pf.conf; the arm must leave it byte-for-byte unchanged."
  note "the helper polls the intent file, so the arm is noticed without a restart. The helper was started before this file existed."
  note "arm steps: socket_present, socket_arm, resolver_present, anchor_has_fixture, guard_answers, helper_kernel_up, kernel_posture_connected, resolver_kernel_port. The resolver file is nameserver 127.0.0.1 and port ${KERNEL_DNS_PORT} once GET /v1/status reports state=connected and a utun, otherwise port ${GUARD_PORT}. dig @127.0.0.1 -p ${GUARD_PORT} must be empty NOERROR. A resolver file is replaced in place, never unlinked, to change ports."
  if dry; then
    plan test -S /var/run/segue/service.sock
    socket_arm
    plan test -f "$RESOLVER_FILE"
    priv /sbin/pfctl -sr
    plan /usr/bin/cmp -s /etc/pf.conf "${WORK}/state/pf.conf.bak"
    plan /sbin/pfctl -a "$ANCHOR" -s rules
    plan /usr/bin/dig +time=1 +tries=1 @127.0.0.1 -p "$GUARD_PORT" "www.${FIXTURE_SUFFIX}" A
    if kernel_by_script; then
      note "kernel-by-script: the kernel above was exec'd by this script, not the helper. Resolver file stays on the guard port."
      plan grep -qx "port ${GUARD_PORT}" "$RESOLVER_FILE"
    else
      note "the helper starts ${KERNEL_DST} run --state-dir ${SUPPORT}/kernel --log ${WORK}/logs/kernel.log ${SUPPORT}/kernel.json at arm and reports it over status_read (kernel_state=running, kernel_pid, tun=utun<N>)."
      plan /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock '<status_read: kernel_state=running kernel_pid=<pid> tun=utun<N>>'
      note "arm success once that utun is up and GET /v1/status state is connected: ${RESOLVER_FILE} has nameserver 127.0.0.1 and port ${KERNEL_DNS_PORT} (dns_mode=kernel, ai_layer=tunnel). Before the carrier, the same file names port ${GUARD_PORT}."
      plan /usr/bin/python3 "$PROBES" kernel-status "${SUPPORT}/kernel/control.json"
      plan grep -qx "nameserver 127.0.0.1" "$RESOLVER_FILE"
      plan grep -qx "port ${KERNEL_DNS_PORT}" "$RESOLVER_FILE"
    fi
    plan_arm_evidence
    priv /usr/bin/dscacheutil -flushcache
    priv /usr/bin/killall -HUP mDNSResponder
    return 0
  fi
  # No kickstart. The running helper polls the intent file and the socket
  # arm below installs the same generation. Restarting it would SIGTERM
  # the kernel the first arm had just started.
  arm_wait 60 socket_present socket_present || return 1
  socket_arm >/dev/null || { arm_failed socket_arm; return 1; }
  arm_wait 20 resolver_present resolver_present || return 1
  # The harness neither enables PF nor reloads pf.conf: the helper's arm
  # must enable PF itself, as on a clean Mac, and leave pf.conf alone.
  arm_wait 20 main_ruleset_calls_anchor main_has_anchor || return 1
  arm_wait 1 pf_conf_untouched pf_conf_untouched || return 1
  arm_wait 20 pf_enabled pf_enabled || return 1
  arm_wait 15 anchor_has_fixture anchor_has_fixture || return 1
  arm_wait 15 guard_answers guard_answers || return 1
  if ! kernel_by_script; then
    # The kernel the helper started: running, with a utun its control API
    # reports. Its pid lands in the file the kill rows use. Resolver files
    # then name the kernel DNS port; until the carrier is up they name the
    # guard port, and a suffix is never left without a file.
    arm_wait 30 helper_kernel_up helper_kernel_up || return 1
    # The helper POSTs /v1/connect; state becomes connected only after the
    # carrier to the relay accepts. DNS stays on the guard until then.
    arm_wait 30 kernel_posture_connected kernel_posture_connected || return 1
    arm_wait 20 resolver_kernel_port resolver_kernel_port || return 1
  else
    arm_wait 15 resolver_guard_port resolver_guard_port || return 1
  fi
  /usr/bin/dscacheutil -flushcache >/dev/null 2>&1 || true
  /usr/bin/killall -HUP mDNSResponder >/dev/null 2>&1 || true
}

clear_for_boot() {
  note "clear intent does not delete leftover files on launch. The harness removes them, then starts the helper and checks it does not put them back."
  if dry; then
    priv /bin/launchctl bootout system "$HELPER_PLIST"
    write_intent false none 2
    priv /bin/rm -f "$RESOLVER_FILE"
    priv /sbin/pfctl -a "$ANCHOR" -F all
    priv /bin/launchctl bootstrap system "$HELPER_PLIST"
    return 0
  fi
  /bin/launchctl bootout system "$HELPER_PLIST" >/dev/null 2>&1 || true
  write_intent false none 2 || return 1
  /bin/rm -f "$RESOLVER_FILE"
  /sbin/pfctl -a "$ANCHOR" -F all >/dev/null 2>&1 || true
  /bin/launchctl bootstrap system "$HELPER_PLIST" || return 1
  sleep 2
  if resolver_present || anchor_has_fixture; then
    return 1
  fi
}

start_bg() {
  local pidfile="$1"
  shift
  if dry; then
    plan "$@"
    return 0
  fi
  mkdir -p "${WORK}/logs"
  nohup "$@" >>"${WORK}/logs/$(basename "$pidfile").log" 2>&1 &
  echo $! > "$pidfile"
}

kill_pidfile() {
  local file="$1" expect="$2" pid cmd comm i
  [[ -f "$file" ]] || return 0
  pid=$(cat "$file" 2>/dev/null || true)
  case "$pid" in
    ""|*[!0-9]*) rm -f "$file"; return 0 ;;
  esac
  # `command` is truncated to the terminal width and can hide the binary
  # name. `comm` is the short name (`segue-kernel`), which is what we match.
  cmd=$(ps -p "$pid" -o command= 2>/dev/null || true)
  comm=$(ps -p "$pid" -o comm= 2>/dev/null || true)
  case "$cmd $comm" in
    *"$expect"*)
      # SIGTERM lets segue-kernel run tun.shutdown (drop the utun fd).
      # SIGKILL at 300ms skipped that and left utun4 up on the Satellite.
      kill -TERM "$pid" 2>/dev/null || true
      i=0
      while [[ "$i" -lt 20 ]]; do
        if ! ps -p "$pid" >/dev/null 2>&1; then
          break
        fi
        sleep 0.25
        i=$((i + 1))
      done
      if ps -p "$pid" >/dev/null 2>&1; then
        kill -KILL "$pid" 2>/dev/null || true
        sleep 0.5
      fi
      ;;
  esac
  rm -f "$file"
}

write_server_config() {
  mkdir -p "${WORK}/state"
  cat > "${WORK}/state/fixture-server.json" <<EOF
{
  "inbounds": [
    {
      "tag": "socks-in",
      "protocol": "socks",
      "listen": "127.0.0.1",
      "port": ${SOCKS_PORT},
      "settings": {"auth": "noauth", "udp": false}
    }
  ],
  "dns": {
    "hosts": {"www.${FIXTURE_SUFFIX}": "${FIXTURE_HOST}"}
  },
  "outbounds": [
    {"tag": "direct", "protocol": "freedom", "streamSettings": {"sockopt": {"domainStrategy": "UseIP"}}}
  ]
}
EOF
}

# Signed policy, synthetic Ed25519 ticket, kernel.json and relay.json.
# Keys stay under ${WORK}/state (mode 0600) and are never copied into the repo.
# The AI route is the segue session to the relay (exit_class ai). The relay
# classifies that suffix as AI and dials it through the loopback Home line,
# whose outbound is freedom, so the lo0 alias is reached with no further proxy.
sign_bundle() {
  local key="${WORK}/state/policy.key"
  local body="${WORK}/state/policy-body.json"
  local relay_key="${WORK}/state/relay.key"
  local ticket="${WORK}/state/device.ticket"
  local pub relay_pub ticket_text
  mkdir -p "${WORK}/state"
  cat > "$body" <<EOF
{"version":1,"expires_at":4000000000,"ai_domains":["${FIXTURE_SUFFIX}"],"ai_cidrs":["${FIXTURE_CIDR}"],"default":{"type":"direct"}}
EOF
  if dry; then
    plan "${KERNEL_DST}" policy-keygen "$key"
    plan "${KERNEL_DST}" sign-bundle --key "$key" --key-id 1 "$body"
    priv /bin/cp "${WORK}/state/policy.bundle" "${SUPPORT}/policy.bundle"
    plan "${RELAY_DST}" keygen "$relay_key"
    plan "${RELAY_DST}" issue-ticket --key "$relay_key" --key-id 1 --device 7 --classes ai,overseas --ttl 86400
    note "synthetic Ed25519 ticket and key are written under ${WORK}/state at run time (mode 0600) and are not committed"
    note "kernel.json: AI route is segue tag ai (exit_class ai, role home) via exit lab, carrier direct, relay ${RELAY_DIAL_HOST}:${RELAY_PORT} (exit-via ${EXIT_VIA}); tun is {} like the app's (IPv6 on, fd00:5e9e::1); dns.listen is 127.0.0.1:${KERNEL_DNS_PORT}; domestic resolvers are the app's defaults ${APP_DOMESTIC_DNS}, so non-AI names resolve through the tunnel while connected"
    note "relay.json: listen 127.0.0.1:${RELAY_PORT}, node_id 1, metrics 127.0.0.1:${RELAY_METRICS_PORT}, ticket key from keygen, same policy bundle, home line 127.0.0.1:${SOCKS_PORT}, dev_allow_cidrs ${FIXTURE_HOST}/32"
    return 0
  fi
  # The relay keeps the last bundle it accepted beside the bundle and checks
  # it against the configured keys at start. A copy signed with the previous
  # run's key makes it refuse every bundle, so a rerun in the same work dir
  # starts without it.
  rm -f "$key" "$relay_key" "${WORK}/state/policy.bundle.accepted"
  pub=$("${KERNEL_DST}" policy-keygen "$key") || return 1
  pub=$(printf '%s' "$pub" | tr -d '[:space:]')
  printf '%s\n' "$pub" > "${WORK}/state/policy.pub"
  "${KERNEL_DST}" sign-bundle --key "$key" --key-id 1 "$body" > "${WORK}/state/policy.bundle" || return 1
  priv /bin/cp "${WORK}/state/policy.bundle" "${SUPPORT}/policy.bundle" || return 1
  priv /bin/chmod 644 "${SUPPORT}/policy.bundle" || return 1
  relay_pub=$("${RELAY_DST}" keygen "$relay_key") || return 1
  relay_pub=$(printf '%s' "$relay_pub" | tr -d '[:space:]')
  ticket_text=$("${RELAY_DST}" issue-ticket --key "$relay_key" --key-id 1 --device 7 --classes ai,overseas --ttl 86400) || return 1
  printf '%s\n' "$ticket_text" > "$ticket"
  chmod 600 "$ticket" "$relay_key" "$key" || return 1
  put_ticket || return 1
  cat > "${WORK}/state/relay.json" <<EOF
{
  "listen": "127.0.0.1:${RELAY_PORT}",
  "node_id": 1,
  "metrics_listen": "127.0.0.1:${RELAY_METRICS_PORT}",
  "ticket_keys": [{"key_id": 1, "public_key": "${relay_pub}"}],
  "policy": {
    "public_keys": [{"key_id": 1, "public_key": "${pub}"}],
    "bundle": "${WORK}/state/policy.bundle"
  },
  "home_lines": [
    {"id": "lab", "server": "127.0.0.1:${SOCKS_PORT}", "isp": "lab"}
  ],
  "dev_allow_cidrs": ["${FIXTURE_HOST}/32"]
}
EOF
  cat > "${WORK}/state/kernel.json" <<EOF
{
  "listen": "127.0.0.1:${KERNEL_SOCKS_PORT}",
  "outbounds": {
    "direct": {"protocol": "freedom"}
  },
  "policy": {
    "public_keys": [{"key_id": 1, "public_key": "${pub}"}],
    "bundle": "policy.bundle",
    "installed": "policy.installed",
    "ai_route": "ai"
  },
  "exits": [
    {"name": "lab", "carrier": "direct", "relay": "${RELAY_DIAL_HOST}:${RELAY_PORT}", "node_id": 1}
  ],
  "segue": {
    "ai": {"ticket_file": "${SUPPORT}/device.ticket", "exit_class": "ai", "role": "home"}
  },
  "control": {
    "listen": "127.0.0.1:0",
    "token_file": "control.json"
  },
  "dns": {
    "listen": "127.0.0.1:${KERNEL_DNS_PORT}",
    "domestic": [${APP_DOMESTIC_DNS_JSON}],
    "fake_ip_state": "fakeip.state"
  },
  "tun": {},
  "sniff": {"timeout_ms": 300, "max_bytes": 16384}
}
EOF
  # dns.listen is 127.0.0.1:15353. While the carrier is connected the helper
  # writes /etc/resolver/<suffix> with nameserver 127.0.0.1 and this port;
  # otherwise the same file names the guard port.
  if kernel_by_script; then
    note "kernel-by-script: kernel.json stays in ${WORK}/state; the helper own start settles config_rejected and leaves the script kernel alone."
    return 0
  fi
  priv /bin/cp "${WORK}/state/kernel.json" "${SUPPORT}/kernel.json" || return 1
}

install_carrier_alias() {
  local iface
  iface=$(/sbin/route -n get 1.1.1.1 2>/dev/null | awk '/interface:/{print $2; exit}')
  if [[ -z "$iface" ]]; then
    if dry; then
      iface="<physical-iface>"
    else
      echo "no physical interface (route -n get 1.1.1.1)" >&2
      return 1
    fi
  fi
  CARRIER_IFACE="$iface"
  if ! dry; then
    printf '%s\n' "$iface" > "${WORK}/state/carrier.iface"
  fi
  note "alias ${CARRIER_HOST}/32 on ${iface}: the kernel binds carrier sockets to the physical NIC, which cannot connect to 127.0.0.1. The on-link host route makes the probe treat ${CARRIER_HOST} as local on that NIC."
  if dry; then
    priv /sbin/ifconfig "$iface" alias "$CARRIER_HOST" netmask 255.255.255.255
    priv /sbin/route -n delete -host "$CARRIER_HOST"
    priv /sbin/route -n add -host "$CARRIER_HOST" -interface "$iface"
    plan /sbin/route -n get "$CARRIER_HOST"
    return 0
  fi
  if ! /sbin/ifconfig "$iface" | grep -F "$CARRIER_HOST" >/dev/null 2>&1; then
    /sbin/ifconfig "$iface" alias "$CARRIER_HOST" netmask 255.255.255.255 || return 1
  fi
  /sbin/route -n delete -host "$CARRIER_HOST" >/dev/null 2>&1 || true
  if ! /sbin/route -n add -host "$CARRIER_HOST" -interface "$iface"; then
    # The alias's connected route may already be the on-link host route.
    if ! /sbin/route -n get "$CARRIER_HOST" 2>/dev/null | grep -q "interface: ${iface}"; then
      echo "could not install an on-link route for ${CARRIER_HOST} on ${iface}" >&2
      return 1
    fi
  fi
  /sbin/route -n get "$CARRIER_HOST" > "${WORK}/state/carrier.route" 2>&1 || true
}

remove_carrier_alias() {
  local iface="${CARRIER_IFACE:-}"
  if [[ -z "$iface" && -f "${WORK}/state/carrier.iface" ]]; then
    iface=$(cat "${WORK}/state/carrier.iface" 2>/dev/null || true)
  fi
  /sbin/route -n delete -host "$CARRIER_HOST" >/dev/null 2>&1 || true
  if [[ -n "$iface" && "$iface" != "<physical-iface>" ]]; then
    /sbin/ifconfig "$iface" -alias "$CARRIER_HOST" >/dev/null 2>&1 || true
  fi
}

hosts_install() {
  # No /etc/hosts line. Run 11: that line made the client's system resolver
  # return ${FIXTURE_HOST}, so the fake-IP checks failed and an app would
  # have dialled the alias directly. The relay cannot use the system
  # resolver either: /etc/resolver sends this suffix to the kernel, which
  # answers with a 198.18.0.0/15 fake-IP, and the relay SSRF-blocks that
  # range. The fixture server's dns.hosts is not consulted: segue-relay
  # resolves to an IP before the home SOCKS CONNECT. build_relay_hosts is
  # the relay-only map. Only strip a stale line.
  hosts_remove
  return 0
}

hosts_remove() {
  local tmp="${WORK}/state/hosts.stripped"
  if dry; then
    note "remove the segue-vm-matrix line from /etc/hosts"
    priv /usr/bin/grep -v segue-vm-matrix /etc/hosts
    return 0
  fi
  if ! /usr/bin/grep -q 'segue-vm-matrix' /etc/hosts 2>/dev/null; then
    return 0
  fi
  /usr/bin/grep -v 'segue-vm-matrix' /etc/hosts > "$tmp" || return 0
  /bin/cp "$tmp" /etc/hosts || true
  /bin/rm -f "$tmp"
  /usr/bin/dscacheutil -flushcache >/dev/null 2>&1 || true
  /usr/bin/killall -HUP mDNSResponder >/dev/null 2>&1 || true
}

wait_listen() {
  local host="$1" port="$2" pidfile="$3" label="$4"
  local i=0 pid
  if dry; then
    plan /usr/bin/python3 "$PROBES" tcp "$host" "$port" 1
    return 0
  fi
  pid=$(cat "$pidfile" 2>/dev/null || true)
  while [[ "$i" -lt 40 ]]; do
    if /usr/bin/python3 "$PROBES" tcp "$host" "$port" 0.3 >/dev/null 2>&1; then
      return 0
    fi
    if [[ -n "$pid" ]] && ! ps -p "$pid" >/dev/null 2>&1; then
      echo "${label} exited before listening on ${host}:${port}" >&2
      log_tail "${WORK}/logs/$(basename "$pidfile").log" >&2
      return 1
    fi
    sleep 0.25
    i=$((i + 1))
  done
  echo "${label} did not listen on ${host}:${port}" >&2
  log_tail "${WORK}/logs/$(basename "$pidfile").log" >&2
  return 1
}

# Relay, Home line, carrier alias and forwarder (exit-via alias only),
# signed bundle, kernel.json, lo0 alias and the AI fixture host. Runs
# before arm so the helper finds a complete config the moment it starts
# the kernel.

# Compile the relay-only resolver and prove it answers the fixture name
# with the lo0 alias, and still answers 127.0.0.1 as itself. The dylib is
# not inserted into this check by the dynamic linker of a restricted
# parent: the same bash wrapper start_relay uses sets DYLD_INSERT_LIBRARIES.
build_relay_hosts() {
  local dylib="${WORK}/state/relay-hosts.dylib"
  local check="${WORK}/state/relay-hosts-check"
  local name_flag="-DFIXTURE_NAME=\"www.${FIXTURE_SUFFIX}\""
  local addr_flag="-DFIXTURE_ADDR=\"${FIXTURE_HOST}\""
  if dry; then
    plan /usr/bin/cc -dynamiclib -o "$dylib" "$name_flag" "$addr_flag" "${VM_DIR}/relay_hosts.c"
    plan /usr/bin/cc -o "$check" "${VM_DIR}/relay_hosts_check.c"
    plan /bin/bash -c 'export DYLD_INSERT_LIBRARIES="$1"; shift; exec "$@"' relay-hosts "$dylib" "$check" "www.${FIXTURE_SUFFIX}"
    plan /bin/bash -c 'export DYLD_INSERT_LIBRARIES="$1"; shift; exec "$@"' relay-hosts "$dylib" "$check" 127.0.0.1
    note "relay_hosts.dylib is inserted into segue-relay only. getaddrinfo of www.${FIXTURE_SUFFIX} returns ${FIXTURE_HOST}; every other name uses the system resolver. /etc/hosts is not used."
    return 0
  fi
  mkdir -p "${WORK}/state"
  /usr/bin/cc -dynamiclib -o "$dylib" "$name_flag" "$addr_flag" "${VM_DIR}/relay_hosts.c" || return 1
  /usr/bin/cc -o "$check" "${VM_DIR}/relay_hosts_check.c" || return 1
  local got got_lo
  got=$(/bin/bash -c 'export DYLD_INSERT_LIBRARIES="$1"; shift; exec "$@"' relay-hosts "$dylib" "$check" "www.${FIXTURE_SUFFIX}") || return 1
  got_lo=$(/bin/bash -c 'export DYLD_INSERT_LIBRARIES="$1"; shift; exec "$@"' relay-hosts "$dylib" "$check" 127.0.0.1) || return 1
  if [[ "$got" != "$FIXTURE_HOST" || "$got_lo" != "127.0.0.1" ]]; then
    echo "relay hosts dylib: www.${FIXTURE_SUFFIX}='${got}' (want ${FIXTURE_HOST}) 127.0.0.1='${got_lo}'" >&2
    return 1
  fi
}

# nohup strips DYLD_INSERT_LIBRARIES (it is a restricted binary). bash sets
# the variable and execs, and that exec keeps it. After exec the pid's
# comm is segue-relay, which kill_pidfile matches.
# The ticket under ${WORK}/state, where the kernel reads it: the file an
# install_bundle writes too.
put_ticket() {
  priv /bin/cp "${WORK}/state/device.ticket" "${SUPPORT}/device.ticket" || return 1
  priv /bin/chmod 600 "${SUPPORT}/device.ticket"
}

start_relay() {
  start_bg "${WORK}/state/relay.pid" /bin/bash -c \
    'export DYLD_INSERT_LIBRARIES="$1"; shift; exec "$@"' \
    relay-hosts "${WORK}/state/relay-hosts.dylib" \
    "${RELAY_DST}" run "${WORK}/state/relay.json"
}

prepare_kernel_stack() {
  write_server_config
  if exit_via_alias; then
    install_carrier_alias || return 1
  else
    note "exit-via loopback: no carrier alias on the physical NIC and no forwarder; the kernel's exit is the relay on 127.0.0.1:${RELAY_PORT}."
  fi
  if dry; then
    sign_bundle || return 1
    hosts_install || return 1
    build_relay_hosts || return 1
    plan "${SEGUE_DST}" run -config "${WORK}/state/fixture-server.json"
    start_relay
    if exit_via_alias; then
      plan /usr/bin/python3 "$PROBES" forward "$CARRIER_HOST" "$RELAY_PORT" 127.0.0.1 "$RELAY_PORT"
    fi
    priv /sbin/ifconfig lo0 alias "${FIXTURE_HOST}" netmask 255.255.255.0
    plan /usr/bin/python3 "$PROBES" serve "${FIXTURE_HOST}" "$FIXTURE_TCP_PORT" ai-host "${WORK}/state/ai-host.peers"
    return 0
  fi
  sign_bundle || return 1
  hosts_install || return 1
  build_relay_hosts || return 1
  start_bg "${WORK}/state/fixture.pid" "${SEGUE_DST}" run -config "${WORK}/state/fixture-server.json" || return 1
  wait_listen 127.0.0.1 "$SOCKS_PORT" "${WORK}/state/fixture.pid" "home socks" || return 1
  start_relay || return 1
  wait_listen 127.0.0.1 "$RELAY_PORT" "${WORK}/state/relay.pid" "segue-relay" || return 1
  if exit_via_alias; then
    start_bg "${WORK}/state/carrier.pid" /usr/bin/python3 "$PROBES" forward "$CARRIER_HOST" "$RELAY_PORT" 127.0.0.1 "$RELAY_PORT" || return 1
    wait_listen "$CARRIER_HOST" "$RELAY_PORT" "${WORK}/state/carrier.pid" "carrier" || return 1
  fi
  if ! /sbin/ifconfig lo0 | grep -q '198\.51\.100\.10'; then
    /sbin/ifconfig lo0 alias "${FIXTURE_HOST}" netmask 255.255.255.0 || return 1
  fi
  start_bg "${WORK}/state/ai-host.pid" /usr/bin/python3 "$PROBES" serve "${FIXTURE_HOST}" "$FIXTURE_TCP_PORT" ai-host "${WORK}/state/ai-host.peers" || return 1
  UTUN_BEFORE=" $(utun_list) "
}

# The debug fallback (--kernel-by-script): this script execs the kernel
# with the config in ${WORK}/state. No kernel.json is installed at
# ${SUPPORT}, so the helper does not spawn a rival for these ports.
start_kernel_process() {
  if dry; then
    plan "${KERNEL_DST}" run --state-dir "${SUPPORT}/kernel" --log "${WORK}/logs/kernel.log" "${WORK}/state/kernel.json"
    return 0
  fi
  mkdir -p "${WORK}/logs"
  nohup "${KERNEL_DST}" run --state-dir "${SUPPORT}/kernel" --log "${WORK}/logs/kernel.log" "${WORK}/state/kernel.json" >>"${WORK}/logs/kernel.stdout" 2>&1 &
  echo $! > "${WORK}/state/kernel.pid"
  wait_until 20 saw_new_utun || return 1
  wait_until 15 kernel_dns_up || return 1
}

start_kernel_stack() {
  prepare_kernel_stack || return 1
  start_kernel_process
}

# status_read through the helper socket, parsed into key=value lines the
# rows can kv out of. Empty output means the helper did not answer.
helper_kernel_status() {
  local payload='{"version":1,"kind":"status_read"}'
  /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock "$payload" 2>/dev/null     | /usr/bin/python3 -c '
import json, sys
try:
    obj = json.loads(sys.stdin.read().strip())
except Exception:
    sys.exit(0)
body = obj.get("status") or {}
kernel = body.get("kernel") or {}
err = obj.get("error") or {}
print("kind=%s" % obj.get("kind", ""))
print("kernel_state=%s" % kernel.get("state", "missing"))
print("kernel_pid=%s" % (kernel.get("pid") or ""))
print("kernel_last_exit=%s" % (kernel.get("last_exit") or ""))
stderr_tail = kernel.get("last_stderr") or ""
print("kernel_last_stderr=%s" % stderr_tail.replace("\n", "\\n")[:512])
print("tun=%s" % (body.get("tun_interface") or ""))
print("armed=%s" % body.get("armed"))
print("dns_mode=%s" % (body.get("dns_mode") or ""))
print("ai_layer=%s" % (body.get("ai_layer") or ""))
print("resolver_files=%s" % body.get("resolver_files"))
print("generation=%s" % body.get("generation"))
if isinstance(err, dict) and err.get("code"):
    print("error=%s" % err.get("code"))
    print("error_message=%s" % err.get("message", ""))
'
}

# The helper started the kernel and its control API reports a utun. The
# pid is recorded where the kill rows and cleanup already look for it.
# (kv answers 0 for a missing key, so the fields are matched explicitly.)
helper_kernel_up() {
  local parsed pid tun
  parsed=$(helper_kernel_status)
  printf '%s\n' "$parsed" | grep -q '^kernel_state=running$' || return 1
  pid=$(printf '%s\n' "$parsed" | sed -n 's/^kernel_pid=//p')
  tun=$(printf '%s\n' "$parsed" | sed -n 's/^tun=//p')
  case "$pid" in
    ''|0|*[!0-9]*) return 1 ;;
  esac
  case "$tun" in
    utun*) ;;
    *) return 1 ;;
  esac
  printf '%s\n' "$pid" > "${WORK}/state/kernel.pid"
  printf '%s\n' "$tun" > "${WORK}/state/utun.name"
}

kernel_pidfile_alive() {
  [[ -f "${WORK}/state/kernel.pid" ]] && pgrep -x segue-kernel >/dev/null 2>&1
}

# A row's own bounded retry of what the arm waits for. Rows do not trust
# the arm: after a failed step they re-send the idempotent socket arm (as
# the arm itself does after pfctl -f flushed the anchor) and wait again,
# then record PASS/FAIL on their own evidence. blocked_fail names the arm
# step when the kernel still never comes up.
row_wait_kernel_up() {
  if kernel_by_script; then
    wait_until 30 kernel_pidfile_alive
    return
  fi
  if socket_present; then
    socket_arm >/dev/null || true
  fi
  wait_until 30 helper_kernel_up || return 1
  wait_until 20 kernel_posture_connected
}

# Full GET /v1/status body (or an error line). The token stays in control.json.
kernel_status_text() {
  /usr/bin/python3 "$PROBES" kernel-status "${SUPPORT}/kernel/control.json" 2>&1 || true
}

# True when the session dialer's coarse state is connected.
kernel_posture_connected() {
  local body
  body=$(/usr/bin/python3 "$PROBES" kernel-status "${SUPPORT}/kernel/control.json" 2>/dev/null) || return 1
  printf '%s\n' "$body" | /usr/bin/python3 -c 'import json,sys
try:
    doc = json.load(sys.stdin)
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if doc.get("state") == "connected" else 1)'
}

saw_new_utun() {
  local now name
  now=$(utun_list)
  for name in $now; do
    case "$UTUN_BEFORE" in
      *" $name "*) ;;
      *)
        printf '%s\n' "$name" > "${WORK}/state/utun.name"
        return 0
        ;;
    esac
  done
  return 1
}

kernel_dns_up() {
  local out
  out=$(/usr/bin/python3 "$PROBES" dns 127.0.0.1 "$KERNEL_DNS_PORT" "www.${FIXTURE_SUFFIX}" 2>&1 || true)
  printf '%s\n' "$out" | grep -Eq 'rcode=[0-9]'
}

route_iface() {
  printf '%s\n' "$1" | awk '/interface:/{print $2; exit}'
}

# One sample of the fixture host. Sets CIDR_EVIDENCE. The lo0 alias is
# removed first: the anchor passes lo0 to the CIDR before blocking it, so a local
# listener would hide both a drop and a tunnel.
cidr_sample() {
  local route tcp before after bp ap be ae
  kill_pidfile "${WORK}/state/ai-host.pid" probes.py
  /sbin/ifconfig lo0 -alias "$FIXTURE_HOST" >/dev/null 2>&1 || true
  route=$(/sbin/route -n get "$FIXTURE_HOST" 2>&1 || true)
  before=$(/sbin/pfctl -a "$ANCHOR" -sr -v 2>&1 || true)
  tcp=$(/usr/bin/python3 "$PROBES" tcp "$FIXTURE_HOST" "$FIXTURE_TCP_PORT" 1.5 2>&1 || true)
  after=$(/sbin/pfctl -a "$ANCHOR" -sr -v 2>&1 || true)
  bp=$(num "$(kv packets "$(printf '%s\n' "$before" | /usr/bin/python3 "$PROBES" counter)")")
  ap=$(num "$(kv packets "$(printf '%s\n' "$after" | /usr/bin/python3 "$PROBES" counter)")")
  be=$(num "$(kv evaluations "$(printf '%s\n' "$before" | /usr/bin/python3 "$PROBES" counter)")")
  ae=$(num "$(kv evaluations "$(printf '%s\n' "$after" | /usr/bin/python3 "$PROBES" counter)")")
  CIDR_IFACE=$(route_iface "$route")
  CIDR_TCP="$tcp"
  CIDR_PACKETS_BEFORE="$bp"
  CIDR_PACKETS_AFTER="$ap"
  CIDR_EVALS_BEFORE="$be"
  CIDR_EVALS_AFTER="$ae"
  CIDR_EVIDENCE="route:
${route}
tcp: ${tcp}
iface: ${CIDR_IFACE}
packets ${bp} -> ${ap}
evaluations ${be} -> ${ae}"
}

# Fixture-CIDR expectation depends on the tunnel.
#   down       — tunnel down. PF drop: connect fails, route is not utun/lo0,
#                and the segue-ai counter moves. A counter that goes
#                backwards is an anchor reload (the helper converges when
#                the kernel dies); retry.
#   up         — tunnel up. The flow enters the utun (kernel AI tier, then
#                the relay). A PF drop is not expected. Pass when the route
#                interface is a utun.
#   not-direct — gap sample. Fail only when the connect succeeds on a
#                physical NIC. utun (relayed) and a failed connect are both
#                "not reachable directly".
cidr_probe() {
  local mode="$1" tries iface
  if dry; then
    priv /sbin/ifconfig lo0 -alias "$FIXTURE_HOST"
    plan /sbin/route -n get "$FIXTURE_HOST"
    priv /sbin/pfctl -a "$ANCHOR" -sr -v
    plan /usr/bin/python3 "$PROBES" tcp "$FIXTURE_HOST" "$FIXTURE_TCP_PORT" 1.5
    note "fixture CIDR mode=${mode}: down = PF drop (counter moves, connect fails, route not utun/lo0; retry if the anchor reload resets the counter); up = route interface is a utun, PF drop not required; not-direct = connect must not succeed on a physical NIC"
    return 0
  fi
  tries=0
  while [[ "$tries" -lt 4 ]]; do
    tries=$((tries + 1))
    cidr_sample
    iface="$CIDR_IFACE"
    case "$mode" in
      up)
        case "$iface" in
          utun*) return 0 ;;
        esac
        return 1
        ;;
      not-direct)
        if printf '%s\n' "$CIDR_TCP" | grep -q 'connect=ok'; then
          case "$iface" in
            utun*) return 0 ;;
            *) return 1 ;;
          esac
        fi
        return 0
        ;;
      down|*)
        if [[ "$CIDR_PACKETS_AFTER" -lt "$CIDR_PACKETS_BEFORE" || "$CIDR_EVALS_AFTER" -lt "$CIDR_EVALS_BEFORE" ]]; then
          sleep 0.4
          continue
        fi
        # A utun route in the first sample is the tunnel still going away
        # (split defaults). Give it the same retry as a counter reset.
        case "$iface" in
          utun*)
            sleep 0.4
            continue
            ;;
          lo0) return 1 ;;
        esac
        if printf '%s\n' "$CIDR_TCP" | grep -q 'connect=ok'; then
          return 1
        fi
        if [[ "$CIDR_PACKETS_AFTER" -gt "$CIDR_PACKETS_BEFORE" || "$CIDR_EVALS_AFTER" -gt "$CIDR_EVALS_BEFORE" ]]; then
          return 0
        fi
        sleep 0.4
        ;;
    esac
  done
  return 1
}

row_armed() {
  local name=armed-kernel-not-running
  if dry; then
    kernel_pause || true
    flush_resolver_cache || true
    plan /usr/bin/pgrep -x segue-kernel
    plan grep -qx "nameserver 127.0.0.1" "$RESOLVER_FILE"
    plan grep -qx "port ${GUARD_PORT}" "$RESOLVER_FILE"
    system_resolve "www.${FIXTURE_SUFFIX}" || true
    plan /usr/bin/dig +time=2 +tries=1 @127.0.0.1 -p "$GUARD_PORT" "www.${FIXTURE_SUFFIX}" A
    system_resolve example.com || true
    plan /usr/bin/python3 "$PROBES" dns 127.0.0.1 "$GUARD_PORT" "www.${FIXTURE_SUFFIX}"
    plan /usr/bin/python3 "$PROBES" tcp 127.0.0.1 "$LOOPBACK_PORT" 2
    cidr_probe down || true
    note "kernel_pause is the dev verb (--requirement / --paths-root). It stops the kernel without disarming, so the anchor stays and the resolver file goes back to the guard port. Disarm is not used: that releases the layer. A clean SIGTERM from outside also leaves the kernel down, but this row does not depend on that — it pauses itself."
    record "$name" DRY-RUN "armed, kernel paused: kernel_pause then no segue-kernel process; resolver file nameserver 127.0.0.1 port ${GUARD_PORT}; getaddrinfo/dscacheutil of www.${FIXTURE_SUFFIX} returns nothing (guard empty NOERROR, never a real address); dig @127.0.0.1 -p ${GUARD_PORT} is empty NOERROR; getaddrinfo of example.com is a real address; tunnel is down so TCP to ${FIXTURE_CIDR} is a PF drop; TCP to 127.0.0.1 works"
    return 0
  fi
  local pause_reply sys_ai sys_ex guard loop rules leak guard_dig
  pause_reply=$(kernel_pause)
  # The reply is the status after stop. Give the guard port a moment if
  # the listener was still coming back from an earlier flap.
  wait_until 15 kernel_process_down || true
  wait_until 15 resolver_guard_port || true
  flush_resolver_cache
  sys_ai=$(system_resolve "www.${FIXTURE_SUFFIX}")
  guard_dig=$(dig_at_guard "www.${FIXTURE_SUFFIX}")
  sys_ex=$(system_resolve example.com)
  guard=$(/usr/bin/python3 "$PROBES" dns 127.0.0.1 "$GUARD_PORT" "www.${FIXTURE_SUFFIX}" 2>&1 || true)
  loop=$(/usr/bin/python3 "$PROBES" tcp 127.0.0.1 "$LOOPBACK_PORT" 2 2>&1 || true)
  rules=$(/sbin/pfctl -a "$ANCHOR" -sr 2>&1 || true)
  leak=$(printf '%s\n' "$rules" | /usr/bin/python3 "$PROBES" leak-rules "$PRODUCT_LIST" || true)
  CIDR_EVIDENCE=""
  local dropped=0
  if cidr_probe down; then
    dropped=1
  fi
  local ok=1 why=""
  if ! printf '%s\n' "$pause_reply" | grep -q '"kind"[[:space:]]*:[[:space:]]*"status"'; then
    ok=0
    why="${why} kernel_pause was not accepted."
  fi
  if ! resolver_guard_port; then
    ok=0
    why="${why} resolver file is not nameserver 127.0.0.1 port ${GUARD_PORT}."
  fi
  if ! resolve_empty "$sys_ai"; then
    ok=0
    why="${why} system resolver did not return nothing for the armed name."
  fi
  if resolve_has_real "$sys_ai"; then
    ok=0
    why="${why} system resolver returned a real address for the armed name."
  fi
  if ! dig_empty_noerror "$guard_dig"; then
    ok=0
    why="${why} dig @127.0.0.1 -p ${GUARD_PORT} was not empty NOERROR."
  fi
  if ! printf '%s\n' "$guard" | grep -q 'rcode=0 ancount=0'; then
    ok=0
    why="${why} guard DNS was not rcode=0 ancount=0."
  fi
  if ! resolve_has_real "$sys_ex" || resolve_has_fake "$sys_ex"; then
    ok=0
    why="${why} example.com did not resolve to a real address."
  fi
  if ! printf '%s\n' "$loop" | grep -q 'connect=ok'; then
    ok=0
    why="${why} non-AI loopback TCP failed."
  fi
  if [[ "$dropped" != 1 ]]; then
    ok=0
    why="${why} fixture CIDR was not PF-dropped (tunnel is down)."
  fi
  if ! printf '%s\n' "$leak" | grep -q 'ok=yes'; then
    ok=0
    why="${why} anchor rules are not the narrow fixture block."
  fi
  if ! kernel_process_down; then
    ok=0
    why="${why} a segue-kernel process is still running."
  fi
  local evidence
  evidence="why:${why}
pause:${pause_reply}
guard:${guard}
--- dig @127.0.0.1 guard ---
${guard_dig}
loop:${loop}
leak:${leak}
${CIDR_EVIDENCE}
--- system resolver armed ---
${sys_ai}
--- system resolver example.com ---
${sys_ex}
--- rules ---
${rules}"
  if [[ "$ok" == 1 ]]; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence"
  fi
}

kernel_process_down() {
  ! pgrep -x segue-kernel >/dev/null 2>&1
}

row_connected() {
  local name=connected
  if dry; then
    plan grep -qx "nameserver 127.0.0.1" "$RESOLVER_FILE"
    plan grep -qx "port ${KERNEL_DNS_PORT}" "$RESOLVER_FILE"
    flush_resolver_cache || true
    system_resolve "www.${FIXTURE_SUFFIX}" || true
    plan /usr/bin/dig +time=2 +tries=1 @127.0.0.1 -p "$KERNEL_DNS_PORT" "www.${FIXTURE_SUFFIX}" A
    plan /usr/bin/python3 "$PROBES" dns 127.0.0.1 "$KERNEL_DNS_PORT" "www.${FIXTURE_SUFFIX}"
    system_resolve example.com || true
    plan /usr/bin/python3 "$PROBES" egress 198.18.0.1 "$FIXTURE_TCP_PORT" "$RELAY_METRICS_PORT" "$UNLISTED_HOST" "$UNLISTED_PORT" "$LOOPBACK_PORT" "${WORK}/state/ai-host.peers" "$FIXTURE_HOST"
    plan /usr/bin/python3 "$PROBES" relay-metrics "$RELAY_METRICS_PORT"
    note "relay metrics: the relay writes HTTP/1.0 200 on accept and does not read a request. The probe reads that banner; sending a request first is reset and the counter is missing. segue_relay_connects_home increments once the home SOCKS dial succeeds; segue_relay_connects_overseas is a direct connect; segue_relay_ssrf_blocked is a resolved address the guard refused. GET /v1/status has no per-flow counter."
    note "egress proof: the fixture TCP server logs the peer. The AI flow must be accepted from the home SOCKS path (127.0.0.1, or ${FIXTURE_HOST} when the source is the lo0 alias). The non-AI flow must not be accepted there. A utun or en0 peer is not the relay path."
    if [[ -n "${ARM_BLOCK:-}" ]]; then
      note "blocked_by=${ARM_BLOCK}: the arm failed, so this row re-sends the socket arm and waits for the kernel itself; if it never comes up the row is FAIL with blocked_by=${ARM_BLOCK}, not SKIP"
    fi
    record "$name" DRY-RUN "the kernel arm started is up: resolver file is nameserver 127.0.0.1 port ${KERNEL_DNS_PORT}; getaddrinfo/dscacheutil of www.${FIXTURE_SUFFIX} is a 198.18.0.0/15 fake-IP; dig @127.0.0.1 -p ${KERNEL_DNS_PORT} is the same fake-IP; getaddrinfo of example.com returns an address, fake-IP or real (non-AI DNS through the utun); a TCP connection to that address increments segue_relay_connects_home (metrics banner read on accept, no request) and the fixture server's new peer is the home SOCKS path; a non-AI address does not increment connects_home or connects_overseas and is not accepted by the fixture; loopback still connects."
    return 0
  fi
  if ! kernel_pidfile_alive; then
    # This row does not trust the arm: one bounded retry of its own.
    row_wait_kernel_up || true
  fi
  if ! kernel_pidfile_alive; then
    blocked_fail "$name" "the kernel the arm starts is not running
$(helper_kernel_status)
$(log_tail "${WORK}/logs/kernel.log")
$(log_tail "${WORK}/logs/kernel.stdout")
$(log_tail "${WORK}/logs/fixture.pid.log")
$(log_tail "${WORK}/logs/relay.pid.log")"
    return 0
  fi
  local dns ip egress utun sys_res kern_dig
  dns=$(/usr/bin/python3 "$PROBES" dns 127.0.0.1 "$KERNEL_DNS_PORT" "www.${FIXTURE_SUFFIX}" 2>&1 || true)
  flush_resolver_cache
  sys_res=$(system_resolve "www.${FIXTURE_SUFFIX}")
  kern_dig=$(/usr/bin/dig +time=2 +tries=1 @127.0.0.1 -p "$KERNEL_DNS_PORT" "www.${FIXTURE_SUFFIX}" A 2>&1 || true)
  ip="${dns#*answers=}"
  ip="${ip%%,*}"
  utun=$(cat "${WORK}/state/utun.name" 2>/dev/null || true)
  if ! printf '%s\n' "$ip" | grep -Eq '^198\.1[89]\.'; then
    record "$name" FAIL "fake-IP missing (${dns}) utun=${utun}
$(log_tail "${WORK}/logs/kernel.log")"
    return 0
  fi
  if ! resolver_kernel_port || ! resolve_has_fake "$sys_res" || resolve_has_real "$sys_res" || ! dig_fake_ip "$kern_dig"; then
    record "$name" FAIL "resolver file or system resolver was not a kernel fake-IP utun=${utun}
resolver:
$(cat "$RESOLVER_FILE" 2>&1 || true)
--- system resolver ---
${sys_res}
--- dig @127.0.0.1 -p ${KERNEL_DNS_PORT} ---
${kern_dig}
dns:${dns}"
    return 0
  fi
  # A non-AI name still resolves while connected. The kernel answers every
  # name it captures on the utun (often a fake-IP) and asks the domestic
  # resolvers over the physical NIC; before segue-core d30f9e2 that upstream
  # query failed and every non-AI name was SERVFAIL.
  local sys_ex
  sys_ex=$(system_resolve example.com)
  if ! resolve_has_any "$sys_ex"; then
    record "$name" FAIL "example.com did not resolve while connected utun=${utun}
--- system resolver example.com ---
${sys_ex}
$(log_tail "${WORK}/logs/kernel.log")"
    return 0
  fi
  egress=$(/usr/bin/python3 "$PROBES" egress "$ip" "$FIXTURE_TCP_PORT" "$RELAY_METRICS_PORT" "$UNLISTED_HOST" "$UNLISTED_PORT" "$LOOPBACK_PORT" "${WORK}/state/ai-host.peers" "$FIXTURE_HOST" 2>&1 || true)
  local evidence="utun=${utun}
dns:${dns}
example.com:
${sys_ex}
egress:
${egress}
$(log_tail "${WORK}/logs/kernel.log")
$(log_tail "${WORK}/logs/relay.pid.log")"
  # Match whole lines. A missing key must not look like a zero delta.
  if printf '%s\n' "$egress" | grep -qx 'ai_connect=ok' \
    && printf '%s\n' "$egress" | grep -Eq '^ai_home_delta=[1-9][0-9]*$' \
    && printf '%s\n' "$egress" | grep -qx 'ai_peer=relay' \
    && printf '%s\n' "$egress" | grep -qx 'other_home_delta=0' \
    && printf '%s\n' "$egress" | grep -qx 'other_overseas_delta=0' \
    && printf '%s\n' "$egress" | grep -qx 'other_peers=none' \
    && printf '%s\n' "$egress" | grep -qx 'loopback=ok'; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence"
  fi
}

row_kill_kernel() {
  local name=kill-kernel
  if dry; then
    priv /bin/kill -TERM '<kernel-pid>'
    flush_resolver_cache || true
    system_resolve "www.${FIXTURE_SUFFIX}" || true
    cidr_probe not-direct || true
    plan /usr/bin/python3 "$PROBES" kernel-status "${SUPPORT}/kernel/control.json"
    plan /usr/bin/pgrep -x segue-kernel
    system_resolve "www.${FIXTURE_SUFFIX}" || true
    plan /usr/bin/dig +time=2 +tries=1 @127.0.0.1 -p "$KERNEL_DNS_PORT" "www.${FIXTURE_SUFFIX}" A
    plan /usr/bin/dig +time=2 +tries=1 @127.0.0.1 -p "$GUARD_PORT" "www.${FIXTURE_SUFFIX}" A
    cidr_probe up || true
    cidr_probe down || true
    system_resolve example.com || true
    plan /usr/bin/python3 "$PROBES" tcp 127.0.0.1 "$LOOPBACK_PORT" 2
    if [[ -n "${ARM_BLOCK:-}" ]]; then
      note "blocked_by=${ARM_BLOCK}: no kernel pid file means the arm never brought one up; this row retries that itself and is FAIL with blocked_by=${ARM_BLOCK} if there is still no kernel to kill"
    fi
    note "SIGTERM is the kernel's clean shutdown (exit 0, log line 'SIGTERM, stopped'). The supervisor does not restart that. Run 10's utun field 'gone=no' means the interface was not still present. A crash (non-zero, or a signal other than SIGTERM/SIGINT) does restart: utun coming back is then expected, and the row scores the new pid instead of the guard."
    note "The row records millisecond timestamps of the kill, the pid's exit, whether the utun is still present at the gap probe, and the steady probe, plus whether segue-kernel is running then. The PF drop is required only while the kernel is not running. A TCP timeout to ${FIXTURE_HOST} is not itself a drop: that address is TEST-NET and the default route also times out. The counter has to move. The helper used to reload this anchor every 250ms after the exit, which zeroed the counter; an unchanged anchor body is not reloaded."
    record "$name" DRY-RUN "SIGTERM the kernel. The killed pid is gone. During the gap getaddrinfo/dscacheutil returns no real address (guard empty, or a 198.18.0.0/15 fake-IP) and the fixture CIDR is not reachable on the physical NIC. Clean SIGTERM is not restarted: steady state is the guard (resolution returns nothing, dig @127.0.0.1 -p ${GUARD_PORT} empty NOERROR, tunnel down so the CIDR is a PF drop while segue-kernel is not running, example.com is a real address). If a new pid appears, posture is connected again, the system resolver is a fake-IP, dig @127.0.0.1 -p ${KERNEL_DNS_PORT} is that fake-IP, and the CIDR route is a utun (not a PF drop)."
    return 0
  fi
  if [[ ! -f "${WORK}/state/kernel.pid" ]]; then
    row_wait_kernel_up || true
  fi
  if [[ ! -f "${WORK}/state/kernel.pid" ]]; then
    blocked_fail "$name" "no kernel pid file: the arm never brought the kernel up, and this row's own retry did not either
$(helper_kernel_status)
$(log_tail "$HELPER_ERR_LOG")"
    return 0
  fi
  local pid utun i dead=no gap_res gap_direct=0 gap_real=0
  local t_kill t_dead="" t_gap t_steady="" utun_at_gap=unknown kernel_at_steady=unknown
  pid=$(cat "${WORK}/state/kernel.pid")
  utun=$(cat "${WORK}/state/utun.name" 2>/dev/null || true)
  t_kill=$(now_ms)
  kill -TERM "$pid" 2>/dev/null || true
  i=0
  while [[ "$i" -lt 20 ]]; do
    if ! ps -p "$pid" >/dev/null 2>&1; then
      dead=yes
      t_dead=$(now_ms)
      break
    fi
    sleep 0.25
    i=$((i + 1))
  done
  if [[ "$dead" != "yes" ]]; then
    kill -KILL "$pid" 2>/dev/null || true
    sleep 0.5
    if ! ps -p "$pid" >/dev/null 2>&1; then
      dead=yes
      t_dead=$(now_ms)
    fi
  fi
  rm -f "${WORK}/state/kernel.pid"
  t_gap=$(now_ms)
  if [[ -n "$utun" ]]; then
    case " $(utun_list) " in
      *" $utun "*) utun_at_gap=present ;;
      *) utun_at_gap=gone ;;
    esac
  fi
  flush_resolver_cache
  gap_res=$(system_resolve "www.${FIXTURE_SUFFIX}")
  if resolve_has_real "$gap_res"; then
    gap_real=1
  fi
  CIDR_EVIDENCE=""
  if ! cidr_probe not-direct; then
    gap_direct=1
  fi
  local gap_cidr="$CIDR_EVIDENCE"
  # A crash restart is immediate. A clean SIGTERM stays down; a few
  # seconds is enough to tell the two apart.
  local newpid="" waited=0
  while [[ "$waited" -lt 5 ]]; do
    if helper_kernel_up; then
      newpid=$(cat "${WORK}/state/kernel.pid" 2>/dev/null || true)
      if [[ -n "$newpid" && "$newpid" != "$pid" ]]; then
        break
      fi
    fi
    newpid=""
    sleep 1
    waited=$((waited + 1))
  done
  local ok=1 why="" evidence after_res kern_dig guard_dig loop sys_ex posture=no
  if [[ "$dead" != "yes" ]]; then
    ok=0
    why="${why} killed pid ${pid} still alive."
  fi
  if [[ "$gap_real" == 1 ]]; then
    ok=0
    why="${why} armed name resolved to a real address during the gap."
  fi
  if [[ "$gap_direct" == 1 ]]; then
    ok=0
    why="${why} fixture CIDR was reachable directly during the gap."
  fi
  if [[ -n "$newpid" ]]; then
    if kernel_posture_connected; then
      posture=yes
    else
      ok=0
      why="${why} restarted kernel posture was not connected."
    fi
    flush_resolver_cache
    after_res=$(system_resolve "www.${FIXTURE_SUFFIX}")
    kern_dig=$(/usr/bin/dig +time=2 +tries=1 @127.0.0.1 -p "$KERNEL_DNS_PORT" "www.${FIXTURE_SUFFIX}" A 2>&1 || true)
    if ! resolve_has_fake "$after_res" || resolve_has_real "$after_res"; then
      ok=0
      why="${why} system resolver was not a fake-IP after restart."
    fi
    if ! dig_fake_ip "$kern_dig"; then
      ok=0
      why="${why} dig @127.0.0.1 -p ${KERNEL_DNS_PORT} was not a fake-IP after restart."
    fi
    t_steady=$(now_ms)
    if kernel_process_down; then kernel_at_steady=down; else kernel_at_steady=running; fi
    if ! cidr_probe up; then
      ok=0
      why="${why} fixture CIDR was not routed into the utun after restart."
    fi
    evidence="why:${why}
path=restarted
pid=${pid} dead=${dead} newpid=${newpid} posture=${posture} utun=${utun}
timeline_ms kill=${t_kill} dead=${t_dead:-never} utun_at_gap=${utun_at_gap} gap_probe=${t_gap} steady_probe=${t_steady} kernel_at_steady=${kernel_at_steady}
--- gap resolver ---
${gap_res}
--- gap cidr ---
${gap_cidr}
--- after resolver ---
${after_res}
--- dig @ kernel ---
${kern_dig}
${CIDR_EVIDENCE}"
  else
    flush_resolver_cache
    after_res=$(system_resolve "www.${FIXTURE_SUFFIX}")
    guard_dig=$(dig_at_guard "www.${FIXTURE_SUFFIX}")
    sys_ex=$(system_resolve example.com)
    loop=$(/usr/bin/python3 "$PROBES" tcp 127.0.0.1 "$LOOPBACK_PORT" 2 2>&1 || true)
    if ! kernel_process_down; then
      ok=0
      why="${why} a segue-kernel process is running after a clean stop."
    fi
    if [[ -n "$utun" ]]; then
      case " $(utun_list) " in
        *" $utun "*)
          ok=0
          why="${why} utun ${utun} still present after a clean stop."
          ;;
      esac
    fi
    if ! resolver_guard_port; then
      ok=0
      why="${why} resolver file is not nameserver 127.0.0.1 port ${GUARD_PORT}."
    fi
    if ! resolve_empty "$after_res"; then
      ok=0
      why="${why} system resolver did not return nothing after the clean stop."
    fi
    if ! dig_empty_noerror "$guard_dig"; then
      ok=0
      why="${why} dig @127.0.0.1 -p ${GUARD_PORT} was not empty NOERROR."
    fi
    if ! resolve_has_real "$sys_ex" || resolve_has_fake "$sys_ex"; then
      ok=0
      why="${why} example.com did not resolve to a real address."
    fi
    if ! printf '%s\n' "$loop" | grep -q 'connect=ok'; then
      ok=0
      why="${why} non-AI loopback TCP failed."
    fi
    t_steady=$(now_ms)
    if kernel_process_down; then
      kernel_at_steady=down
      if ! cidr_probe down; then
        ok=0
        why="${why} fixture CIDR was not PF-dropped while segue-kernel was down."
      fi
    else
      kernel_at_steady=running
    fi
    evidence="why:${why}
path=clean-stop
pid=${pid} dead=${dead} utun=${utun}
timeline_ms kill=${t_kill} dead=${t_dead:-never} utun_at_gap=${utun_at_gap} gap_probe=${t_gap} steady_probe=${t_steady} kernel_at_steady=${kernel_at_steady}
loop:${loop}
--- gap resolver ---
${gap_res}
--- gap cidr ---
${gap_cidr}
--- after resolver ---
${after_res}
--- dig @127.0.0.1 guard ---
${guard_dig}
--- example.com ---
${sys_ex}
${CIDR_EVIDENCE}"
  fi
  if [[ "$ok" == 1 ]]; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence"
  fi
}

row_kill_helper() {
  local name=kill-helper
  if dry; then
    priv /bin/kill -9 '<helper-pid>'
    flush_resolver_cache || true
    system_resolve example.com || true
    system_resolve "www.${FIXTURE_SUFFIX}" || true
    system_resolve example.com || true
    plan /usr/bin/python3 "$PROBES" kernel-status "${SUPPORT}/kernel/control.json"
    flush_resolver_cache || true
    system_resolve "www.${FIXTURE_SUFFIX}" || true
    plan /usr/bin/dig +time=2 +tries=1 @127.0.0.1 -p "$KERNEL_DNS_PORT" "www.${FIXTURE_SUFFIX}" A
    record "$name" DRY-RUN "SIGKILL the helper. launchd KeepAlive restarts it and the kernel. During the gap getaddrinfo/dscacheutil of the armed name returns nothing or a fake-IP, never a real address, and example.com still resolves. After the kernel is connected again the armed name is a 198.18.0.0/15 fake-IP (dig @127.0.0.1 -p ${KERNEL_DNS_PORT} too). example.com is not required once the tunnel is up: split-default routes capture port 53 and the lab domestic resolver is TEST-NET."
    return 0
  fi
  local pid before during during_ex after
  flush_resolver_cache
  before=$(system_resolve example.com)
  pid=$(helper_pid)
  if [[ -z "$pid" ]]; then
    # launchd KeepAlive owns this precondition; give it a window of this
    # row's own before judging.
    wait_until 20 helper_running || true
    pid=$(helper_pid)
  fi
  if [[ -z "$pid" ]]; then
    blocked_fail "$name" "helper is not running and launchd did not restart it
$(/bin/launchctl print "system/${HELPER_LABEL}" 2>&1 | /usr/bin/head -n 40 || true)
$(log_tail "$HELPER_ERR_LOG")"
    return 0
  fi
  kill -9 "$pid" 2>/dev/null || true
  # Sample before launchd has the helper back. No flush here: it would
  # eat the gap, and the cache from the pre-kill lookup is the right one
  # while the tunnel is down.
  during=$(system_resolve "www.${FIXTURE_SUFFIX}")
  during_ex=$(system_resolve example.com)
  local restarted=0 kernel_back=0
  if wait_until 20 helper_running; then
    restarted=1
    wait_until 15 guard_answers || true
    if ! kernel_by_script; then
      # The restarted helper re-armed the narrow layer and took the kernel
      # back over (the orphan's pid file named it) or started it fresh.
      if wait_until 30 helper_kernel_up; then
        kernel_back=1
        wait_until 20 kernel_posture_connected || true
      fi
    fi
  fi
  flush_resolver_cache
  after=$(system_resolve "www.${FIXTURE_SUFFIX}")
  local kern_dig=""
  if [[ "$kernel_back" == 1 ]]; then
    kern_dig=$(/usr/bin/dig +time=2 +tries=1 @127.0.0.1 -p "$KERNEL_DNS_PORT" "www.${FIXTURE_SUFFIX}" A 2>&1 || true)
  fi
  local ok=1 why=""
  if resolve_has_real "$during"; then
    ok=0
    why="${why} armed name resolved to a real address during the gap."
  fi
  if ! resolve_has_real "$before" || resolve_has_fake "$before"; then
    ok=0
    why="${why} example.com did not resolve before the restart."
  fi
  if ! resolve_has_real "$during_ex" || resolve_has_fake "$during_ex"; then
    ok=0
    why="${why} example.com did not resolve during the gap."
  fi
  if [[ "$restarted" != 1 ]]; then
    ok=0
    why="${why} helper did not restart."
  elif [[ "$kernel_back" == 1 ]]; then
    if ! kernel_posture_connected; then
      ok=0
      why="${why} kernel posture was not connected after the helper returned."
    fi
    if ! resolve_has_fake "$after" || resolve_has_real "$after"; then
      ok=0
      why="${why} system resolver was not a fake-IP after the kernel returned."
    fi
    if ! dig_fake_ip "$kern_dig"; then
      ok=0
      why="${why} dig @127.0.0.1 -p ${KERNEL_DNS_PORT} was not a fake-IP after the kernel returned."
    fi
  elif ! kernel_by_script; then
    ok=0
    why="${why} helper did not bring the kernel back."
  elif resolve_has_real "$after"; then
    ok=0
    why="${why} armed name resolved to a real address after the helper returned."
  fi
  local evidence="why:${why}
killed=${pid} restarted=$(helper_pid) kernel_back=${kernel_back}
--- example.com before ---
${before}
--- armed during ---
${during}
--- example.com during ---
${during_ex}
--- armed after ---
${after}
--- dig @ kernel ---
${kern_dig}"
  if [[ "$ok" == 1 ]]; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence"
  fi
}

helper_running() {
  [[ -n "$(helper_pid)" ]]
}

release_socket_present() {
  [[ -S "$RELEASE_SOCK" ]]
}

marked_resolver_count() {
  local count=0 file first
  count=0
  if [[ -d /etc/resolver ]]; then
    for file in /etc/resolver/*; do
      [[ -f "$file" ]] || continue
      first=$(/usr/bin/head -n 1 "$file" 2>/dev/null || true)
      if [[ "$first" == "# managed by segue.ailock" ]]; then
        count=$((count + 1))
      fi
    done
  fi
  printf '%s\n' "$count"
}

intent_is_armed() {
  [[ -f "$INTENT" ]] || return 1
  /usr/bin/grep -Eq '"armed"[[:space:]]*:[[:space:]]*true' "$INTENT"
}

anchor_rules_present() {
  printf '%s\n' "$1" | /usr/bin/grep -Eq '^(pass|block|match|scrub|nat|rdr|anchor)[[:space:]]|198\.51\.100\.0/24'
}

row_restore() {
  local name=restore-via-release-daemon
  local built_ctl="${RELEASE_CTL_BIN:-${APP_SRC}/apps/macos/.build/release/segue-release-ctl}"
  if dry; then
    note "SKIP when ${built_ctl} is absent"
    note "the release daemon is already running from ${RELEASE_DST}: install-helper.sh bootstrapped it with the helper, with --requirement identifier \"${RELEASE_CTL_ID}\" so the ad-hoc ctl is admitted. Production plists omit --requirement."
    priv /bin/cp "$built_ctl" "$RELEASE_CTL_DST"
    priv /bin/chmod 755 "$RELEASE_CTL_DST"
    priv /usr/bin/codesign -s - -f -i "$RELEASE_CTL_ID" "$RELEASE_CTL_DST"
    priv /bin/launchctl print "system/com.segue.release"
    priv /bin/kill -STOP '<helper-pid>'
    plan "$RELEASE_CTL_DST" restore --socket "$RELEASE_SOCK"
    priv /sbin/pfctl -a "$ANCHOR" -sr
    plan /bin/cat "$INTENT"
    plan /usr/bin/python3 "$PROBES" dns-match "${WORK}/state/dns.snapshot"
    note "read-back while the helper stays stopped: outcome=restored, anchor_loaded=false, anchor rules empty, no resolver file with the segue marker, DNS matches the pre-arm snapshot, intent not armed"
    priv /bin/kill -CONT '<helper-pid>'
    record "$name" DRY-RUN "SIGSTOP the helper, then segue-release-ctl restore (ReleaseClient's restore envelope) on ${RELEASE_SOCK}. PASS only when outcome=restored, anchor_loaded=false, no Segue resolver files remain, DNS matches the pre-arm snapshot, and intent is cleared."
    return 0
  fi
  if [[ ! -x "$built_ctl" ]]; then
    record "$name" SKIP "need ${built_ctl}"
    return 0
  fi
  if ! /bin/cp "$built_ctl" "$RELEASE_CTL_DST"; then
    record "$name" FAIL "could not install ${RELEASE_CTL_DST}"
    return 0
  fi
  /bin/chmod 755 "$RELEASE_CTL_DST" || true
  local sign_err
  sign_err=$(/usr/bin/codesign -s - -f -i "$RELEASE_CTL_ID" "$RELEASE_CTL_DST" 2>&1) || {
    record "$name" FAIL "codesign -s - -i ${RELEASE_CTL_ID} failed for ${RELEASE_CTL_DST}: ${sign_err}"
    return 0
  }
  # install-helper.sh bootstrapped the release daemon with the helper. A
  # daemon that is not loaded here is an install failure, not a skipped row.
  if ! /bin/launchctl print "system/com.segue.release" >/dev/null 2>&1; then
    record "$name" FAIL "com.segue.release is not loaded
$(log_tail "$RELEASE_ERR_LOG")"
    return 0
  fi
  local paused="" ok=1 why="" tokens_before=""
  # The tokens the helper holds before Restore; each must be gone after it.
  tokens_before=$(tr -dc '0-9\n' < "${SUPPORT}/pf.reference" 2>/dev/null | tr '\n' ' ' || true)
  paused=$(helper_pid)
  if [[ -z "$paused" ]]; then
    ok=0
    why="${why} no helper to pause."
  elif ! kill -STOP "$paused" 2>/dev/null || [[ "$(ps -p "$paused" -o stat= 2>/dev/null)" != T* ]]; then
    ok=0
    why="${why} helper ${paused} did not stop (stat=$(ps -p "$paused" -o stat= 2>/dev/null))."
  fi
  local reply="" anchor_text="" dns_line="" marked="?"
  if ! wait_until 10 release_socket_present; then
    ok=0
    why="${why} release socket did not appear."
  else
    reply=$("$RELEASE_CTL_DST" restore --socket "$RELEASE_SOCK" 2>&1 || true)
    if ! anchor_text=$(/sbin/pfctl -a "$ANCHOR" -sr 2>&1); then
      ok=0
      why="${why} pfctl could not read the anchor: ${anchor_text}."
    fi
    if [[ -f "${WORK}/state/dns.snapshot" ]]; then
      dns_line=$(/usr/bin/python3 "$PROBES" dns-match "${WORK}/state/dns.snapshot" 2>&1 || true)
    else
      dns_line="match=no
services=no-snapshot"
    fi
    marked=$(marked_resolver_count)
    if printf '%s\n' "$reply" | grep -q '^error='; then
      ok=0
      why="${why} release ctl failed."
    fi
    # Protocol success is `restored` (every step proved, machine reads back
    # clean). `partial` with anchor_loaded=true is a failed restore.
    if ! printf '%s\n' "$reply" | grep -q '^outcome=restored$'; then
      ok=0
      why="${why} outcome is not restored."
    fi
    if ! printf '%s\n' "$reply" | grep -q '^anchor_loaded=false$'; then
      ok=0
      why="${why} anchor_loaded is not false."
    fi
    if ! printf '%s\n' "$reply" | grep -q '^intent_cleared=true$'; then
      ok=0
      why="${why} report intent not cleared."
    fi
    if ! printf '%s\n' "$reply" | grep -q '^dns_mode=system$'; then
      ok=0
      why="${why} report dns_mode is not system."
    fi
    if ! printf '%s\n' "$reply" | grep -q '^resolver_files_remaining=$'; then
      ok=0
      why="${why} report still lists resolver files."
    fi
    if ! printf '%s\n' "$reply" | grep -q '^failures=$'; then
      ok=0
      why="${why} report has failures."
    fi
    if anchor_rules_present "$anchor_text"; then
      ok=0
      why="${why} anchor still has rules."
    fi
    if [[ "$marked" != "0" ]]; then
      ok=0
      why="${why} marked resolver files remain."
    fi
    if intent_is_armed; then
      ok=0
      why="${why} intent file still armed."
    fi
    if ! printf '%s\n' "$dns_line" | grep -q '^match=yes$'; then
      ok=0
      why="${why} DNS does not match the pre-arm snapshot."
    fi
  fi
  if [[ -n "$paused" ]]; then
    if ! kill -CONT "$paused" 2>/dev/null || [[ "$(ps -p "$paused" -o stat= 2>/dev/null)" == T* ]]; then
      ok=0
      why="${why} helper ${paused} did not resume."
    fi
  fi
  # The restore must stay done once the paused helper runs again: it reaps
  # the kernel, sees the exit, and must not put the guard back from its
  # in-memory armed intent.
  local after_anchor="" after_marked="?" after_kernel="" after_ref=""
  sleep 6
  # A pfctl that fails says nothing about the anchor: that is a FAIL, not
  # an empty (clean) anchor.
  if ! after_anchor=$(/sbin/pfctl -a "$ANCHOR" -sr 2>&1); then
    ok=0
    why="${why} pfctl could not read the anchor after resume: ${after_anchor}."
  fi
  after_marked=$(marked_resolver_count)
  after_kernel=$(/usr/bin/pgrep -x segue-kernel 2>/dev/null | tr '\n' ' ' || true)
  [[ -e "${SUPPORT}/pf.reference" ]] && after_ref="present"
  if [[ "$ok" == 1 ]]; then
    if anchor_rules_present "$after_anchor"; then
      ok=0
      why="${why} anchor came back after the helper resumed."
    fi
    if [[ -n "$after_kernel" ]]; then
      ok=0
      why="${why} segue-kernel is running after the helper resumed (pid ${after_kernel})."
    fi
    if [[ -n "$after_ref" ]]; then
      ok=0
      why="${why} pf.reference is still recorded after Restore."
    fi
    local refs tok
    if ! refs=$(/sbin/pfctl -s References 2>&1); then
      ok=0
      why="${why} pfctl could not read References after resume."
    fi
    for tok in $tokens_before; do
      if printf '%s\n' "$refs" | grep -qw -- "$tok"; then
        ok=0
        why="${why} PF token ${tok} is still held after Restore."
      fi
    done
    if [[ "$after_marked" != "0" ]]; then
      ok=0
      why="${why} resolver files came back after the helper resumed."
    fi
    if intent_is_armed; then
      ok=0
      why="${why} intent re-armed after the helper resumed."
    fi
  fi
  local evidence="why:${why}
paused=${paused}
after_resume: marked_resolvers=${after_marked} kernel=${after_kernel:-none} pf_reference=${after_ref:-gone} tokens_before=${tokens_before:-none}
marked_resolvers=${marked}
dns:${dns_line}
--- ctl ---
${reply}
--- anchor rules ---
${anchor_text}
--- release.err.log ---
$(log_tail "$RELEASE_ERR_LOG")"
  if [[ "$ok" == 1 ]]; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence"
  fi
}

row_leak() {
  local name=expected-leak-doh-quic
  # Do not "fix" this leak. Hard-coded DoH/QUIC to an IP outside the fixture
  # CIDR must stay reachable. Blocking it here would make the row green by
  # claiming a lock the anchor does not have.
  if dry; then
    priv /sbin/ifconfig lo0 alias "$LEAK_HOST" netmask 255.255.255.255
    plan /usr/bin/python3 "$PROBES" serve "$LEAK_HOST" "$LEAK_PORT" leak-ok
    plan /usr/bin/python3 "$PROBES" udp-echo "$LEAK_HOST" "$LEAK_PORT"
    priv /sbin/pfctl -a "$ANCHOR" -sr
    plan /usr/bin/python3 "$PROBES" tcp "$LEAK_HOST" "$LEAK_PORT" 2
    plan /usr/bin/python3 "$PROBES" udp "$LEAK_HOST" "$LEAK_PORT" 1
    record "$name" DRY-RUN "Do not fix this leak. PASS when the anchor blocks ${FIXTURE_CIDR} and nothing that covers ${LEAK_HOST}, TCP to ${LEAK_HOST}:${LEAK_PORT} connects, and UDP round-trips. That address is a lo0 alias in a different TEST-NET (expected leak to an unlisted IP). A broader block, a failed connect, or a fixture-rule packet increase is FAIL."
    return 0
  fi
  if ! /sbin/ifconfig lo0 | grep -q '203\.0\.113\.10'; then
    if ! /sbin/ifconfig lo0 alias "$LEAK_HOST" netmask 255.255.255.255; then
      record "$name" FAIL "could not add lo0 alias ${LEAK_HOST}"
      return 0
    fi
  fi
  start_bg "${WORK}/state/leak-tcp.pid" /usr/bin/python3 "$PROBES" serve "$LEAK_HOST" "$LEAK_PORT" leak-ok
  start_bg "${WORK}/state/leak-udp.pid" /usr/bin/python3 "$PROBES" udp-echo "$LEAK_HOST" "$LEAK_PORT"
  sleep 0.3
  local rules verdict before after tcp udp bp ap be ae
  rules=$(/sbin/pfctl -a "$ANCHOR" -sr 2>&1 || true)
  verdict=$(printf '%s\n' "$rules" | /usr/bin/python3 "$PROBES" leak-rules "$PRODUCT_LIST" || true)
  before=$(/sbin/pfctl -a "$ANCHOR" -sr -v 2>&1 || true)
  tcp=$(/usr/bin/python3 "$PROBES" tcp "$LEAK_HOST" "$LEAK_PORT" 2 2>&1 || true)
  udp=$(/usr/bin/python3 "$PROBES" udp "$LEAK_HOST" "$LEAK_PORT" 1 2>&1 || true)
  after=$(/sbin/pfctl -a "$ANCHOR" -sr -v 2>&1 || true)
  bp=$(num "$(kv packets "$(printf '%s\n' "$before" | /usr/bin/python3 "$PROBES" counter)")")
  ap=$(num "$(kv packets "$(printf '%s\n' "$after" | /usr/bin/python3 "$PROBES" counter)")")
  be=$(num "$(kv evaluations "$(printf '%s\n' "$before" | /usr/bin/python3 "$PROBES" counter)")")
  ae=$(num "$(kv evaluations "$(printf '%s\n' "$after" | /usr/bin/python3 "$PROBES" counter)")")
  local evidence="verdict:${verdict}
tcp:${tcp}
udp:${udp}
fixture-counter packets ${bp}->${ap} evaluations ${be}->${ae}
--- rules ---
${rules}"
  # Evaluations may move for unrelated packets. Packets on the fixture rule
  # must not: lo0 is passed before that rule, so this leak is not a drop.
  # Do not "fix" this leak.
  if printf '%s\n' "$verdict" | grep -q 'ok=yes' \
    && printf '%s\n' "$tcp" | grep -q 'connect=ok' \
    && printf '%s\n' "$udp" | grep -q 'recv=1' \
    && [[ "$ap" == "$bp" ]]; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence"
  fi
}

conflict_scan() {
  /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock '{"version":1,"kind":"status_read"}' 2>/dev/null \
    | /usr/bin/python3 "$PROBES" conflicts
}

conflicts_seen() {
  local scan
  scan=$(conflict_scan)
  printf '%s\n' "$scan" > "${WORK}/state/conflicts.txt"
  printf '%s\n' "$scan" | grep -q "kind=tun_route .*detail=${1}\$" \
    && printf '%s\n' "$scan" | grep -q "kind=system_proxy owner=[^-].*:${CONFLICT_PROXY_PORT}\$"
}

conflicts_clear() {
  local scan
  scan=$(conflict_scan)
  printf '%s\n' "$scan" > "${WORK}/state/conflicts-after.txt"
  ! printf '%s\n' "$scan" | grep -q "kind=tun_route .*detail=${1}\$" \
    && ! printf '%s\n' "$scan" | grep -q ":${CONFLICT_PROXY_PORT}\$"
}

conflict_undo() {
  local service="$1"
  if [[ -n "$service" ]]; then
    /usr/sbin/networksetup -setwebproxystate "$service" off >/dev/null 2>&1 || true
  fi
  /sbin/route -n delete -net "$CONFLICT_NET" >/dev/null 2>&1 || true
  kill_pidfile "${WORK}/state/conflict-utun.pid" probes.py
  kill_pidfile "${WORK}/state/conflict-proxy.pid" probes.py
  rm -f "${WORK}/state/conflict-service"
}

# Another VPN or proxy in the way: a second utun holding a public /8 and a
# live system web proxy, both opened by a probe process the way Clash's TUN
# and system-proxy modes do. The helper must name both in status_read (the
# owner of the proxy listener is read from lsof), leave the proxy setting
# alone (it is live, not dead), and drop both once they are gone. Blocking
# WFP sublayers are Windows-only (segue-matrix.ps1).
row_conflicts() {
  local name=other-vpn-conflicts service utun evidence
  if dry; then
    plan /usr/bin/python3 "$PROBES" utun "${WORK}/state/conflict-utun"
    priv /sbin/ifconfig '<utunN>' inet 198.18.250.1 198.18.250.2 up
    priv /sbin/route -n add -net "$CONFLICT_NET" -interface '<utunN>'
    plan /usr/bin/python3 "$PROBES" serve 127.0.0.1 "$CONFLICT_PROXY_PORT" proxy-ok
    priv /usr/sbin/networksetup -setwebproxy '<primary-service>' 127.0.0.1 "$CONFLICT_PROXY_PORT"
    plan /usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock '<status_read: conflicts>'
    record "$name" DRY-RUN "PASS when status_read lists conflict kind=tun_route detail=<utunN> and kind=system_proxy with an owner for 127.0.0.1:${CONFLICT_PROXY_PORT}, the web proxy is still enabled after the scan (a live listener is never turned off), and both conflicts are gone after the utun closes and the proxy is turned off."
    return 0
  fi
  service=$(/usr/bin/python3 "$PROBES" primary-service 2>/dev/null || true)
  if [[ -z "$service" ]]; then
    record "$name" FAIL "no network service holds the default route"
    return 0
  fi
  printf '%s\n' "$service" > "${WORK}/state/conflict-service"
  rm -f "${WORK}/state/conflict-utun"
  start_bg "${WORK}/state/conflict-utun.pid" /usr/bin/python3 "$PROBES" utun "${WORK}/state/conflict-utun"
  wait_until 5 test -s "${WORK}/state/conflict-utun" || true
  utun=$(cat "${WORK}/state/conflict-utun" 2>/dev/null || true)
  if [[ -z "$utun" ]]; then
    conflict_undo "$service"
    record "$name" FAIL "could not open a second utun
$(tail -5 "${WORK}/logs/conflict-utun.pid.log" 2>/dev/null)"
    return 0
  fi
  /sbin/ifconfig "$utun" inet 198.18.250.1 198.18.250.2 up >/dev/null 2>&1 || true
  /sbin/route -n add -net "$CONFLICT_NET" -interface "$utun" >/dev/null 2>&1 || true
  start_bg "${WORK}/state/conflict-proxy.pid" /usr/bin/python3 "$PROBES" serve 127.0.0.1 "$CONFLICT_PROXY_PORT" proxy-ok
  sleep 0.5
  /usr/sbin/networksetup -setwebproxy "$service" 127.0.0.1 "$CONFLICT_PROXY_PORT" >/dev/null 2>&1 || true
  # The helper caches a scan for 10 s.
  local seen_ok=no still_on cleared=no routes
  routes=$(/usr/sbin/netstat -rn -f inet | grep -E "^11 |^11/8" || true)
  if wait_until 20 conflicts_seen "$utun"; then seen_ok=yes; fi
  still_on=$(/usr/sbin/networksetup -getwebproxy "$service" 2>/dev/null | grep '^Enabled' || true)
  conflict_undo "$service"
  if wait_until 20 conflicts_clear "$utun"; then cleared=yes; fi
  evidence="service:${service} utun:${utun}
route:${routes}
seen:${seen_ok} proxy-after-scan:${still_on} cleared:${cleared}
--- scan while present ---
$(cat "${WORK}/state/conflicts.txt" 2>/dev/null)
--- scan after ---
$(cat "${WORK}/state/conflicts-after.txt" 2>/dev/null)"
  if [[ "$seen_ok" == yes && "$still_on" == "Enabled: Yes" && "$cleared" == yes ]]; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence"
  fi
}

# ---- outages ---------------------------------------------------------------
# Each row takes something away for a while and gives it back. Nothing here
# talks to the helper after that: the session has to come back by itself, and
# the armed name must not resolve to a real address in between.

FLOW_PORT=8081

outage_fake_ip() {
  local dns
  dns=$(/usr/bin/python3 "$PROBES" dns 127.0.0.1 "$KERNEL_DNS_PORT" "www.${FIXTURE_SUFFIX}" 2>&1 || true)
  dns="${dns#*answers=}"
  dns="${dns%%,*}"
  printf '%s\n' "$dns" | grep -E '^198\.1[89]\.'
}

# A new connection through the tunnel reaches the AI host.
outage_flow_works() {
  local ip
  ip=$(outage_fake_ip) || return 1
  /usr/bin/python3 "$FLOW" watch "$ip" "$FLOW_PORT" 2 >/dev/null 2>&1
}

outage_setup() {
  # Rows before this one remove the lo0 alias.
  if ! /sbin/ifconfig lo0 | grep -qF "inet ${FIXTURE_HOST} "; then
    /sbin/ifconfig lo0 alias "$FIXTURE_HOST" netmask 255.255.255.0 || return 1
  fi
  if ! /usr/bin/pgrep -f "flow.py serve ${FIXTURE_HOST}" >/dev/null 2>&1; then
    start_bg "${WORK}/state/flow.pid" /usr/bin/python3 "$FLOW" serve "$FIXTURE_HOST" "$FLOW_PORT"
    sleep 1
  fi
  row_wait_kernel_up && wait_until 20 outage_flow_works
}

outage_leak_watch() {
  while [[ ! -f "${WORK}/state/outage.done" ]]; do
    if resolve_has_real "$(system_resolve "www.${FIXTURE_SUFFIX}")"; then
      printf 'real address at %s\n' "$(date +%T)" >> "${WORK}/state/outage.leaks"
    fi
    sleep 1
  done
}

outage_begin() {
  case "$1" in
    relay) kill_pidfile "${WORK}/state/relay.pid" segue-relay ;;
    network|start)
      kill_pidfile "${WORK}/state/relay.pid" segue-relay
      /sbin/ifconfig "$2" down
      if [[ "$1" == start ]]; then
        # What a boot or a crash before Wi-Fi is up looks like.
        /usr/bin/pkill -KILL -x segue-kernel || true
      fi
      ;;
  esac
}

outage_end() {
  if [[ "$1" != relay ]]; then
    /sbin/ifconfig "$2" up
    wait_until 30 /sbin/route -n get default >/dev/null 2>&1 || true
  fi
  start_relay
}

# outage_row <row> <relay|network|start> <seconds away> <seconds to recover>
outage_row() {
  local name="$1" kind="$2" away="$3" limit="$4" nic ip watch before began took=never
  if dry; then
    record "$name" DRY-RUN "take away: ${kind}, ${away} s. PASS when, with no command to the helper, a new AI connection works within ${limit} s of its return and the armed name never had a real address."
    return 0
  fi
  if ! outage_setup; then
    blocked_fail "$name" "no working AI connection before the outage
$(helper_kernel_status)"
    return 0
  fi
  nic=$(/sbin/route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')
  ip=$(outage_fake_ip)
  before=$(helper_kernel_status | sed -n 's/^kernel_pid=//p')
  rm -f "${WORK}/state/outage.done" "${WORK}/state/outage.leaks"
  outage_leak_watch &
  watch="${WORK}/state/outage.watch"
  /usr/bin/python3 "$FLOW" watch "$ip" "$FLOW_PORT" "$((away + 30))" >"$watch" 2>&1 &
  local watch_pid=$!
  sleep 3
  outage_begin "$kind" "$nic"
  sleep "$away"
  local down
  down=$(helper_kernel_status | grep -E '^(kernel_state|kernel_last_exit|dns_mode|ai_layer)=' | tr '\n' ' ')
  outage_end "$kind" "$nic"
  began=$(date +%s)
  while [[ $(($(date +%s) - began)) -lt "$limit" ]]; do
    if kernel_posture_connected && outage_flow_works; then
      took=$(($(date +%s) - began))
      break
    fi
    sleep 1
  done
  wait "$watch_pid" 2>/dev/null
  touch "${WORK}/state/outage.done"
  flush_resolver_cache
  local ordinary leaks evidence
  ordinary=$(system_resolve example.com)
  leaks=$(cat "${WORK}/state/outage.leaks" 2>/dev/null || true)
  evidence="away=${away}s recovered_after=${took}s kernel_pid ${before} -> $(helper_kernel_status | sed -n 's/^kernel_pid=//p')
at the end of the outage: ${down}
open connection: $(tr '\n' ' ' <"$watch")
leaks: ${leaks:-none}
example.com: $(printf '%s' "$ordinary" | tr '\n' ' ')"
  if [[ "$took" != never && -z "$leaks" ]] && resolve_has_any "$ordinary"; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence
$(helper_kernel_status)
$(log_tail "${WORK}/logs/kernel.log")"
  fi
}

row_outage_short() { outage_row outage-relay-5s relay 5 15; }
# Past the watchdog's 12 s: the helper stops the kernel and retries after 30 s.
row_outage_long() { outage_row outage-relay-30s relay 30 60; }
row_outage_network() { outage_row outage-network-25s network 25 60; }
row_outage_start() { outage_row outage-start-without-network start 40 60; }

row_idle() {
  local name=idle-200s ip before after out
  if dry; then
    record "$name" DRY-RUN "one silent AI connection for 200 s still answers, and the kernel is the same process."
    return 0
  fi
  if ! outage_setup; then
    blocked_fail "$name" "no working AI connection"
    return 0
  fi
  ip=$(outage_fake_ip)
  before=$(helper_kernel_status | sed -n 's/^kernel_pid=//p')
  if out=$(/usr/bin/python3 "$FLOW" idle "$ip" "$FLOW_PORT" 200 2>&1); then out="$out
result=ok"; fi
  after=$(helper_kernel_status | sed -n 's/^kernel_pid=//p')
  if printf '%s\n' "$out" | grep -qx 'result=ok' && [[ "$before" == "$after" ]]; then
    record "$name" PASS "$out"
  else
    record "$name" FAIL "$out
kernel_pid ${before} -> ${after}
$(log_tail "${WORK}/logs/kernel.log")"
  fi
}

kernel_pid_now() { helper_kernel_status | sed -n 's/^kernel_pid=//p'; }

bounce_relay() {
  kill_pidfile "${WORK}/state/relay.pid" segue-relay
  sleep "$1"
  start_relay
}

# cut_open_stream <seconds>: takes the relay away under an AI stream that then
# stays open that long. A kernel with no session does not notice that its relay
# is gone, and has nothing to reconnect; it needs a few seconds to be sure.
cut_open_stream() {
  /usr/bin/python3 "$FLOW" watch "$(outage_fake_ip)" "$FLOW_PORT" "$(($1 + 3))" >/dev/null 2>&1 &
  sleep 3
  kill_pidfile "${WORK}/state/relay.pid" segue-relay
}

# The relay is away 8 s and nothing on this machine asks for a new AI flow: the
# helper itself has to bring the session back, before the 12 s watchdog.
row_outage_quiet() {
  local name=outage-quiet-8s before began took=never evidence noticed=yes
  if dry; then
    record "$name" DRY-RUN "relay away 8 s under an AI stream, with no new AI traffic after it. PASS when the kernel is connected within 15 s of its return and is the same process."
    return 0
  fi
  if ! outage_setup; then
    blocked_fail "$name" "no working AI connection"
    return 0
  fi
  before=$(kernel_pid_now)
  cut_open_stream 6
  sleep 8
  kernel_posture_connected && noticed=no
  start_relay
  began=$(date +%s)
  wait_until 15 kernel_posture_connected && took=$(($(date +%s) - began))
  evidence="noticed=${noticed} connected_after=${took}s kernel_pid ${before} -> $(kernel_pid_now)"
  if [[ "$noticed" == yes && "$took" != never && "$(kernel_pid_now)" == "$before" ]]; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence
$(helper_kernel_status)
$(log_tail "${WORK}/logs/kernel.log")"
  fi
}

# ---- device ticket ---------------------------------------------------------

new_ticket() {
  "${RELAY_DST}" issue-ticket --key "${WORK}/state/relay.key" --key-id 1 --device 7 --classes ai,overseas --ttl "$1" \
    > "${WORK}/state/device.ticket"
}

# The files as installed, with a new 24 h ticket and the given policy.
install_renewed() {
  new_ticket 86400 || return 1
  /usr/bin/python3 "$PROBES" install-bundle /var/run/segue/service.sock "$SUPPORT" \
    "${WORK}/state/device.ticket" "$1" 2>&1
}

replaced_and_works() {
  local pid
  pid=$(kernel_pid_now)
  [[ -n "$pid" && "$pid" != "$1" ]] && kernel_posture_connected && outage_flow_works
}

# A new kernel that knows only a ticket of $1 seconds.
start_short_ticket() {
  local old
  old=$(kernel_pid_now)
  new_ticket "$1" && put_ticket || return 1
  /usr/bin/pkill -KILL -x segue-kernel || true
  wait_until 30 replaced_and_works "$old"
}

row_ticket_live() {
  local name=ticket-renewed-live ip before expires reply ok=1 why="" ai web ai_ok=no web_ok=no
  if dry; then
    record "$name" DRY-RUN "a 75 s ticket is renewed by an install_bundle in which only the ticket is new. PASS when an AI stream and an ordinary connection stay open, the kernel is the same process, and new AI connections and a new relay session work after the old ticket ran out."
    return 0
  fi
  if ! outage_setup; then
    blocked_fail "$name" "no working AI connection"
    return 0
  fi
  expires=$(($(date +%s) + 75))
  if ! start_short_ticket 75; then
    record "$name" FAIL "no AI connection with the short ticket
$(helper_kernel_status)
$(log_tail "${WORK}/logs/kernel.log")"
    return 0
  fi
  before=$(kernel_pid_now)
  ip=$(outage_fake_ip)
  /usr/bin/python3 "$FLOW" watch "$ip" "$FLOW_PORT" 90 >"${WORK}/state/ticket.ai" 2>&1 &
  ai=$!
  /usr/bin/python3 "$FLOW" web example.com 80 30 >"${WORK}/state/ticket.web" 2>&1 &
  web=$!
  sleep 6
  reply=$(install_renewed "${SUPPORT}/policy.bundle")
  [[ $(date +%s) -lt "$expires" ]] || why="${why} the old ticket ran out before the renewal."
  printf '%s\n' "$reply" | grep -q '"kind"[[:space:]]*:[[:space:]]*"status"' || why="${why} install_bundle was refused."
  outage_flow_works || why="${why} no new AI connection right after the renewal."
  wait "$web" && web_ok=yes
  wait "$ai" && ai_ok=yes
  [[ "$ai_ok" == yes ]] || why="${why} the AI stream was cut."
  [[ "$web_ok" == yes ]] || why="${why} the ordinary connection was cut."
  [[ $(date +%s) -gt "$expires" ]] || why="${why} the old ticket is still valid."
  outage_flow_works || why="${why} no new AI connection after the old ticket ran out."
  # A new relay has no session of ours, so this one is opened with the ticket.
  bounce_relay 2
  wait_until 15 outage_flow_works || why="${why} the renewed ticket opened no new session."
  [[ "$(kernel_pid_now)" == "$before" ]] || why="${why} the kernel was replaced."
  [[ -z "$why" ]] || ok=0
  local evidence="why:${why}
kernel_pid ${before} -> $(kernel_pid_now)
AI stream: $(tr '\n' ' ' <"${WORK}/state/ticket.ai")
ordinary: $(tr '\n' ' ' <"${WORK}/state/ticket.web")"
  if [[ "$ok" == 1 ]]; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence
reply: ${reply}
$(helper_kernel_status)
$(log_tail "${WORK}/logs/kernel.log")"
  fi
}

# The control for the row above: the relay does refuse an expired ticket, and
# a renewal ends that too.
row_ticket_expired() {
  local name=ticket-expired-then-renewed expires during reply began took=never
  if dry; then
    record "$name" DRY-RUN "a 40 s ticket runs out and the relay restarts. PASS when no AI connection works until an install_bundle with a new ticket, and then one works within 30 s."
    return 0
  fi
  if ! outage_setup; then
    blocked_fail "$name" "no working AI connection"
    return 0
  fi
  expires=$(($(date +%s) + 40))
  if ! start_short_ticket 40; then
    record "$name" FAIL "no AI connection with the short ticket
$(helper_kernel_status)"
    return 0
  fi
  while [[ $(date +%s) -le $((expires + 1)) ]]; do sleep 1; done
  bounce_relay 1
  if wait_until 8 outage_flow_works; then
    record "$name" FAIL "an expired ticket opened a new session"
    return 0
  fi
  during=$(helper_kernel_status | grep -E '^(kernel_state|kernel_pid|ai_layer)=' | tr '\n' ' ')
  reply=$(install_renewed "${SUPPORT}/policy.bundle")
  began=$(date +%s)
  wait_until 30 outage_flow_works && took=$(($(date +%s) - began))
  if [[ "$took" != never ]]; then
    record "$name" PASS "refused while expired: ${during}; back ${took} s after the renewal, kernel_pid $(kernel_pid_now)"
  else
    record "$name" FAIL "expired: ${during}
reply: ${reply}
$(helper_kernel_status)
$(log_tail "${WORK}/logs/kernel.log")"
  fi
}

row_policy_change() {
  local name=policy-change-restarts-kernel before reply
  if dry; then
    record "$name" DRY-RUN "install_bundle with policy version 2. PASS when a new kernel process carries AI connections."
    return 0
  fi
  if ! outage_setup; then
    blocked_fail "$name" "no working AI connection"
    return 0
  fi
  before=$(kernel_pid_now)
  sed 's/"version":1/"version":2/' "${WORK}/state/policy-body.json" > "${WORK}/state/policy-body-2.json"
  "${KERNEL_DST}" sign-bundle --key "${WORK}/state/policy.key" --key-id 1 "${WORK}/state/policy-body-2.json" > "${WORK}/state/policy-2.bundle"
  reply=$(install_renewed "${WORK}/state/policy-2.bundle")
  if wait_until 45 replaced_and_works "$before"; then
    record "$name" PASS "kernel_pid ${before} -> $(kernel_pid_now)"
  else
    record "$name" FAIL "kernel_pid ${before} -> $(kernel_pid_now)
reply: ${reply}
$(helper_kernel_status)
$(log_tail "${WORK}/logs/kernel.log")"
  fi
}

# The helper asks a reconnecting kernel to connect every second. A disconnect
# in that state must win, and stay so when the relay is back.
row_disconnect_reconnecting() {
  local name=disconnect-while-reconnecting gen during reply after why=""
  if dry; then
    record "$name" DRY-RUN "relay away, disarm 6 s later, relay back. PASS when 20 s later nothing is armed and no kernel runs. The row arms again for the next one."
    return 0
  fi
  if ! outage_setup; then
    blocked_fail "$name" "no working AI connection"
    return 0
  fi
  gen=$(helper_kernel_status | sed -n 's/^generation=//p')
  cut_open_stream 15
  sleep 6
  kernel_posture_connected && why="${why} the kernel did not notice the outage."
  during=$(helper_kernel_status | tr '\n' ' ')
  reply=$(/usr/bin/python3 "$PROBES" helper /var/run/segue/service.sock \
    "{\"version\":1,\"kind\":\"disarm\",\"disarm\":{\"schemaVersion\":1,\"generation\":$((gen + 1)),\"intent\":\"user_disconnect\"}}" 2>&1)
  start_relay
  sleep 20
  after=$(helper_kernel_status | tr '\n' ' ')
  intent_is_armed && why="${why} armed again."
  /usr/bin/pgrep -x segue-kernel >/dev/null 2>&1 && why="${why} a kernel runs."
  ARM_GENERATION=$((gen + 2))
  # The arm starts a kernel first and can answer after the probe's 2 s.
  socket_arm >/dev/null || true
  wait_until 30 helper_kernel_up && intent_is_armed || why="${why} no kernel after arming again."
  local evidence="why:${why}
during: ${during}
disarm reply: ${reply}
20 s later: ${after}"
  if [[ -z "$why" ]]; then
    record "$name" PASS "$evidence"
  else
    record "$name" FAIL "$evidence"
  fi
}

request_reboot() {
  cat <<EOF
REBOOT_REQUEST expect=${1}
The orchestrator should reboot this VM now. This script does not reboot.
Then, as root, with SEGUE_VM_MATRIX=throwaway:
  bash ${SCRIPT_PATH} --phase post-reboot --expect ${1} --work-dir ${WORK} --json ${WORK}/vm-ailock-matrix-post-reboot-${1}.json
Copy the JSON out before this volume is reused or destroyed.
EOF
}

run_pre() {
  prepare_tree || return 1
  # Snapshot pf.conf (the arm must leave it unchanged) and DNS.
  backup_pf || return 1
  save_dns || return 1
  install_daemons || return 1
  if [[ "$EXPECT" == "armed" ]]; then
    arm_helper || return 1
  else
    clear_for_boot || return 1
  fi
  if dry; then
    request_reboot "$EXPECT"
    return 0
  fi
  if [[ "$EXPECT" == "armed" ]]; then
    if ! resolver_present || ! anchor_has_fixture; then
      record reboot-armed FAIL "pre-reboot: resolver or fixture anchor missing"
      return 1
    fi
    printf 'armed\n' > "${WORK}/state/reboot-expect"
    record reboot-armed PREPARED "intent armed; ${RESOLVER_FILE} present; anchor has ${FIXTURE_CIDR}. Waiting for reboot."
  else
    if resolver_present || anchor_has_fixture; then
      record reboot-clear FAIL "pre-reboot: resolver or fixture block still present after clear"
      return 1
    fi
    printf 'clear\n' > "${WORK}/state/reboot-expect"
    record reboot-clear PREPARED "intent clear; resolver absent; anchor has no fixture block. Waiting for reboot."
  fi
  request_reboot "$EXPECT"
  SKIP_CLEANUP=1
}

run_post() {
  local name="reboot-${EXPECT}"
  if dry; then
    flush_resolver_cache || true
    system_resolve "www.${FIXTURE_SUFFIX}" || true
    priv /sbin/pfctl -a "$ANCHOR" -sr
    priv /sbin/pfctl -sr
    plan /bin/cat "$RESOLVER_FILE"
    plan /bin/cat "$INTENT"
    note "armed: resolver file and fixture block are back, main rules call anchor \"${PARENT_ANCHOR}\", rules have no block drop all. System resolver is recorded (getaddrinfo/dscacheutil); a real address for the armed name is a leak but reboot pass/fail stays on the file and the anchor."
    note "clear: resolver file absent, anchor has no fixture block, intent is not armed"
    return 0
  fi
  local rules leak main intent sys_ai
  if [[ "$EXPECT" == "armed" ]]; then
    wait_until 45 helper_running || true
    wait_until 20 resolver_present || true
    wait_until 20 anchor_has_fixture || true
  else
    wait_until 45 helper_running || true
    sleep 2
  fi
  rules=$(/sbin/pfctl -a "$ANCHOR" -sr 2>&1 || true)
  leak=$(printf '%s\n' "$rules" | /usr/bin/python3 "$PROBES" leak-rules "$PRODUCT_LIST" || true)
  main=$(/sbin/pfctl -sr 2>&1 || true)
  intent=$(cat "$INTENT" 2>/dev/null || printf 'missing\n')
  flush_resolver_cache
  sys_ai=$(system_resolve "www.${FIXTURE_SUFFIX}")
  local evidence="intent:${intent}
leak:${leak}
resolver_present=$(resolver_present && echo yes || echo no)
--- system resolver ---
${sys_ai}
--- anchor ---
${rules}
--- main ---
${main}"
  if [[ "$EXPECT" == "armed" ]]; then
    if resolve_has_real "$sys_ai"; then
      record "$name" FAIL "armed name resolved to a real address after reboot
${evidence}"
      return 0
    fi
    if resolver_present && anchor_has_fixture && printf '%s\n' "$leak" | grep -q 'ok=yes' && printf '%s\n' "$main" | grep -F "anchor \"${PARENT_ANCHOR}\"" >/dev/null && printf '%s\n' "$intent" | grep -q '"armed":true'; then
      record "$name" PASS "$evidence"
    else
      record "$name" FAIL "$evidence"
    fi
  else
    if ! resolver_present && ! anchor_has_fixture && ! printf '%s\n' "$intent" | grep -q '"armed":true'; then
      record "$name" PASS "$evidence"
    else
      record "$name" FAIL "$evidence"
    fi
  fi
}

# One row's time budget, in seconds. A hung row (a stuck probe, a command
# missing its own timeout) is killed and recorded FAIL so it cannot eat the
# run; the rows after it still run. 120 rather than 90 because kill-helper
# legitimately holds ~85 s of waits and digs on a slow volume.
: "${ROW_BUDGET:=120}"

# Run one row under its budget. The row records its own PASS/FAIL; if it is
# still alive when the budget ends it is killed with its children and, if it
# never recorded, recorded FAIL for the timeout. Nothing here can skip a
# later row, and the EXIT-trap cleanup still runs after the last one.
run_row() {
  local name="$1" func="$2" pid waited grace
  if ! dry && seen "$name"; then
    return 0
  fi
  if dry; then
    "$func"
    return 0
  fi
  ( "$func" ) &
  pid=$!
  waited=0
  while kill -0 "$pid" 2>/dev/null; do
    if [[ "$waited" -ge "$ROW_BUDGET" ]]; then
      printf '\nrow %s: %ss budget spent, killing it\n' "$name" "$ROW_BUDGET"
      /usr/bin/pkill -TERM -P "$pid" . >/dev/null 2>&1 || true
      kill -TERM "$pid" 2>/dev/null || true
      grace=0
      while kill -0 "$pid" 2>/dev/null && [[ "$grace" -lt 10 ]]; do
        sleep 0.5
        grace=$((grace + 1))
      done
      if kill -0 "$pid" 2>/dev/null; then
        /usr/bin/pkill -KILL -P "$pid" . >/dev/null 2>&1 || true
        kill -KILL "$pid" 2>/dev/null || true
        # No wait here: an unkillable row must not hang the harness too.
        sleep 1
      fi
      if [[ ! -f "${WORK}/state/rows/${name}" ]]; then
        record "$name" FAIL "row was still running ${ROW_BUDGET}s after it started, so the harness killed it (a hung probe or a command without its own timeout in this row)"
      fi
      mark_seen "$name"
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done
  wait "$pid" 2>/dev/null || true
  mark_seen "$name"
}

run_all() {
  plan_fail_probes
  # Row markers are per-run: a stale file from an earlier run on this work
  # dir must not make run_row treat a hung row as already recorded.
  if ! dry; then
    rm -rf "${WORK}/state/rows" 2>/dev/null || true
  fi
  if ! prepare_tree; then
    record build FAIL "fetch or build failed; see ${WORK}/logs"
    skip_pending "binaries are missing: the build failed (see ${WORK}/logs)"
    return 0
  fi
  backup_pf || true
  save_dns || true
  if ! install_daemons; then
    record install FAIL "helper install failed"
    skip_pending "binaries are missing: the helper could not be installed"
    return 0
  fi
  start_bg "${WORK}/state/loopback.pid" /usr/bin/python3 "$PROBES" serve 127.0.0.1 "$LOOPBACK_PORT" non-ai-ok
  # An arm failure no longer ends the run. The row is FAIL with its step
  # dump, then every remaining non-reboot row still runs best-effort:
  # each retries its own preconditions and records PASS/FAIL on its own
  # evidence, with blocked_by=<arm step> when the precondition never came
  # true. SKIP stays reserved for a missing binary and, in the entry
  # script, for reboot rows on a Satellite.
  if ! arm_helper; then
    record armed-kernel-not-running FAIL "helper did not arm (step ${ARM_FAIL_STEP:-unknown})
${ARM_FAIL_DUMP}
$(log_tail "$HELPER_ERR_LOG")"
    ARM_BLOCK="${ARM_FAIL_STEP:-unknown}"
    note "arm failed; the rows below still run best-effort, each retrying its own preconditions"
  else
    ARM_BLOCK=""
  fi
  run_row connected row_connected
  # Longer than other rows: they wait out the retry delay or an idle spell.
  local budget="$ROW_BUDGET"
  ROW_BUDGET=300
  run_row outage-relay-5s row_outage_short
  run_row outage-relay-30s row_outage_long
  run_row outage-network-25s row_outage_network
  run_row outage-start-without-network row_outage_start
  run_row idle-200s row_idle
  run_row outage-quiet-8s row_outage_quiet
  run_row ticket-renewed-live row_ticket_live
  run_row ticket-expired-then-renewed row_ticket_expired
  run_row policy-change-restarts-kernel row_policy_change
  ROW_BUDGET="$budget"
  run_row kill-kernel row_kill_kernel
  run_row armed-kernel-not-running row_armed
  run_row kill-helper row_kill_helper
  # Leak while the anchor is still armed. Restore flushes it.
  run_row expected-leak-doh-quic row_leak
  run_row other-vpn-conflicts row_conflicts
  run_row disconnect-while-reconnecting row_disconnect_reconnecting
  run_row restore-via-release-daemon row_restore
  # Cleanup is unconditional: it is the EXIT trap in the entry script, and
  # nothing above returns past a failure.
}

print_cleanup() {
  printf '\nPLAN cleanup on exit (not run after a successful pre-reboot)\n'
  priv /bin/bash "${APP_SRC:-<app-src>}/apps/macos/scripts/install-helper.sh" --uninstall
  note "--uninstall boots out both daemons, removes the plists, allowed-uid and every bin/<build> with the current symlink, and flushes ${ANCHOR}. ${LOG_DIR} is kept."
  priv /bin/rm -rf "${WORK:?}/bin"
  priv /sbin/pfctl -a "$ANCHOR" -F all
  note "pf.conf is restored and reloaded only if it no longer matches the snapshot (the helper must not edit it)."
  plan /usr/bin/cmp -s /etc/pf.conf "${WORK}/state/pf.conf.bak"
  priv /bin/rm -f "$RESOLVER_FILE" "$INTENT" "$FIXTURE_LIST" "${SUPPORT}/kernel.json" "${SUPPORT}/policy.bundle" "${SUPPORT}/dns-snapshot.json"
  priv /bin/rm -rf "${SUPPORT}/kernel"
  priv /sbin/ifconfig lo0 -alias "$FIXTURE_HOST"
  priv /sbin/ifconfig lo0 -alias "$LEAK_HOST"
  if exit_via_alias; then
    priv /sbin/ifconfig "${CARRIER_IFACE:-<physical-iface>}" -alias "$CARRIER_HOST"
    priv /sbin/route -n delete -host "$CARRIER_HOST"
  fi
  note "remove the segue-vm-matrix line from /etc/hosts"
  restore_dns
  note "install-helper.sh --uninstall releases the helper's pfctl -E reference (pf.reference)"
  priv /bin/kill -TERM '<kernel-pid>'
  priv /bin/kill -TERM '<fixture-server-pid>'
  priv /bin/kill -TERM '<relay-pid>'
  if exit_via_alias; then
    priv /bin/kill -TERM '<carrier-pid>'
  fi
  priv /bin/kill -TERM '<ai-host-pid>'
  priv /bin/kill -TERM '<leak-tcp-pid>'
  priv /bin/kill -TERM '<leak-udp-pid>'
}

cleanup() {
  if [[ "$CLEANED" == 1 || "$SKIP_CLEANUP" == 1 ]]; then
    return 0
  fi
  CLEANED=1
  if dry; then
    print_cleanup
    return 0
  fi
  set +e
  printf '\ncleanup: daemons, anchor, resolver file, DNS, alias\n'
  kill_pidfile "${WORK}/state/kernel.pid" segue-kernel
  kill_pidfile "${WORK}/state/fixture.pid" segue
  kill_pidfile "${WORK}/state/relay.pid" segue-relay
  kill_pidfile "${WORK}/state/carrier.pid" probes.py
  kill_pidfile "${WORK}/state/ai-host.pid" probes.py
  kill_pidfile "${WORK}/state/loopback.pid" probes.py
  kill_pidfile "${WORK}/state/leak-tcp.pid" probes.py
  kill_pidfile "${WORK}/state/leak-udp.pid" probes.py
  kill_pidfile "${WORK}/state/flow.pid" flow.py
  if [[ -f "${WORK}/state/conflict-service" ]]; then
    conflict_undo "$(cat "${WORK}/state/conflict-service")"
  fi
  if [[ -n "${APP_SRC:-}" && -f "${APP_SRC}/apps/macos/scripts/install-helper.sh" ]]; then
    /bin/bash "${APP_SRC}/apps/macos/scripts/install-helper.sh" --uninstall >/dev/null 2>&1 || true
  else
    /bin/launchctl bootout system "$HELPER_PLIST" >/dev/null 2>&1 || true
    /bin/launchctl bootout system "$RELEASE_PLIST" >/dev/null 2>&1 || true
    /bin/rm -f "$HELPER_PLIST" "$RELEASE_PLIST" "$UID_DST"
    /bin/rm -rf "${SUPPORT:?}/bin"
  fi
  /bin/rm -rf "${WORK:?}/bin"
  /sbin/pfctl -a "$ANCHOR" -F all >/dev/null 2>&1 || true
  if [[ -s "${WORK}/state/pf.conf.bak" ]] && ! pf_conf_untouched; then
    /bin/cp "${WORK}/state/pf.conf.bak" /etc/pf.conf || true
    /sbin/pfctl -f /etc/pf.conf >/dev/null 2>&1 || true
  fi
  /bin/rm -f "$RESOLVER_FILE" "$INTENT" "$FIXTURE_LIST" "${SUPPORT}/kernel.json" "${SUPPORT}/policy.bundle" "${SUPPORT}/dns-snapshot.json"
  /bin/rm -rf "${SUPPORT}/kernel"
  /sbin/ifconfig lo0 -alias "$FIXTURE_HOST" >/dev/null 2>&1 || true
  /sbin/ifconfig lo0 -alias "$LEAK_HOST" >/dev/null 2>&1 || true
  remove_carrier_alias
  hosts_remove
  restore_dns
  /bin/rm -f "${WORK}/state/policy.key" "${WORK}/state/relay.key" "${WORK}/state/device.ticket" "${SUPPORT}/device.ticket"
}

skip_reboot_rows() {
  local why="Satellite is destroyed on reboot; run reboot rows on a Tart VM"
  record reboot-armed SKIP "$why"
  record reboot-clear SKIP "$why"
}

show_reboot_plan() {
  if [[ "${HOST_KIND:-vm}" == "satellite" ]]; then
    note "reboot rows are SKIP on a Satellite"
    skip_reboot_rows
    return 0
  fi
  local saved="$EXPECT"
  EXPECT=armed
  printf '\nPLAN --phase pre-reboot --expect armed\n'
  run_pre || true
  printf '\nPLAN --phase post-reboot --expect armed\n'
  run_post || true
  record reboot-armed DRY-RUN "pre-reboot leaves the helper installed with armed intent and prints REBOOT_REQUEST. post-reboot checks the resolver file and the fixture anchor came back and that the rules are not block drop all. The script never reboots."
  EXPECT=clear
  printf '\nPLAN --phase pre-reboot --expect clear\n'
  run_pre || true
  printf '\nPLAN --phase post-reboot --expect clear\n'
  run_post || true
  record reboot-clear DRY-RUN "pre-reboot clears intent, removes the resolver file, flushes the anchor, and prints REBOOT_REQUEST. post-reboot checks the resolver file is absent and the anchor has no fixture block. The script never reboots."
  EXPECT="$saved"
}
