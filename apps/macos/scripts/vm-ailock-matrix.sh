#!/bin/bash
# AI-lock matrix for a throwaway macOS VM.
# See apps/macos/scripts/vm/README.md and docs/design/macos.md §5.
#
# Refuses unless SEGUE_VM_MATRIX=throwaway. A real run also requires
# kern.hv_vmm_present=1 and root. --dry-run prints every privileged command
# and does not run it. This script never reboots and never calls shutdown.

set -uo pipefail

SCRIPT_PATH="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
VM_DIR="$(cd "$(dirname "$0")" && pwd)/vm"

usage() {
  cat <<EOF
usage: SEGUE_VM_MATRIX=throwaway $SCRIPT_PATH [--dry-run]
       [--phase all|pre-reboot|post-reboot] [--expect armed|clear]
       [--host-kind satellite|vm]
       [--core-rev REV] [--app-rev REV]
       [--core-repo URL] [--app-repo URL]
       [--work-dir DIR] [--json PATH] [--skip-build] [--app Segue.app]
       [--kernel-by-script] [--exit-via loopback|alias]
       [--simulate-arm-fail <step>]

--dry-run prints the plan and exits 0. It still requires
SEGUE_VM_MATRIX=throwaway. A real run also requires a VM
(sysctl kern.hv_vmm_present = 1) and root.

--host-kind satellite skips reboot rows (a Satellite is destroyed on
reboot). --host-kind vm (the default) is a persistent VM such as Tart,
where reboot cycles are separate pre/post phases.

By default arm starts segue-kernel through the helper (it supervises the
child and polls the kernel control API for the utun). --kernel-by-script
is a debug fallback: the script execs the kernel itself and installs no
kernel.json where the helper looks, so the helper's own start attempt
settles config_rejected instead of fighting the script's kernel.

--exit-via is where the kernel's AI exit dials segue-relay (127.0.0.1:17443):
loopback (the default) points the exit straight at the relay on lo0;
alias keeps the 192.0.2.10 forwarder on an alias of the physical NIC for
comparison with older cores that cannot dial loopback from the carrier.

--app <Segue.app> installs that ad-hoc app's own daemons, kernel and
ai-lock.txt through its bundled install-helper.sh at its CFBundleVersion,
instead of the checkout's builds. The fixture tools still come from the
build (add --skip-build to reuse one).

--simulate-arm-fail <step> is dry-run only: the plan behaves as if the
arm died at that step, showing that every row is still planned and
records FAIL with blocked_by=<step> instead of SKIP. A run without
--dry-run refuses this flag (exit 2).

Default JSON: <work-dir>/vm-ailock-matrix-<phase>[-<expect>].json
Default work dir: /var/tmp/segue-vm-matrix
EOF
}

DRY_RUN=0
PHASE=all
EXPECT=
HOST_KIND=vm
CORE_REV=
APP_REV=
CORE_REPO=https://github.com/raydocs/segue-core.git
APP_REPO=https://github.com/raydocs/segue-app.git
WORK=/var/tmp/segue-vm-matrix
JSON=
SKIP_BUILD=0
KERNEL_BY_SCRIPT=0
EXIT_VIA=loopback
SIMULATE_ARM_FAIL=
APP_BUNDLE=

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --phase) PHASE="${2:?}"; shift 2 ;;
    --expect) EXPECT="${2:?}"; shift 2 ;;
    --host-kind) HOST_KIND="${2:?}"; shift 2 ;;
    --core-rev) CORE_REV="${2:?}"; shift 2 ;;
    --app-rev) APP_REV="${2:?}"; shift 2 ;;
    --core-repo) CORE_REPO="${2:?}"; shift 2 ;;
    --app-repo) APP_REPO="${2:?}"; shift 2 ;;
    --work-dir) WORK="${2:?}"; shift 2 ;;
    --json) JSON="${2:?}"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --app) APP_BUNDLE="${2:?}"; shift 2 ;;
    --kernel-by-script) KERNEL_BY_SCRIPT=1; shift ;;
    --exit-via) EXIT_VIA="${2:?}"; shift 2 ;;
    --simulate-arm-fail) SIMULATE_ARM_FAIL="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$EXIT_VIA" in
  loopback|alias) ;;
  *)
    echo "unknown exit-via: $EXIT_VIA (want loopback or alias)" >&2
    exit 2
    ;;
esac

case "$PHASE" in
  all|pre-reboot|post-reboot) ;;
  *)
    echo "unknown phase: $PHASE" >&2
    exit 2
    ;;
esac

case "$HOST_KIND" in
  satellite|vm) ;;
  *)
    echo "unknown host-kind: $HOST_KIND (want satellite or vm)" >&2
    exit 2
    ;;
esac

if [[ -n "$SIMULATE_ARM_FAIL" && "$DRY_RUN" != 1 ]]; then
  echo "refusing: --simulate-arm-fail is for --dry-run only; a real run cannot inject an arm failure." >&2
  exit 2
fi

if [[ "$PHASE" == "pre-reboot" || "$PHASE" == "post-reboot" ]]; then
  case "$EXPECT" in
    armed|clear) ;;
    *)
      echo "--expect armed|clear is required for --phase ${PHASE}" >&2
      exit 2
      ;;
  esac
elif [[ -n "$EXPECT" ]]; then
  echo "--expect is only valid with --phase pre-reboot or post-reboot" >&2
  exit 2
fi

if [[ -z "$JSON" ]]; then
  if [[ -n "$EXPECT" ]]; then
    JSON="${WORK}/vm-ailock-matrix-${PHASE}-${EXPECT}.json"
  else
    JSON="${WORK}/vm-ailock-matrix-${PHASE}.json"
  fi
fi

HV_PRESENT="$(/usr/sbin/sysctl -n kern.hv_vmm_present 2>/dev/null || true)"
if [[ -z "$HV_PRESENT" ]]; then
  HV_PRESENT=unavailable
fi

if [[ "${SEGUE_VM_MATRIX:-}" != "throwaway" ]]; then
  cat >&2 <<EOF
refusing: SEGUE_VM_MATRIX is not set to throwaway.
This script installs LaunchDaemons and changes PF, resolver files, and DNS.
Set SEGUE_VM_MATRIX=throwaway only for a throwaway VM. --dry-run still
requires that variable; it prints the privileged commands and does not run them.
EOF
  exit 2
fi

if [[ "$DRY_RUN" != 1 ]]; then
  if [[ "$HV_PRESENT" != "1" ]]; then
    cat >&2 <<EOF
refusing: this host is not a VM (sysctl kern.hv_vmm_present is ${HV_PRESENT}, need 1).
The matrix loads PF, writes resolver files, and installs LaunchDaemons.
On this Mac, re-run with --dry-run. Inside the throwaway VM, export
SEGUE_VM_MATRIX=throwaway and run as root.
EOF
    exit 2
  fi
  if [[ "$(id -u)" != "0" ]]; then
    echo "refusing: a real run must be root." >&2
    exit 2
  fi
else
  printf 'dry-run: not executing privileged commands (kern.hv_vmm_present=%s)\n' "$HV_PRESENT"
fi

mkdir -p "${WORK}/state" "${WORK}/logs" "${WORK}/src"
# shellcheck source=vm/lib.sh
source "${VM_DIR}/lib.sh"
/usr/bin/python3 "$REPORT" init "$JSON" "$DRY_RUN" "$PHASE" "$HV_PRESENT" "${CORE_REV:-}" "${APP_REV:-}" "$HOST_KIND"

on_exit() {
  local status=$?
  cleanup
  if [[ ! -f "$JSON" ]]; then
    if [[ "$status" != "0" ]]; then
      exit "$status"
    fi
    return
  fi
  local fails
  fails=$(/usr/bin/python3 "$REPORT" fails "$JSON" 2>/dev/null | /usr/bin/tr -cd '0-9')
  if [[ -z "$fails" ]]; then
    fails=0
  fi
  printf '\nSUMMARY fails=%s json=%s\n' "$fails" "$JSON"
  /usr/bin/python3 "$REPORT" dump "$JSON" || true
  # A dry run only plans, but --simulate-arm-fail deliberately plants FAIL
  # rows in the plan JSON; those are not this machine's test result.
  if [[ "$fails" != "0" && "$DRY_RUN" != "1" ]]; then
    exit 1
  fi
  if [[ "$status" != "0" ]]; then
    exit "$status"
  fi
}
trap on_exit EXIT

if [[ "$DRY_RUN" == 1 ]]; then
  if [[ "$HOST_KIND" == "satellite" ]]; then
    note "host-kind satellite: one command, no reboot. Reboot rows are SKIP."
  else
    note "a real run of this process would execute phase ${PHASE} expect=${EXPECT:-n/a}. The plan below is the whole matrix, including both reboot phases."
  fi
  run_all
  show_reboot_plan
  exit 0
fi

if [[ "$PHASE" != "post-reboot" ]]; then
  cleanup
  CLEANED=0
fi

case "$PHASE" in
  all)
    run_all
    if [[ "$HOST_KIND" == "satellite" ]]; then
      skip_reboot_rows
    fi
    ;;
  pre-reboot)
    if [[ "$HOST_KIND" == "satellite" ]]; then
      record "reboot-${EXPECT}" SKIP "Satellite is destroyed on reboot; run reboot rows on a Tart VM"
    elif ! run_pre; then
      if ! seen "reboot-${EXPECT}"; then
        record "reboot-${EXPECT}" FAIL "pre-reboot setup failed"
      fi
      EXIT_CODE=1
    fi
    ;;
  post-reboot)
    if [[ "$HOST_KIND" == "satellite" ]]; then
      record "reboot-${EXPECT}" SKIP "Satellite is destroyed on reboot; run reboot rows on a Tart VM"
    else
      run_post
    fi
    ;;
esac

exit 0
