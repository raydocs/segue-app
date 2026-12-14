#!/usr/bin/env bash
# Segue cloud go-live: one command per machine, driven by values.env.
#
#   ./deploy.sh origin       on the origin VPS (as root): cloud + TLS + backups
#   ./deploy.sh forwarder    on the entry C VPS (as root): TLS forwarder
#   ./deploy.sh cloud-json   on your computer: production cloud.json
#   ./deploy.sh check        anywhere: health of all three entries
#   ./deploy.sh backup       on the origin VPS: take a snapshot now
#
# Reads ./values.env (or VALUES=<path>). Needs Docker with the compose plugin
# on the VPSes; cloud-json needs Node 20+ or Docker.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cmd="${1:-}"
values="${VALUES:-$here/values.env}"
read -r -a docker_cmd <<<"${DOCKER:-docker}"

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }

[[ -n "$cmd" ]] || die "usage: deploy.sh <origin|forwarder|cloud-json|check|backup>"
[[ -f "$values" ]] || die "missing $values (copy values.env.example to values.env and fill it in)"
set -a
# shellcheck disable=SC1090
. "$values"
set +a
# Test knob: extra curl flags for local certificates (test/smoke.sh passes -k).
read -r -a curl_opts <<<"${CURL_OPTS:-}"

SEGUE_ETC="${SEGUE_ETC:-/etc/segue-cloud}"
SEGUE_DATA="${SEGUE_DATA:-/var/lib/segue-cloud/data}"
SEGUE_BACKUPS="${SEGUE_BACKUPS:-/var/lib/segue-cloud/backups}"
SEGUE_DOWNLOADS="${SEGUE_DOWNLOADS:-/var/lib/segue-cloud/downloads}"
HTTP_PORT="${HTTP_PORT:-80}"
HTTPS_PORT="${HTTPS_PORT:-443}"
ORIGIN_NET_SUBNET="${ORIGIN_NET_SUBNET:-172.28.73.0/24}"
CONTAINER_UID=1000 # the `node` user in the origin image

need() { [[ -n "${!1:-}" ]] || die "$values: $1 is empty"; }

check_domain() {
  local name="$1" d="${!1}"
  need "$name"
  [[ "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && "$d" == *.* ]] ||
    die "$name=$d is not a host name (no https://, no path)"
  if [[ "${ALLOW_PLACEHOLDER:-0}" != 1 ]]; then
    case "$d" in
      *.example | *.test | *.invalid | *.localhost) die "$name=$d is still a placeholder" ;;
    esac
  fi
}

# Node for JSON work: the local one, else a Node container.
run_node() {
  if command -v node >/dev/null 2>&1; then
    node "$@"
  else
    "${docker_cmd[@]}" run --rm -i -v "$here:$here:ro" -v "$KEYS_DIR:$KEYS_DIR:ro" -w "$here" \
      node:24-bookworm-slim node "$@"
  fi
}

compose() {
  local dir="$1" envfile="$2"
  shift 2
  "${docker_cmd[@]}" compose --env-file "$envfile" -f "$here/$dir/compose.yaml" "$@"
}

random_secret() {
  local f="$1"
  if [[ ! -s "$f" ]]; then
    (umask 077 && head -c 36 /dev/urandom | base64 | tr '+/' '-_' | tr -d '\n' >"$f")
    info "generated $(basename "$f")"
  fi
}

wait_healthy() {
  local url="$1" host="$2" i
  for i in $(seq 1 40); do
    if curl -fsS --max-time 5 --resolve "$host:$HTTPS_PORT:127.0.0.1" ${curl_opts[@]+"${curl_opts[@]}"} \
      "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 3
  done
  return 1
}

deploy_origin() {
  check_domain DOMAIN_A
  check_domain DOMAIN_B
  need ACME_EMAIL
  need FORWARDER_IPS
  need RESEND_FROM_EMAIL
  need KEYS_DIR
  for f in public-keys.json ticket-1.pkcs8 resend_api_key; do
    [[ -s "$KEYS_DIR/$f" ]] || die "missing $KEYS_DIR/$f"
  done
  for f in "$KEYS_DIR"/catalog-*.pkcs8 "$KEYS_DIR"/policy-*.pkcs8 "$KEYS_DIR"/ticket-2.pkcs8; do
    [[ -e "$f" ]] && echo "warning: $f should stay offline, not on the origin" >&2
  done

  info "checking keys"
  install -d -m 700 "$SEGUE_ETC" "$SEGUE_ETC/secrets"
  install -d -m 750 "$SEGUE_DATA" "$SEGUE_BACKUPS"
  install -d -m 755 "$SEGUE_DOWNLOADS"
  # Public keys must be complete and ticket-1.pkcs8 must be ticket key 1.
  run_node "$here/make-cloud-json.mjs" --api-url https://check.invalid --allow-placeholder \
    --keys "$KEYS_DIR/public-keys.json" >/dev/null
  run_node --input-type=module - "$KEYS_DIR" <<'EOF' | (cd "$SEGUE_ETC/secrets" && umask 077 && cat >split.tsv)
import crypto from 'node:crypto';
import fs from 'node:fs';
const dir = process.argv[2];
const keys = JSON.parse(fs.readFileSync(`${dir}/public-keys.json`, 'utf8'));
const der = Buffer.from(fs.readFileSync(`${dir}/ticket-1.pkcs8`, 'utf8').trim(), 'base64');
const pub = crypto.createPublicKey(crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }));
const raw = pub.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
const one = keys.ticket_public_keys.find((k) => k.key_id === 1);
if (!one || one.public_key !== raw) {
  console.error('ticket-1.pkcs8 does not match ticket_public_keys key_id 1 in public-keys.json');
  process.exit(1);
}
for (const cls of ['catalog', 'policy', 'ticket']) {
  console.log(`${cls}_public_keys.json\t${JSON.stringify(keys[`${cls}_public_keys`])}`);
}
EOF
  (
    cd "$SEGUE_ETC/secrets"
    umask 077
    while IFS=$'\t' read -r name json; do printf '%s\n' "$json" >"$name"; done <split.tsv
    rm -f split.tsv
    cp "$KEYS_DIR/ticket-1.pkcs8" ticket.pkcs8
    cp "$KEYS_DIR/resend_api_key" resend_api_key
  )
  for s in jwt_secret otp_hmac_secret ops_auth_token relay_sync_token; do
    random_secret "$SEGUE_ETC/secrets/$s"
  done
  chmod 600 "$SEGUE_ETC/secrets"/*
  chown -R "$CONTAINER_UID:$CONTAINER_UID" "$SEGUE_ETC/secrets" "$SEGUE_DATA" "$SEGUE_BACKUPS" "$SEGUE_DOWNLOADS" 2>/dev/null ||
    [[ "$(id -u)" == "$CONTAINER_UID" ]] || die "run as root (chown of secrets and data failed)"

  info "building trusted proxy list"
  local cf
  if cf="$( (curl -fsS --max-time 10 https://www.cloudflare.com/ips-v4/ && echo &&
    curl -fsS --max-time 10 https://www.cloudflare.com/ips-v6/) 2>/dev/null)" && [[ -n "$cf" ]]; then
    :
  else
    echo "warning: could not fetch Cloudflare ranges; using cloudflare-ips.txt" >&2
    cf="$(grep -v '^#' "$here/cloudflare-ips.txt")"
  fi
  local trusted
  trusted="$(echo $cf $FORWARDER_IPS | tr -s ' \n' ' ')"

  # The download page links every entry, so a tester can switch when one is slow.
  local entries="https://$DOMAIN_A,https://$DOMAIN_B"
  [[ -n "${DOMAIN_C:-}" ]] && entries="$entries,https://$DOMAIN_C"
  local s=/run/segue/secrets
  cat >"$SEGUE_ETC/cloud.env" <<EOF
HOST=0.0.0.0
PORT=8787
SQLITE_DB_PATH=/data/segue-cloud.db
TRUST_PROXY=true
TRUSTED_PROXY_CIDRS=$ORIGIN_NET_SUBNET
JWT_SECRET_FILE=$s/jwt_secret
OTP_HMAC_SECRET_FILE=$s/otp_hmac_secret
TICKET_SIGNING_KEY_PKCS8_FILE=$s/ticket.pkcs8
TICKET_KEY_ID=1
OPS_AUTH_TOKEN_FILE=$s/ops_auth_token
RELAY_SYNC_TOKEN_FILE=$s/relay_sync_token
RESEND_API_KEY_FILE=$s/resend_api_key
RESEND_FROM_EMAIL=$RESEND_FROM_EMAIL
TICKET_PUBLIC_KEYS_JSON_FILE=$s/ticket_public_keys.json
CATALOG_PUBLIC_KEYS_JSON_FILE=$s/catalog_public_keys.json
POLICY_PUBLIC_KEYS_JSON_FILE=$s/policy_public_keys.json
TICKET_TTL_SECS=${TICKET_TTL_SECS:-43200}
ACCESS_TTL_SECS=${ACCESS_TTL_SECS:-900}
REFRESH_TTL_SECS=${REFRESH_TTL_SECS:-2592000}
DOWNLOADS_DIR=/downloads
DOWNLOAD_ENTRIES=$entries
EOF
  local sha
  sha="$(git -C "$here" rev-parse --short HEAD 2>/dev/null || echo dev)"
  cat >"$SEGUE_ETC/compose.env" <<EOF
SEGUE_ETC=$SEGUE_ETC
SEGUE_DATA=$SEGUE_DATA
SEGUE_BACKUPS=$SEGUE_BACKUPS
SEGUE_DOWNLOADS=$SEGUE_DOWNLOADS
BUILD_SHA=$sha
DOMAIN_A=$DOMAIN_A
DOMAIN_B=$DOMAIN_B
ACME_EMAIL=$ACME_EMAIL
TRUSTED_PROXIES=$trusted
HTTP_PORT=$HTTP_PORT
HTTPS_PORT=$HTTPS_PORT
ORIGIN_NET_SUBNET=$ORIGIN_NET_SUBNET
BACKUP_INTERVAL_SECS=${BACKUP_INTERVAL_SECS:-21600}
BACKUP_KEEP_DAYS=${BACKUP_KEEP_DAYS:-14}
CADDY_TEST_GLOBAL=${CADDY_TEST_GLOBAL:-}
EOF
  chmod 600 "$SEGUE_ETC/cloud.env" "$SEGUE_ETC/compose.env"

  info "starting origin ($sha)"
  compose origin "$SEGUE_ETC/compose.env" up -d --build --remove-orphans
  info "waiting for https://$DOMAIN_A/healthz on this machine"
  if wait_healthy "https://$DOMAIN_A:$HTTPS_PORT/healthz" "$DOMAIN_A"; then
    info "origin is up. Ops token: $SEGUE_ETC/secrets/ops_auth_token; relay sync token: $SEGUE_ETC/secrets/relay_sync_token"
  else
    echo "warning: no healthy HTTPS answer yet. If DNS for $DOMAIN_A does not point here yet, the" >&2
    echo "certificate cannot be issued; fix DNS and Caddy retries on its own. Logs:" >&2
    echo "  docker compose -p segue-origin logs caddy cloud" >&2
    exit 1
  fi
}

deploy_forwarder() {
  check_domain DOMAIN_A
  check_domain DOMAIN_C
  need ACME_EMAIL
  install -d -m 700 "$SEGUE_ETC"
  cat >"$SEGUE_ETC/forwarder.env" <<EOF
DOMAIN_C=$DOMAIN_C
ORIGIN_HOST=$DOMAIN_A
ORIGIN_UPSTREAM=${ORIGIN_UPSTREAM:-$DOMAIN_A:443}
ACME_EMAIL=$ACME_EMAIL
HTTP_PORT=$HTTP_PORT
HTTPS_PORT=$HTTPS_PORT
CADDY_TEST_GLOBAL=${CADDY_TEST_GLOBAL:-}
TEST_ONLY_UPSTREAM_TLS=${TEST_ONLY_UPSTREAM_TLS:-}
EOF
  info "starting forwarder for $DOMAIN_C -> ${ORIGIN_UPSTREAM:-$DOMAIN_A:443}"
  compose forwarder "$SEGUE_ETC/forwarder.env" up -d --remove-orphans
  if wait_healthy "https://$DOMAIN_C:$HTTPS_PORT/healthz" "$DOMAIN_C"; then
    info "forwarder is up and reaches the origin"
  else
    echo "warning: https://$DOMAIN_C/healthz is not answering yet (DNS, certificate or origin)." >&2
    echo "  docker compose -p segue-forwarder logs caddy" >&2
    exit 1
  fi
}

make_cloud_json() {
  check_domain DOMAIN_A
  check_domain DOMAIN_B
  check_domain DOMAIN_C
  need KEYS_DIR
  local out="${2:-$PWD/cloud.json}"
  local tmp="$out.tmp"
  mkdir -p "$(dirname "$out")"
  run_node "$here/make-cloud-json.mjs" --keys "$KEYS_DIR/public-keys.json" \
    --api-url "https://$DOMAIN_A" --api-url "https://$DOMAIN_B" --api-url "https://$DOMAIN_C" \
    $([[ "${ALLOW_PLACEHOLDER:-0}" == 1 ]] && echo --allow-placeholder) >"$tmp" || { rm -f "$tmp"; exit 1; }
  mv "$tmp" "$out"
  info "wrote $out (entries: $DOMAIN_A, $DOMAIN_B, $DOMAIN_C)"
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$out"; else sha256sum "$out"; fi
}

check_entries() {
  local rc=0 d
  for name in DOMAIN_A DOMAIN_B DOMAIN_C; do
    d="${!name:-}"
    [[ -n "$d" ]] || continue
    if out="$(curl -fsS --max-time 8 -o /dev/null -w '%{http_code} %{time_total}s %{remote_ip}' \
      ${curl_opts[@]+"${curl_opts[@]}"} ${CHECK_RESOLVE:+--resolve "$d:$HTTPS_PORT:$CHECK_RESOLVE"} \
      "https://$d:$HTTPS_PORT/api/v1/health" 2>&1)"; then
      echo "ok    $name $d  $out"
    else
      echo "FAIL  $name $d  $out"
      rc=1
    fi
  done
  return "$rc"
}

case "$cmd" in
  origin) deploy_origin ;;
  forwarder) deploy_forwarder ;;
  cloud-json) make_cloud_json "$@" ;;
  check) check_entries ;;
  backup) compose origin "$SEGUE_ETC/compose.env" run --rm backup once ;;
  *) die "unknown command: $cmd" ;;
esac
