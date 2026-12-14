#!/usr/bin/env bash
# Local end-to-end check of the go-live kit on one Docker host, with no real
# domains or accounts: keygen-offline.sh, `deploy.sh origin`, `deploy.sh
# forwarder` and `deploy.sh cloud-json` run as written, Caddy uses its local
# CA, and a stand-in for Cloudflare fronts entry B.
#
#   DOCKER="sudo docker" test/smoke.sh [--keep]
#
# Entries on this host: A https://a.segue.test:18443 (origin Caddy),
# B https://b.segue.test:38443 (fake Cloudflare edge -> origin),
# C https://c.segue.test:28443 (forwarder -> origin). --keep leaves them up.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cloud_dir="$(cd "$here/../.." && pwd)"
keep=0
[[ "${1:-}" == "--keep" ]] && keep=1
read -r -a docker_cmd <<<"${DOCKER:-docker}"
work="${SMOKE_DIR:-$(mktemp -d)}"
mkdir -p "$work"
gw=172.17.0.1 # default bridge gateway: how containers reach host ports
fail=0

ok() { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }

cleanup() {
  if [[ "$keep" == 0 ]]; then
    "${docker_cmd[@]}" rm -f segue-fake-cloudflare >/dev/null 2>&1 || true
    "${docker_cmd[@]}" compose -p segue-forwarder down -v >/dev/null 2>&1 || true
    "${docker_cmd[@]}" compose -p segue-origin down -v >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "== keys (keygen-offline.sh)"
"$here/keygen-offline.sh" "$work/keys" >/dev/null
echo "re_test_not_a_real_key" >"$work/keys/resend_api_key"
# The origin gets only what it needs.
mkdir -p "$work/origin-keys"
cp "$work/keys"/{public-keys.json,ticket-1.pkcs8,resend_api_key} "$work/origin-keys/"

common="DOMAIN_A=a.segue.test
DOMAIN_B=b.segue.test
DOMAIN_C=c.segue.test
ACME_EMAIL=ops@segue.test
ALLOW_PLACEHOLDER=1
CADDY_TEST_GLOBAL=local_certs
CURL_OPTS=-k"

cat >"$work/origin.env" <<EOF
$common
# On one Docker host every hop (forwarder, fake Cloudflare) reaches the
# origin's published port through docker-proxy, i.e. from this gateway.
FORWARDER_IPS=172.28.73.1
RESEND_FROM_EMAIL=auth@segue.test
KEYS_DIR=$work/origin-keys
SEGUE_ETC=$work/origin-etc
SEGUE_DATA=$work/origin-data
SEGUE_BACKUPS=$work/origin-backups
SEGUE_DOWNLOADS=$work/origin-downloads
HTTP_PORT=18080
HTTPS_PORT=18443
EOF
cat >"$work/forwarder.env" <<EOF
$common
ORIGIN_UPSTREAM=$gw:18443
TEST_ONLY_UPSTREAM_TLS=tls_insecure_skip_verify
SEGUE_ETC=$work/forwarder-etc
HTTP_PORT=28080
HTTPS_PORT=28443
EOF

echo "== deploy.sh origin"
VALUES="$work/origin.env" "$here/deploy.sh" origin
echo "== deploy.sh forwarder"
VALUES="$work/forwarder.env" "$here/deploy.sh" forwarder

echo "== fake Cloudflare edge for entry B"
cat >"$work/fake-cloudflare.Caddyfile" <<EOF
{
	local_certs
}
b.segue.test {
	reverse_proxy https://$gw:18443 {
		header_up Host b.segue.test
		# Cloudflare overwrites this with the visitor's address.
		header_up Cf-Connecting-IP 192.0.2.77
		transport http {
			tls_server_name b.segue.test
			tls_insecure_skip_verify
		}
	}
}
EOF
"${docker_cmd[@]}" rm -f segue-fake-cloudflare >/dev/null 2>&1 || true
"${docker_cmd[@]}" run -d --name segue-fake-cloudflare -p 38443:443 \
  -v "$work/fake-cloudflare.Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2.11 >/dev/null

get() { # name port path [curl args...]
  local host="$1" port="$2" path="$3"
  shift 3
  curl -sS -k --max-time 10 --resolve "$host:$port:127.0.0.1" "$@" "https://$host:$port$path"
}

for i in $(seq 1 20); do get b.segue.test 38443 /healthz -f >/dev/null 2>&1 && break; sleep 1; done

echo "== health through each entry"
for e in "a.segue.test 18443" "b.segue.test 38443" "c.segue.test 28443"; do
  set -- $e
  body="$(get "$1" "$2" /api/v1/health || true)"
  [[ "$body" == *'"ok":true'* ]] && ok "health via $1 ($body)" || bad "health via $1: $body"
done
status="$(get a.segue.test 18443 /api/v1/me -o /dev/null -w '%{http_code}')"
[[ "$status" == 401 ]] && ok "unauthenticated /me via A is 401" || bad "/me via A: $status"

echo "== client address seen by the origin"
verify() { # host port [extra curl args]
  local host="$1" port="$2"
  shift 2
  get "$host" "$port" /api/v1/auth/email/verify -o /dev/null -X POST \
    -H 'content-type: application/json' "$@" \
    -d '{"challengeId":"smoke","code":"123456","installationId":"smoke","deviceName":"smoke"}'
}
# A direct client must come from an untrusted address; host curls arrive from
# the trusted gateway above, so send this one from a container at .99.
"${docker_cmd[@]}" run --rm --network segue-origin_default --ip 172.28.73.99 node:24-bookworm-slim node -e "
const req = require('node:https').request({
  host: 'segue-origin-caddy-1', port: 443, servername: 'a.segue.test', rejectUnauthorized: false,
  method: 'POST', path: '/api/v1/auth/email/verify',
  headers: { Host: 'a.segue.test', 'content-type': 'application/json',
    'x-forwarded-for': '198.51.100.66', 'cf-connecting-ip': '198.51.100.67' },
}, (res) => { res.resume(); res.on('end', () => process.exit(0)); });
req.end(JSON.stringify({ challengeId: 'smoke', code: '123456', installationId: 'smoke', deviceName: 'smoke' }));
"
verify b.segue.test 38443 -H 'X-Forwarded-For: 198.51.100.68'
verify c.segue.test 28443 -H 'X-Forwarded-For: 198.51.100.69' -H 'Cf-Connecting-IP: 198.51.100.70'
keys="$("${docker_cmd[@]}" compose -p segue-origin exec -T cloud node -e "
const { DatabaseSync } = require('node:sqlite');
const db = new DatabaseSync('/data/segue-cloud.db', { readOnly: true });
for (const r of db.prepare(\"SELECT bucket_key AS key FROM rate_limits WHERE bucket_key LIKE 'ip:verify:%'\").all()) console.log(r.key);
")"
echo "$keys" | sed 's/^/      /'
fwd_gw="$("${docker_cmd[@]}" network inspect -f '{{(index .IPAM.Config 0).Gateway}}' segue-forwarder_default)"
grep -q '198\.51\.100\.' <<<"$keys" && bad "a client-supplied address reached the origin" || ok "spoofed forwarding headers ignored on A, B and C"
grep -qx 'ip:verify:172.28.73.99' <<<"$keys" && ok "A: direct client is its own TCP peer" || bad "A: direct client address missing"
grep -qx 'ip:verify:192.0.2.77' <<<"$keys" && ok "B: Cloudflare's visitor address used" || bad "B: visitor address missing"
grep -qx "ip:verify:$fwd_gw" <<<"$keys" && ok "C: forwarder's client address used ($fwd_gw)" || bad "C: forwarded client address missing"

echo "== release downloads (feed.mjs upload via A, read back via A, B, C)"
repo="$(cd "$cloud_dir/../.." && pwd)"
dl="$work/dl"
mkdir -p "$dl"
# 9 MB, so the upload goes in three pieces.
head -c 9000000 /dev/urandom >"$dl/Segue-0.1.0-7.zip"
head -c 1000000 /dev/urandom >"$dl/Segue-0.1.0-7.dmg"
zip_sha="$(sha256sum "$dl/Segue-0.1.0-7.zip" | cut -d' ' -f1)"
printf '{"build":7,"minimumBuild":1,"sha256":"%s","url":"https://a.segue.test/downloads/macos/0.1.0-7/Segue-0.1.0-7.zip","version":"0.1.0"}\n' \
  "$zip_sha" >"$dl/release.json"
ops_token="$("${docker_cmd[@]}" compose -p segue-origin exec -T cloud cat /run/segue/secrets/ops_auth_token)"
entries="https://a.segue.test:18443,https://b.segue.test:38443,https://c.segue.test:28443"
if SEGUE_OPS_TOKEN="$ops_token" NODE_TLS_REJECT_UNAUTHORIZED=0 \
  NODE_OPTIONS="--import=$here/test/resolve-segue-test.mjs" \
  node "$repo/scripts/release/feed.mjs" upload --platform macos --cloud-url https://a.segue.test:18443 \
  --release-json "$dl/release.json" --files "$dl/Segue-0.1.0-7.dmg,$dl/Segue-0.1.0-7.zip" \
  --check-urls "$entries" 2>&1 | sed 's/^/      /'; then
  ok "feed.mjs upload: three pieces, sha256 matches through A, B and C"
else
  bad "feed.mjs upload"
fi
for e in "a.segue.test 18443" "b.segue.test 38443" "c.segue.test 28443"; do
  set -- $e
  got="$(get "$1" "$2" /downloads/macos/0.1.0-7/Segue-0.1.0-7.zip -f | sha256sum | cut -d' ' -f1)"
  [[ "$got" == "$zip_sha" ]] && ok "zip via $1 matches release.json" || bad "zip via $1: $got"
  page="$(get "$1" "$2" /downloads/ -f || true)"
  [[ "$page" == *'href="macos/0.1.0-7/Segue-0.1.0-7.dmg"'* && "$page" == *"$zip_sha"* &&
    "$page" == *'href="https://c.segue.test/downloads/"'* ]] &&
    ok "download page via $1 lists the DMG, the zip digest and every entry" || bad "download page via $1"
done
status="$(get a.segue.test 18443 /api/v1/ops/downloads/macos/0.1.0-7/x.zip?offset=0 -X PUT --data-binary x -o /dev/null -w '%{http_code}')"
[[ "$status" == 401 ]] && ok "upload without the ops token is 401" || bad "upload without token: $status"
# Entry B's Cloudflare rule caches /downloads/ by the origin's Cache-Control
# and bypasses everything else, so the headers through B decide what is cached.
cc() { get b.segue.test 38443 "$1" -o /dev/null -D - | tr -d '\r' | sed -n 's/^[Cc]ache-[Cc]ontrol: //p'; }
[[ "$(cc /downloads/macos/0.1.0-7/Segue-0.1.0-7.zip)" == "public, max-age=31536000, immutable" ]] &&
  ok "B: an uploaded file is cacheable for a year (immutable)" || bad "B: file cache header: $(cc /downloads/macos/0.1.0-7/Segue-0.1.0-7.zip)"
[[ "$(cc /downloads/)" == "no-cache" && "$(cc /downloads/macos/latest.json)" == "no-cache" ]] &&
  ok "B: the download page and latest.json revalidate every time" || bad "B: page cache headers: $(cc /downloads/) / $(cc /downloads/macos/latest.json)"
[[ "$(cc /downloads/macos/0.1.0-8/Segue-0.1.0-8.zip)" == "private, no-store" ]] &&
  ok "B: a file not uploaded yet (404) is never cached" || bad "B: 404 cache header: $(cc /downloads/macos/0.1.0-8/Segue-0.1.0-8.zip)"
[[ "$(cc /api/v1/health)" == "private, no-store" ]] &&
  ok "B: API answers are never cached" || bad "B: API cache header: $(cc /api/v1/health)"
[[ -f "$work/origin-downloads/macos/0.1.0-7/Segue-0.1.0-7.zip" ]] &&
  ok "files live on the host in SEGUE_DOWNLOADS" || bad "downloads not in SEGUE_DOWNLOADS"

echo "== container health, log rotation, backups"
for svc in cloud caddy; do
  cid="$("${docker_cmd[@]}" compose -p segue-origin ps -q "$svc")"
  logcfg="$("${docker_cmd[@]}" inspect -f '{{.HostConfig.LogConfig.Type}} {{index .HostConfig.LogConfig.Config "max-size"}} {{index .HostConfig.LogConfig.Config "max-file"}}' "$cid")"
  [[ "$logcfg" == "json-file 10m 5" ]] && ok "$svc logs rotate ($logcfg)" || bad "$svc log config: $logcfg"
done
health="$("${docker_cmd[@]}" inspect -f '{{.State.Health.Status}}' "$("${docker_cmd[@]}" compose -p segue-origin ps -q cloud)")"
[[ "$health" == healthy ]] && ok "cloud container healthcheck: healthy" || bad "cloud health: $health"
VALUES="$work/origin.env" "$here/deploy.sh" backup >/dev/null
snap="$(ls -t "$work/origin-backups"/segue-cloud-*.db.gz 2>/dev/null | head -n1)"
if [[ -n "$snap" ]] && gzip -t "$snap" && [[ "$(gzip -dc "$snap" | head -c 15)" == "SQLite format 3" ]]; then
  ok "backup snapshot $(basename "$snap")"
else
  bad "no readable backup snapshot"
fi
"${docker_cmd[@]}" compose -p segue-origin restart cloud >/dev/null
for i in $(seq 1 30); do get a.segue.test 18443 /healthz -f >/dev/null 2>&1 && break; sleep 1; done
after="$("${docker_cmd[@]}" compose -p segue-origin exec -T cloud node -e "
const { DatabaseSync } = require('node:sqlite');
console.log(new DatabaseSync('/data/segue-cloud.db', { readOnly: true }).prepare(\"SELECT count(*) n FROM rate_limits WHERE bucket_key LIKE 'ip:verify:%'\").get().n);
")"
[[ "$after" -ge 3 ]] && ok "data survives a restart ($after rows)" || bad "data lost on restart ($after)"

echo "== deploy.sh cloud-json"
cat >"$work/laptop.env" <<EOF
$common
KEYS_DIR=$work/keys
EOF
(cd "$work" && VALUES="$work/laptop.env" "$here/deploy.sh" cloud-json "$work/segue-release/cloud.json" >/dev/null)
node -e "
const c = require('$work/segue-release/cloud.json');
const ok = c.api_urls.join() === 'https://a.segue.test,https://b.segue.test,https://c.segue.test'
  && ['catalog','policy','ticket'].every(k => c[k + '_public_keys'].length === 2)
  && !/pkcs8|private|insecure/.test(JSON.stringify(c));
process.exit(ok ? 0 : 1);
" && ok "cloud.json has A, B, C and two public keys per class, nothing private" || bad "cloud.json content"

if [[ "$keep" == 1 ]]; then
  echo "stack left running; work dir $work"
fi
[[ "$fail" == 0 ]] && echo "ALL PASS" || { echo "SOME CHECKS FAILED"; exit 1; }
