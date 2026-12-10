#!/usr/bin/env bash
# Generates the production signing keys on the operator's own computer, ideally
# offline: catalog, policy and ticket, two of each (key 1 in use, key 2 spare).
# Writes one private key file per key (mode 600) and public-keys.json, the only
# file that leaves this computer besides ticket-1.pkcs8 (which the origin needs).
#
#   ./keygen-offline.sh <empty-output-dir>
#
# Needs `pnpm install` done once in services/cloud (while still online).
set -euo pipefail

out="${1:?usage: keygen-offline.sh <empty-output-dir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cloud_dir="$(cd "$here/../.." && pwd)"

if [[ -e "$out" ]] && [[ -n "$(ls -A "$out" 2>/dev/null)" ]]; then
  echo "error: $out is not empty; refusing to overwrite keys" >&2
  exit 1
fi
[[ -x "$cloud_dir/node_modules/.bin/tsc" ]] || {
  echo "error: run 'pnpm install --frozen-lockfile' in $cloud_dir first" >&2
  exit 1
}
mkdir -p "$out"
chmod 700 "$out"
out="$(cd "$out" && pwd)"
umask 077

for kind in catalog policy ticket; do
  for id in 1 2; do
    # Same as `pnpm ops keygen --out ...`, without pnpm banners on stdout.
    node "$cloud_dir/scripts/ops-cli.mjs" keygen --out "$out/$kind-$id.pkcs8" >"$out/$kind-$id.pub.json"
    echo "generated $kind key $id"
  done
done

node --input-type=module - "$out" <<'EOF'
import fs from 'node:fs';
import path from 'node:path';
const dir = process.argv[2];
const keys = {};
for (const kind of ['catalog', 'policy', 'ticket']) {
  keys[`${kind}_public_keys`] = [1, 2].map((id) => {
    const file = path.join(dir, `${kind}-${id}.pub.json`);
    const { public_key } = JSON.parse(fs.readFileSync(file, 'utf8'));
    fs.rmSync(file);
    return { key_id: id, public_key };
  });
}
fs.writeFileSync(path.join(dir, 'public-keys.json'), `${JSON.stringify(keys, null, 2)}\n`, { mode: 0o644 });
EOF

node "$here/make-cloud-json.mjs" --api-url https://check.invalid --allow-placeholder \
  --keys "$out/public-keys.json" >/dev/null

cat <<EOF

Keys are in $out:
  public-keys.json          public; copy to the origin and use for cloud.json
  ticket-1.pkcs8            private; copy to the origin (it signs device tickets)
  catalog-1/2, policy-1/2   private; keep offline, used by 'pnpm ops publish-*'
  ticket-2.pkcs8            private spare; keep offline until a ticket key rotation
Back the whole folder up to two offline places. Never commit it.
EOF
