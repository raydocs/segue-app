/**
 * Local cloud for client telemetry end-to-end runs (Mac satellite, Windows CI).
 *
 * Starts the real Node origin on a throwaway SQLite file with fresh keys,
 * allowlists the given test accounts, and writes into `--dir`:
 *   cloud.json      api_urls = [a dead loopback entry, this origin], so a
 *                   client must fail over to reach it
 *   ops-token       the OPS_AUTH_TOKEN for `pnpm ops telemetry ...`
 *   otp/<email>     the latest sign-in code mailed to that address
 *   ready.json      { url } once the origin is listening
 * Runs until SIGINT/SIGTERM. Test-only: every secret is generated here.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateEd25519Keypair } from '../src/ops-cli.js';
import type { Env } from '../src/env.js';
import { createNodeCloudServer } from '../server/node-server.js';
import { createSqliteD1, resolveMigrationsDir } from '../server/sqlite-d1.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function flag(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1]! : fallback;
}

const dir = path.resolve(flag('dir', path.join(process.cwd(), 'telemetry-e2e')));
const port = Number(flag('port', '8788'));
const emails = flag('emails', 'mac-e2e@example.com,win-e2e@example.com').split(',');
fs.mkdirSync(path.join(dir, 'otp'), { recursive: true });

const ticketKey = await generateEd25519Keypair();
const catalogKey = await generateEd25519Keypair();
const policyKey = await generateEd25519Keypair();
const opsToken = crypto.randomBytes(24).toString('hex');
const db = createSqliteD1(resolveMigrationsDir(__dirname), path.join(dir, 'cloud.db'));
const keyList = (k: { publicKeyBase64: string }) => [{ key_id: 1, public_key: k.publicKeyBase64 }];
const env: Env = {
  DB: db,
  JWT_SECRET: crypto.randomBytes(32).toString('hex'),
  OTP_HMAC_SECRET: crypto.randomBytes(32).toString('hex'),
  TICKET_SIGNING_KEY_PKCS8: ticketKey.pkcs8Base64,
  TICKET_KEY_ID: '1',
  TICKET_PUBLIC_KEYS_JSON: JSON.stringify(keyList(ticketKey)),
  CATALOG_PUBLIC_KEYS_JSON: JSON.stringify(keyList(catalogKey)),
  POLICY_PUBLIC_KEYS_JSON: JSON.stringify(keyList(policyKey)),
  OPS_AUTH_TOKEN: opsToken,
  RELAY_SYNC_TOKEN: crypto.randomBytes(24).toString('hex'),
  BUILD_SHA: 'telemetry-e2e',
};
const handle = createNodeCloudServer({
  env,
  db,
  host: '127.0.0.1',
  port,
  deps: {
    sendMail: async (msg) => {
      fs.writeFileSync(path.join(dir, 'otp', msg.to.toLowerCase()), msg.code);
    },
  },
});
const addr = await handle.listen();
const url = `http://127.0.0.1:${addr.port}`;
for (const email of emails) {
  const res = await fetch(`${url}/api/v1/ops/users`, {
    method: 'PUT',
    headers: { Authorization: `Bearer ${opsToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: email.trim(), status: 'active', plan: 'beta', device_limit: 5 }),
  });
  if (!res.ok) throw new Error(`upsert ${email}: HTTP ${res.status}`);
}
fs.writeFileSync(path.join(dir, 'ops-token'), opsToken, { mode: 0o600 });
fs.writeFileSync(
  path.join(dir, 'cloud.json'),
  JSON.stringify(
    {
      // Port 9 (discard) refuses on loopback: the client must fail over.
      api_urls: ['http://127.0.0.1:9', url],
      allow_insecure_loopback: true,
      catalog_public_keys: keyList(catalogKey),
      policy_public_keys: keyList(policyKey),
      ticket_public_keys: keyList(ticketKey),
    },
    null,
    2,
  ),
);
fs.writeFileSync(path.join(dir, 'ready.json'), JSON.stringify({ url }));
console.log(JSON.stringify({ msg: 'telemetry e2e cloud ready', url, dir }));

const stop = async () => {
  await handle.close();
  db.close();
  process.exit(0);
};
process.on('SIGINT', () => void stop());
process.on('SIGTERM', () => void stop());
