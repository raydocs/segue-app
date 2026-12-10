import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { runSqliteBackup } from '../scripts/backup-sqlite.js';
import {
  createNodeCloudServer,
  loadNodeEnvFromProcess,
  peerIsTrustedProxy,
  sanitizeInboundHeaders,
} from '../server/node-server.js';
import { createSqliteD1 } from '../server/sqlite-d1.js';
import { CATALOG_SIG_CONTEXT, POLICY_SIG_CONTEXT, signEnvelope } from '../src/contracts.js';
import { canonicalJson, generateEd25519Keypair, utf8Encode } from '../src/crypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsDir = path.resolve(__dirname, '../migrations');

describe('proxy header trust', () => {
  it('forwards CF-Connecting-IP only from a trusted peer', () => {
    const raw = new Headers({
      'cf-connecting-ip': '203.0.113.9',
      'x-forwarded-for': '198.51.100.7, 203.0.113.4',
    });
    const untrusted = sanitizeInboundHeaders(raw, '10.1.2.3', true, ['127.0.0.1/32']);
    expect(untrusted.get('cf-connecting-ip')).toBeNull();
    expect(untrusted.get('x-forwarded-for')).toBe('10.1.2.3');

    const trusted = sanitizeInboundHeaders(raw, '127.0.0.1', true, ['127.0.0.1/32']);
    expect(trusted.get('cf-connecting-ip')).toBe('203.0.113.9');
    expect(trusted.has('x-forwarded-for')).toBe(false);
    expect(peerIsTrustedProxy('::ffff:127.0.0.1', ['127.0.0.1/32'])).toBe(true);
    expect(peerIsTrustedProxy('10.1.2.3', ['127.0.0.1/32'])).toBe(false);
  });
});

describe('Node + SQLite WAL origin server', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()?.();
    }
  });

  it('persists across restarts on WAL SQLite and produces consistent VACUUM INTO backups', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'segue-node-origin-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    const dbPath = path.join(tmpDir, 'data/segue-cloud.db');
    const backupPath = path.join(tmpDir, 'backups/snapshot.db');
    const secretFile = path.join(tmpDir, 'jwt.secret');
    fs.writeFileSync(secretFile, 'node-origin-jwt-secret-file-123456\n', { mode: 0o600 });

    const catalogKey = await generateEd25519Keypair();
    const policyKey = await generateEd25519Keypair();
    const ticketKey = await generateEd25519Keypair();
    const now = 1_767_225_600;
    const sentCodes: string[] = [];

    const makeProcEnv = () => ({
      JWT_SECRET_FILE: secretFile,
      OTP_HMAC_SECRET: 'node-origin-otp-secret-123456',
      TICKET_SIGNING_KEY_PKCS8: ticketKey.pkcs8B64,
      TICKET_KEY_ID: '1',
      TICKET_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: ticketKey.publicKeyB64 }]),
      CATALOG_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: catalogKey.publicKeyB64 }]),
      POLICY_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: policyKey.publicKeyB64 }]),
      OPS_AUTH_TOKEN: 'node-ops-bearer-123456',
      RELAY_SYNC_TOKEN: 'node-relay-bearer-123456',
      BUILD_SHA: 'node-test',
    });

    const db1 = createSqliteD1(migrationsDir, dbPath);
    const srv1 = createNodeCloudServer({
      env: loadNodeEnvFromProcess(makeProcEnv(), db1),
      db: db1,
      host: '127.0.0.1',
      port: 0,
      cronIntervalMs: 0,
      deps: {
        nowSeconds: () => now,
        sendMail: async (m) => {
          sentCodes.push(m.code);
        },
      },
    });
    const addr1 = await srv1.listen();
    const base1 = `http://127.0.0.1:${addr1.port}`;
    cleanups.push(async () => {
      try {
        await srv1.close();
      } catch {
        // Already closed in test
      }
      try {
        db1.close();
      } catch {
        // Already closed in test
      }
    });

    const healthRes = await fetch(`${base1}/healthz`);
    expect(healthRes.status).toBe(200);
    expect(await healthRes.json()).toEqual({ ok: true, version: '0.1.0', buildSha: 'node-test' });

    const opsHeaders = {
      Authorization: 'Bearer node-ops-bearer-123456',
      'Content-Type': 'application/json',
    };

    const putHomeRes = await fetch(`${base1}/api/v1/ops/home-lines`, {
      method: 'PUT',
      headers: opsHeaders,
      body: JSON.stringify({
        lines: [{ id: 'us-home-a', isp: 'cogent', max_accounts: 10 }],
      }),
    });
    expect(putHomeRes.status).toBe(200);

    const putUserRes = await fetch(`${base1}/api/v1/ops/users`, {
      method: 'PUT',
      headers: opsHeaders,
      body: JSON.stringify({
        email: 'origin@example.com',
        status: 'active',
        plan: 'pro',
        device_limit: 4,
      }),
    });
    expect(putUserRes.status).toBe(200);
    const { user } = (await putUserRes.json()) as { user: { id: number; home_line_id: string } };
    expect(user.home_line_id).toBe('us-home-a');

    // Publish catalog & policy on node server.
    const catDoc = {
      schemaVersion: 1,
      revision: 1,
      issued_at: now - 10,
      expires_at: now + 86400,
      ai_route: 'ai',
      nodes: [
        {
          id: 1,
          name: 'sjc-1',
          region: 'us',
          outbound: { protocol: 'vless', settings: { address: '203.0.113.10', port: 443 } },
          relay: '198.51.100.4:7443',
          node_id: 1,
          roles: ['overseas'],
        },
      ],
    };
    const catEnv = await signEnvelope(
      catalogKey.pkcs8B64,
      1,
      CATALOG_SIG_CONTEXT,
      utf8Encode(canonicalJson(catDoc)),
    );
    expect(
      (
        await fetch(`${base1}/api/v1/ops/catalog`, {
          method: 'PUT',
          headers: opsHeaders,
          body: JSON.stringify(catEnv),
        })
      ).status,
    ).toBe(200);

    const prevRes = await fetch(`${base1}/api/v1/ops/policy/preview`, {
      method: 'POST',
      headers: opsHeaders,
      body: JSON.stringify({
        ttl_hours: 48,
        ai_extra_domains: ['claude.ai'],
        default: { type: 'proxy', outbound: 'overseas' },
      }),
    });
    expect(prevRes.status).toBe(200);
    const prevJson = (await prevRes.json()) as { body_json: string };
    const polEnv = await signEnvelope(
      policyKey.pkcs8B64,
      1,
      POLICY_SIG_CONTEXT,
      utf8Encode(prevJson.body_json),
    );
    expect(
      (
        await fetch(`${base1}/api/v1/ops/policy`, {
          method: 'PUT',
          headers: opsHeaders,
          body: JSON.stringify(polEnv),
        })
      ).status,
    ).toBe(200);

    // Start + verify email login.
    const startRes = await fetch(`${base1}/api/v1/auth/email/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'origin@example.com',
        installationId: 'inst-origin-1',
        deviceName: 'MacStudio',
      }),
    });
    expect(startRes.status).toBe(200);
    const { challengeId } = (await startRes.json()) as { challengeId: string };

    const verifyRes = await fetch(`${base1}/api/v1/auth/email/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challengeId,
        code: sentCodes[0],
        installationId: 'inst-origin-1',
        deviceName: 'MacStudio',
      }),
    });
    expect(verifyRes.status).toBe(200);
    const verifyJson = (await verifyRes.json()) as { accessToken: string };

    const bootRes = await fetch(`${base1}/api/v1/bootstrap`, {
      headers: { Authorization: `Bearer ${verifyJson.accessToken}` },
    });
    expect(bootRes.status).toBe(200);

    // Hot backup while db1 is open.
    db1.backupTo(backupPath);
    expect(fs.statSync(backupPath).mode & 0o777).toBe(0o600);

    await srv1.close();
    db1.close();

    // Reopen same WAL file AND test opening the hot backup snapshot; migrations must be idempotent.
    const db2 = createSqliteD1(migrationsDir, dbPath);
    const srv2 = createNodeCloudServer({
      env: loadNodeEnvFromProcess(makeProcEnv(), db2),
      db: db2,
      host: '127.0.0.1',
      port: 0,
      cronIntervalMs: 0,
      deps: { nowSeconds: () => now },
    });
    const addr2 = await srv2.listen();
    cleanups.push(async () => {
      await srv2.close();
      db2.close();
    });

    const syncRes = await fetch(`http://127.0.0.1:${addr2.port}/api/v1/relay/sync`, {
      headers: { Authorization: 'Bearer node-relay-bearer-123456' },
    });
    expect(syncRes.status).toBe(200);
    const syncJson = (await syncRes.json()) as {
      policy_version: number;
      home_assignments: Record<string, string>;
    };
    expect(syncJson.policy_version).toBe(1);
    expect(syncJson.home_assignments[String(user.id)]).toBe('us-home-a');

    // Verify backup CLI + snapshot readability.
    const cliBackupPath = path.join(tmpDir, 'backups/cli.db');
    const cliOut = JSON.parse(runSqliteBackup(['--db', dbPath, '--out', cliBackupPath])) as {
      ok: boolean;
    };
    expect(cliOut.ok).toBe(true);
    const backupDb = createSqliteD1(migrationsDir, backupPath);
    cleanups.push(() => backupDb.close());
    const restoredUser = await backupDb
      .prepare('SELECT email, home_line_id FROM users WHERE id = ?1')
      .bind(user.id)
      .first<{ email: string; home_line_id: string }>();
    expect(restoredUser).toEqual({ email: 'origin@example.com', home_line_id: 'us-home-a' });
  });
});

describe('release downloads on the Node origin', () => {
  it('stores pieces, commits by digest, refuses changed bytes and lists the latest build', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'segue-downloads-'));
    const ticketKey = await generateEd25519Keypair();
    const db = createSqliteD1(migrationsDir, path.join(tmpDir, 'db.sqlite'));
    const srv = createNodeCloudServer({
      env: loadNodeEnvFromProcess(
        {
          JWT_SECRET: 'downloads-jwt-secret-123456',
          TICKET_SIGNING_KEY_PKCS8: ticketKey.pkcs8B64,
          OPS_AUTH_TOKEN: 'downloads-ops-123456',
          RELAY_SYNC_TOKEN: 'downloads-relay-123456',
        },
        db,
      ),
      db,
      port: 0,
      cronIntervalMs: 0,
      downloads: { dir: path.join(tmpDir, 'downloads'), entries: ['https://a.example', 'https://b.example'] },
    });
    const { port } = await srv.listen();
    const base = `http://127.0.0.1:${port}`;
    try {
      const ops = { Authorization: 'Bearer downloads-ops-123456' };
      // Two uneven pieces, so an append bug or a dropped piece changes the digest.
      const bytes = Buffer.from(Array.from({ length: 3000 }, (_, i) => (i * 7) % 251));
      const sha = (b: Buffer) => crypto.createHash('sha256').update(b).digest('hex');
      const up = `${base}/api/v1/ops/downloads/macos/0.1.0-7/Segue-0.1.0-7.zip`;

      expect((await fetch(`${up}?offset=0`, { method: 'PUT', body: bytes.subarray(0, 1000) })).status).toBe(401);
      expect((await fetch(`${up}?offset=0`, { method: 'PUT', headers: ops, body: bytes.subarray(0, 1000) })).status).toBe(200);
      const skipped = await fetch(`${up}?offset=2000`, { method: 'PUT', headers: ops, body: bytes.subarray(2000) });
      expect(skipped.status).toBe(409);
      expect(((await skipped.json()) as { size: number }).size).toBe(1000);
      expect((await fetch(`${up}?offset=1000`, { method: 'PUT', headers: ops, body: bytes.subarray(1000) })).status).toBe(200);
      const wrong = await fetch(`${up}?size=3000&sha256=${'0'.repeat(64)}`, { method: 'POST', headers: ops });
      expect(wrong.status).toBe(409);
      // The mismatched upload is gone; upload again and commit the real digest.
      await fetch(`${up}?offset=0`, { method: 'PUT', headers: ops, body: bytes });
      expect((await fetch(`${up}?size=3000&sha256=${sha(bytes)}`, { method: 'POST', headers: ops })).status).toBe(200);

      const served = await fetch(`${base}/downloads/macos/0.1.0-7/Segue-0.1.0-7.zip`);
      expect(served.status).toBe(200);
      expect(sha(Buffer.from(await served.arrayBuffer()))).toBe(sha(bytes));

      // A committed file never changes.
      const other = Buffer.from('different bytes');
      await fetch(`${up}?offset=0`, { method: 'PUT', headers: ops, body: other });
      expect((await fetch(`${up}?size=${other.length}&sha256=${sha(other)}`, { method: 'POST', headers: ops })).status).toBe(409);
      expect((await fetch(`${base}/downloads/macos/0.1.0-7/..%2F..%2Fdb.sqlite`)).status).toBe(404);

      const latestUrl = `${base}/api/v1/ops/downloads/macos/latest`;
      const missing = await fetch(latestUrl, {
        method: 'PUT',
        headers: ops,
        body: JSON.stringify({ version: '0.1.0', build: 7, files: ['Segue-0.1.0-7.dmg'] }),
      });
      expect(missing.status).toBe(409);
      expect(
        (await fetch(latestUrl, {
          method: 'PUT',
          headers: ops,
          body: JSON.stringify({ version: '0.1.0', build: 7, files: ['Segue-0.1.0-7.zip'] }),
        })).status,
      ).toBe(200);
      const page = await (await fetch(`${base}/downloads/`)).text();
      expect(page).toContain('href="macos/0.1.0-7/Segue-0.1.0-7.zip"');
      expect(page).toContain(sha(bytes));
      expect(page).toContain('href="https://b.example/downloads/"');
      expect((await fetch(`${base}/`, { redirect: 'manual' })).headers.get('location')).toBe('/downloads/');
      // The API still answers next to the download routes.
      expect((await fetch(`${base}/api/v1/health`)).status).toBe(200);
    } finally {
      await srv.close();
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
