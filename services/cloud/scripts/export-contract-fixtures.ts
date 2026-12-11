/**
 * Exercises the full segue-cloud Worker flow against SQLite D1 with deterministic
 * synthetic test keys and exports real wire artifacts so Rust integration tests
 * in both `segue-app` (`segue-client`) and `segue-core` (`segue-policy`,
 * `segue-kernel`, `segue-relay`) verify the exact Worker output bytes.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CATALOG_SIG_CONTEXT,
  POLICY_SIG_CONTEXT,
  RELEASE_SIG_CONTEXT,
  signEnvelope,
} from '../src/contracts.js';
import { b64Encode, canonicalJson, sha256Bytes, utf8Encode } from '../src/crypto.js';
import type { Env } from '../src/env.js';
import { createWorkerHandler } from '../src/index.js';
import { createSqliteD1 } from '../test/d1-sqlite.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsDir =
  process.env.SEGUE_CLOUD_MIGRATIONS_DIR ?? path.resolve(__dirname, '../migrations');

const FIXTURE_NOW = 1_767_225_600;
const SEED_LABELS = {
  catalog: 'segue-cloud-contract-catalog-v1',
  policy: 'segue-cloud-contract-policy-v1',
  ticket: 'segue-cloud-contract-ticket-v1',
};

// Standard ASN.1 PKCS#8 v1 wrapper prefix around a 32-byte raw Ed25519 seed.
const ED25519_PKCS8_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

async function deterministicEd25519Key(label: string): Promise<{
  pkcs8B64: string;
  publicKeyB64: string;
}> {
  const seed = await sha256Bytes(utf8Encode(label));
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.length + seed.length);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed, ED25519_PKCS8_PREFIX.length);
  const privKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, [
    'sign',
  ]);
  const jwk = (await crypto.subtle.exportKey('jwk', privKey)) as { x?: string };
  if (!jwk.x) {
    throw new Error('Failed to extract public key from Ed25519 JWK');
  }
  const b64url = jwk.x;
  const rem = b64url.length % 4;
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + (rem === 2 ? '==' : rem === 3 ? '=' : '');
  const bin = atob(padded);
  const pubRaw = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) pubRaw[i] = bin.charCodeAt(i);
  return {
    pkcs8B64: b64Encode(pkcs8),
    publicKeyB64: b64Encode(pubRaw),
  };
}

export async function generateContractFixtures(outDir: string): Promise<void> {
  const catalogKey = await deterministicEd25519Key(SEED_LABELS.catalog);
  const policyKey = await deterministicEd25519Key(SEED_LABELS.policy);
  const ticketKey = await deterministicEd25519Key(SEED_LABELS.ticket);

  const db = createSqliteD1(migrationsDir);
  try {
    let now = FIXTURE_NOW;
    const sentCodes: string[] = [];
    const env: Env = {
      DB: db,
      JWT_SECRET: 'deterministic-fixture-jwt-secret',
      OTP_HMAC_SECRET: 'deterministic-fixture-otp-secret',
      TICKET_SIGNING_KEY_PKCS8: ticketKey.pkcs8B64,
      TICKET_KEY_ID: '1',
      TICKET_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: ticketKey.publicKeyB64 }]),
      CATALOG_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: catalogKey.publicKeyB64 }]),
      POLICY_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: policyKey.publicKeyB64 }]),
      OPS_AUTH_TOKEN: 'fixture-ops-token',
      RELAY_SYNC_TOKEN: 'fixture-relay-token',
      TICKET_TTL_SECS: '43200',
      BUILD_SHA: 'fixture',
    };

    const worker = createWorkerHandler({
      nowSeconds: () => now,
      sendMail: async (m) => {
        sentCodes.push(m.code);
      },
    });
    const ctx = {
      waitUntil: () => {},
      passThroughOnException: () => {},
    } as unknown as ExecutionContext;

    const call = async (method: string, urlPath: string, body?: unknown, token?: string) => {
      const headers: Record<string, string> = {};
      if (token) headers.Authorization = `Bearer ${token}`;
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      const res = await worker.fetch!(
        new Request(`https://cloud.example.test${urlPath}`, {
          method,
          headers,
          body: body !== undefined ? JSON.stringify(body) : undefined,
        }) as unknown as Request<unknown, IncomingRequestCfProperties>,
        env,
        ctx,
      );
      if (!res.ok) {
        throw new Error(`${method} ${urlPath} failed HTTP ${res.status}: ${await res.text()}`);
      }
      return res;
    };

    // 1. Seed active account with limit 1 so second device triggers revocation #1.
    await call(
      'PUT',
      '/api/v1/ops/users',
      { email: 'fixture@example.com', status: 'active', plan: 'beta', device_limit: 1 },
      env.OPS_AUTH_TOKEN,
    );

    // 2. Publish AI list & catalog.
    await call(
      'PUT',
      '/api/v1/ops/ai-list',
      {
        domains: ['Anthropic.com.', 'claude.ai'],
        cidrs: ['160.79.104.0/23'],
        processes: [],
      },
      env.OPS_AUTH_TOKEN,
    );

    const catalogDoc = {
      schemaVersion: 1,
      revision: 12,
      issued_at: now - 10,
      expires_at: now + 86400,
      ai_route: 'ai',
      nodes: [
        {
          id: 7,
          name: 'la-1',
          region: 'us',
          // The three-carrier ladder: REALITY Vision, Hysteria 2, XHTTP REALITY.
          outbound: {
            protocol: 'vless',
            settings: {
              vnext: [
                {
                  address: '203.0.113.10',
                  port: 443,
                  users: [{ id: '00000000-0000-4000-8000-000000000001', encryption: 'none', flow: 'xtls-rprx-vision' }],
                },
              ],
            },
            streamSettings: {
              network: 'tcp',
              security: 'reality',
              realitySettings: { serverName: 'www.example.com', fingerprint: 'chrome', publicKey: 'A'.repeat(43), shortId: '0123abcd' },
            },
          },
          fallbacks: [
            {
              protocol: 'hysteria',
              settings: { version: 2, address: '203.0.113.10', port: 443 },
              streamSettings: {
                network: 'hysteria',
                security: 'tls',
                tlsSettings: { serverName: 'node.example.com', alpn: ['h3'] },
                hysteriaSettings: { version: 2, auth: 'fixture-hy2' },
              },
            },
            {
              protocol: 'vless',
              settings: {
                vnext: [
                  {
                    address: '203.0.113.10',
                    port: 8443,
                    users: [{ id: '00000000-0000-4000-8000-000000000001', encryption: 'none' }],
                  },
                ],
              },
              streamSettings: {
                network: 'xhttp',
                xhttpSettings: { path: '/x', mode: 'auto' },
                security: 'reality',
                realitySettings: { serverName: 'www.example.com', fingerprint: 'chrome', publicKey: 'A'.repeat(43), shortId: '0123abcd' },
              },
            },
          ],
          relay: '198.51.100.4:7443',
          node_id: 7,
          egress_group: 'us-west',
          roles: ['overseas'],
        },
      ],
    };
    const catalogEnv = await signEnvelope(
      catalogKey.pkcs8B64,
      1,
      CATALOG_SIG_CONTEXT,
      utf8Encode(canonicalJson(catalogDoc)),
    );
    await call('PUT', '/api/v1/ops/catalog', catalogEnv, env.OPS_AUTH_TOKEN);

    // 3. Preview + sign + publish policy.
    const prevRes = await call(
      'POST',
      '/api/v1/ops/policy/preview',
      {
        ttl_hours: 72,
        rules: [
          { ip_cidr: '10.0.0.0/8', action: { type: 'direct' } },
          { domain_suffix: 'google.com', action: { type: 'proxy', outbound: 'overseas' } },
        ],
        default: { type: 'proxy', outbound: 'overseas' },
        chnroute: ['1.0.1.0/24'],
      },
      env.OPS_AUTH_TOKEN,
    );
    const preview = (await prevRes.json()) as { body_json: string };
    const policyEnv = await signEnvelope(
      policyKey.pkcs8B64,
      1,
      POLICY_SIG_CONTEXT,
      utf8Encode(preview.body_json),
    );
    await call('PUT', '/api/v1/ops/policy', policyEnv, env.OPS_AUTH_TOKEN);

    // 3b. Publish the signed release feed with the policy key (own signature context).
    const releaseEnv = await signEnvelope(
      policyKey.pkcs8B64,
      1,
      RELEASE_SIG_CONTEXT,
      utf8Encode(
        canonicalJson({
          build: 42,
          minimumBuild: 40,
          sha256: 'ab'.repeat(32),
          url: 'https://downloads.example.test/Segue-42.zip',
          version: '0.2.0',
        }),
      ),
    );
    await call('PUT', '/api/v1/ops/release', releaseEnv, env.OPS_AUTH_TOKEN);

    // 4. Sign in Device 1 (will be evicted), then Device 2 (active).
    const signIn = async (instId: string, name: string) => {
      const s = await call('POST', '/api/v1/auth/email/start', {
        email: 'fixture@example.com',
        installationId: instId,
        deviceName: name,
        client_platform: 'macos',
      });
      const { challengeId } = (await s.json()) as { challengeId: string };
      const code = sentCodes.at(-1)!;
      const v = await call('POST', '/api/v1/auth/email/verify', {
        challengeId,
        code,
        installationId: instId,
        deviceName: name,
      });
      return (await v.json()) as {
        accessToken: string;
        user: { id: number };
        device: { device_id: number };
      };
    };

    const dev1 = await signIn('inst-old', 'Old-Mac');
    now += 5;
    const dev2 = await signIn('inst-active', 'Active-Mac');

    // 5. Bootstrap Device 2 + fetch Relay Sync.
    const bootRes = await call('GET', '/api/v1/bootstrap', undefined, dev2.accessToken);
    const bootstrapText = await bootRes.text();
    const bootstrapJson = JSON.parse(bootstrapText) as {
      revision: number;
      server_time: number;
      device: { device_id: number };
      catalog: unknown;
      policy: unknown;
      ticket: string;
      not_before: number;
      not_after: number;
    };

    const syncRes = await call('GET', '/api/v1/relay/sync', undefined, env.RELAY_SYNC_TOKEN);
    const syncJson = (await syncRes.json()) as {
      seq: number;
      synced_at: number;
      revoked_device_ids: number[];
      revocations_text: string;
      policy_envelope: unknown;
      ticket_public_keys: Array<{ key_id: number; public_key: string }>;
    };

    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(
      path.join(outDir, 'bootstrap.json'),
      `${JSON.stringify(bootstrapJson, null, 2)}\n`,
    );
    fs.writeFileSync(
      path.join(outDir, 'catalog.envelope.json'),
      `${JSON.stringify(bootstrapJson.catalog)}\n`,
    );
    fs.writeFileSync(
      path.join(outDir, 'policy.envelope.json'),
      `${JSON.stringify(bootstrapJson.policy)}\n`,
    );
    const releaseRes = await call('GET', '/api/v1/release');
    fs.writeFileSync(
      path.join(outDir, 'release.envelope.json'),
      `${JSON.stringify(await releaseRes.json())}\n`,
    );
    fs.writeFileSync(path.join(outDir, 'device.ticket'), `${bootstrapJson.ticket}\n`);
    fs.writeFileSync(path.join(outDir, 'revocations.txt'), syncJson.revocations_text);
    fs.writeFileSync(
      path.join(outDir, 'keys.json'),
      `${JSON.stringify(
        {
          note: 'Synthetic test-only public keys derived from SHA-256 of fixed fixture labels.',
          catalog_public_keys: [{ key_id: 1, public_key: catalogKey.publicKeyB64 }],
          policy_public_keys: [{ key_id: 1, public_key: policyKey.publicKeyB64 }],
          ticket_public_keys: [{ key_id: 1, public_key: ticketKey.publicKeyB64 }],
          now: now,
          revoked_device_id: dev1.device.device_id,
          active_device_id: dev2.device.device_id,
          account_id: dev2.user.id,
        },
        null,
        2,
      )}\n`,
    );
  } finally {
    db.close();
  }
}

const outDirArg = process.argv[2];
if (outDirArg) {
  await generateContractFixtures(path.resolve(outDirArg));
}
