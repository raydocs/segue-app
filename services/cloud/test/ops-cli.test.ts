import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import type { Env } from '../src/env.js';
import { createWorkerHandler } from '../src/index.js';
import {
  OpsHttpError,
  generateEd25519Keypair,
  opsListHomeLines,
  opsPublishCatalog,
  opsPublishPolicyTwoPhase,
  opsPublishRelease,
  opsPutAiList,
  opsPutHomeLines,
  opsRevokeDevice,
  opsUpsertUser,
  parseReleasePlatform,
  verifyPreviewMatchesRequest,
  type FetchLike,
  type PolicyPreviewInput,
} from '../src/ops-cli.js';
import { TONO_AI_SUFFIXES } from '../src/ai-lock.js';
import { validateAndNormalizePolicyBody } from '../src/contracts.js';
import { runOpsCli } from '../scripts/ops-cli.js';
import { createSqliteD1 } from './d1-sqlite.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsDir = path.resolve(__dirname, '../migrations');

describe('ops-cli offline key and Worker control-plane flow', () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it('signs offline catalog & two-phase policy against Worker and rejects wrong keys fail-closed', async () => {
    const catalogKey = await generateEd25519Keypair();
    const policyKey = await generateEd25519Keypair();
    const wrongPolicyKey = await generateEd25519Keypair();
    const ticketKey = await generateEd25519Keypair();

    const db = createSqliteD1(migrationsDir);
    cleanups.push(() => db.close());

    const now = 1_767_225_600;
    const sentCodes: string[] = [];
    const env: Env = {
      DB: db,
      JWT_SECRET: 'ops-cli-test-jwt-secret-123456',
      OTP_HMAC_SECRET: 'ops-cli-test-otp-secret-123456',
      TICKET_SIGNING_KEY_PKCS8: ticketKey.pkcs8Base64,
      TICKET_KEY_ID: '1',
      TICKET_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: ticketKey.publicKeyBase64 }]),
      CATALOG_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: catalogKey.publicKeyBase64 }]),
      POLICY_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: policyKey.publicKeyBase64 }]),
      OPS_AUTH_TOKEN: 'ops-cli-bearer-secret-999',
      RELAY_SYNC_TOKEN: 'relay-sync-bearer-secret-999',
      TICKET_TTL_SECS: '43200',
      BUILD_SHA: 'test',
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

    const fetchFn: FetchLike = async (input, init) => {
      const workerRes = await worker.fetch!(
        new Request(input, init) as unknown as Request<unknown, IncomingRequestCfProperties>,
        env,
        ctx,
      );
      return workerRes as unknown as Response;
    };

    const baseUrl = 'https://cloud.segue.test';
    const opsToken = env.OPS_AUTH_TOKEN;

    const homeRes = await opsPutHomeLines({
      baseUrl,
      opsToken,
      fetchFn,
      lines: [
        { id: 'us-home-1', isp: 'att' },
        { id: 'us-home-2', isp: 'comcast', max_accounts: 12 },
      ],
    });
    expect(homeRes.lines.length).toBe(2);

    const listedHome = await opsListHomeLines({ baseUrl, opsToken, fetchFn });
    expect(listedHome.lines.map((l) => l.id)).toEqual(['us-home-1', 'us-home-2']);

    const userRes = await opsUpsertUser({
      baseUrl,
      opsToken,
      fetchFn,
      email: 'ops-user@example.com',
      status: 'active',
      plan: 'beta',
      deviceLimit: 2,
      homeLineId: 'us-home-2',
    });
    expect(userRes.user.email).toBe('ops-user@example.com');
    expect(userRes.user.home_line_id).toBe('us-home-2');

    const aiRes = await opsPutAiList({
      baseUrl,
      opsToken,
      fetchFn,
      domains: ['Anthropic.COM', 'claude.ai'],
      cidrs: ['160.79.104.0/23'],
    });
    expect(aiRes.revision).toBe(1);
    expect(aiRes.domains).toEqual(['anthropic.com', 'claude.ai']);

    const catRes = await opsPublishCatalog({
      baseUrl,
      opsToken,
      fetchFn,
      pkcs8Base64: catalogKey.pkcs8Base64,
      keyId: 1,
      catalog: {
        schemaVersion: 1,
        revision: 1,
        issued_at: now - 10,
        expires_at: now + 86400,
        ai_route: 'ai',
        nodes: [
          {
            id: 7,
            name: 'la-1',
            region: 'us',
            outbound: {
              protocol: 'vless',
              settings: { address: '203.0.113.10', port: 443 },
            },
            relay: '198.51.100.4:7443',
            node_id: 7,
            egress_group: 'us-west',
            roles: ['overseas'],
          },
        ],
      },
    });
    expect(catRes.revision).toBe(1);

    // Wrong offline key must fail at PUT /api/v1/ops/policy (400) without storing a revision.
    await expect(
      opsPublishPolicyTwoPhase({
        baseUrl,
        opsToken,
        fetchFn,
        pkcs8Base64: wrongPolicyKey.pkcs8Base64,
        keyId: 1,
        nowSecs: now,
        preview: {
          version: 1,
          ttl_hours: 72,
          default: { type: 'proxy', outbound: 'overseas' },
          rules: [{ domain_suffix: 'google.com', action: { type: 'proxy', outbound: 'overseas' } }],
          chnroute: ['1.0.1.0/24'],
        },
      }),
    ).rejects.toMatchObject({ status: 400 } satisfies Partial<OpsHttpError>);

    const storedAfterFail = await env.DB.prepare('SELECT COUNT(*) AS n FROM policy_revisions').first<{
      n: number;
    }>();
    expect(storedAfterFail?.n).toBe(0);

    // Correct offline key succeeds cleanly via preview -> sign exact bytes -> publish.
    const polRes = await opsPublishPolicyTwoPhase({
      baseUrl,
      opsToken,
      fetchFn,
      pkcs8Base64: policyKey.pkcs8Base64,
      keyId: 1,
      nowSecs: now,
      preview: {
        version: 1,
        ttl_hours: 72,
        default: { type: 'proxy', outbound: 'overseas' },
        rules: [{ domain_suffix: 'google.com', action: { type: 'proxy', outbound: 'overseas' } }],
        chnroute: ['1.0.1.0/24'],
      },
    });
    expect(polRes.preview.version).toBe(1);
    expect(polRes.published.version).toBe(1);
    expect(polRes.published.idempotent).toBe(false);

    // Publish independent macOS and Windows releases and reject bad platform names.
    expect(() => parseReleasePlatform('win')).toThrow(/Invalid release platform/);
    const macRel = await opsPublishRelease({
      baseUrl,
      opsToken,
      fetchFn,
      pkcs8Base64: policyKey.pkcs8Base64,
      keyId: 1,
      release: {
        build: 10,
        minimumBuild: 8,
        sha256: '11'.repeat(32),
        url: 'https://downloads.example.test/Segue-10.zip',
        version: '0.2.0',
      },
    });
    expect(macRel).toEqual({ build: 10, version: '0.2.0', idempotent: false });

    const winRel = await opsPublishRelease({
      baseUrl,
      opsToken,
      fetchFn,
      pkcs8Base64: policyKey.pkcs8Base64,
      keyId: 1,
      platform: 'windows',
      release: {
        build: 2,
        minimumBuild: 1,
        sha256: '22'.repeat(32),
        url: 'https://downloads.example.test/SegueSetup-0.1.0-2.exe',
        version: '0.1.0',
      },
    });
    expect(winRel).toEqual({ build: 2, version: '0.1.0', idempotent: false });

    const macFeed = await fetchFn(`${baseUrl}/api/v1/release`, { method: 'GET', headers: {} });
    const winFeed = await fetchFn(`${baseUrl}/api/v1/release/windows`, {
      method: 'GET',
      headers: {},
    });
    expect(macFeed.status).toBe(200);
    expect(winFeed.status).toBe(200);
    expect(await macFeed.text()).not.toEqual(await winFeed.text());

    // CLI flag parsing for publish-release --platform windows and invalid platform rejection.
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'segue-ops-rel-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const relPath = path.join(tmpDir, 'win-rel.json');
    const keyPath = path.join(tmpDir, 'policy.key');
    const tokPath = path.join(tmpDir, 'ops.tok');
    fs.writeFileSync(
      relPath,
      JSON.stringify({
        build: 3,
        minimumBuild: 2,
        sha256: '33'.repeat(32),
        url: 'https://downloads.example.test/SegueSetup-0.1.0-3.exe',
        version: '0.1.1',
      }),
    );
    fs.writeFileSync(keyPath, policyKey.pkcs8Base64);
    fs.writeFileSync(tokPath, opsToken);
    const origFetch = globalThis.fetch;
    globalThis.fetch = fetchFn as unknown as typeof globalThis.fetch;
    try {
      const cliOut = await runOpsCli([
        'publish-release',
        '--url',
        baseUrl,
        '--file',
        relPath,
        '--key-file',
        keyPath,
        '--token-file',
        tokPath,
        '--platform',
        'windows',
      ]);
      expect(JSON.parse(cliOut)).toEqual({ build: 3, version: '0.1.1', idempotent: false });
      await expect(
        runOpsCli([
          'publish-release',
          '--url',
          baseUrl,
          '--file',
          relPath,
          '--key-file',
          keyPath,
          '--token-file',
          tokPath,
          '--platform',
          'bad',
        ]),
      ).rejects.toThrow(/Invalid release platform/);
    } finally {
      globalThis.fetch = origFetch;
    }

    // Enroll a device and revoke it via opsRevokeDevice.
    const startRes = await fetchFn(`${baseUrl}/api/v1/auth/email/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'ops-user@example.com',
        deviceName: 'MacBook-Pro',
        installationId: 'inst-ops-test',
        client_platform: 'macos',
      }),
    });
    expect(startRes.status).toBe(200);
    const startJson = (await startRes.json()) as { challengeId: string };

    const verifyRes = await fetchFn(`${baseUrl}/api/v1/auth/email/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challengeId: startJson.challengeId,
        code: sentCodes[0],
        installationId: 'inst-ops-test',
        deviceName: 'MacBook-Pro',
      }),
    });
    expect(verifyRes.status).toBe(200);
    const verifyJson = (await verifyRes.json()) as {
      device: { device_id: number };
    };

    const revRes = await opsRevokeDevice({
      baseUrl,
      opsToken,
      fetchFn,
      deviceId: verifyJson.device.device_id,
    });
    expect(revRes.revoked).toBe(true);
    expect(revRes.newly_revoked).toBe(true);
    expect(revRes.device_id).toBe(verifyJson.device.device_id);
  });

  it('keygen --out writes private key with 0600 permissions', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'segue-ops-keygen-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const outPath = path.join(tmpDir, 'policy.key');
    const stdout = await runOpsCli(['keygen', '--out', outPath]);
    const parsed = JSON.parse(stdout) as { private_key_file: string; public_key: string };
    expect(parsed.private_key_file).toBe(outPath);
    expect(parsed.public_key.length).toBeGreaterThan(20);
    const stat = fs.statSync(outPath);
    expect(stat.mode & 0o777).toBe(0o600);
  });

  it('refuses to sign a preview that differs from what the operator asked for', () => {
    const input: PolicyPreviewInput = {
      version: 3,
      expires_at: 2_000_000_000,
      default: { type: 'proxy', outbound: 'overseas' },
      rules: [{ domain_suffix: 'google.com', action: { type: 'proxy', outbound: 'overseas' } }],
      chnroute: ['1.0.1.0/24'],
      ai_extra_domains: ['example-ai.com'],
    };
    const preview = (body: Record<string, unknown>) => {
      const n = validateAndNormalizePolicyBody(body);
      return { version: n.version, expires_at: n.expiresAt, body_json: n.bodyJson, body_sha256: 'x' };
    };
    const honest = {
      version: 3,
      expires_at: 2_000_000_000,
      ai_domains: [...TONO_AI_SUFFIXES, 'example-ai.com'],
      ai_cidrs: [],
      rules: input.rules,
      default: input.default,
      chnroute: input.chnroute,
    };
    expect(() => verifyPreviewMatchesRequest(input, preview(honest))).not.toThrow();
    // An extra rule the operator never asked for.
    const extraRule = {
      ...honest,
      rules: [...(input.rules ?? []), { domain_suffix: 'example.net', action: { type: 'direct' } }],
    };
    expect(() => verifyPreviewMatchesRequest(input, preview(extraRule))).toThrow(/rules/);
    // A requested AI name dropped.
    const dropped = { ...honest, ai_domains: [...TONO_AI_SUFFIXES] };
    expect(() => verifyPreviewMatchesRequest(input, preview(dropped))).toThrow(/example-ai\.com/);
    // A different default.
    const directDefault = { ...honest, default: { type: 'direct' } };
    expect(() => verifyPreviewMatchesRequest(input, preview(directDefault))).toThrow(/default/);
    // The signer signs its own canonical bytes of the checked body.
    expect(verifyPreviewMatchesRequest(input, preview(honest))).toBe(preview(honest).body_json);
    // The version is the operator's, never the server's choice.
    expect(() => verifyPreviewMatchesRequest({ ...input, version: undefined }, preview(honest))).toThrow(
      /version must be set/,
    );
    expect(() => verifyPreviewMatchesRequest(input, preview({ ...honest, version: 2 ** 40 }))).toThrow(/version/);
    // Without expires_at, the expiry must sit at now + ttl_hours.
    const ttlInput = { ...input, expires_at: undefined, ttl_hours: 24 };
    const now = 2_000_000_000 - 24 * 3600;
    expect(() => verifyPreviewMatchesRequest(ttlInput, preview(honest), { nowSecs: now })).not.toThrow();
    expect(() => verifyPreviewMatchesRequest(ttlInput, preview(honest), { nowSecs: now - 7 * 86400 })).toThrow(
      /ttl_hours/,
    );
    // ECH names default to cloudflare-ech.com when none were requested.
    const ech = { ...honest, ech_public_names: ['ech.example.net'] };
    expect(() => verifyPreviewMatchesRequest(input, preview(ech))).toThrow(/ech_public_names/);
    // Requested processes must survive.
    const procInput = { ...input, ai_extra_processes: ['Example AI'] };
    expect(() => verifyPreviewMatchesRequest(procInput, preview(honest))).toThrow(/ai_processes/);
    // Server-added AI entries need the operator's approval.
    for (const [added, entry] of [
      [{ ...honest, ai_domains: [...honest.ai_domains, 'added-ai.example'] }, 'added-ai.example'],
      [{ ...honest, ai_cidrs: ['198.51.100.0/24'] }, '198.51.100.0/24'],
      [{ ...honest, ai_processes: ['Added AI'] }, 'Added AI'],
    ] as const) {
      expect(() => verifyPreviewMatchesRequest(input, preview(added))).toThrow(/approve-server-additions/);
      expect(() =>
        verifyPreviewMatchesRequest(input, preview(added), { approveServerAdditions: [entry] }),
      ).not.toThrow();
      // Approval binds to what was reviewed, not to any later preview.
      expect(() =>
        verifyPreviewMatchesRequest(input, preview(added), { approveServerAdditions: ['other.example'] }),
      ).toThrow(/approve-server-additions/);
    }
  });
});
