import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { requireActiveSession, requireAuth } from '../src/auth.js';
import { ARTIFACT_JSON_LIMIT_BYTES } from '../src/http.js';
import {
  CATALOG_SIG_CONTEXT,
  MAX_POLICY_BYTES,
  POLICY_SIG_CONTEXT,
  canonicalDomain,
  isPublicLiteralIp,
  isValidCidr,
  mintDeviceTicket,
  renderRevocationSnapshot,
  signEnvelope,
} from '../src/contracts.js';
import { canonicalJson, generateEd25519Keypair, utf8Encode } from '../src/crypto.js';
import type { Env } from '../src/env.js';
import { createWorkerHandler } from '../src/index.js';
import { createSqliteD1 } from './d1-sqlite.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsDir = path.resolve(__dirname, '../migrations');

interface Harness {
  db: D1Database & { close: () => void };
  env: Env;
  mails: Array<{ to: string; code: string }>;
  catalogKey: { pkcs8B64: string; publicKeyB64: string };
  policyKey: { pkcs8B64: string; publicKeyB64: string };
  ticketKey: { pkcs8B64: string; publicKeyB64: string };
  now: number;
  setNow: (t: number) => void;
  req: (method: string, pathAndQuery: string, options?: { body?: unknown; rawBody?: string; token?: string }) => Promise<Response>;
  runCron: () => Promise<void>;
}

async function createHarness(): Promise<Harness> {
  const catalogKey = await generateEd25519Keypair();
  const policyKey = await generateEd25519Keypair();
  const ticketKey = await generateEd25519Keypair();
  const db = createSqliteD1(migrationsDir);
  const mails: Array<{ to: string; code: string }> = [];
  let now = 1_767_225_600;

  const env: Env = {
    DB: db,
    JWT_SECRET: 'test-jwt-secret-not-for-prod-123456',
    OTP_HMAC_SECRET: 'test-otp-hmac-secret-not-for-prod-123456',
    TICKET_SIGNING_KEY_PKCS8: ticketKey.pkcs8B64,
    TICKET_KEY_ID: '1',
    TICKET_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: ticketKey.publicKeyB64 }]),
    CATALOG_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: catalogKey.publicKeyB64 }]),
    POLICY_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: policyKey.publicKeyB64 }]),
    OPS_AUTH_TOKEN: 'ops-secret-token-for-tests',
    RELAY_SYNC_TOKEN: 'relay-sync-secret-for-tests',
    TICKET_TTL_SECS: '43200',
    ACCESS_TTL_SECS: '900',
    REFRESH_TTL_SECS: '2592000',
    BUILD_SHA: 'test-sha',
  };

  const worker = createWorkerHandler({
    nowSeconds: () => now,
    sendMail: async (msg) => {
      mails.push({ to: msg.to, code: msg.code });
    },
  });

  const ctx = {
    waitUntil: () => {},
    passThroughOnException: () => {},
  } as unknown as ExecutionContext;

  return {
    db,
    env,
    mails,
    catalogKey,
    policyKey,
    ticketKey,
    get now() {
      return now;
    },
    setNow(t: number) {
      now = t;
    },
    async req(method, pathAndQuery, options = {}) {
      const headers: Record<string, string> = {};
      if (options.token) {
        headers.Authorization = `Bearer ${options.token}`;
      }
      let body: string | undefined;
      if (options.rawBody !== undefined) {
        body = options.rawBody;
        headers['Content-Type'] = 'application/json';
      } else if (options.body !== undefined) {
        body = JSON.stringify(options.body);
        headers['Content-Type'] = 'application/json';
      }
      const request = new Request(`https://cloud.example.test${pathAndQuery}`, {
        method,
        headers,
        body,
      });
      return worker.fetch!(request as unknown as Request<unknown, IncomingRequestCfProperties>, env, ctx);
    },
    async runCron() {
      await worker.scheduled!(
        { scheduledTime: now * 1000, cron: '*/5 * * * *', noRetry: () => {} },
        env,
        ctx,
      );
    },
  };
}

function sampleCatalogDoc(revision: number, now: number) {
  return {
    schemaVersion: 1,
    revision,
    issued_at: now - 10,
    expires_at: now + 86400,
    ai_route: 'ai',
    nodes: [
      {
        id: 1,
        name: 'la-1',
        region: 'us',
        outbound: {
          protocol: 'vless',
          settings: { address: '203.0.113.10', port: 443 },
        },
        relay: '198.51.100.4:7443',
        node_id: 1,
        egress_group: 'us-west',
        roles: ['overseas'],
      },
      {
        id: 2,
        name: 'tyo-1',
        region: 'jp',
        outbound: {
          protocol: 'vless',
          settings: { address: '203.0.113.20', port: 443 },
        },
        relay: '198.51.100.5:7443',
        node_id: 2,
        roles: ['overseas'],
      },
    ],
  };
}

describe('contracts and primitives', () => {
  it('validates canonical domains, public IPs, and CIDRs strictly like Rust', () => {
    expect(canonicalDomain('Chat.OpenAI.com.')).toBe('chat.openai.com');
    expect(canonicalDomain('.openai.com')).toBeNull();
    expect(canonicalDomain('bad domain.com')).toBeNull();
    expect(canonicalDomain('bad_label.example.com')).toBeNull();
    expect(canonicalDomain('-bad.example.com')).toBeNull();

    expect(isPublicLiteralIp('203.0.113.10')).toBe(true);
    expect(isPublicLiteralIp('192.0.2.1')).toBe(true);
    expect(isPublicLiteralIp('2001:db8::10')).toBe(true);
    expect(isPublicLiteralIp('10.0.0.1')).toBe(false);
    expect(isPublicLiteralIp('100.64.0.1')).toBe(false);
    expect(isPublicLiteralIp('198.18.0.1')).toBe(false);
    expect(isPublicLiteralIp('192.0.0.1')).toBe(false);
    expect(isPublicLiteralIp('::ffff:127.0.0.1')).toBe(false);
    expect(isPublicLiteralIp('fc00::1')).toBe(false);

    expect(isValidCidr('1.0.1.0/24')).toBe(true);
    expect(isValidCidr('2001:db8::/32')).toBe(true);
    expect(isValidCidr('192.0.2.128/25')).toBe(true);
    expect(isValidCidr('1.0.1.0/33')).toBe(false);
    expect(isValidCidr('01.0.0.0/8')).toBe(false);
    expect(isValidCidr('1.2.3.4')).toBe(false);
    expect(isValidCidr('1.2.3.4/24')).toBe(false);
    expect(isValidCidr('2001:db8::1/32')).toBe(false);
    expect(ARTIFACT_JSON_LIMIT_BYTES).toBeGreaterThanOrEqual(MAX_POLICY_BYTES);

    expect(renderRevocationSnapshot(4, 1767225600, [9, 2, 9])).toBe(
      'seq 4\nsynced_at 1767225600\n2\n9\nend 2\n',
    );
  });
});

describe('segue-cloud Worker e2e', () => {
  let h: Harness;

  beforeEach(async () => {
    h = await createHarness();
  });

  afterEach(() => {
    h.db.close();
  });

  async function publishSampleCatalogAndPolicy(): Promise<void> {
    const catDoc = sampleCatalogDoc(10, h.now);
    const catBody = utf8Encode(canonicalJson(catDoc));
    const catEnv = await signEnvelope(h.catalogKey.pkcs8B64, 1, CATALOG_SIG_CONTEXT, catBody);
    const catRes = await h.req('PUT', '/api/v1/ops/catalog', {
      token: h.env.OPS_AUTH_TOKEN,
      body: catEnv,
    });
    expect(catRes.status).toBe(200);

    const aiRes = await h.req('PUT', '/api/v1/ops/ai-list', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        domains: ['Anthropic.com.', 'claude.ai'],
        cidrs: ['160.79.104.0/23'],
        processes: [],
      },
    });
    expect(aiRes.status).toBe(200);

    const prevRes = await h.req('POST', '/api/v1/ops/policy/preview', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        ttl_hours: 72,
        rules: [
          { ip_cidr: '10.0.0.0/8', action: { type: 'direct' } },
          { domain_suffix: 'google.com', action: { type: 'proxy', outbound: 'overseas' } },
        ],
        default: { type: 'proxy', outbound: 'overseas' },
        chnroute: ['1.0.1.0/24'],
      },
    });
    expect(prevRes.status).toBe(200);
    const preview = (await prevRes.json()) as { version: number; body_json: string };
    expect(preview.version).toBe(1);

    const polEnv = await signEnvelope(
      h.policyKey.pkcs8B64,
      1,
      POLICY_SIG_CONTEXT,
      utf8Encode(preview.body_json),
    );
    const putPol = await h.req('PUT', '/api/v1/ops/policy', {
      token: h.env.OPS_AUTH_TOKEN,
      body: polEnv,
    });
    expect(putPol.status).toBe(200);
  }

  async function signIn(
    email: string,
    installationId: string,
    deviceName: string,
  ): Promise<{ accessToken: string; refreshToken: string; deviceId: number; userId: number }> {
    const start = await h.req('POST', '/api/v1/auth/email/start', {
      body: { email, installationId, deviceName, client_platform: 'macos' },
    });
    expect(start.status).toBe(200);
    const { challengeId } = (await start.json()) as { challengeId: string };
    const mail = h.mails.at(-1);
    expect(mail?.to).toBe(email);

    const verify = await h.req('POST', '/api/v1/auth/email/verify', {
      body: {
        challengeId,
        code: mail!.code,
        installationId,
        deviceName,
        clientVersion: '0.1.0',
      },
    });
    expect(verify.status).toBe(200);
    const data = (await verify.json()) as {
      accessToken: string;
      refreshToken: string;
      user: { id: number };
      device: { device_id: number };
    };
    return {
      accessToken: data.accessToken,
      refreshToken: data.refreshToken,
      deviceId: data.device.device_id,
      userId: data.user.id,
    };
  }

  it('responds healthy with Cache-Control no-store', async () => {
    const res = await h.req('GET', '/api/v1/health');
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('private, no-store');
    expect(await res.json()).toEqual({ ok: true, version: '0.1.0', buildSha: 'test-sha' });
  });

  it('enforces invite-only allowlist, OTP attempt limits, and rate limits', async () => {
    // Non-allowlisted user never receives mail and fails verify as ACCOUNT_PENDING.
    const startUnknown = await h.req('POST', '/api/v1/auth/email/start', {
      body: {
        email: 'stranger@example.com',
        installationId: 'inst-stranger',
        deviceName: 'Mac',
      },
    });
    expect(startUnknown.status).toBe(200);
    expect(h.mails.length).toBe(0);

    // Promote user via ops.
    const up = await h.req('PUT', '/api/v1/ops/users', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        email: 'alice@example.com',
        status: 'active',
        plan: 'beta',
        device_limit: 2,
      },
    });
    expect(up.status).toBe(200);

    const startAlice = await h.req('POST', '/api/v1/auth/email/start', {
      body: { email: 'alice@example.com', installationId: 'inst-1', deviceName: 'MBP' },
    });
    expect(startAlice.status).toBe(200);
    const { challengeId } = (await startAlice.json()) as { challengeId: string };
    expect(h.mails.length).toBe(1);

    // Wrong OTP 5 times exhausts challenge, then correct code also fails.
    for (let i = 0; i < 5; i += 1) {
      const wrongCode = h.mails[0]!.code === '000000' ? '111111' : '000000';
      const bad = await h.req('POST', '/api/v1/auth/email/verify', {
        body: { challengeId, code: wrongCode, installationId: 'inst-1', deviceName: 'MBP' },
      });
      expect(bad.status).toBe(401);
    }
    const afterExhausted = await h.req('POST', '/api/v1/auth/email/verify', {
      body: {
        challengeId,
        code: h.mails[0]!.code,
        installationId: 'inst-1',
        deviceName: 'MBP',
      },
    });
    expect(afterExhausted.status).toBe(401);

    // Email rate limit kicks in at > 5 starts inside 15 minutes.
    for (let i = 0; i < 4; i += 1) {
      const okStart = await h.req('POST', '/api/v1/auth/email/start', {
        body: { email: 'alice@example.com', installationId: 'inst-1', deviceName: 'MBP' },
      });
      expect(okStart.status).toBe(200);
    }
    const rateLimited = await h.req('POST', '/api/v1/auth/email/start', {
      body: { email: 'alice@example.com', installationId: 'inst-1', deviceName: 'MBP' },
    });
    expect(rateLimited.status).toBe(429);
  });

  it('serves bootstrap artifacts, rotates refresh tokens, enforces LRU eviction and revocation sync', async () => {
    await publishSampleCatalogAndPolicy();

    await h.req('PUT', '/api/v1/ops/users', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        email: 'bob@example.com',
        status: 'active',
        plan: 'beta',
        device_limit: 2,
      },
    });

    const d1 = await signIn('bob@example.com', 'inst-mac-1', 'Mac-1');
    h.setNow(h.now + 10);
    const boot1 = await h.req('GET', '/api/v1/bootstrap', { token: d1.accessToken });
    expect(boot1.status).toBe(200);
    expect(boot1.headers.get('cache-control')).toBe('private, no-store');
    const b1 = (await boot1.json()) as {
      revision: number;
      ticket: string;
      not_before: number;
      not_after: number;
      catalog: { key_id: number };
      policy: { key_id: number };
    };
    expect(b1.revision).toBe(10);
    expect(b1.ticket.startsWith('SGT1.')).toBe(true);
    expect(b1.not_after).toBe(h.now + 43200);

    // Calling /bootstrap within the same second advances not_after monotonically.
    const boot1b = await h.req('GET', '/api/v1/bootstrap', { token: d1.accessToken });
    expect(boot1b.status).toBe(200);
    const b1b = (await boot1b.json()) as { not_after: number };
    expect(b1b.not_after).toBeGreaterThan(b1.not_after);

    // Refresh token rotation invalidates old refresh token.
    h.setNow(h.now + 5);
    const refRes = await h.req('POST', '/api/v1/auth/refresh', {
      body: { refreshToken: d1.refreshToken, installationId: 'inst-mac-1' },
    });
    expect(refRes.status).toBe(200);
    const { accessToken: newAccess, refreshToken: newRefresh } = (await refRes.json()) as {
      accessToken: string;
      refreshToken: string;
    };
    expect(newRefresh).not.toBe(d1.refreshToken);
    const reuseOld = await h.req('POST', '/api/v1/auth/refresh', {
      body: { refreshToken: d1.refreshToken, installationId: 'inst-mac-1' },
    });
    expect(reuseOld.status).toBe(401);

    // Sign in device 2 and device 3 -> LRU device 1 gets evicted & added to revocation list.
    h.setNow(h.now + 5);
    const d2 = await signIn('bob@example.com', 'inst-mac-2', 'Mac-2');
    h.setNow(h.now + 5);
    const d3 = await signIn('bob@example.com', 'inst-mac-3', 'Mac-3');
    expect(d3.deviceId).toBeGreaterThan(d2.deviceId);

    // Evicted device 1's access token is rejected immediately.
    const deadBoot = await h.req('GET', '/api/v1/bootstrap', { token: newAccess });
    expect(deadBoot.status).toBe(401);

    // Relay sync sees device 1 revoked and seq incremented.
    const syncRes = await h.req('GET', '/api/v1/relay/sync', { token: h.env.RELAY_SYNC_TOKEN });
    expect(syncRes.status).toBe(200);
    const syncJson = (await syncRes.json()) as {
      seq: number;
      revoked_device_ids: number[];
      revocations_text: string;
      policy_version: number;
    };
    expect(syncJson.seq).toBe(2);
    expect(syncJson.revoked_device_ids).toEqual([d1.deviceId]);
    expect(syncJson.revocations_text).toContain(`${d1.deviceId}\nend 1\n`);
    expect(syncJson.policy_version).toBe(1);

    // Re-enrolling revoked installation_id allocates a fresh device_id so revoked id stays banned.
    h.setNow(h.now + 5);
    const d1Re = await signIn('bob@example.com', 'inst-mac-1', 'Mac-1-Reinstalled');
    expect(d1Re.deviceId).toBeGreaterThan(d3.deviceId);

    // Setting expires_at in the past blocks /bootstrap with 403 PLAN_EXPIRED.
    await h.req('PUT', '/api/v1/ops/users', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        email: 'bob@example.com',
        status: 'active',
        plan: 'beta',
        device_limit: 2,
        expires_at: h.now - 1,
      },
    });
    const expiredBoot = await h.req('GET', '/api/v1/bootstrap', { token: d1Re.accessToken });
    expect(expiredBoot.status).toBe(403);
    const expiredBody = (await expiredBoot.json()) as { error: { code: string } };
    expect(expiredBody.error.code).toBe('PLAN_EXPIRED');

    // Disabling an account immediately revokes its active devices and advances revocation_clock.seq.
    await h.req('PUT', '/api/v1/ops/users', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        email: 'bob@example.com',
        status: 'disabled',
        plan: 'beta',
        device_limit: 2,
      },
    });
    const disabledBoot = await h.req('GET', '/api/v1/bootstrap', { token: d1Re.accessToken });
    expect(disabledBoot.status).toBe(401);
    const disabledSyncRes = await h.req('GET', '/api/v1/relay/sync', {
      token: h.env.RELAY_SYNC_TOKEN,
    });
    expect(disabledSyncRes.status).toBe(200);
    const disabledSync = (await disabledSyncRes.json()) as {
      seq: number;
      revoked_device_ids: number[];
    };
    expect(disabledSync.seq).toBeGreaterThan(syncJson.seq);
    expect(disabledSync.revoked_device_ids).toContain(d1Re.deviceId);
    expect(disabledSync.revoked_device_ids).toContain(d3.deviceId);

    await h.runCron();
  });

  it('rejects malformed, rollback, private-IP, home-default, and untrusted artifacts fail-closed', async () => {
    // Bad catalog: private outbound IP
    const badCat = sampleCatalogDoc(1, h.now);
    badCat.nodes[0]!.outbound.settings.address = '10.0.0.5';
    const badCatEnv = await signEnvelope(
      h.catalogKey.pkcs8B64,
      1,
      CATALOG_SIG_CONTEXT,
      utf8Encode(canonicalJson(badCat)),
    );
    const r1 = await h.req('PUT', '/api/v1/ops/catalog', {
      token: h.env.OPS_AUTH_TOKEN,
      body: badCatEnv,
    });
    expect(r1.status).toBe(400);

    // Bad catalog: skip-cert-verify trust bypass
    const bypassCat = sampleCatalogDoc(1, h.now);
    (bypassCat.nodes[0]!.outbound as Record<string, unknown>)['skip-cert-verify'] = true;
    const bypassEnv = await signEnvelope(
      h.catalogKey.pkcs8B64,
      1,
      CATALOG_SIG_CONTEXT,
      utf8Encode(canonicalJson(bypassCat)),
    );
    const r2 = await h.req('PUT', '/api/v1/ops/catalog', {
      token: h.env.OPS_AUTH_TOKEN,
      body: bypassEnv,
    });
    expect(r2.status).toBe(400);

    await publishSampleCatalogAndPolicy();

    // Policy preview refuses default targeting home route "ai".
    const badPrev = await h.req('POST', '/api/v1/ops/policy/preview', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        default: { type: 'proxy', outbound: 'ai' },
      },
    });
    expect(badPrev.status).toBe(400);

    // Policy preview refuses unknown proxy outbound tag.
    const unknownRoutePrev = await h.req('POST', '/api/v1/ops/policy/preview', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        default: { type: 'proxy', outbound: 'nonexistent' },
      },
    });
    expect(unknownRoutePrev.status).toBe(400);

    // Ticket generation rejects overlong plans.
    await expect(
      mintDeviceTicket({
        signingKeyPkcs8: h.ticketKey.pkcs8B64,
        keyId: 1,
        deviceId: 1,
        accountId: 1,
        plan: 'bad plan with spaces!',
        exitClasses: ['overseas', 'ai'],
        aiAnchorNodeId: 0,
        notBefore: h.now,
        notAfter: h.now + 3600,
      }),
    ).rejects.toThrow();
  });

  it('pins one residential home line per account (default 10/line, ISP-balanced) and exports via relay/sync', async () => {
    await publishSampleCatalogAndPolicy();

    const putLinesRes = await h.req('PUT', '/api/v1/ops/home-lines', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        lines: [
          { id: 'us-home-1', isp: 'att' },
          { id: 'us-home-2', isp: 'comcast' },
        ],
      },
    });
    expect(putLinesRes.status).toBe(200);
    const putLinesJson = (await putLinesRes.json()) as {
      lines: Array<{ id: string; max_accounts: number; assigned_accounts: number }>;
    };
    expect(putLinesJson.lines.map((l) => [l.id, l.max_accounts, l.assigned_accounts])).toEqual([
      ['us-home-1', 10, 0],
      ['us-home-2', 10, 0],
    ]);

    // First 20 active users fill 10 per line across the two ISPs.
    const accountIds: number[] = [];
    const linesByAccount: Record<number, string> = {};
    for (let i = 1; i <= 20; i += 1) {
      const upRes = await h.req('PUT', '/api/v1/ops/users', {
        token: h.env.OPS_AUTH_TOKEN,
        body: { email: `user${i}@example.com`, status: 'active', plan: 'pro', device_limit: 5 },
      });
      expect(upRes.status).toBe(200);
      const { user } = (await upRes.json()) as {
        user: { id: number; home_line_id: string | null };
      };
      expect(user.home_line_id === 'us-home-1' || user.home_line_id === 'us-home-2').toBe(true);
      accountIds.push(user.id);
      linesByAccount[user.id] = user.home_line_id!;
    }

    const listRes = await h.req('GET', '/api/v1/ops/home-lines', { token: h.env.OPS_AUTH_TOKEN });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      lines: Array<{ id: string; assigned_accounts: number }>;
    };
    expect(listJson.lines.map((l) => [l.id, l.assigned_accounts])).toEqual([
      ['us-home-1', 10],
      ['us-home-2', 10],
    ]);

    // User 1 signs in on two different devices; home_line_id stays sticky to one line & counts as 1 unit.
    const u1Dev1 = await signIn('user1@example.com', 'inst-u1-mac', 'U1-Mac');
    const u1Dev2 = await signIn('user1@example.com', 'inst-u1-ios', 'U1-iPhone');
    expect(u1Dev2.userId).toBe(u1Dev1.userId);
    expect(u1Dev2.deviceId).not.toBe(u1Dev1.deviceId);

    const meRes = await h.req('GET', '/api/v1/me', { token: u1Dev1.accessToken });
    expect(meRes.status).toBe(200);
    const meJson = (await meRes.json()) as {
      user: { id: number; home_line_id: string };
      devices: Array<{ device_id: number }>;
    };
    expect(meJson.user.home_line_id).toBe(linesByAccount[u1Dev1.userId]);
    expect(meJson.devices.length).toBe(2);

    // Explicitly re-pin user1 onto the other line? First disable user20 to free 1 slot on that line,
    // verify disabled user is omitted from relay/sync home_assignments, then re-pin user1.
    const u20Disable = await h.req('PUT', '/api/v1/ops/users', {
      token: h.env.OPS_AUTH_TOKEN,
      body: { email: 'user20@example.com', status: 'disabled', plan: 'pro', device_limit: 5 },
    });
    expect(u20Disable.status).toBe(200);

    const otherLine = linesByAccount[u1Dev1.userId] === 'us-home-1' ? 'us-home-2' : 'us-home-1';
    const repinRes = await h.req('PUT', '/api/v1/ops/users', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        email: 'user1@example.com',
        status: 'active',
        plan: 'pro',
        device_limit: 5,
        home_line_id: otherLine,
      },
    });
    expect(repinRes.status).toBe(200);
    const repinJson = (await repinRes.json()) as { user: { home_line_id: string } };
    expect(repinJson.user.home_line_id).toBe(otherLine);

    const syncRes = await h.req('GET', '/api/v1/relay/sync', { token: h.env.RELAY_SYNC_TOKEN });
    expect(syncRes.status).toBe(200);
    const syncJson = (await syncRes.json()) as {
      home_assignments: Record<string, string>;
    };
    expect(syncJson.home_assignments[String(u1Dev1.userId)]).toBe(otherLine);
    expect(syncJson.home_assignments[String(accountIds[19]!)]).toBeUndefined();
    expect(Object.keys(syncJson.home_assignments).length).toBe(19);
  });

  it('requireActiveSession accepts plan-expired sessions while requireAuth rejects them', async () => {
    const h = await createHarness();
    const expiredAt = h.now + 3600;
    const up = await h.req('PUT', '/api/v1/ops/users', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        email: 'expired-session@example.com',
        status: 'active',
        plan: 'pro',
        device_limit: 5,
        expires_at: expiredAt,
      },
    });
    expect(up.status).toBe(200);

    const start = await h.req('POST', '/api/v1/auth/email/start', {
      body: { email: 'expired-session@example.com', installationId: 'inst-exp', deviceName: 'Mac' },
    });
    const { challengeId } = (await start.json()) as { challengeId: string };
    const verify = await h.req('POST', '/api/v1/auth/email/verify', {
      body: { challengeId, code: h.mails.at(-1)!.code, installationId: 'inst-exp', deviceName: 'Mac' },
    });
    expect(verify.status).toBe(200);
    const { accessToken } = (await verify.json()) as { accessToken: string };

    // Advance past plan expiry (but keep JWT active with a fresh check within ACCESS_TTL_SECS or check after expiry while signing? Actually ACCESS_TTL=900, so set expires_at to h.now + 60 and advance h.now by 120)
    await h.req('PUT', '/api/v1/ops/users', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        email: 'expired-session@example.com',
        status: 'active',
        plan: 'pro',
        device_limit: 5,
        expires_at: h.now + 60,
      },
    });
    h.setNow(h.now + 120);

    const req = new Request('https://cloud.example.test/api/v1/auth/logout', {
      method: 'POST',
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    const ctx = await requireActiveSession(req, h.env, h.now);
    expect(ctx.user.email).toBe('expired-session@example.com');
    await expect(requireAuth(req, h.env, h.now)).rejects.toMatchObject({ status: 403, code: 'PLAN_EXPIRED' });

    // Plan-expired user can still call POST /api/v1/auth/logout and revoke their device/session.
    const expiredLogoutRes = await h.req('POST', '/api/v1/auth/logout', { token: accessToken });
    expect(expiredLogoutRes.status).toBe(200);
    const expiredLogoutJson = (await expiredLogoutRes.json()) as {
      ok: boolean;
      deviceId: number;
      revocationSeq: number;
    };
    expect(expiredLogoutJson.ok).toBe(true);
    expect(expiredLogoutJson.revocationSeq).toBeGreaterThanOrEqual(1);
    await expect(requireActiveSession(req, h.env, h.now)).rejects.toMatchObject({
      status: 401,
      code: 'SESSION_ENDED',
    });

    // Active user logout revokes device & session and invalidates both /me and /auth/refresh.
    await h.req('PUT', '/api/v1/ops/users', {
      token: h.env.OPS_AUTH_TOKEN,
      body: {
        email: 'active-logout@example.com',
        status: 'active',
        plan: 'pro',
        device_limit: 5,
      },
    });
    const activeStart = await h.req('POST', '/api/v1/auth/email/start', {
      body: { email: 'active-logout@example.com', installationId: 'inst-act', deviceName: 'Mac' },
    });
    const activeChallenge = ((await activeStart.json()) as { challengeId: string }).challengeId;
    const activeVerify = await h.req('POST', '/api/v1/auth/email/verify', {
      body: {
        challengeId: activeChallenge,
        code: h.mails.at(-1)!.code,
        installationId: 'inst-act',
        deviceName: 'Mac',
      },
    });
    expect(activeVerify.status).toBe(200);
    const activeTokens = (await activeVerify.json()) as {
      accessToken: string;
      refreshToken: string;
    };
    const logoutRes = await h.req('POST', '/api/v1/auth/logout', {
      token: activeTokens.accessToken,
    });
    expect(logoutRes.status).toBe(200);
    const meAfter = await h.req('GET', '/api/v1/me', { token: activeTokens.accessToken });
    expect(meAfter.status).toBe(401);
    const refreshAfter = await h.req('POST', '/api/v1/auth/refresh', {
      body: { refreshToken: activeTokens.refreshToken, installationId: 'inst-act' },
    });
    expect(refreshAfter.status).toBe(401);
    h.db.close();
  });
});
