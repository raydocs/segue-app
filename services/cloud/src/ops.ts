import { requireStaticBearer, revokeDeviceById } from './auth.js';
import {
  canonicalDomain,
  isNonNegInt,
  isValidCidr,
  isValidPlan,
  validateAndNormalizePolicyBody,
  validateCatalogEnvelope,
  validatePolicyEnvelope,
  type RuleAction,
  type RuleSpec,
} from './contracts.js';
import { b64Decode, sha256Hex, utf8Decode, utf8Encode } from './crypto.js';
import { parseTrustedKeys, type Env } from './env.js';
import { badRequest, conflict } from './errors.js';
import { ARTIFACT_JSON_LIMIT_BYTES, jsonResponse, readBoundedText, readJsonObject } from './http.js';

const USER_STATUSES = new Set(['pending', 'active', 'disabled']);

interface CatalogSummaryRow {
  revision: number;
  envelope_json: string;
  content_sha256: string;
}

interface AiListRow {
  revision: number;
  domains_json: string;
  cidrs_json: string;
  processes_json: string;
}

async function knownCatalogRoutes(
  db: D1Database,
): Promise<{ aiRoute: string; proxyTags: Set<string> }> {
  const row = await db
    .prepare('SELECT envelope_json FROM managed_catalog WHERE singleton_id = 1')
    .first<{ envelope_json: string }>();
  const proxyTags = new Set<string>(['overseas']);
  if (!row) {
    return { aiRoute: 'ai', proxyTags };
  }
  try {
    const envObj = JSON.parse(row.envelope_json) as { body: string };
    const decoded = JSON.parse(utf8Decode(b64Decode(envObj.body))) as {
      ai_route?: string;
      nodes?: Array<{ name?: string }>;
    };
    const aiRoute = typeof decoded.ai_route === 'string' ? decoded.ai_route : 'ai';
    proxyTags.add(aiRoute);
    if (Array.isArray(decoded.nodes)) {
      for (const n of decoded.nodes) {
        if (typeof n.name === 'string') proxyTags.add(n.name);
      }
    }
    return { aiRoute, proxyTags };
  } catch {
    return { aiRoute: 'ai', proxyTags };
  }
}

export async function handleOpsUpsertUser(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const body = await readJsonObject(request);
  const email =
    typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw badRequest('INVALID_EMAIL', 'Valid email is required');
  }
  const status = typeof body.status === 'string' ? body.status.trim() : 'active';
  if (!USER_STATUSES.has(status)) {
    throw badRequest('INVALID_STATUS', 'status must be pending | active | disabled');
  }
  const plan = typeof body.plan === 'string' ? body.plan.trim() : 'beta';
  if (!isValidPlan(plan) || plan === '') {
    throw badRequest('INVALID_PLAN', 'plan must be 1..=32 ASCII [A-Za-z0-9_-]');
  }
  const deviceLimit = body.device_limit ?? 2;
  if (typeof deviceLimit !== 'number' || !Number.isInteger(deviceLimit) || deviceLimit < 1 || deviceLimit > 25) {
    throw badRequest('INVALID_DEVICE_LIMIT', 'device_limit must be an integer 1..=25');
  }
  let expiresAt: number | null = null;
  if (body.expires_at !== undefined && body.expires_at !== null) {
    if (!isNonNegInt(body.expires_at)) {
      throw badRequest('INVALID_EXPIRY', 'expires_at must be a non-negative integer or null');
    }
    expiresAt = body.expires_at;
  }

  await env.DB.prepare(
    `INSERT INTO users (email, status, plan, device_limit, expires_at, created_at, updated_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
     ON CONFLICT(email) DO UPDATE SET
       status = excluded.status,
       plan = excluded.plan,
       device_limit = excluded.device_limit,
       expires_at = excluded.expires_at,
       updated_at = excluded.updated_at`,
  )
    .bind(email, status, plan, deviceLimit, expiresAt, nowSecs)
    .run();

  const row = await env.DB.prepare(
    'SELECT id, email, status, plan, device_limit, expires_at, updated_at FROM users WHERE email = ?1',
  )
    .bind(email)
    .first<{
      id: number;
      email: string;
      status: string;
      plan: string;
      device_limit: number;
      expires_at: number | null;
      updated_at: number;
    }>();

  if (status === 'disabled' && row) {
    const activeDevices = await env.DB.prepare(
      "SELECT id FROM devices WHERE user_id = ?1 AND status = 'active' ORDER BY id ASC",
    )
      .bind(row.id)
      .all<{ id: number }>();
    for (const dev of activeDevices.results) {
      await revokeDeviceById(env.DB, dev.id, nowSecs);
    }
  }

  return jsonResponse(200, { user: row });
}

export async function handleOpsPutAiList(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const body = await readJsonObject(request, ARTIFACT_JSON_LIMIT_BYTES);
  const rawDomains = Array.isArray(body.domains) ? body.domains : [];
  const rawCidrs = Array.isArray(body.cidrs) ? body.cidrs : [];
  const rawProcesses = Array.isArray(body.processes) ? body.processes : [];

  const domains: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < rawDomains.length; i += 1) {
    const raw = rawDomains[i];
    if (typeof raw !== 'string') {
      throw badRequest('INVALID_AI_DOMAINS', `domains[${i}] must be string`);
    }
    const canon = canonicalDomain(raw);
    if (!canon) {
      throw badRequest('INVALID_AI_DOMAINS', `domains[${i}] is invalid: ${raw}`);
    }
    if (!seen.has(canon)) {
      seen.add(canon);
      domains.push(canon);
    }
  }
  const cidrs: string[] = [];
  for (let i = 0; i < rawCidrs.length; i += 1) {
    const raw = rawCidrs[i];
    if (typeof raw !== 'string' || !isValidCidr(raw)) {
      throw badRequest('INVALID_AI_CIDRS', `cidrs[${i}] is invalid`);
    }
    cidrs.push(raw);
  }
  if (rawProcesses.some((p) => typeof p !== 'string')) {
    throw badRequest('INVALID_AI_PROCESSES', 'processes must be an array of strings');
  }

  const prev = await env.DB.prepare(
    'SELECT revision FROM managed_ai_list WHERE singleton_id = 1',
  ).first<{ revision: number }>();
  const nextRevision = (prev?.revision ?? 0) + 1;

  await env.DB.prepare(
    `INSERT INTO managed_ai_list (singleton_id, revision, domains_json, cidrs_json, processes_json, updated_at)
     VALUES (1, ?1, ?2, ?3, ?4, ?5)
     ON CONFLICT(singleton_id) DO UPDATE SET
       revision = excluded.revision,
       domains_json = excluded.domains_json,
       cidrs_json = excluded.cidrs_json,
       processes_json = excluded.processes_json,
       updated_at = excluded.updated_at`,
  )
    .bind(
      nextRevision,
      JSON.stringify(domains),
      JSON.stringify(cidrs),
      JSON.stringify(rawProcesses),
      nowSecs,
    )
    .run();

  return jsonResponse(200, {
    revision: nextRevision,
    domains,
    cidrs,
    processes: rawProcesses,
    updated_at: nowSecs,
  });
}

export async function handleOpsPutCatalog(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const rawText = await readBoundedText(request, ARTIFACT_JSON_LIMIT_BYTES);
  const trustedKeys = parseTrustedKeys(env.CATALOG_PUBLIC_KEYS_JSON, 'CATALOG_PUBLIC_KEYS_JSON');
  const validated = await validateCatalogEnvelope(utf8Encode(rawText), nowSecs, trustedKeys);

  const existing = await env.DB.prepare(
    'SELECT revision, content_sha256 FROM managed_catalog WHERE singleton_id = 1',
  ).first<CatalogSummaryRow>();

  if (existing) {
    if (validated.revision === existing.revision) {
      if (validated.contentSha256 === existing.content_sha256) {
        return jsonResponse(200, {
          revision: validated.revision,
          content_sha256: validated.contentSha256,
          idempotent: true,
        });
      }
      throw conflict('CATALOG_DIGEST_CONFLICT', 'Same revision with different catalog digest');
    }
    if (validated.revision < existing.revision) {
      throw conflict('CATALOG_ROLLBACK', 'Catalog revision must increase strictly');
    }
  }

  await env.DB.prepare(
    `INSERT INTO managed_catalog (singleton_id, revision, envelope_json, content_sha256, expires_at, updated_at)
     VALUES (1, ?1, ?2, ?3, ?4, ?5)
     ON CONFLICT(singleton_id) DO UPDATE SET
       revision = excluded.revision,
       envelope_json = excluded.envelope_json,
       content_sha256 = excluded.content_sha256,
       expires_at = excluded.expires_at,
       updated_at = excluded.updated_at`,
  )
    .bind(
      validated.revision,
      validated.envelopeJson,
      validated.contentSha256,
      validated.expiresAt,
      nowSecs,
    )
    .run();

  return jsonResponse(200, {
    revision: validated.revision,
    expires_at: validated.expiresAt,
    content_sha256: validated.contentSha256,
    idempotent: false,
  });
}

export async function handleOpsPolicyPreview(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const input = await readJsonObject(request, ARTIFACT_JSON_LIMIT_BYTES);

  const ttlHours = input.ttl_hours ?? 72;
  if (typeof ttlHours !== 'number' || !Number.isFinite(ttlHours) || ttlHours <= 0 || ttlHours > 720) {
    throw badRequest('INVALID_TTL', 'ttl_hours must be 1..=720');
  }

  const aiRow = await env.DB.prepare(
    'SELECT domains_json, cidrs_json, processes_json FROM managed_ai_list WHERE singleton_id = 1',
  ).first<AiListRow>();

  const baseDomains: string[] = aiRow ? (JSON.parse(aiRow.domains_json) as string[]) : [];
  const baseCidrs: string[] = aiRow ? (JSON.parse(aiRow.cidrs_json) as string[]) : [];
  const baseProcesses: string[] = aiRow ? (JSON.parse(aiRow.processes_json) as string[]) : [];

  const extraDomains = Array.isArray(input.ai_extra_domains)
    ? (input.ai_extra_domains as unknown[]).filter((x): x is string => typeof x === 'string')
    : [];
  const extraCidrs = Array.isArray(input.ai_extra_cidrs)
    ? (input.ai_extra_cidrs as unknown[]).filter((x): x is string => typeof x === 'string')
    : [];
  const extraProcesses = Array.isArray(input.ai_extra_processes)
    ? (input.ai_extra_processes as unknown[]).filter((x): x is string => typeof x === 'string')
    : [];

  const maxVerRow = await env.DB.prepare(
    'SELECT MAX(version) AS max_ver FROM policy_revisions',
  ).first<{ max_ver: number | null }>();
  const nextVersion = isNonNegInt(input.version)
    ? input.version
    : (maxVerRow?.max_ver ?? 0) + 1;
  const expiresAt = isNonNegInt(input.expires_at)
    ? input.expires_at
    : nowSecs + Math.floor(ttlHours * 3600);

  const routes = await knownCatalogRoutes(env.DB);
  const def = (input.default ?? { type: 'proxy', outbound: 'overseas' }) as RuleAction;
  const rules = (Array.isArray(input.rules) ? input.rules : []) as RuleSpec[];
  const chnroute = (Array.isArray(input.chnroute) ? input.chnroute : []) as string[];

  const normalized = validateAndNormalizePolicyBody(
    {
      version: nextVersion,
      expires_at: expiresAt,
      ai_domains: [...baseDomains, ...extraDomains],
      ai_cidrs: [...baseCidrs, ...extraCidrs],
      ai_processes: [...baseProcesses, ...extraProcesses],
      rules,
      default: def,
      chnroute,
      ech_public_names: input.ech_public_names,
    },
    routes.aiRoute,
    routes.proxyTags,
  );

  return jsonResponse(200, {
    version: normalized.version,
    expires_at: normalized.expiresAt,
    body_json: normalized.bodyJson,
    body_sha256: await sha256Hex(normalized.bodyJson),
  });
}

export async function handleOpsPutPolicy(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const rawText = await readBoundedText(request, ARTIFACT_JSON_LIMIT_BYTES);
  const trustedKeys = parseTrustedKeys(env.POLICY_PUBLIC_KEYS_JSON, 'POLICY_PUBLIC_KEYS_JSON');
  const routes = await knownCatalogRoutes(env.DB);

  const validated = await validatePolicyEnvelope(
    utf8Encode(rawText),
    nowSecs,
    trustedKeys,
    routes.aiRoute,
    routes.proxyTags,
  );

  const latest = await env.DB.prepare(
    'SELECT version, envelope_json FROM policy_revisions ORDER BY version DESC LIMIT 1',
  ).first<{ version: number; envelope_json: string }>();

  if (latest) {
    if (validated.version === latest.version) {
      if ((await sha256Hex(validated.envelopeJson)) === (await sha256Hex(latest.envelope_json))) {
        return jsonResponse(200, {
          version: validated.version,
          expires_at: validated.expiresAt,
          idempotent: true,
        });
      }
      throw conflict('POLICY_DIGEST_CONFLICT', 'Same policy version with different envelope digest');
    }
    if (validated.version < latest.version) {
      throw conflict('POLICY_ROLLBACK', 'Policy version must increase strictly');
    }
  }

  await env.DB.prepare(
    `INSERT INTO policy_revisions (version, body_json, envelope_json, expires_at, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5)`,
  )
    .bind(
      validated.version,
      validated.bodyJson,
      validated.envelopeJson,
      validated.expiresAt,
      nowSecs,
    )
    .run();

  return jsonResponse(200, {
    version: validated.version,
    expires_at: validated.expiresAt,
    idempotent: false,
  });
}

export async function handleOpsDeleteDevice(
  request: Request,
  env: Env,
  nowSecs: number,
  deviceId: number,
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const result = await revokeDeviceById(env.DB, deviceId, nowSecs);
  return jsonResponse(200, {
    revoked: true,
    device_id: result.deviceId,
    newly_revoked: result.newlyRevoked,
    revocation_seq: result.seq,
  });
}
