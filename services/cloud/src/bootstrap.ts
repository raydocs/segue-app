import { requireAuth, revokeDeviceById } from './auth.js';
import { mintDeviceTicket } from './contracts.js';
import { parsePositiveInt, type Env } from './env.js';
import { ApiError, forbidden, notFound } from './errors.js';
import { ensureUserHomeLine } from './home.js';
import { jsonResponse } from './http.js';

interface CatalogRow {
  revision: number;
  envelope_json: string;
  expires_at: number;
}

interface PolicyRow {
  version: number;
  envelope_json: string;
  expires_at: number;
}

export async function handleBootstrap(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  const ctx = await requireAuth(request, env, nowSecs);
  await ensureUserHomeLine(env.DB, ctx.user.id, nowSecs);

  const catalogRow = await env.DB.prepare(
    'SELECT revision, envelope_json, expires_at FROM managed_catalog WHERE singleton_id = 1',
  ).first<CatalogRow>();
  if (!catalogRow || nowSecs >= catalogRow.expires_at) {
    throw new ApiError(503, 'CATALOG_UNAVAILABLE', 'No active catalog is published');
  }

  const policyRow = await env.DB.prepare(
    `SELECT version, envelope_json, expires_at
     FROM policy_revisions
     WHERE expires_at > ?1
     ORDER BY version DESC
     LIMIT 1`,
  )
    .bind(nowSecs)
    .first<PolicyRow>();
  if (!policyRow) {
    throw new ApiError(503, 'POLICY_UNAVAILABLE', 'No active policy bundle is published');
  }

  const keyId = parsePositiveInt(env.TICKET_KEY_ID, 1);
  const ticketTtl = parsePositiveInt(env.TICKET_TTL_SECS, 12 * 3600);
  const prevTicket = await env.DB.prepare(
    'SELECT not_after FROM issued_tickets WHERE device_id = ?1',
  )
    .bind(ctx.device.id)
    .first<{ not_after: number }>();

  // Guarantee strictly forward ticket not_after for the same device so
  // segue-client's rollback floor never raises DigestConflict on back-to-back fetches.
  const notBefore = nowSecs;
  const notAfter = Math.max(nowSecs + ticketTtl, (prevTicket?.not_after ?? 0) + 1);

  const minted = await mintDeviceTicket({
    signingKeyPkcs8: env.TICKET_SIGNING_KEY_PKCS8,
    keyId,
    deviceId: ctx.device.id,
    accountId: ctx.user.id,
    plan: ctx.user.plan,
    exitClasses: ['overseas', 'ai'],
    aiAnchorNodeId: 0,
    notBefore,
    notAfter,
  });

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO issued_tickets (device_id, key_id, issued_at, not_before, not_after, claims_json)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)
       ON CONFLICT(device_id) DO UPDATE SET
         key_id = excluded.key_id,
         issued_at = excluded.issued_at,
         not_before = excluded.not_before,
         not_after = excluded.not_after,
         claims_json = excluded.claims_json`,
    ).bind(ctx.device.id, keyId, nowSecs, notBefore, notAfter, minted.claimsJson),
    env.DB.prepare('UPDATE devices SET last_seen_at = ?1, updated_at = ?1 WHERE id = ?2').bind(
      nowSecs,
      ctx.device.id,
    ),
  ]);

  return jsonResponse(200, {
    revision: catalogRow.revision,
    server_time: nowSecs,
    device: {
      device_id: ctx.device.id,
      name: ctx.device.name,
      platform: ctx.device.client_platform,
      install_id: ctx.device.installation_id,
    },
    catalog: JSON.parse(catalogRow.envelope_json) as unknown,
    policy: JSON.parse(policyRow.envelope_json) as unknown,
    ticket: minted.ticket,
    not_before: notBefore,
    not_after: notAfter,
  });
}

export async function handleMe(request: Request, env: Env, nowSecs: number): Promise<Response> {
  const ctx = await requireAuth(request, env, nowSecs);
  const homeLineId = await ensureUserHomeLine(env.DB, ctx.user.id, nowSecs);
  const devices = await env.DB.prepare(
    `SELECT id AS device_id, name, status, client_platform AS platform,
            installation_id AS install_id, last_seen_at, created_at
     FROM devices
     WHERE user_id = ?1
     ORDER BY id ASC`,
  )
    .bind(ctx.user.id)
    .all<{
      device_id: number;
      name: string;
      status: string;
      platform: string;
      install_id: string;
      last_seen_at: number | null;
      created_at: number;
    }>();

  return jsonResponse(200, {
    user: {
      id: ctx.user.id,
      email: ctx.user.email,
      plan: ctx.user.plan,
      expires_at: ctx.user.expires_at,
      device_limit: ctx.user.device_limit,
      home_line_id: homeLineId,
    },
    devices: devices.results,
  });
}

export async function handleDeleteUserDevice(
  request: Request,
  env: Env,
  nowSecs: number,
  targetDeviceId: number,
): Promise<Response> {
  const ctx = await requireAuth(request, env, nowSecs);
  const ownerRow = await env.DB.prepare('SELECT user_id FROM devices WHERE id = ?1')
    .bind(targetDeviceId)
    .first<{ user_id: number }>();
  if (!ownerRow) {
    throw notFound('DEVICE_NOT_FOUND', `Device ${targetDeviceId} was not found`);
  }
  if (ownerRow.user_id !== ctx.user.id) {
    throw forbidden('FORBIDDEN', 'You may only revoke devices on your own account');
  }
  const result = await revokeDeviceById(env.DB, targetDeviceId, nowSecs);
  return jsonResponse(200, {
    revoked: true,
    device_id: result.deviceId,
    newly_revoked: result.newlyRevoked,
    revocation_seq: result.seq,
  });
}
