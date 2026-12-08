import { sha256Hex, timingSafeEqualStrings, verifyAccessJwt } from './crypto.js';
import type { Env } from './env.js';
import { forbidden, notFound, unauthorized } from './errors.js';

export interface AuthContext {
  sessionId: string;
  user: {
    id: number;
    email: string;
    status: string;
    plan: string;
    device_limit: number;
    expires_at: number | null;
  };
  device: {
    id: number;
    installation_id: string;
    name: string;
    client_platform: string;
    status: string;
  };
}

interface AuthJoinRow {
  session_id: string;
  session_expires_at: number;
  session_revoked_at: number | null;
  user_id: number;
  user_email: string;
  user_status: string;
  user_plan: string;
  user_device_limit: number;
  user_expires_at: number | null;
  device_id: number;
  device_installation_id: string;
  device_name: string;
  device_platform: string;
  device_status: string;
}

export function extractBearerToken(request: Request): string | null {
  const authHeader = request.headers.get('authorization');
  if (!authHeader) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  return match?.[1] ?? null;
}

export async function requireStaticBearer(
  request: Request,
  expectedSecret: string | undefined,
  label: string,
): Promise<void> {
  if (!expectedSecret || expectedSecret.trim() === '') {
    throw forbidden('AUTH_DISABLED', `${label} secret is not configured`);
  }
  const token = extractBearerToken(request);
  if (!token) {
    throw unauthorized('UNAUTHORIZED', 'Missing bearer token');
  }
  const valid = await timingSafeEqualStrings(token, expectedSecret);
  if (!valid) {
    throw unauthorized('UNAUTHORIZED', 'Invalid bearer token');
  }
}

export function assertAccountEntitled(
  user: { status: string; expires_at: number | null },
  nowSecs: number,
): void {
  if (user.status === 'pending') {
    throw forbidden('ACCOUNT_PENDING', 'Account is awaiting activation');
  }
  if (user.status !== 'active') {
    throw forbidden('ACCOUNT_DISABLED', 'Account is disabled');
  }
  if (user.expires_at !== null && nowSecs >= user.expires_at) {
    throw forbidden('PLAN_EXPIRED', 'Your plan has expired');
  }
}

export async function requireActiveSession(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<AuthContext> {
  const token = extractBearerToken(request);
  if (!token) {
    throw unauthorized('UNAUTHORIZED', 'Missing access token');
  }
  const claims = await verifyAccessJwt(token, env.JWT_SECRET, nowSecs);
  if (!claims) {
    throw unauthorized('UNAUTHORIZED', 'Invalid or expired access token');
  }
  const row = await env.DB.prepare(
    `SELECT
       s.id AS session_id,
       s.expires_at AS session_expires_at,
       s.revoked_at AS session_revoked_at,
       u.id AS user_id,
       u.email AS user_email,
       u.status AS user_status,
       u.plan AS user_plan,
       u.device_limit AS user_device_limit,
       u.expires_at AS user_expires_at,
       d.id AS device_id,
       d.installation_id AS device_installation_id,
       d.name AS device_name,
       d.client_platform AS device_platform,
       d.status AS device_status
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     JOIN devices d ON d.id = s.device_id
     WHERE s.id = ?1`,
  )
    .bind(claims.sub)
    .first<AuthJoinRow>();

  if (!row || row.user_id !== claims.uid || row.device_id !== claims.did) {
    throw unauthorized('SESSION_ENDED', 'Session is no longer valid');
  }
  if (row.session_revoked_at !== null || nowSecs >= row.session_expires_at) {
    throw unauthorized('SESSION_ENDED', 'Session has expired or was revoked');
  }
  if (row.device_status !== 'active') {
    throw unauthorized('DEVICE_REVOKED', 'This device has been revoked');
  }

  return {
    sessionId: row.session_id,
    user: {
      id: row.user_id,
      email: row.user_email,
      status: row.user_status,
      plan: row.user_plan,
      device_limit: row.user_device_limit,
      expires_at: row.user_expires_at,
    },
    device: {
      id: row.device_id,
      installation_id: row.device_installation_id,
      name: row.device_name,
      client_platform: row.device_platform,
      status: row.device_status,
    },
  };
}

export async function requireAuth(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<AuthContext> {
  const ctx = await requireActiveSession(request, env, nowSecs);
  assertAccountEntitled({ status: ctx.user.status, expires_at: ctx.user.expires_at }, nowSecs);
  return ctx;
}

/**
 * Revoke a device, end its active sessions, delete its ticket metadata, and
 * atomically bump `revocation_clock.seq` when transitioning from `active`.
 */
export async function revokeDeviceById(
  db: D1Database,
  deviceId: number,
  nowSecs: number,
): Promise<{ deviceId: number; newlyRevoked: boolean; seq: number }> {
  const existing = await db
    .prepare('SELECT id, status FROM devices WHERE id = ?1')
    .bind(deviceId)
    .first<{ id: number; status: string }>();
  if (!existing) {
    throw notFound('DEVICE_NOT_FOUND', `Device ${deviceId} was not found`);
  }
  if (existing.status === 'revoked') {
    const clock = await db
      .prepare('SELECT seq FROM revocation_clock WHERE singleton_id = 1')
      .first<{ seq: number }>();
    if (!clock || !Number.isInteger(clock.seq)) {
      throw new Error('revocation_clock row is missing');
    }
    return {
      deviceId,
      newlyRevoked: false,
      seq: clock.seq,
    };
  }

  // Device update, clock bump, session/ticket cleanup, and the seq read commit together.
  // changes() sees the device update, so a lost race does not bump seq twice.
  const results = await db.batch([
    db
      .prepare(
        "UPDATE devices SET status = 'revoked', updated_at = ?1 WHERE id = ?2 AND status = 'active'",
      )
      .bind(nowSecs, deviceId),
    db
      .prepare(
        `UPDATE revocation_clock
         SET seq = seq + 1, updated_at = ?1
         WHERE singleton_id = 1 AND changes() > 0`,
      )
      .bind(nowSecs),
    db
      .prepare('UPDATE sessions SET revoked_at = ?1 WHERE device_id = ?2 AND revoked_at IS NULL')
      .bind(nowSecs, deviceId),
    db.prepare('DELETE FROM issued_tickets WHERE device_id = ?1').bind(deviceId),
    db.prepare('SELECT seq FROM revocation_clock WHERE singleton_id = 1'),
  ]);
  const seqRow = results[4]?.results?.[0] as { seq?: number } | undefined;
  const seq = seqRow?.seq;
  if (!Number.isInteger(seq)) {
    throw new Error('revocation_clock row is missing');
  }
  const deviceChanges = results[0]?.meta?.changes ?? 0;
  return {
    deviceId,
    newlyRevoked: deviceChanges > 0,
    seq: seq as number,
  };
}

export async function refreshTokenDigest(rawToken: string): Promise<string> {
  return sha256Hex(rawToken);
}
