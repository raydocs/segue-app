import {
  assertAccountEntitled,
  refreshTokenDigest,
  requireActiveSession,
  revokeDeviceById,
} from './auth.js';
import {
  hmacSha256Hex,
  randomOtpCode,
  randomTokenHex,
  signAccessJwt,
  timingSafeEqualStrings,
} from './crypto.js';
import { parsePositiveInt, type Env, type WorkerDeps } from './env.js';
import { badRequest, forbidden, tooManyRequests, unauthorized } from './errors.js';
import { ensureUserHomeLine } from './home.js';
import { clientIpOf, jsonResponse, readJsonObject } from './http.js';

const CHALLENGE_TTL_SECS = 600;
const CHALLENGE_MAX_ATTEMPTS = 5;
const IP_START_WINDOW_SECS = 900;
const IP_START_LIMIT = 30;
const EMAIL_START_WINDOW_SECS = 900;
const EMAIL_START_LIMIT = 5;
const ALLOWED_PLATFORMS = new Set(['macos', 'windows', 'ios', 'android', 'linux']);

function readLabel(val: unknown, field: string, maxLen = 64): string {
  if (typeof val !== 'string') {
    throw badRequest('INVALID_INPUT', `${field} must be a string`);
  }
  const trimmed = val.trim();
  if (trimmed === '' || trimmed.length > maxLen) {
    throw badRequest('INVALID_INPUT', `${field} must be 1..=${maxLen} characters`);
  }
  return trimmed;
}

function normalizeEmail(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw badRequest('INVALID_EMAIL', 'email is required');
  }
  const normalized = raw.trim().toLowerCase();
  if (
    normalized.length < 3 ||
    normalized.length > 254 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)
  ) {
    throw badRequest('INVALID_EMAIL', 'email is malformed');
  }
  return normalized;
}

function normalizePlatform(body: Record<string, unknown>): string {
  const raw = body.client_platform ?? body.clientPlatform ?? 'macos';
  if (typeof raw !== 'string') {
    throw badRequest('INVALID_PLATFORM', 'client_platform must be a string');
  }
  const lowered = raw.trim().toLowerCase();
  if (!ALLOWED_PLATFORMS.has(lowered)) {
    throw badRequest('INVALID_PLATFORM', `Unsupported client_platform: ${lowered}`);
  }
  return lowered;
}

function otpSecretOf(env: Env): string {
  return env.OTP_HMAC_SECRET && env.OTP_HMAC_SECRET.trim() !== ''
    ? env.OTP_HMAC_SECRET
    : `${env.JWT_SECRET}:otp-v1`;
}

async function consumeRateLimit(
  db: D1Database,
  key: string,
  windowSecs: number,
  limit: number,
  nowSecs: number,
): Promise<void> {
  const row = await db
    .prepare('SELECT window_start, count FROM rate_limits WHERE bucket_key = ?1')
    .bind(key)
    .first<{ window_start: number; count: number }>();

  if (!row || nowSecs - row.window_start >= windowSecs) {
    await db
      .prepare(
        `INSERT INTO rate_limits (bucket_key, window_start, count)
         VALUES (?1, ?2, 1)
         ON CONFLICT(bucket_key) DO UPDATE SET window_start = ?2, count = 1`,
      )
      .bind(key, nowSecs)
      .run();
    return;
  }

  if (row.count >= limit) {
    const retryAfter = Math.max(1, windowSecs - (nowSecs - row.window_start));
    throw tooManyRequests('Too many sign-in requests; try again later', retryAfter);
  }

  await db
    .prepare('UPDATE rate_limits SET count = count + 1 WHERE bucket_key = ?1')
    .bind(key)
    .run();
}

async function deliverOtpEmail(
  to: string,
  code: string,
  expiresInSecs: number,
  env: Env,
  deps: WorkerDeps,
): Promise<void> {
  if (deps.sendMail) {
    await deps.sendMail({ to, code, expiresInSecs }, env);
    return;
  }
  if (!env.RESEND_API_KEY || !env.RESEND_FROM_EMAIL) {
    throw new Error('Mail delivery is not configured (set RESEND_API_KEY and RESEND_FROM_EMAIL)');
  }
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${env.RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: env.RESEND_FROM_EMAIL,
      to: [to],
      subject: `Segue sign-in code: ${code}`,
      text: `Your Segue verification code is ${code}. It expires in ${Math.floor(expiresInSecs / 60)} minutes.`,
    }),
  });
  if (!res.ok) {
    throw new Error(`Resend API error: HTTP ${res.status}`);
  }
}

export async function handleEmailStart(
  request: Request,
  env: Env,
  deps: WorkerDeps,
  nowSecs: number,
): Promise<Response> {
  const body = await readJsonObject(request);
  const email = normalizeEmail(body.email);
  const installationId = readLabel(body.installationId ?? body.installation_id, 'installationId');
  const deviceName = readLabel(body.deviceName ?? body.device_name, 'deviceName');
  const clientPlatform = normalizePlatform(body);
  const ip = clientIpOf(request);

  await consumeRateLimit(env.DB, `ip:start:${ip}`, IP_START_WINDOW_SECS, IP_START_LIMIT, nowSecs);
  await consumeRateLimit(
    env.DB,
    `email:start:${email}`,
    EMAIL_START_WINDOW_SECS,
    EMAIL_START_LIMIT,
    nowSecs,
  );

  const challengeId = crypto.randomUUID();
  const code = randomOtpCode();
  const secretHash = await hmacSha256Hex(otpSecretOf(env), `${challengeId}:${code}`);
  const expiresAt = nowSecs + CHALLENGE_TTL_SECS;

  await env.DB.prepare(
    `INSERT INTO auth_challenges
       (id, email, secret_hash, installation_id, device_name, client_platform, attempts, max_attempts, expires_at, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9)`,
  )
    .bind(
      challengeId,
      email,
      secretHash,
      installationId,
      deviceName,
      clientPlatform,
      CHALLENGE_MAX_ATTEMPTS,
      expiresAt,
      nowSecs,
    )
    .run();

  const existingUser = await env.DB.prepare('SELECT status, expires_at FROM users WHERE email = ?1')
    .bind(email)
    .first<{ status: string; expires_at: number | null }>();

  // Only deliver codes to active, unexpired allowlisted accounts; keep the HTTP
  // shape uniform so /start cannot be used to enumerate allowlist membership.
  if (
    existingUser &&
    existingUser.status === 'active' &&
    (existingUser.expires_at === null || nowSecs < existingUser.expires_at)
  ) {
    await deliverOtpEmail(email, code, CHALLENGE_TTL_SECS, env, deps);
  }

  return jsonResponse(200, {
    challengeId,
    expiresIn: CHALLENGE_TTL_SECS,
    expiresAt,
  });
}

interface ChallengeRow {
  id: string;
  email: string;
  secret_hash: string;
  installation_id: string;
  device_name: string;
  client_platform: string;
  attempts: number;
  max_attempts: number;
  expires_at: number;
  consumed_at: number | null;
}

interface UserRow {
  id: number;
  email: string;
  status: string;
  plan: string;
  device_limit: number;
  expires_at: number | null;
}

interface DeviceRow {
  id: number;
  installation_id: string;
  name: string;
  status: string;
  client_platform: string;
}

export async function handleEmailVerify(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  const body = await readJsonObject(request);
  const challengeId = readLabel(body.challengeId ?? body.challenge_id, 'challengeId', 128);
  const code = typeof body.code === 'string' ? body.code.trim() : '';
  if (!/^[0-9]{6}$/.test(code)) {
    throw badRequest('INVALID_CODE', 'Verification code must be 6 digits');
  }
  const installationId = readLabel(body.installationId ?? body.installation_id, 'installationId');
  const deviceName = readLabel(body.deviceName ?? body.device_name, 'deviceName');
  const clientVersion =
    typeof body.clientVersion === 'string' && body.clientVersion.trim() !== ''
      ? body.clientVersion.trim().slice(0, 64)
      : typeof body.client_version === 'string' && body.client_version.trim() !== ''
        ? body.client_version.trim().slice(0, 64)
        : null;

  const challenge = await env.DB.prepare(
    `SELECT id, email, secret_hash, installation_id, device_name, client_platform,
            attempts, max_attempts, expires_at, consumed_at
     FROM auth_challenges WHERE id = ?1`,
  )
    .bind(challengeId)
    .first<ChallengeRow>();

  if (!challenge) {
    throw unauthorized('INVALID_OR_EXPIRED_CODE', 'Invalid or expired verification code');
  }
  if (
    challenge.consumed_at !== null ||
    nowSecs >= challenge.expires_at ||
    challenge.attempts >= challenge.max_attempts ||
    challenge.installation_id !== installationId
  ) {
    throw unauthorized('INVALID_OR_EXPIRED_CODE', 'Invalid or expired verification code');
  }

  const candidateHash = await hmacSha256Hex(otpSecretOf(env), `${challenge.id}:${code}`);
  const match = await timingSafeEqualStrings(candidateHash, challenge.secret_hash);
  if (!match) {
    await env.DB.prepare('UPDATE auth_challenges SET attempts = attempts + 1 WHERE id = ?1')
      .bind(challenge.id)
      .run();
    throw unauthorized('INVALID_OR_EXPIRED_CODE', 'Invalid or expired verification code');
  }

  const consumeRes = await env.DB.prepare(
    `UPDATE auth_challenges
     SET consumed_at = ?1, attempts = attempts + 1
     WHERE id = ?2 AND consumed_at IS NULL AND attempts < max_attempts`,
  )
    .bind(nowSecs, challenge.id)
    .run();
  if ((consumeRes.meta.changes ?? 0) !== 1) {
    throw unauthorized('INVALID_OR_EXPIRED_CODE', 'Invalid or expired verification code');
  }

  let user = await env.DB.prepare(
    'SELECT id, email, status, plan, device_limit, expires_at FROM users WHERE email = ?1',
  )
    .bind(challenge.email)
    .first<UserRow>();

  if (!user) {
    await env.DB.prepare(
      `INSERT INTO users (email, status, plan, device_limit, created_at, updated_at)
       VALUES (?1, 'pending', 'beta', 2, ?2, ?2)`,
    )
      .bind(challenge.email, nowSecs)
      .run();
    throw forbidden('ACCOUNT_PENDING', 'Account is awaiting activation');
  }

  assertAccountEntitled({ status: user.status, expires_at: user.expires_at }, nowSecs);
  await ensureUserHomeLine(env.DB, user.id, nowSecs);

  // Enrol or refresh active device for (user.id, installationId).
  // Never reuse a revoked numeric device.id because relays keep revoked numeric IDs.
  let device = await env.DB.prepare(
    `SELECT id, installation_id, name, status, client_platform
     FROM devices
     WHERE user_id = ?1 AND installation_id = ?2`,
  )
    .bind(user.id, installationId)
    .first<DeviceRow>();

  if (device && device.status === 'active') {
    await env.DB.prepare(
      `UPDATE devices
       SET name = ?1, client_platform = ?2, client_version = COALESCE(?3, client_version),
           last_seen_at = ?4, updated_at = ?4
       WHERE id = ?5`,
    )
      .bind(deviceName, challenge.client_platform, clientVersion, nowSecs, device.id)
      .run();
    device = {
      ...device,
      name: deviceName,
      client_platform: challenge.client_platform,
    };
  } else {
    if (device && device.status === 'revoked') {
      await env.DB.prepare(
        'UPDATE devices SET installation_id = ?1, updated_at = ?2 WHERE id = ?3',
      )
        .bind(`revoked:${device.id}:${device.installation_id}`, nowSecs, device.id)
        .run();
    }

    // Evict least-recently-seen active devices if over device_limit.
    while (true) {
      const countRow = await env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM devices WHERE user_id = ?1 AND status = 'active'",
      )
        .bind(user.id)
        .first<{ cnt: number }>();
      const activeCount = countRow?.cnt ?? 0;
      if (activeCount < user.device_limit) {
        break;
      }
      const victim = await env.DB.prepare(
        `SELECT id FROM devices
         WHERE user_id = ?1 AND status = 'active'
         ORDER BY COALESCE(last_seen_at, created_at) ASC, id ASC
         LIMIT 1`,
      )
        .bind(user.id)
        .first<{ id: number }>();
      if (!victim) break;
      await revokeDeviceById(env.DB, victim.id, nowSecs);
    }

    await env.DB.prepare(
      `INSERT INTO devices
         (user_id, installation_id, name, status, client_platform, client_version, last_seen_at, created_at, updated_at)
       VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?6, ?6)`,
    )
      .bind(user.id, installationId, deviceName, challenge.client_platform, clientVersion, nowSecs)
      .run();

    device = await env.DB.prepare(
      `SELECT id, installation_id, name, status, client_platform
       FROM devices
       WHERE user_id = ?1 AND installation_id = ?2 AND status = 'active'`,
    )
      .bind(user.id, installationId)
      .first<DeviceRow>();
    if (!device) {
      throw new Error('Failed to read newly enrolled device');
    }
  }

  const accessTtl = parsePositiveInt(env.ACCESS_TTL_SECS, 900);
  const refreshTtl = parsePositiveInt(env.REFRESH_TTL_SECS, 30 * 24 * 3600);
  const sessionId = crypto.randomUUID();
  const refreshToken = randomTokenHex(32);
  const refreshHash = await refreshTokenDigest(refreshToken);
  const accessExp = nowSecs + accessTtl;

  await env.DB.prepare(
    `INSERT INTO sessions (id, user_id, device_id, refresh_hash, expires_at, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
  )
    .bind(sessionId, user.id, device.id, refreshHash, nowSecs + refreshTtl, nowSecs)
    .run();

  const accessToken = await signAccessJwt(
    {
      sub: sessionId,
      uid: user.id,
      did: device.id,
      plan: user.plan,
      iat: nowSecs,
      exp: accessExp,
    },
    env.JWT_SECRET,
  );

  return jsonResponse(200, {
    accessToken,
    refreshToken,
    expiresAt: accessExp,
    user: {
      id: user.id,
      email: user.email,
      plan: user.plan,
      expires_at: user.expires_at,
      device_limit: user.device_limit,
    },
    device: {
      device_id: device.id,
      name: device.name,
      platform: device.client_platform,
      install_id: device.installation_id,
    },
  });
}

interface RefreshJoinRow {
  session_id: string;
  session_expires_at: number;
  session_revoked_at: number | null;
  user_id: number;
  user_status: string;
  user_plan: string;
  user_expires_at: number | null;
  device_id: number;
  device_installation_id: string;
  device_status: string;
}

export async function handleRefresh(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  const body = await readJsonObject(request);
  const refreshToken = readLabel(body.refreshToken ?? body.refresh_token, 'refreshToken', 256);
  const optionalInstall = body.installationId ?? body.installation_id;
  const installationId =
    optionalInstall !== undefined ? readLabel(optionalInstall, 'installationId') : null;

  const currentHash = await refreshTokenDigest(refreshToken);
  const row = await env.DB.prepare(
    `SELECT
       s.id AS session_id,
       s.expires_at AS session_expires_at,
       s.revoked_at AS session_revoked_at,
       u.id AS user_id,
       u.status AS user_status,
       u.plan AS user_plan,
       u.expires_at AS user_expires_at,
       d.id AS device_id,
       d.installation_id AS device_installation_id,
       d.status AS device_status
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     JOIN devices d ON d.id = s.device_id
     WHERE s.refresh_hash = ?1`,
  )
    .bind(currentHash)
    .first<RefreshJoinRow>();

  if (!row || row.session_revoked_at !== null || nowSecs >= row.session_expires_at) {
    throw unauthorized('SESSION_ENDED', 'Refresh token is invalid or expired');
  }
  if (row.device_status !== 'active') {
    throw unauthorized('DEVICE_REVOKED', 'This device has been revoked');
  }
  if (installationId !== null && installationId !== row.device_installation_id) {
    throw unauthorized('DEVICE_MISMATCH', 'installationId does not match session device');
  }
  assertAccountEntitled({ status: row.user_status, expires_at: row.user_expires_at }, nowSecs);

  const nextRefreshToken = randomTokenHex(32);
  const nextRefreshHash = await refreshTokenDigest(nextRefreshToken);
  const accessTtl = parsePositiveInt(env.ACCESS_TTL_SECS, 900);
  const refreshTtl = parsePositiveInt(env.REFRESH_TTL_SECS, 30 * 24 * 3600);
  const accessExp = nowSecs + accessTtl;

  const updateRes = await env.DB.prepare(
    `UPDATE sessions
     SET refresh_hash = ?1, expires_at = ?2
     WHERE id = ?3 AND refresh_hash = ?4 AND revoked_at IS NULL`,
  )
    .bind(nextRefreshHash, nowSecs + refreshTtl, row.session_id, currentHash)
    .run();
  if ((updateRes.meta.changes ?? 0) !== 1) {
    throw unauthorized('SESSION_ENDED', 'Refresh token was already rotated or revoked');
  }

  await env.DB.prepare('UPDATE devices SET last_seen_at = ?1, updated_at = ?1 WHERE id = ?2')
    .bind(nowSecs, row.device_id)
    .run();

  const accessToken = await signAccessJwt(
    {
      sub: row.session_id,
      uid: row.user_id,
      did: row.device_id,
      plan: row.user_plan,
      iat: nowSecs,
      exp: accessExp,
    },
    env.JWT_SECRET,
  );

  return jsonResponse(200, {
    accessToken,
    refreshToken: nextRefreshToken,
    expiresAt: accessExp,
  });
}

export async function handleLogout(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  const ctx = await requireActiveSession(request, env, nowSecs);
  const revoked = await revokeDeviceById(env.DB, ctx.device.id, nowSecs);
  return jsonResponse(200, {
    ok: true,
    deviceId: revoked.deviceId,
    revocationSeq: revoked.seq,
  });
}
