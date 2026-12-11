import { requireActiveSession, requireStaticBearer } from './auth.js';
import type { Env } from './env.js';
import { badRequest, notFound, tooManyRequests } from './errors.js';
import { jsonResponse, readJsonObject } from './http.js';

/**
 * Automatic client telemetry (docs/design/telemetry.md).
 *
 * Clients send closed-set codes and a small allowlist of attributes, never
 * free text: no domains, URLs, DNS names, traffic, IP addresses, emails or
 * paths. The server enforces the same shape, so a client bug cannot widen
 * what is stored. Rows live for {@link TELEMETRY_RETENTION_SECS}.
 */

export const TELEMETRY_BODY_LIMIT_BYTES = 256 * 1024;
export const TELEMETRY_MAX_EVENTS_PER_BATCH = 200;
export const TELEMETRY_RETENTION_SECS = 30 * 24 * 3600;
/** Per device per hour; a looping client cannot fill the table. */
export const TELEMETRY_HOURLY_EVENT_LIMIT = 2000;

export const TELEMETRY_KINDS = [
  'error',
  'refusal',
  'kernel_failure',
  'last_failure',
  'crash',
  'update',
  'install',
  'repair',
  'uninstall',
  'migration',
  'reconnect',
  'watchdog',
  'connect',
  'health',
  'carrier',
] as const;
export type TelemetryKind = (typeof TELEMETRY_KINDS)[number];

const KIND_SET = new Set<string>(TELEMETRY_KINDS);
const PLATFORMS = new Set(['macos', 'windows']);

/** Attribute names a client may send, with the value type each takes. */
const ATTR_TYPES: Record<string, 'bool' | 'int' | 'token'> = {
  protected: 'bool',
  ai_lock_held: 'bool',
  armed: 'bool',
  tono_present: 'bool',
  telemetry_dropped: 'int',
  attempts: 'int',
  exit_code: 'int',
  policy_version: 'int',
  helper_protocol: 'int',
  generation: 'int',
  helper: 'token',
  kernel_state: 'token',
  posture: 'token',
  daemon: 'token',
  stage: 'token',
  reason: 'token',
  process: 'token',
  signal: 'token',
  exception: 'token',
  from_build: 'token',
  to_build: 'token',
  ai_layer: 'token',
  dns_mode: 'token',
  service_state: 'token',
  source: 'token',
  trigger: 'token',
  carrier: 'token',
  from_carrier: 'token',
};

const TOKEN_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
/** Free-form version text (OS, builds): printable, no path, address or email shapes. */
const VERSION_RE = /^[A-Za-z0-9 _.,()+-]{1,96}$/;

function token(value: unknown): string | null {
  if (typeof value !== 'string' || !TOKEN_RE.test(value) || IPV4_RE.test(value)) return null;
  return value;
}

function optionalToken(value: unknown, field: string): string | null {
  if (value === undefined || value === null) return null;
  const t = token(value);
  if (t === null) throw badRequest('TELEMETRY_INVALID', `${field} must be a short code`);
  return t;
}

function optionalVersion(value: unknown, field: string): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !VERSION_RE.test(value) || /\d{1,3}(\.\d{1,3}){3}/.test(value)) {
    throw badRequest('TELEMETRY_INVALID', `${field} is not a version string`);
  }
  return value;
}

export interface TelemetryEventRow {
  event_id: string;
  at: number;
  kind: TelemetryKind;
  code: string | null;
  step: string | null;
  outcome: string | null;
  duration_ms: number | null;
  attrs_json: string;
}

/** One event, or null when it breaks the contract (counted as rejected). */
export function normalizeTelemetryEvent(raw: unknown, nowSecs: number): TelemetryEventRow | null {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const e = raw as Record<string, unknown>;
  const id = typeof e.id === 'string' && /^[A-Za-z0-9-]{8,64}$/.test(e.id) ? e.id : null;
  if (!id || typeof e.kind !== 'string' || !KIND_SET.has(e.kind)) return null;
  let at = typeof e.at === 'number' && Number.isInteger(e.at) ? e.at : nowSecs;
  // A wrong clock must not hide an event from "last 24h" queries.
  if (at > nowSecs + 86400 || at < nowSecs - TELEMETRY_RETENTION_SECS) at = nowSecs;
  const tokenOrNull = (v: unknown): string | null | undefined =>
    v === undefined || v === null ? null : (token(v) ?? undefined);
  const code = tokenOrNull(e.code);
  const step = tokenOrNull(e.step);
  const outcome = tokenOrNull(e.outcome);
  if (code === undefined || step === undefined || outcome === undefined) return null;
  let duration: number | null = null;
  if (e.duration_ms !== undefined && e.duration_ms !== null) {
    if (typeof e.duration_ms !== 'number' || !Number.isInteger(e.duration_ms) || e.duration_ms < 0) {
      return null;
    }
    duration = Math.min(e.duration_ms, 7 * 86400 * 1000);
  }
  // Unknown attributes and malformed values are dropped, not stored.
  const attrs: Record<string, boolean | number | string> = {};
  if (typeof e.attrs === 'object' && e.attrs !== null && !Array.isArray(e.attrs)) {
    for (const [key, value] of Object.entries(e.attrs as Record<string, unknown>)) {
      const type = ATTR_TYPES[key];
      if (type === 'bool' && typeof value === 'boolean') attrs[key] = value;
      else if (type === 'int' && typeof value === 'number' && Number.isSafeInteger(value)) attrs[key] = value;
      else if (type === 'token') {
        const t = token(value);
        if (t !== null) attrs[key] = t;
      }
    }
  }
  return {
    event_id: id,
    at,
    kind: e.kind as TelemetryKind,
    code,
    step,
    outcome,
    duration_ms: duration,
    attrs_json: JSON.stringify(attrs),
  };
}

async function consumeEventBudget(
  db: D1Database,
  deviceId: number,
  events: number,
  nowSecs: number,
): Promise<void> {
  const row = await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, window_start, count)
       VALUES (?1, ?2, ?4)
       ON CONFLICT(bucket_key) DO UPDATE SET
         window_start = CASE WHEN rate_limits.window_start <= ?2 - ?3 THEN ?2 ELSE rate_limits.window_start END,
         count = CASE WHEN rate_limits.window_start <= ?2 - ?3 THEN ?4 ELSE rate_limits.count + ?4 END
       RETURNING count, window_start`,
    )
    .bind(`telemetry:${deviceId}`, nowSecs, 3600, events)
    .first<{ count: number; window_start: number }>();
  if (row && row.count > TELEMETRY_HOURLY_EVENT_LIMIT) {
    throw tooManyRequests('Telemetry budget exhausted for this hour', 3600 - (nowSecs - row.window_start));
  }
}

/**
 * `POST /api/v1/telemetry`, authenticated by the device session. An expired
 * plan still reports: that is when a user most needs support. Event ids
 * make retries idempotent.
 */
export async function handleTelemetryIngest(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  const ctx = await requireActiveSession(request, env, nowSecs);
  const body = await readJsonObject(request, TELEMETRY_BODY_LIMIT_BYTES);
  const platform = typeof body.platform === 'string' ? body.platform : '';
  if (!PLATFORMS.has(platform)) throw badRequest('TELEMETRY_INVALID', 'platform must be macos or windows');
  const appVersion = optionalVersion(body.app_version, 'app_version');
  const appBuild = optionalToken(body.app_build, 'app_build');
  const helperBuild = optionalToken(body.helper_build, 'helper_build');
  const kernelBuild = optionalToken(body.kernel_build, 'kernel_build');
  const osVersion = optionalVersion(body.os_version, 'os_version');
  if (!Array.isArray(body.events)) throw badRequest('TELEMETRY_INVALID', 'events must be an array');
  if (body.events.length > TELEMETRY_MAX_EVENTS_PER_BATCH) {
    throw badRequest('TELEMETRY_TOO_MANY', `At most ${TELEMETRY_MAX_EVENTS_PER_BATCH} events per batch`);
  }
  const rows: TelemetryEventRow[] = [];
  for (const raw of body.events) {
    const row = normalizeTelemetryEvent(raw, nowSecs);
    if (row) rows.push(row);
  }
  const rejected = body.events.length - rows.length;
  if (rows.length === 0) return jsonResponse(200, { accepted: 0, duplicates: 0, rejected });
  await consumeEventBudget(env.DB, ctx.device.id, rows.length, nowSecs);

  const statements = rows.map((row) =>
    env.DB.prepare(
      `INSERT OR IGNORE INTO telemetry_events
         (device_id, event_id, at, received_at, platform, app_version, app_build, helper_build,
          kernel_build, os_version, kind, code, step, outcome, duration_ms, attrs_json)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)`,
    ).bind(
      ctx.device.id,
      row.event_id,
      row.at,
      nowSecs,
      platform,
      appVersion,
      appBuild,
      helperBuild,
      kernelBuild,
      osVersion,
      row.kind,
      row.code,
      row.step,
      row.outcome,
      row.duration_ms,
      row.attrs_json,
    ),
  );
  statements.push(
    env.DB.prepare('UPDATE devices SET last_seen_at = ?1 WHERE id = ?2').bind(nowSecs, ctx.device.id),
  );
  const results = await env.DB.batch(statements);
  let accepted = 0;
  for (let i = 0; i < rows.length; i += 1) accepted += results[i]?.meta?.changes ?? 0;
  return jsonResponse(200, { accepted, duplicates: rows.length - accepted, rejected });
}

export async function pruneTelemetry(db: D1Database, nowSecs: number): Promise<void> {
  await db
    .prepare('DELETE FROM telemetry_events WHERE received_at < ?1')
    .bind(nowSecs - TELEMETRY_RETENTION_SECS)
    .run();
}

// ---------------------------------------------------------------------------
// Ops query surface. Every route needs OPS_AUTH_TOKEN.

interface Filters {
  since: number;
  until: number;
  where: string;
  binds: unknown[];
}

function parseFilters(url: URL, nowSecs: number): Filters {
  const intParam = (name: string, fallback: number): number => {
    const raw = url.searchParams.get(name);
    if (raw === null || raw === '') return fallback;
    if (!/^[0-9]{1,12}$/.test(raw)) throw badRequest('INVALID_QUERY', `${name} must be unix seconds`);
    return Number(raw);
  };
  const since = intParam('since', nowSecs - 86400);
  const until = intParam('until', nowSecs + 86400);
  const clauses = ['e.at >= ?1', 'e.at < ?2'];
  const binds: unknown[] = [since, until];
  for (const [param, column] of [
    ['platform', 'e.platform'],
    ['kind', 'e.kind'],
    ['code', 'e.code'],
    ['build', 'e.app_build'],
    ['helper_build', 'e.helper_build'],
    ['outcome', 'e.outcome'],
  ] as const) {
    const value = url.searchParams.get(param);
    if (value === null || value === '') continue;
    if (!TOKEN_RE.test(value)) throw badRequest('INVALID_QUERY', `${param} must be a code`);
    binds.push(value);
    clauses.push(`${column} = ?${binds.length}`);
  }
  return { since, until, where: clauses.join(' AND '), binds };
}

/** An event someone may need to fix: a failure kind, or an action that did not succeed. */
const PROBLEM_SQL = `(e.kind IN ('error','refusal','kernel_failure','last_failure','crash','watchdog')
  OR (e.kind IN ('update','install','repair','uninstall','migration','connect','reconnect')
      AND COALESCE(e.outcome, '') NOT IN ('success','noop')))`;

const GROUP_COLUMNS: Record<string, string> = {
  kind: 'e.kind',
  code: 'e.code',
  step: 'e.step',
  outcome: 'e.outcome',
  platform: 'e.platform',
  build: 'e.app_build',
  helper_build: 'e.helper_build',
  os: 'e.os_version',
};

/**
 * `GET /api/v1/ops/telemetry/summary`: problem events grouped (default by kind,
 * code, platform and build), worst first, with how many devices hit each
 * group and a few device ids to open with the timeline route.
 */
export async function handleOpsTelemetrySummary(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const url = new URL(request.url);
  const filters = parseFilters(url, nowSecs);
  const groupBy = (url.searchParams.get('group_by') ?? 'kind,code,platform,build')
    .split(',')
    .map((g) => g.trim())
    .filter((g) => g !== '');
  if (groupBy.length === 0 || groupBy.some((g) => !(g in GROUP_COLUMNS))) {
    throw badRequest('INVALID_QUERY', `group_by takes ${Object.keys(GROUP_COLUMNS).join(', ')}`);
  }
  // Problems only, unless the caller asks for everything or names a kind
  // or outcome: a success or a health sample is not something to fix.
  const everything =
    url.searchParams.get('all') === '1' || url.searchParams.has('kind') || url.searchParams.has('outcome');
  const where = everything ? filters.where : `${filters.where} AND ${PROBLEM_SQL}`;
  const limit = Math.min(Number(url.searchParams.get('limit') ?? '50') || 50, 500);
  const cols = groupBy.map((g) => `${GROUP_COLUMNS[g]} AS ${g}`).join(', ');
  const groupCols = groupBy.map((g) => GROUP_COLUMNS[g]).join(', ');
  const res = await env.DB.prepare(
    `SELECT ${cols}, COUNT(*) AS events, COUNT(DISTINCT e.device_id) AS devices,
            MIN(e.at) AS first_at, MAX(e.at) AS last_at,
            GROUP_CONCAT(DISTINCT e.device_id) AS device_ids
     FROM telemetry_events e WHERE ${where}
     GROUP BY ${groupCols}
     ORDER BY devices DESC, events DESC
     LIMIT ${limit}`,
  )
    .bind(...filters.binds)
    .all<Record<string, unknown>>();
  const groups = (res.results ?? []).map((row) => {
    const ids = String(row.device_ids ?? '')
      .split(',')
      .filter((x) => x !== '')
      .map(Number)
      .sort((a, b) => a - b);
    const { device_ids: _ignored, ...rest } = row;
    return { ...rest, sample_device_ids: ids.slice(0, 5) };
  });
  return jsonResponse(200, { since: filters.since, until: filters.until, group_by: groupBy, groups });
}

/**
 * `GET /api/v1/ops/telemetry/builds`: one row per app build seen in the
 * window, for "did the release make things worse": reporting devices, the
 * share of health samples that were protected and held the AI lock,
 * problem events per device, and connect time.
 */
export async function handleOpsTelemetryBuilds(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const filters = parseFilters(new URL(request.url), nowSecs);
  const res = await env.DB.prepare(
    `SELECT e.platform AS platform, e.app_build AS build,
            COUNT(DISTINCT e.device_id) AS devices,
            MIN(e.at) AS first_at, MAX(e.at) AS last_at,
            SUM(CASE WHEN e.kind = 'health' THEN 1 ELSE 0 END) AS health_samples,
            SUM(CASE WHEN e.kind = 'health' AND json_extract(e.attrs_json, '$.protected') = 1 THEN 1 ELSE 0 END) AS protected_samples,
            SUM(CASE WHEN e.kind = 'health' AND json_extract(e.attrs_json, '$.armed') = 1 THEN 1 ELSE 0 END) AS armed_samples,
            SUM(CASE WHEN e.kind = 'health' AND json_extract(e.attrs_json, '$.armed') = 1
                      AND json_extract(e.attrs_json, '$.ai_lock_held') = 1 THEN 1 ELSE 0 END) AS armed_held_samples,
            SUM(CASE WHEN ${PROBLEM_SQL} THEN 1 ELSE 0 END) AS problem_events,
            SUM(CASE WHEN e.kind = 'crash' THEN 1 ELSE 0 END) AS crashes,
            SUM(CASE WHEN e.kind = 'update' AND e.outcome = 'success' THEN 1 ELSE 0 END) AS updates_ok,
            SUM(CASE WHEN e.kind = 'update' AND e.outcome IN ('failure','rollback') THEN 1 ELSE 0 END) AS updates_failed,
            CAST(AVG(CASE WHEN e.kind = 'connect' AND e.outcome = 'success' THEN e.duration_ms END) AS INTEGER) AS connect_ms_avg,
            MAX(CASE WHEN e.kind = 'connect' AND e.outcome = 'success' THEN e.duration_ms END) AS connect_ms_max
     FROM telemetry_events e WHERE ${filters.where}
     GROUP BY e.platform, e.app_build
     ORDER BY e.platform, MAX(e.at) DESC`,
  )
    .bind(...filters.binds)
    .all<Record<string, number | string | null>>();
  const builds = (res.results ?? []).map((row) => {
    const devices = Number(row.devices ?? 0);
    const health = Number(row.health_samples ?? 0);
    const armed = Number(row.armed_samples ?? 0);
    return {
      ...row,
      protected_ratio: health > 0 ? Number((Number(row.protected_samples) / health).toFixed(3)) : null,
      ai_lock_held_ratio: armed > 0 ? Number((Number(row.armed_held_samples) / armed).toFixed(3)) : null,
      problems_per_device: devices > 0 ? Number((Number(row.problem_events) / devices).toFixed(2)) : 0,
    };
  });
  return jsonResponse(200, { since: filters.since, until: filters.until, builds });
}

/**
 * `GET /api/v1/ops/telemetry/trend`: matching events per time bucket and
 * build (default hourly), to see a code start or stop with a release.
 */
export async function handleOpsTelemetryTrend(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const url = new URL(request.url);
  const filters = parseFilters(url, nowSecs);
  const bucket = Number(url.searchParams.get('bucket') ?? '3600');
  if (!Number.isInteger(bucket) || bucket < 60 || bucket > 7 * 86400) {
    throw badRequest('INVALID_QUERY', 'bucket must be 60..604800 seconds');
  }
  const res = await env.DB.prepare(
    `SELECT (e.at / ${bucket}) * ${bucket} AS bucket_start, e.app_build AS build,
            COUNT(*) AS events, COUNT(DISTINCT e.device_id) AS devices
     FROM telemetry_events e WHERE ${filters.where}
     GROUP BY bucket_start, e.app_build
     ORDER BY bucket_start, e.app_build`,
  )
    .bind(...filters.binds)
    .all();
  return jsonResponse(200, { since: filters.since, until: filters.until, bucket, points: res.results ?? [] });
}

/** `GET /api/v1/ops/telemetry/devices/:id`: one device's recent timeline, newest first. */
export async function handleOpsTelemetryDevice(
  request: Request,
  env: Env,
  nowSecs: number,
  deviceId: number,
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const url = new URL(request.url);
  const device = await env.DB.prepare(
    `SELECT id, user_id, client_platform, client_version, status, last_seen_at, created_at
     FROM devices WHERE id = ?1`,
  )
    .bind(deviceId)
    .first();
  if (!device) throw notFound('DEVICE_NOT_FOUND', `Device ${deviceId} was not found`);
  const filters = parseFilters(url, nowSecs);
  const limit = Math.min(Number(url.searchParams.get('limit') ?? '200') || 200, 1000);
  const binds = [...filters.binds, deviceId];
  const res = await env.DB.prepare(
    `SELECT e.at, e.received_at, e.kind, e.code, e.step, e.outcome, e.duration_ms, e.attrs_json,
            e.app_version, e.app_build, e.helper_build, e.kernel_build, e.os_version
     FROM telemetry_events e WHERE ${filters.where} AND e.device_id = ?${binds.length}
     ORDER BY e.at DESC, e.id DESC LIMIT ${limit}`,
  )
    .bind(...binds)
    .all<Record<string, unknown> & { attrs_json: string }>();
  const events = (res.results ?? []).map(({ attrs_json, ...rest }) => ({
    ...rest,
    attrs: JSON.parse(attrs_json) as unknown,
  }));
  return jsonResponse(200, { device, events });
}
