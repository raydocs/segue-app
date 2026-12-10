import { requireStaticBearer } from './auth.js';
import { validateReleaseEnvelope } from './contracts.js';
import { parseTrustedKeys, type Env } from './env.js';
import { conflict, notFound } from './errors.js';
import { jsonResponse, readBoundedText } from './http.js';
import { utf8Encode } from './crypto.js';

export const RELEASE_BODY_LIMIT_BYTES = 64 << 10;

export type ReleasePlatform = 'macos' | 'windows';

interface ReleaseRow {
  build: number;
  envelope_json: string;
}

function releaseTable(platform: ReleasePlatform): 'release_feed' | 'release_feed_windows' {
  return platform === 'windows' ? 'release_feed_windows' : 'release_feed';
}

/**
 * Public and unauthenticated: the envelope is signed, and an update must stay
 * reachable when a session has expired. Served as stored, so the signature the
 * client verifies is the one ops produced.
 */
export async function handleReleaseFeed(
  env: Env,
  platform: ReleasePlatform = 'macos',
): Promise<Response> {
  const table = releaseTable(platform);
  const row = await env.DB.prepare(
    `SELECT build, envelope_json FROM ${table} ORDER BY build DESC LIMIT 1`,
  ).first<ReleaseRow>();
  if (!row) {
    throw notFound('RELEASE_UNAVAILABLE', 'No release is published');
  }
  return jsonResponse(200, JSON.parse(row.envelope_json) as unknown);
}

export async function handleOpsPutRelease(
  request: Request,
  env: Env,
  nowSecs: number,
  platform: ReleasePlatform = 'macos',
): Promise<Response> {
  await requireStaticBearer(request, env.OPS_AUTH_TOKEN, 'OPS_AUTH_TOKEN');
  const rawText = await readBoundedText(request, RELEASE_BODY_LIMIT_BYTES);
  const trustedKeys = parseTrustedKeys(env.POLICY_PUBLIC_KEYS_JSON, 'POLICY_PUBLIC_KEYS_JSON');
  const validated = await validateReleaseEnvelope(utf8Encode(rawText), trustedKeys);
  const { build } = validated.release;
  const table = releaseTable(platform);

  // The floor check and the insert are one statement, so two publishes
  // cannot both pass an old floor. A publish that loses (or a primary-key
  // clash on the same build) re-reads the winner and answers as if it had
  // arrived second: idempotent, digest conflict, or rollback.
  let inserted = false;
  try {
    const res = await env.DB.prepare(
      `INSERT INTO ${table} (build, envelope_json, created_at)
       SELECT ?1, ?2, ?3 WHERE NOT EXISTS (SELECT 1 FROM ${table} WHERE build >= ?1)`,
    )
      .bind(build, validated.envelopeJson, nowSecs)
      .run();
    inserted = (res.meta.changes ?? 0) === 1;
  } catch (error) {
    // Only a lost race on the same build answers as a conflict. Anything
    // else (database down, schema error) is a server error, not a rollback.
    if (!/UNIQUE constraint failed|PRIMARY KEY/i.test(String((error as Error)?.message ?? error))) throw error;
    inserted = false;
  }
  if (!inserted) {
    const latest = await env.DB.prepare(
      `SELECT build, envelope_json FROM ${table} ORDER BY build DESC LIMIT 1`,
    ).first<ReleaseRow>();
    // A conflict answer needs a row that actually beats this build.
    if (!latest || latest.build < build) {
      throw new Error('release insert failed without a newer release');
    }
    if (latest && build === latest.build && validated.envelopeJson === latest.envelope_json) {
      return jsonResponse(200, { build, idempotent: true });
    }
    if (latest && build === latest.build) {
      throw conflict('RELEASE_DIGEST_CONFLICT', 'Same build with a different release envelope');
    }
    throw conflict('RELEASE_ROLLBACK', 'Release build must increase strictly');
  }
  return jsonResponse(200, { build, version: validated.release.version, idempotent: false });
}
