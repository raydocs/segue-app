import { requireStaticBearer } from './auth.js';
import { renderRevocationSnapshot } from './contracts.js';
import { parseTrustedKeys, type Env } from './env.js';
import { loadActiveHomeAssignments } from './home.js';
import { jsonResponse, textResponse } from './http.js';

async function loadRevocationSnapshot(
  db: D1Database,
  nowSecs: number,
): Promise<{ seq: number; syncedAt: number; revokedIds: number[]; text: string }> {
  const clock = await db
    .prepare('SELECT seq FROM revocation_clock WHERE singleton_id = 1')
    .first<{ seq: number }>();
  const seq = clock?.seq ?? 1;

  const revokedRows = await db
    .prepare("SELECT id FROM devices WHERE status = 'revoked' ORDER BY id ASC")
    .all<{ id: number }>();
  const revokedIds = revokedRows.results.map((r) => r.id);
  const text = renderRevocationSnapshot(seq, nowSecs, revokedIds);
  return { seq, syncedAt: nowSecs, revokedIds, text };
}

export async function handleRelaySync(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  await requireStaticBearer(request, env.RELAY_SYNC_TOKEN, 'RELAY_SYNC_TOKEN');
  const snapshot = await loadRevocationSnapshot(env.DB, nowSecs);
  const policyRow = await env.DB.prepare(
    `SELECT version, envelope_json, expires_at
     FROM policy_revisions
     WHERE expires_at > ?1
     ORDER BY version DESC
     LIMIT 1`,
  )
    .bind(nowSecs)
    .first<{ version: number; envelope_json: string; expires_at: number }>();

  const ticketPublicKeys = parseTrustedKeys(
    env.TICKET_PUBLIC_KEYS_JSON,
    'TICKET_PUBLIC_KEYS_JSON',
  );
  const homeAssignments = await loadActiveHomeAssignments(env.DB);

  return jsonResponse(200, {
    seq: snapshot.seq,
    synced_at: snapshot.syncedAt,
    revoked_device_ids: snapshot.revokedIds,
    revocations_text: snapshot.text,
    policy_version: policyRow?.version ?? null,
    policy_envelope: policyRow ? (JSON.parse(policyRow.envelope_json) as unknown) : null,
    home_assignments: homeAssignments,
    ticket_public_keys: ticketPublicKeys,
  });
}

export async function handleRelayRevocationsText(
  request: Request,
  env: Env,
  nowSecs: number,
): Promise<Response> {
  await requireStaticBearer(request, env.RELAY_SYNC_TOKEN, 'RELAY_SYNC_TOKEN');
  const snapshot = await loadRevocationSnapshot(env.DB, nowSecs);
  return textResponse(200, snapshot.text);
}
