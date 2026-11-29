export const DEFAULT_HOME_LINE_MAX_ACCOUNTS = 10;
export const MAX_HOME_LINE_ACCOUNTS = 50;

export interface HomeLineUsageRow {
  id: string;
  isp: string;
  status: 'active' | 'disabled';
  max_accounts: number;
  assigned_accounts: number;
  updated_at: number;
}

export function isValidHomeLineId(raw: string): boolean {
  return /^[A-Za-z0-9._-]{1,64}$/.test(raw);
}

export function isValidIspLabel(raw: string): boolean {
  return /^[A-Za-z0-9._-]{1,32}$/.test(raw);
}

interface UserLineStateRow {
  user_status: string;
  home_line_id: string | null;
  line_status: string | null;
}

interface ActiveLineRow {
  id: string;
  isp: string;
  max_accounts: number;
}

interface LineCountRow {
  home_line_id: string;
  cnt: number;
}

/**
 * Ensures an active account has a sticky residential home line pinned to its `users.id`
 * (`account_id`), balancing across ISPs first and lowest active-account count second.
 * Never breaks login/bootstrap if no active lines exist or all lines are at capacity.
 */
export async function ensureUserHomeLine(
  db: D1Database,
  userId: number,
  nowSecs: number,
): Promise<string | null> {
  const userState = await db
    .prepare(
      `SELECT u.status AS user_status, u.home_line_id AS home_line_id, hl.status AS line_status
       FROM users u
       LEFT JOIN home_lines hl ON hl.id = u.home_line_id
       WHERE u.id = ?1`,
    )
    .bind(userId)
    .first<UserLineStateRow>();

  if (!userState || userState.user_status !== 'active') {
    return null;
  }
  if (userState.home_line_id && userState.line_status === 'active') {
    return userState.home_line_id;
  }

  const activeLinesRes = await db
    .prepare("SELECT id, isp, max_accounts FROM home_lines WHERE status = 'active' ORDER BY id ASC")
    .all<ActiveLineRow>();
  const activeLines = activeLinesRes.results;
  if (activeLines.length === 0) {
    return null;
  }

  const countRes = await db
    .prepare(
      `SELECT home_line_id, COUNT(*) AS cnt
       FROM users
       WHERE status = 'active' AND home_line_id IS NOT NULL
       GROUP BY home_line_id`,
    )
    .all<LineCountRow>();

  const lineCounts = new Map<string, number>();
  for (const row of countRes.results) {
    lineCounts.set(row.home_line_id, row.cnt);
  }

  const ispCounts = new Map<string, number>();
  for (const line of activeLines) {
    const cur = ispCounts.get(line.isp) ?? 0;
    ispCounts.set(line.isp, cur + (lineCounts.get(line.id) ?? 0));
  }

  const eligible = activeLines.filter(
    (line) => (lineCounts.get(line.id) ?? 0) < line.max_accounts,
  );
  if (eligible.length === 0) {
    return null;
  }

  eligible.sort((a, b) => {
    const ispDiff = (ispCounts.get(a.isp) ?? 0) - (ispCounts.get(b.isp) ?? 0);
    if (ispDiff !== 0) return ispDiff;
    const countDiff = (lineCounts.get(a.id) ?? 0) - (lineCounts.get(b.id) ?? 0);
    if (countDiff !== 0) return countDiff;
    if (a.id < b.id) return -1;
    if (a.id > b.id) return 1;
    return 0;
  });

  const chosen = eligible[0]!;
  const updateRes = await db
    .prepare(
      `UPDATE users
       SET home_line_id = ?1, updated_at = ?2
       WHERE id = ?3
         AND (home_line_id IS NULL OR home_line_id NOT IN (SELECT id FROM home_lines WHERE status = 'active'))`,
    )
    .bind(chosen.id, nowSecs, userId)
    .run();

  if ((updateRes.meta.changes ?? 0) === 1) {
    return chosen.id;
  }

  const reread = await db
    .prepare('SELECT home_line_id FROM users WHERE id = ?1')
    .bind(userId)
    .first<{ home_line_id: string | null }>();
  return reread?.home_line_id ?? null;
}

export async function loadActiveHomeAssignments(db: D1Database): Promise<Record<string, string>> {
  const rows = await db
    .prepare(
      `SELECT u.id AS account_id, u.home_line_id AS line_id
       FROM users u
       INNER JOIN home_lines hl ON hl.id = u.home_line_id
       WHERE u.status = 'active' AND hl.status = 'active'
       ORDER BY u.id ASC`,
    )
    .all<{ account_id: number; line_id: string }>();

  const out: Record<string, string> = {};
  for (const row of rows.results) {
    out[String(row.account_id)] = row.line_id;
  }
  return out;
}

export async function listHomeLinesWithUsage(db: D1Database): Promise<HomeLineUsageRow[]> {
  const rows = await db
    .prepare(
      `SELECT
         hl.id AS id,
         hl.isp AS isp,
         hl.status AS status,
         hl.max_accounts AS max_accounts,
         hl.updated_at AS updated_at,
         COALESCE(cnt.assigned_accounts, 0) AS assigned_accounts
       FROM home_lines hl
       LEFT JOIN (
         SELECT home_line_id, COUNT(*) AS assigned_accounts
         FROM users
         WHERE status = 'active' AND home_line_id IS NOT NULL
         GROUP BY home_line_id
       ) cnt ON cnt.home_line_id = hl.id
       ORDER BY hl.id ASC`,
    )
    .all<HomeLineUsageRow>();
  return rows.results;
}
