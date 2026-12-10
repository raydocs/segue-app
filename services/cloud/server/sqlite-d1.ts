import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue, type StatementSync } from 'node:sqlite';

function normalizeBindParam(value: unknown): SQLInputValue {
  if (
    value === null ||
    typeof value === 'string' ||
    typeof value === 'number' ||
    typeof value === 'bigint' ||
    value instanceof Uint8Array
  ) {
    return value;
  }
  if (typeof value === 'boolean') {
    return value ? 1 : 0;
  }
  if (value === undefined) {
    return null;
  }
  throw new TypeError(`Unsupported D1 bind parameter type: ${typeof value}`);
}

class SqliteD1PreparedStatement {
  private readonly db: SqliteD1Database;
  private readonly sql: string;
  private readonly params: SQLInputValue[];

  constructor(db: SqliteD1Database, sql: string, params: SQLInputValue[] = []) {
    this.db = db;
    this.sql = sql;
    this.params = params;
  }

  bind(...values: unknown[]): D1PreparedStatement {
    return new SqliteD1PreparedStatement(
      this.db,
      this.sql,
      values.map(normalizeBindParam),
    ) as unknown as D1PreparedStatement;
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    const stmt = this.db.statement(this.sql);
    const row = stmt.get(...this.params) as Record<string, unknown> | undefined;
    if (!row) return null;
    if (colName !== undefined) {
      return ((row[colName] as T | undefined) ?? null);
    }
    return { ...row } as T;
  }

  async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    return this.execSyncStatement() as D1Result<T>;
  }

  async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const stmt = this.db.statement(this.sql);
    const rows = stmt.all(...this.params) as Record<string, unknown>[];
    return {
      results: rows.map((r) => ({ ...r }) as T),
      success: true,
      meta: {
        duration: 0,
        size_after: 0,
        rows_read: rows.length,
        rows_written: 0,
        last_row_id: 0,
        changed_db: false,
        changes: 0,
      },
    };
  }

  async raw<T = unknown[]>(options?: { columnNames?: boolean }): Promise<T[]> {
    const stmt = this.db.statement(this.sql);
    const rows = stmt.all(...this.params) as Record<string, unknown>[];
    const out = rows.map((r) => Object.values(r)) as unknown as T[];
    if (options?.columnNames && rows[0]) {
      return [Object.keys(rows[0]) as unknown as T, ...out];
    }
    return out;
  }

  execSyncStatement(): D1Result {
    const stmt = this.db.statement(this.sql);
    if (statementReturnsRows(this.sql)) {
      const rows = stmt.all(...this.params) as Record<string, unknown>[];
      return {
        results: rows.map((r) => ({ ...r })),
        success: true,
        meta: {
          duration: 0,
          size_after: 0,
          rows_read: rows.length,
          rows_written: rows.length,
          last_row_id: 0,
          changed_db: rows.length > 0,
          changes: rows.length,
        },
      };
    }
    const info = stmt.run(...this.params);
    return {
      results: [],
      success: true,
      meta: {
        duration: 0,
        size_after: 0,
        rows_read: 0,
        rows_written: Number(info.changes),
        last_row_id: Number(info.lastInsertRowid),
        changed_db: Number(info.changes) > 0,
        changes: Number(info.changes),
      },
    };
  }
}

function statementReturnsRows(sql: string): boolean {
  if (/\bRETURNING\b/i.test(sql)) return true;
  return /^\s*SELECT\b/i.test(sql);
}

export class SqliteD1Database {
  readonly rawDb: DatabaseSync;
  readonly dbPath: string;
  /** Compiled once per SQL text: handlers run the same few dozen queries. */
  private readonly statements = new Map<string, StatementSync>();

  constructor(migrationsDir: string, dbPath = ':memory:') {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true, mode: 0o700 });
    }
    this.rawDb = new DatabaseSync(dbPath);
    if (dbPath !== ':memory:') {
      this.rawDb.exec('PRAGMA journal_mode = WAL;');
      this.rawDb.exec('PRAGMA synchronous = NORMAL;');
      this.rawDb.exec('PRAGMA busy_timeout = 5000;');
    }
    this.rawDb.exec('PRAGMA foreign_keys = ON;');
    this.applyMigrations(migrationsDir);
  }

  private applyMigrations(migrationsDir: string): void {
    this.rawDb.exec(`
      CREATE TABLE IF NOT EXISTS _schema_migrations (
        filename TEXT PRIMARY KEY,
        applied_at INTEGER NOT NULL
      );
    `);

    const appliedRows = this.rawDb
      .prepare('SELECT filename FROM _schema_migrations')
      .all() as Array<{ filename: string }>;
    const applied = new Set(appliedRows.map((r) => r.filename));

    const files = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    for (const file of files) {
      if (applied.has(file)) {
        continue;
      }
      const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      this.rawDb.exec('BEGIN IMMEDIATE;');
      try {
        this.rawDb.exec(sql);
        this.rawDb
          .prepare('INSERT INTO _schema_migrations (filename, applied_at) VALUES (?, ?)')
          .run(file, Math.floor(Date.now() / 1000));
        this.rawDb.exec('COMMIT;');
      } catch (err) {
        this.rawDb.exec('ROLLBACK;');
        throw err;
      }
    }
  }

  prepare(query: string): D1PreparedStatement {
    return new SqliteD1PreparedStatement(this, query) as unknown as D1PreparedStatement;
  }

  statement(sql: string): StatementSync {
    let stmt = this.statements.get(sql);
    if (!stmt) {
      stmt = this.rawDb.prepare(sql);
      this.statements.set(sql, stmt);
    }
    return stmt;
  }

  async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
    this.rawDb.exec('BEGIN IMMEDIATE;');
    try {
      const results: D1Result<T>[] = [];
      for (const s of statements) {
        const impl = s as unknown as SqliteD1PreparedStatement;
        results.push(impl.execSyncStatement() as D1Result<T>);
      }
      this.rawDb.exec('COMMIT;');
      return results;
    } catch (err) {
      this.rawDb.exec('ROLLBACK;');
      throw err;
    }
  }

  async exec(query: string): Promise<D1ExecResult> {
    this.rawDb.exec(query);
    return { count: 1, duration: 0 };
  }

  /**
   * Produces a transactionally consistent hot snapshot via SQLite `VACUUM INTO`
   * written to a temp sibling and atomically renamed into `destPath` (mode 0600).
   */
  backupTo(destPath: string): void {
    const absDest = path.resolve(destPath);
    if (absDest.includes('\0')) {
      throw new Error('Backup destination path contains NUL byte');
    }
    fs.mkdirSync(path.dirname(absDest), { recursive: true, mode: 0o700 });
    const tmpPath = `${absDest}.tmp.${process.pid}.${Date.now()}`;
    const escapedTmp = tmpPath.replace(/'/g, "''");
    try {
      this.rawDb.exec(`VACUUM INTO '${escapedTmp}';`);
      fs.chmodSync(tmpPath, 0o600);
      fs.renameSync(tmpPath, absDest);
    } catch (err) {
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        // Ignore cleanup failure
      }
      throw err;
    }
  }

  close(): void {
    if (this.dbPath !== ':memory:') {
      try {
        this.rawDb.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      } catch {
        // Ignore checkpoint error during close
      }
    }
    this.statements.clear();
    this.rawDb.close();
  }
}

export function resolveCloudRoot(callerDir: string): string {
  const candidates = [
    process.env.SEGUE_CLOUD_DIR?.trim(),
    path.resolve(callerDir, '..'),
    path.resolve(callerDir, '../..'),
    process.cwd(),
  ].filter((c): c is string => Boolean(c));

  for (const root of candidates) {
    if (fs.existsSync(path.join(root, 'migrations'))) {
      return root;
    }
  }
  return path.resolve(callerDir, '..');
}

export function resolveMigrationsDir(callerDir: string): string {
  const explicit = process.env.MIGRATIONS_DIR?.trim();
  if (explicit) {
    return explicit;
  }
  return path.join(resolveCloudRoot(callerDir), 'migrations');
}

export function createSqliteD1(
  migrationsDir: string,
  dbPath = ':memory:',
): D1Database & { backupTo: (destPath: string) => void; close: () => void } {
  return new SqliteD1Database(migrationsDir, dbPath) as unknown as D1Database & {
    backupTo: (destPath: string) => void;
    close: () => void;
  };
}
