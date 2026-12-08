import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSqliteD1, resolveMigrationsDir } from '../server/sqlite-d1.js';

function parseArgs(argv: string[]): { dbPath: string; outPath: string } {
  let dbPath = '';
  let outPath = '';
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    const val = argv[i + 1];
    if (flag === '--db' && val) {
      dbPath = val;
      i += 1;
    } else if (flag === '--out' && val) {
      outPath = val;
      i += 1;
    } else {
      throw new Error('Usage: backup-sqlite --db <sqlite-path> --out <snapshot-path>');
    }
  }
  if (!dbPath || !outPath) {
    throw new Error('Usage: backup-sqlite --db <sqlite-path> --out <snapshot-path>');
  }
  return { dbPath, outPath };
}

export function runSqliteBackup(argv: string[]): string {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const migrationsDir = resolveMigrationsDir(__dirname);
  const { dbPath, outPath } = parseArgs(argv);
  const db = createSqliteD1(migrationsDir, dbPath);
  try {
    db.backupTo(outPath);
    return JSON.stringify({ ok: true, db: path.resolve(dbPath), out: path.resolve(outPath) });
  } finally {
    db.close();
  }
}
