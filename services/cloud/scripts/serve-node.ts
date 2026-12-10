import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createNodeCloudServer,
  loadNodeEnvFromProcess,
  parseTrustedProxyCidrs,
} from '../server/node-server.js';
import { createSqliteD1, resolveCloudRoot, resolveMigrationsDir } from '../server/sqlite-d1.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cloudDir = resolveCloudRoot(__dirname);
const dbPath = process.env.SQLITE_DB_PATH?.trim() || path.join(cloudDir, 'data/segue-cloud.db');
const migrationsDir = resolveMigrationsDir(__dirname);
const host = process.env.HOST?.trim() || '127.0.0.1';
const port = Number(process.env.PORT?.trim() || '8787');
const trustProxy = process.env.TRUST_PROXY === '1' || process.env.TRUST_PROXY === 'true';
const trustedProxyCidrs = parseTrustedProxyCidrs(process.env.TRUSTED_PROXY_CIDRS);

const db = createSqliteD1(migrationsDir, dbPath);
const env = loadNodeEnvFromProcess(process.env, db);
// DOWNLOADS_DIR turns on /downloads/ and the ops upload routes;
// DOWNLOAD_ENTRIES lists every entry's https base for the page.
const downloadsDir = process.env.DOWNLOADS_DIR?.trim();
const downloads = downloadsDir
  ? { dir: downloadsDir, entries: (process.env.DOWNLOAD_ENTRIES ?? '').split(',').map((e) => e.trim()).filter(Boolean) }
  : undefined;
const handle = createNodeCloudServer({ env, db, host, port, trustProxy, trustedProxyCidrs, downloads });

const addr = await handle.listen();
console.log(
  JSON.stringify({
    level: 'info',
    msg: 'segue-cloud node origin listening',
    host: addr.address,
    port: addr.port,
    db: dbPath,
  }),
);

let shuttingDown = false;
async function shutdown(signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(JSON.stringify({ level: 'info', msg: 'shutting down', signal }));
  try {
    await handle.close();
  } finally {
    db.close();
    process.exit(0);
  }
}

process.on('SIGINT', () => {
  void shutdown('SIGINT');
});
process.on('SIGTERM', () => {
  void shutdown('SIGTERM');
});
