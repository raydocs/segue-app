import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cloudDir = path.resolve(__dirname, '..');
process.env.SEGUE_CLOUD_DIR ??= cloudDir;
const prebuilt = path.join(cloudDir, 'dist-node/scripts/backup-sqlite.js');

try {
  let mod;
  let tmpDir;
  if (fs.existsSync(prebuilt)) {
    mod = await import(pathToFileURL(prebuilt).href);
  } else {
    const tscBin = path.join(cloudDir, 'node_modules/.bin/tsc');
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'segue-cloud-backup-'));
    execFileSync(
      tscBin,
      [
        '--project',
        path.join(cloudDir, 'tsconfig.node.json'),
        '--outDir',
        tmpDir,
      ],
      { stdio: 'pipe' },
    );
    fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ type: 'module' }));
    mod = await import(pathToFileURL(path.join(tmpDir, 'scripts/backup-sqlite.js')).href);
  }
  try {
    console.log(mod.runSqliteBackup(process.argv.slice(2)));
  } finally {
    if (tmpDir) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
}
