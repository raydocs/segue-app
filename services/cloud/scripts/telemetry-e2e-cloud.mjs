import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cloudDir = path.resolve(__dirname, '..');
process.env.SEGUE_CLOUD_DIR ??= cloudDir;
// Run TypeScript's own entry with node: `.bin/tsc` is a `.cmd` shim on Windows.
const tscBin = path.join(cloudDir, 'node_modules/typescript/bin/tsc');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'segue-cloud-tele2e-'));
process.on('exit', () => {
  try {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  } catch {
    // Ignore cleanup error on exit
  }
});
execFileSync(process.execPath, [tscBin, '--project', path.join(cloudDir, 'tsconfig.json'), '--noEmit', 'false', '--outDir', tmpDir], {
  stdio: 'inherit',
});
fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ type: 'module' }));
await import(pathToFileURL(path.join(tmpDir, 'scripts/telemetry-e2e-cloud.js')).href);
