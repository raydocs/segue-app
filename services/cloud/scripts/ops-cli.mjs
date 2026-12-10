import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cloudDir = path.resolve(__dirname, '..');
// Run TypeScript's own entry with node: `.bin/tsc` is a `.cmd` shim on Windows.
const tscBin = path.join(cloudDir, 'node_modules/typescript/bin/tsc');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'segue-cloud-ops-'));

try {
  execFileSync(
    process.execPath,
    [
      tscBin,
      '--project',
      path.join(cloudDir, 'tsconfig.json'),
      '--noEmit',
      'false',
      '--outDir',
      tmpDir,
    ],
    { stdio: 'pipe' },
  );
  fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ type: 'module' }));
  const mod = await import(pathToFileURL(path.join(tmpDir, 'scripts/ops-cli.js')).href);
  const out = await mod.runOpsCli(process.argv.slice(2));
  console.log(out);
} catch (err) {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(msg);
  process.exitCode = 1;
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
