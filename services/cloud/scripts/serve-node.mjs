import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cloudDir = path.resolve(__dirname, '..');
process.env.SEGUE_CLOUD_DIR ??= cloudDir;
const prebuilt = path.join(cloudDir, 'dist-node/scripts/serve-node.js');

if (fs.existsSync(prebuilt)) {
  await import(pathToFileURL(prebuilt).href);
} else {
  const tscBin = path.join(cloudDir, 'node_modules/.bin/tsc');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'segue-cloud-serve-'));
  process.on('exit', () => {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup error on exit
    }
  });
  execFileSync(
    tscBin,
    [
      '--project',
      path.join(cloudDir, 'tsconfig.node.json'),
      '--outDir',
      tmpDir,
    ],
    { stdio: 'inherit' },
  );
  fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ type: 'module' }));
  await import(pathToFileURL(path.join(tmpDir, 'scripts/serve-node.js')).href);
}
