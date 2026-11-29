import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cloudDir = path.resolve(__dirname, '..');
const outDir = path.resolve(
  process.argv[2] ?? path.join(cloudDir, '../../crates/segue-client/vectors/cloud'),
);

const tscBin = path.join(cloudDir, 'node_modules/.bin/tsc');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'segue-cloud-export-'));

try {
  execFileSync(
    tscBin,
    [
      '--project',
      path.join(cloudDir, 'tsconfig.json'),
      '--noEmit',
      'false',
      '--outDir',
      tmpDir,
    ],
    { stdio: 'inherit' },
  );
  fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ type: 'module' }));
  process.env.SEGUE_CLOUD_MIGRATIONS_DIR = path.join(cloudDir, 'migrations');
  const mod = await import(pathToFileURL(path.join(tmpDir, 'scripts/export-contract-fixtures.js')).href);
  await mod.generateContractFixtures(outDir);
  console.log(`Exported segue-cloud contract fixtures to ${outDir}`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
