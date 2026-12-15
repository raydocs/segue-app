#!/usr/bin/env node
// Test-only: signs a Windows release feed envelope for segue-matrix.ps1's
// update_run rows. Never used for a real release.
//
//   sign-test-release.mjs public --label L
//   sign-test-release.mjs sign   --label L --build N --sha256 HEX --out FILE
//
// The Ed25519 key's seed is SHA-256 of the label, as in
// services/cloud/scripts/export-contract-fixtures.ts: the CI's dev cloud.json
// trusts the policy key of label `segue-cloud-contract-policy-v1`, which is
// public, so this signs nothing a real install trusts. The envelope matches
// crates/segue-client/src/release.rs: canonical body, context
// `segue-release-v1\0`, key id 1. `public` prints the base64 public key so the
// matrix can check the installed cloud.json trusts it.

import crypto from 'node:crypto';
import fs from 'node:fs';

const CONTEXT = Buffer.from('segue-release-v1\0', 'utf8');
const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

const [command, ...rest] = process.argv.slice(2);
const flags = {};
for (let i = 0; i < rest.length; i += 2) flags[rest[i].replace(/^--/, '')] = rest[i + 1];
if (!flags.label) throw new Error('--label is required');

const seed = crypto.createHash('sha256').update(flags.label, 'utf8').digest();
const key = crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' });

if (command === 'public') {
  const spki = crypto.createPublicKey(key).export({ format: 'der', type: 'spki' });
  process.stdout.write(`${spki.subarray(-32).toString('base64')}\n`);
} else if (command === 'sign') {
  const build = Number(flags.build);
  if (!Number.isInteger(build) || build < 1) throw new Error('--build must be a positive integer');
  if (!/^[0-9a-f]{64}$/.test(flags.sha256 ?? '')) throw new Error('--sha256 must be lowercase hex');
  // Keys in sorted order, no spaces: the canonical encoding.
  const body = Buffer.from(
    JSON.stringify({
      build,
      minimumBuild: 1,
      sha256: flags.sha256,
      url: `https://downloads.example.test/downloads/windows/0.1.0-${build}/SegueSetup-0.1.0-${build}.exe`,
      version: '0.1.0',
    }),
    'utf8',
  );
  const sig = crypto.sign(null, Buffer.concat([CONTEXT, body]), key);
  const envelope = { key_id: 1, body: body.toString('base64'), sig: sig.toString('base64') };
  fs.writeFileSync(flags.out, `${JSON.stringify(envelope)}\n`);
} else {
  throw new Error('usage: sign-test-release.mjs public|sign --label L ...');
}
