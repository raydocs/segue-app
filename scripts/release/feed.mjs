#!/usr/bin/env node
// Release feed steps shared by the macOS and Windows release scripts.
//
//   feed.mjs current  --platform macos|windows --cloud-url https://A
//   feed.mjs publish  --platform macos|windows --cloud-url https://A --release-json release.json
//                     [--artifact <file>] [--key-file policy-1.pkcs8] [--token-file ops_token]
//   feed.mjs rehearse --platform macos|windows --release-json release.json --artifact <file>
//   feed.mjs check-cloud-json --file cloud.json [--dev true]
//
// publish refuses unless the build is newer than the live feed and release.url
// serves a file whose sha256 matches release.json (and --artifact, if given).
// It signs and uploads with `ops publish-release`, then re-reads the feed.
// rehearse runs the same publish against a throwaway local origin with
// throwaway keys and checks the served signature: nothing leaves the machine.
//
// Secrets: --key-file or SEGUE_RELEASE_KEY_FILE or SEGUE_OPS_KEY_PKCS8 (the
// policy-1.pkcs8 release key); --token-file or SEGUE_OPS_TOKEN_FILE or
// SEGUE_OPS_TOKEN. Plain Node 22+, no dependencies; the origin and ops CLI
// need `pnpm install` in services/cloud.

import { spawn, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const cloudDir = path.join(repoRoot, 'services/cloud');
const RELEASE_CONTEXT = Buffer.from('segue-release-v1\0', 'utf8');
const RELEASE_KEYS = ['build', 'minimumBuild', 'sha256', 'url', 'version'];

function die(msg) {
  throw new Error(msg);
}

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const flags = {};
  for (let i = 0; i < rest.length; i += 2) {
    const k = rest[i];
    if (!k?.startsWith('--') || rest[i + 1] === undefined) die(`bad argument near ${k ?? '(end)'}`);
    flags[k.slice(2)] = rest[i + 1];
  }
  return { command, flags };
}

function platformOf(flags) {
  const p = flags.platform ?? 'macos';
  if (p !== 'macos' && p !== 'windows') die(`--platform must be macos or windows, got ${p}`);
  return p;
}

function feedPath(platform) {
  return platform === 'windows' ? '/api/v1/release/windows' : '/api/v1/release';
}

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

export function readRelease(file) {
  const release = JSON.parse(fs.readFileSync(file, 'utf8'));
  const keys = Object.keys(release).sort().join(',');
  if (keys !== RELEASE_KEYS.join(',')) die(`${file}: needs exactly ${RELEASE_KEYS.join(', ')}`);
  const { build, minimumBuild, sha256, url, version } = release;
  if (!Number.isInteger(build) || build < 1) die(`${file}: build must be a positive integer`);
  if (!Number.isInteger(minimumBuild) || minimumBuild < 1 || minimumBuild > build) {
    die(`${file}: minimumBuild must be 1..build`);
  }
  if (!/^[0-9a-f]{64}$/.test(sha256)) die(`${file}: sha256 must be 64 lowercase hex characters`);
  if (!/^[0-9A-Za-z.+-]{1,32}$/.test(version)) die(`${file}: version is not a plain version string`);
  if (!/^https:\/\/[^/?#@\s]+\//.test(url)) die(`${file}: url must be an https URL`);
  return release;
}

function readSecret(flags, fileFlag, fileEnv, valueEnv) {
  const file = flags[fileFlag] ?? process.env[fileEnv];
  if (file) return fs.readFileSync(file, 'utf8').trim();
  const value = process.env[valueEnv]?.trim();
  if (value) return value;
  die(`missing --${fileFlag}, ${fileEnv} or ${valueEnv}`);
}

/** The build the feed serves now, or 0 when nothing is published. */
export async function currentBuild(cloudUrl, platform) {
  const res = await fetch(`${cloudUrl.replace(/\/+$/, '')}${feedPath(platform)}`, {
    headers: { Accept: 'application/json' },
  });
  if (res.status === 404) return { build: 0 };
  if (!res.ok) die(`GET ${feedPath(platform)}: HTTP ${res.status}`);
  const envelope = await res.json();
  const body = JSON.parse(Buffer.from(envelope.body, 'base64').toString('utf8'));
  return { build: body.build, body, envelope };
}

async function downloadSha256(url) {
  const res = await fetch(url, { redirect: 'follow' });
  if (!res.ok) die(`GET ${url}: HTTP ${res.status}`);
  return crypto.createHash('sha256').update(Buffer.from(await res.arrayBuffer())).digest('hex');
}

function runOps(args, env) {
  // Node directly, not pnpm, so the same call works on every OS.
  const out = execFileSync(process.execPath, [path.join(cloudDir, 'scripts/ops-cli.mjs'), ...args], {
    cwd: cloudDir,
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  return out.toString('utf8').trim();
}

/** Signs and uploads with `ops publish-release`, then checks what the feed serves. */
async function publishTo({ cloudUrl, platform, releaseFile, release, keyPkcs8, opsToken, policyPublicKey }) {
  const before = await currentBuild(cloudUrl, platform);
  if (before.build >= release.build) {
    die(`the ${platform} feed already serves build ${before.build}; build ${release.build} must be higher`);
  }
  const args = ['publish-release', '--url', cloudUrl, '--file', path.resolve(releaseFile), '--key-id', '1'];
  if (platform === 'windows') args.push('--platform', 'windows');
  console.error(`ops publish-release (${platform}, build ${release.build}) -> ${cloudUrl}`);
  const out = runOps(args, { SEGUE_OPS_TOKEN: opsToken, SEGUE_OPS_KEY_PKCS8: keyPkcs8 });
  console.error(out);

  const after = await currentBuild(cloudUrl, platform);
  if (after.build !== release.build || after.body.sha256 !== release.sha256 || after.body.url !== release.url) {
    die(`the ${platform} feed serves ${JSON.stringify(after.body)} after publishing`);
  }
  if (policyPublicKey) {
    const ok = crypto.verify(
      null,
      Buffer.concat([RELEASE_CONTEXT, Buffer.from(after.envelope.body, 'base64')]),
      policyPublicKey,
      Buffer.from(after.envelope.sig, 'base64'),
    );
    if (!ok) die('the served release envelope does not verify with the release public key');
  }
  return after.body;
}

function checkArtifact(flags, release) {
  if (!flags.artifact) return;
  const digest = sha256File(flags.artifact);
  if (digest !== release.sha256) die(`${flags.artifact} has sha256 ${digest}, release.json says ${release.sha256}`);
}

async function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function ed25519() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
  return { pkcs8, raw, publicKey };
}

async function rehearse(flags) {
  const platform = platformOf(flags);
  const releaseFile = flags['release-json'] ?? die('--release-json is required');
  const release = readRelease(releaseFile);
  if (!flags.artifact) die('rehearse needs --artifact');
  checkArtifact(flags, release);

  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'segue-feed-rehearsal-'));
  const policy = ed25519();
  const ticket = ed25519();
  const opsToken = crypto.randomBytes(24).toString('hex');
  const port = await freePort();
  const cloudUrl = `http://127.0.0.1:${port}`;
  const log = fs.openSync(path.join(work, 'origin.log'), 'w');
  const origin = spawn(process.execPath, [path.join(cloudDir, 'scripts/serve-node.mjs')], {
    cwd: cloudDir,
    env: {
      ...process.env,
      HOST: '127.0.0.1',
      PORT: String(port),
      SQLITE_DB_PATH: path.join(work, 'rehearsal.db'),
      JWT_SECRET: crypto.randomBytes(32).toString('hex'),
      OPS_AUTH_TOKEN: opsToken,
      RELAY_SYNC_TOKEN: crypto.randomBytes(24).toString('hex'),
      TICKET_SIGNING_KEY_PKCS8: ticket.pkcs8,
      TICKET_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: ticket.raw }]),
      POLICY_PUBLIC_KEYS_JSON: JSON.stringify([{ key_id: 1, public_key: policy.raw }]),
    },
    stdio: ['ignore', log, log],
  });
  try {
    const deadline = Date.now() + 120_000;
    for (;;) {
      if (origin.exitCode !== null) die(`local origin exited:\n${fs.readFileSync(path.join(work, 'origin.log'), 'utf8')}`);
      try {
        if ((await fetch(`${cloudUrl}/api/v1/health`)).ok) break;
      } catch {
        // not listening yet
      }
      if (Date.now() > deadline) die('local origin did not answer /api/v1/health within 120 s');
      await new Promise((r) => setTimeout(r, 500));
    }
    const served = await publishTo({
      cloudUrl,
      platform,
      releaseFile,
      release,
      keyPkcs8: policy.pkcs8,
      opsToken,
      policyPublicKey: policy.publicKey,
    });
    console.log(
      JSON.stringify({ rehearsal: 'ok', platform, feed: feedPath(platform), served, note: 'local throwaway origin and keys' }),
    );
  } finally {
    origin.kill();
    fs.closeSync(log);
    fs.rmSync(work, { recursive: true, force: true });
  }
}

async function publish(flags) {
  const platform = platformOf(flags);
  const cloudUrl = flags['cloud-url'] ?? die('--cloud-url is required');
  if (!cloudUrl.startsWith('https://')) die('--cloud-url must be https://');
  const releaseFile = flags['release-json'] ?? die('--release-json is required');
  const release = readRelease(releaseFile);
  checkArtifact(flags, release);
  const keyPkcs8 = readSecret(flags, 'key-file', 'SEGUE_RELEASE_KEY_FILE', 'SEGUE_OPS_KEY_PKCS8');
  const opsToken = readSecret(flags, 'token-file', 'SEGUE_OPS_TOKEN_FILE', 'SEGUE_OPS_TOKEN');

  console.error(`checking ${release.url}`);
  const remote = await downloadSha256(release.url);
  if (remote !== release.sha256) die(`${release.url} serves sha256 ${remote}, release.json says ${release.sha256}`);

  const served = await publishTo({ cloudUrl, platform, releaseFile, release, keyPkcs8, opsToken });
  console.log(JSON.stringify({ published: 'ok', platform, feed: `${cloudUrl}${feedPath(platform)}`, served }));
}

/**
 * The cloud.json sealed into a release: the same checks `deploy.sh cloud-json`
 * applies when it writes the file (https domain names, no placeholders, two
 * public keys per class, no private material), plus no loopback switch.
 * `--dev true` (dry runs) accepts placeholder hosts and one key per class.
 */
async function checkCloudJson(flags) {
  const file = flags.file ?? die('--file is required');
  const dev = flags.dev === 'true';
  const { buildCloudJson } = await import(
    new URL('../../services/cloud/deploy/production/make-cloud-json.mjs', import.meta.url).href
  );
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (doc.allow_insecure_loopback !== undefined) die(`${file}: a release cloud.json must not set allow_insecure_loopback`);
  const { api_urls: apiUrls, ...keys } = doc;
  buildCloudJson({ apiUrls, keys, allowPlaceholder: dev, minKeysPerClass: dev ? 1 : 2 });
  console.error(`${file}: ok (${apiUrls.join(', ')}; sha256 ${sha256File(file)})`);
}

async function main(argv) {
  const { command, flags } = parseArgs(argv);
  if (command === 'current') {
    const platform = platformOf(flags);
    const cloudUrl = flags['cloud-url'] ?? die('--cloud-url is required');
    console.log((await currentBuild(cloudUrl, platform)).build);
  } else if (command === 'publish') {
    await publish(flags);
  } else if (command === 'rehearse') {
    await rehearse(flags);
  } else if (command === 'check-cloud-json') {
    await checkCloudJson(flags);
  } else {
    die('usage: feed.mjs <current|publish|rehearse|check-cloud-json> --platform macos|windows ... (see the header of this file)');
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((err) => {
    console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  });
}
