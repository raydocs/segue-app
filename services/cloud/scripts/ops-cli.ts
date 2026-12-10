import fs from 'node:fs';
import {
  generateEd25519Keypair,
  importTonoUsers,
  opsListHomeLines,
  opsPublishCatalog,
  opsPublishPolicyTwoPhase,
  opsPublishRelease,
  opsPutAiList,
  opsPutHomeLines,
  opsRevokeDevice,
  opsUpsertUser,
  type HomeLineSpec,
  type PolicyPreviewInput,
} from '../src/ops-cli.js';

function parseFlags(args: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < args.length; i += 1) {
    const raw = args[i];
    if (!raw || !raw.startsWith('--')) {
      throw new Error(`Unexpected positional argument: ${raw ?? ''}`);
    }
    const key = raw.slice(2);
    const next = args[i + 1];
    if (next === undefined || next.startsWith('--')) {
      out[key] = 'true';
    } else {
      out[key] = next;
      i += 1;
    }
  }
  return out;
}

function readSecretFlagOrEnv(
  flags: Record<string, string>,
  fileFlag: string,
  envName: string,
): string {
  const filePath = flags[fileFlag];
  if (filePath) {
    return fs.readFileSync(filePath, 'utf8').trim();
  }
  const envVal = process.env[envName];
  if (envVal && envVal.trim() !== '') {
    return envVal.trim();
  }
  throw new Error(`Missing --${fileFlag} or ${envName}`);
}

function requireFlag(flags: Record<string, string>, name: string): string {
  const val = flags[name];
  if (!val || val.trim() === '') {
    throw new Error(`Missing required flag --${name}`);
  }
  return val.trim();
}

function usage(): string {
  return [
    'Usage: ops <command> [flags]',
    'Commands:',
    '  keygen [--out <private-key-path>]',
    '  upsert-user --url <base> --email <addr> [--status active|pending|disabled] [--plan beta] [--device-limit 2] [--expires-at <unix>|null] [--home-line <id>|null]',
    '  put-home-lines --url <base> --file <home-lines.json>',
    '  list-home-lines --url <base>',
    '  put-ai-list --url <base> --file <ai-list.json>',
    '  publish-catalog --url <base> --file <catalog.json> [--key-id 1] [--key-file <pkcs8.b64>]',
    '  publish-policy --url <base> --file <policy-preview.json> [--key-id 1] [--key-file <pkcs8.b64>] [--approve-server-additions <entry,entry,...>]',
    '    (policy-preview.json must set version; server-added AI entries must be listed exactly in --approve-server-additions)',
    '  publish-release --url <base> --file <release.json> [--key-id 1] [--key-file <pkcs8.b64>]  (release.json: build, version, url, sha256, minimumBuild)',
    '  revoke-device --url <base> --device-id <n>',
    '  import-tono-users --url <base> --file <tono-users.json> [--dry-run]  (JSON array or {"users": [...]}; each row: email, status active|disabled, plan?, device_limit?, expires_at?; existing accounts are skipped; sends no email)',
    'Env vars: SEGUE_OPS_TOKEN (or --token-file), SEGUE_OPS_KEY_PKCS8 (or --key-file)',
  ].join('\n');
}

export async function runOpsCli(argv: string[]): Promise<string> {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h') {
    return usage();
  }
  const flags = parseFlags(rest);

  if (command === 'keygen') {
    const kp = await generateEd25519Keypair();
    if (flags.out) {
      fs.writeFileSync(flags.out, `${kp.pkcs8Base64}\n`, { mode: 0o600 });
      fs.chmodSync(flags.out, 0o600);
      return JSON.stringify({
        private_key_file: flags.out,
        public_key: kp.publicKeyBase64,
      });
    }
    return JSON.stringify({
      pkcs8_base64: kp.pkcs8Base64,
      public_key: kp.publicKeyBase64,
    });
  }

  const baseUrl = requireFlag(flags, 'url');
  const opsToken = readSecretFlagOrEnv(flags, 'token-file', 'SEGUE_OPS_TOKEN');

  if (command === 'upsert-user') {
    const email = requireFlag(flags, 'email');
    const status = (flags.status ?? 'active') as 'pending' | 'active' | 'disabled';
    const plan = flags.plan ?? 'beta';
    const deviceLimit = flags['device-limit'] ? Number(flags['device-limit']) : 2;
    let expiresAt: number | null | undefined;
    if (flags['expires-at'] !== undefined) {
      expiresAt = flags['expires-at'] === 'null' ? null : Number(flags['expires-at']);
    }
    let homeLineId: string | null | undefined;
    if (flags['home-line'] !== undefined) {
      homeLineId = flags['home-line'] === 'null' ? null : flags['home-line'].trim();
    }
    const res = await opsUpsertUser({
      baseUrl,
      opsToken,
      email,
      status,
      plan,
      deviceLimit,
      expiresAt,
      homeLineId,
    });
    return JSON.stringify(res);
  }

  if (command === 'put-home-lines') {
    const filePath = requireFlag(flags, 'file');
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as
      | HomeLineSpec[]
      | { lines?: HomeLineSpec[] };
    const lines = Array.isArray(parsed) ? parsed : (parsed.lines ?? []);
    const res = await opsPutHomeLines({ baseUrl, opsToken, lines });
    return JSON.stringify(res);
  }

  if (command === 'list-home-lines') {
    const res = await opsListHomeLines({ baseUrl, opsToken });
    return JSON.stringify(res);
  }

  if (command === 'put-ai-list') {
    const filePath = requireFlag(flags, 'file');
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as {
      domains?: string[];
      cidrs?: string[];
      processes?: string[];
    };
    const res = await opsPutAiList({
      baseUrl,
      opsToken,
      domains: parsed.domains ?? [],
      cidrs: parsed.cidrs ?? [],
      processes: parsed.processes ?? [],
    });
    return JSON.stringify(res);
  }

  if (command === 'publish-catalog') {
    const filePath = requireFlag(flags, 'file');
    const pkcs8Base64 = readSecretFlagOrEnv(flags, 'key-file', 'SEGUE_OPS_KEY_PKCS8');
    const keyId = Number(flags['key-id'] ?? '1');
    const catalog = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Record<string, unknown>;
    const res = await opsPublishCatalog({
      baseUrl,
      opsToken,
      pkcs8Base64,
      keyId,
      catalog,
    });
    return JSON.stringify(res);
  }

  if (command === 'publish-policy') {
    const filePath = requireFlag(flags, 'file');
    const pkcs8Base64 = readSecretFlagOrEnv(flags, 'key-file', 'SEGUE_OPS_KEY_PKCS8');
    const keyId = Number(flags['key-id'] ?? '1');
    const preview = JSON.parse(fs.readFileSync(filePath, 'utf8')) as PolicyPreviewInput;
    const res = await opsPublishPolicyTwoPhase({
      baseUrl,
      opsToken,
      pkcs8Base64,
      keyId,
      preview,
      approveServerAdditions: flags['approve-server-additions']
        ? flags['approve-server-additions'].split(',').map((x) => x.trim()).filter((x) => x.length > 0)
        : undefined,
    });
    return JSON.stringify(res);
  }

  if (command === 'publish-release') {
    const filePath = requireFlag(flags, 'file');
    const pkcs8Base64 = readSecretFlagOrEnv(flags, 'key-file', 'SEGUE_OPS_KEY_PKCS8');
    const keyId = Number(flags['key-id'] ?? '1');
    const release = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Record<string, unknown>;
    const res = await opsPublishRelease({ baseUrl, opsToken, pkcs8Base64, keyId, release });
    return JSON.stringify(res);
  }

  if (command === 'import-tono-users') {
    const filePath = requireFlag(flags, 'file');
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as unknown;
    const users = Array.isArray(parsed)
      ? parsed
      : (parsed as { users?: unknown } | null)?.users;
    if (!Array.isArray(users)) {
      throw new Error('--file must hold a JSON array or {"users": [...]}');
    }
    const res = await importTonoUsers({
      baseUrl,
      opsToken,
      users,
      dryRun: flags['dry-run'] !== undefined,
    });
    return JSON.stringify(res);
  }

  if (command === 'revoke-device') {
    const deviceId = Number(requireFlag(flags, 'device-id'));
    const res = await opsRevokeDevice({ baseUrl, opsToken, deviceId });
    return JSON.stringify(res);
  }

  throw new Error(`Unknown ops command: ${command}`);
}
