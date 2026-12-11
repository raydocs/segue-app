import { KERNEL_AI_CIDRS, KERNEL_AI_SUFFIXES, TONO_AI_SUFFIXES } from './ai-lock.js';
import {
  CATALOG_SIG_CONTEXT,
  POLICY_SIG_CONTEXT,
  RELEASE_SIG_CONTEXT,
  canonicalDomain,
  signEnvelope,
  validateAndNormalizePolicyBody,
  validateCatalogEnvelope,
  type RuleAction,
  type RuleSpec,
  type SignedEnvelope,
} from './contracts.js';
import {
  canonicalJson,
  generateEd25519Keypair as generateKeypairInternal,
  utf8Encode,
} from './crypto.js';
import type { ReleasePlatform } from './release.js';

export type { ReleasePlatform };

export type FetchLike = (
  input: string,
  init: { method: string; headers: Record<string, string>; body?: string },
) => Promise<Response>;

export interface Ed25519Keypair {
  pkcs8Base64: string;
  publicKeyBase64: string;
}

export interface OpsClientOptions {
  baseUrl: string;
  opsToken: string;
  fetchFn?: FetchLike;
}

export interface PolicyPreviewInput {
  version?: number;
  expires_at?: number;
  ttl_hours?: number;
  default?: RuleAction;
  rules?: RuleSpec[];
  ai_extra_domains?: string[];
  ai_extra_cidrs?: string[];
  ai_extra_processes?: string[];
  chnroute?: string[];
  ech_public_names?: string[];
}

export interface PolicyPreviewResult {
  version: number;
  expires_at: number;
  body_json: string;
  body_sha256: string;
}

export class OpsHttpError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(`HTTP ${status} ${code}: ${message}`);
    this.status = status;
    this.code = code;
  }
}

export function normalizeOpsBaseUrl(raw: string): string {
  const parsed = new URL(raw.trim());
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === '::1' || host === '[::1]' || host === 'localhost';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error('Ops base URL must use https:// for non-loopback hosts');
  }
  const cleanPath = parsed.pathname.replace(/\/+$/g, '');
  return `${parsed.origin}${cleanPath}`;
}

export async function generateEd25519Keypair(): Promise<Ed25519Keypair> {
  const kp = await generateKeypairInternal();
  return {
    pkcs8Base64: kp.pkcs8B64,
    publicKeyBase64: kp.publicKeyB64,
  };
}

export async function signCatalogEnvelope(
  pkcs8Base64: string,
  keyId: number,
  catalogDoc: Record<string, unknown>,
): Promise<SignedEnvelope> {
  const bodyBytes = utf8Encode(canonicalJson(catalogDoc));
  return signEnvelope(pkcs8Base64, keyId, CATALOG_SIG_CONTEXT, bodyBytes);
}

/**
 * Run the server's catalog checks on `catalogDoc` without publishing: signs
 * it with a throwaway key and validates that envelope. Throws the same
 * `CATALOG_*` error the publish would get.
 */
export async function checkCatalogDoc(catalogDoc: Record<string, unknown>, nowSecs: number): Promise<number> {
  const kp = await generateEd25519Keypair();
  const env = await signCatalogEnvelope(kp.pkcs8Base64, 1, catalogDoc);
  const v = await validateCatalogEnvelope(utf8Encode(JSON.stringify(env)), nowSecs, [
    { key_id: 1, public_key: kp.publicKeyBase64 },
  ]);
  return v.nodeNames.size;
}

export async function signPolicyEnvelope(
  pkcs8Base64: string,
  keyId: number,
  bodyJson: string,
): Promise<SignedEnvelope> {
  const bodyBytes = utf8Encode(bodyJson);
  return signEnvelope(pkcs8Base64, keyId, POLICY_SIG_CONTEXT, bodyBytes);
}

export async function signReleaseEnvelope(
  pkcs8Base64: string,
  keyId: number,
  release: Record<string, unknown>,
): Promise<SignedEnvelope> {
  const bodyBytes = utf8Encode(canonicalJson(release));
  return signEnvelope(pkcs8Base64, keyId, RELEASE_SIG_CONTEXT, bodyBytes);
}

async function opsRequestJson<T>(
  opts: OpsClientOptions,
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  path: string,
  body?: unknown,
): Promise<T> {
  const baseUrl = normalizeOpsBaseUrl(opts.baseUrl);
  if (!opts.opsToken || opts.opsToken.trim() === '') {
    throw new Error('OPS_AUTH_TOKEN is required');
  }
  const fetchImpl: FetchLike = opts.fetchFn ?? (globalThis.fetch as unknown as FetchLike);
  const headers: Record<string, string> = {
    Authorization: `Bearer ${opts.opsToken}`,
    Accept: 'application/json',
  };
  let bodyText: string | undefined;
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    bodyText = JSON.stringify(body);
  }
  const init: { method: string; headers: Record<string, string>; body?: string } = {
    method,
    headers,
  };
  if (bodyText !== undefined) {
    init.body = bodyText;
  }

  const res = await fetchImpl(`${baseUrl}${path}`, init);
  const raw = await res.text();
  let parsed: unknown = null;
  if (raw.trim() !== '') {
    try {
      parsed = JSON.parse(raw) as unknown;
    } catch {
      if (!res.ok) {
        throw new OpsHttpError(res.status, 'HTTP_ERROR', `Request to ${path} failed`);
      }
      throw new Error(`Invalid JSON response from ${path}`);
    }
  }
  if (!res.ok) {
    const errObj =
      parsed && typeof parsed === 'object' && 'error' in parsed
        ? (parsed as { error?: { code?: unknown; message?: unknown } }).error
        : undefined;
    const code = typeof errObj?.code === 'string' ? errObj.code : 'HTTP_ERROR';
    const message =
      typeof errObj?.message === 'string' ? errObj.message : `Request to ${path} failed`;
    throw new OpsHttpError(res.status, code, message);
  }
  return parsed as T;
}

export interface HomeLineSpec {
  id: string;
  isp?: string;
  status?: 'active' | 'disabled';
  max_accounts?: number;
}

export interface HomeLineStatusRow {
  id: string;
  isp: string;
  status: 'active' | 'disabled';
  max_accounts: number;
  assigned_accounts: number;
  updated_at: number;
}

export async function opsUpsertUser(
  opts: OpsClientOptions & {
    email: string;
    status?: 'pending' | 'active' | 'disabled';
    plan?: string;
    deviceLimit?: number;
    expiresAt?: number | null;
    homeLineId?: string | null;
  },
): Promise<{ user: Record<string, unknown> }> {
  const payload: Record<string, unknown> = {
    email: opts.email,
    status: opts.status ?? 'active',
    plan: opts.plan ?? 'beta',
    device_limit: opts.deviceLimit ?? 2,
  };
  if (opts.expiresAt !== undefined) {
    payload.expires_at = opts.expiresAt;
  }
  if (opts.homeLineId !== undefined) {
    payload.home_line_id = opts.homeLineId;
  }
  return opsRequestJson(opts, 'PUT', '/api/v1/ops/users', payload);
}

export async function opsPutHomeLines(
  opts: OpsClientOptions & { lines: HomeLineSpec[] },
): Promise<{ lines: HomeLineStatusRow[] }> {
  return opsRequestJson(opts, 'PUT', '/api/v1/ops/home-lines', { lines: opts.lines });
}

export async function opsListHomeLines(
  opts: OpsClientOptions,
): Promise<{ lines: HomeLineStatusRow[] }> {
  return opsRequestJson(opts, 'GET', '/api/v1/ops/home-lines');
}

export async function opsPutAiList(
  opts: OpsClientOptions & {
    domains: string[];
    cidrs: string[];
    processes?: string[];
  },
): Promise<{
  revision: number;
  domains: string[];
  cidrs: string[];
  processes: string[];
  updated_at: number;
}> {
  return opsRequestJson(opts, 'PUT', '/api/v1/ops/ai-list', {
    domains: opts.domains,
    cidrs: opts.cidrs,
    processes: opts.processes ?? [],
  });
}

export async function opsPublishCatalog(
  opts: OpsClientOptions & {
    pkcs8Base64: string;
    keyId: number;
    catalog: Record<string, unknown>;
  },
): Promise<{
  revision: number;
  expires_at?: number;
  content_sha256: string;
  idempotent: boolean;
}> {
  const envelope = await signCatalogEnvelope(opts.pkcs8Base64, opts.keyId, opts.catalog);
  return opsRequestJson(opts, 'PUT', '/api/v1/ops/catalog', envelope);
}

export function parseReleasePlatform(raw: string | undefined): ReleasePlatform {
  if (raw === undefined || raw === 'macos') {
    return 'macos';
  }
  if (raw === 'windows') {
    return 'windows';
  }
  throw new Error(`Invalid release platform: ${raw} (expected macos or windows)`);
}

export async function opsPublishRelease(
  opts: OpsClientOptions & {
    pkcs8Base64: string;
    keyId: number;
    release: Record<string, unknown>;
    platform?: ReleasePlatform;
  },
): Promise<{ build: number; version?: string; idempotent: boolean }> {
  const platform = parseReleasePlatform(opts.platform);
  const path = platform === 'windows' ? '/api/v1/ops/release/windows' : '/api/v1/ops/release';
  const envelope = await signReleaseEnvelope(opts.pkcs8Base64, opts.keyId, opts.release);
  return opsRequestJson(opts, 'PUT', path, envelope);
}

/** What the signer accepts beyond what the operator typed. */
export interface PreviewCheckOptions {
  /** Signing time, for the `ttl_hours` window. Defaults to now. */
  nowSecs?: number;
  /**
   * The exact AI names, CIDRs and processes the server added from its
   * managed list that the operator reviewed. The added set must equal this
   * list, so a fresh preview with different additions is refused. Without
   * it, anything outside the request and the built-in lists is refused.
   */
  approveServerAdditions?: string[];
}

/** Default ECH public name the policy validator fills in. */
const DEFAULT_ECH_PUBLIC_NAMES = ['cloudflare-ech.com'];
/** How far the previewed expiry may sit from now + ttl_hours. */
const TTL_SLACK_SECS = 600;

/**
 * The offline key signs only what this function returns: the canonical
 * bytes of a body it checked itself, never the server's bytes. A
 * compromised preview service could otherwise get a valid signature on
 * rules nobody requested. The body must pass the same validation locally
 * (floor names, rule 9), carry exactly the requested version, expiry (or
 * `ttl_hours` window), rules, default, chnroute and ECH names (the default
 * when none were requested), and keep every requested AI name, prefix and
 * process. AI entries outside the request and the built-in lists need
 * `approveServerAdditions`, after the operator has seen them.
 */
export function verifyPreviewMatchesRequest(
  input: PolicyPreviewInput,
  preview: PolicyPreviewResult,
  options: PreviewCheckOptions = {},
): string {
  const fail = (what: string): never => {
    throw new Error(`policy preview does not match the request (${what}); not signing it`);
  };
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(preview.body_json) as Record<string, unknown>;
  } catch {
    return fail('body is not JSON');
  }
  let canonical: string;
  try {
    canonical = validateAndNormalizePolicyBody(body).bodyJson;
  } catch (error) {
    return fail(`body is not a valid policy: ${(error as Error).message}`);
  }
  const checked = JSON.parse(canonical) as Record<string, unknown>;
  if (checked.version !== preview.version || checked.expires_at !== preview.expires_at) {
    fail('version or expires_at differs from the preview summary');
  }
  // The version is the operator's: a server-chosen huge version would block
  // every later publish (versions only go up).
  if (input.version === undefined) fail('version must be set in the request');
  if (checked.version !== input.version) fail('version');
  if (input.expires_at !== undefined) {
    if (checked.expires_at !== input.expires_at) fail('expires_at');
  } else {
    const now = options.nowSecs ?? Math.floor(Date.now() / 1000);
    const want = now + Math.floor((input.ttl_hours ?? 72) * 3600);
    if (Math.abs((checked.expires_at as number) - want) > TTL_SLACK_SECS) fail('ttl_hours');
  }
  const same = (a: unknown, b: unknown) => canonicalJson(a) === canonicalJson(b);
  if (!same(checked.rules ?? [], input.rules ?? [])) fail('rules');
  if (!same(checked.default, input.default ?? { type: 'proxy', outbound: 'overseas' })) fail('default');
  if (!same(checked.chnroute ?? [], input.chnroute ?? [])) fail('chnroute');
  const wantedEch = (input.ech_public_names ?? DEFAULT_ECH_PUBLIC_NAMES).map(
    (name) => canonicalDomain(name) ?? name,
  );
  if (!same(checked.ech_public_names, wantedEch)) fail('ech_public_names');

  const domain = (name: string) => canonicalDomain(name) ?? name;
  const requestedDomains = (input.ai_extra_domains ?? []).map(domain);
  const domains = new Set((checked.ai_domains as string[] | undefined) ?? []);
  for (const name of [...TONO_AI_SUFFIXES, ...requestedDomains]) {
    if (!domains.has(domain(name))) fail(`ai_domains is missing ${name}`);
  }
  const cidrs = new Set((checked.ai_cidrs as string[] | undefined) ?? []);
  for (const cidr of input.ai_extra_cidrs ?? []) {
    if (!cidrs.has(cidr)) fail(`ai_cidrs is missing ${cidr}`);
  }
  const processes = new Set((checked.ai_processes as string[] | undefined) ?? []);
  for (const name of input.ai_extra_processes ?? []) {
    if (!processes.has(name)) fail(`ai_processes is missing ${name}`);
  }

  {
    const trustedDomains = new Set(
      [...TONO_AI_SUFFIXES, ...KERNEL_AI_SUFFIXES, ...requestedDomains].map(domain),
    );
    const trustedCidrs = new Set([...KERNEL_AI_CIDRS, ...(input.ai_extra_cidrs ?? [])]);
    const trustedProcesses = new Set(input.ai_extra_processes ?? []);
    const added = [
      ...[...domains].filter((x) => !trustedDomains.has(x)),
      ...[...cidrs].filter((x) => !trustedCidrs.has(x)),
      ...[...processes].filter((x) => !trustedProcesses.has(x)),
    ];
    const approved = [...new Set(options.approveServerAdditions ?? [])].sort();
    const got = [...new Set(added)].sort();
    if (!same(got, approved)) {
      fail(
        `server added AI entries [${got.join(', ')}]; review them and pass exactly that list as --approve-server-additions`,
      );
    }
  }
  return canonical;
}

export async function opsPublishPolicyTwoPhase(
  opts: OpsClientOptions & {
    pkcs8Base64: string;
    keyId: number;
    preview: PolicyPreviewInput;
    approveServerAdditions?: string[];
    /** Signing time for the `ttl_hours` check. Defaults to now. */
    nowSecs?: number;
  },
): Promise<{
  preview: PolicyPreviewResult;
  published: { version: number; expires_at: number; idempotent: boolean };
}> {
  const preview = await opsRequestJson<PolicyPreviewResult>(
    opts,
    'POST',
    '/api/v1/ops/policy/preview',
    opts.preview,
  );
  const checked = verifyPreviewMatchesRequest(opts.preview, preview, {
    approveServerAdditions: opts.approveServerAdditions,
    nowSecs: opts.nowSecs,
  });
  const envelope = await signPolicyEnvelope(opts.pkcs8Base64, opts.keyId, checked);
  const published = await opsRequestJson<{
    version: number;
    expires_at: number;
    idempotent: boolean;
  }>(opts, 'PUT', '/api/v1/ops/policy', envelope);
  return { preview, published };
}

export async function opsRevokeDevice(
  opts: OpsClientOptions & { deviceId: number },
): Promise<{
  revoked: boolean;
  device_id: number;
  newly_revoked: boolean;
  revocation_seq: number;
}> {
  if (!Number.isInteger(opts.deviceId) || opts.deviceId <= 0) {
    throw new Error('deviceId must be a positive integer');
  }
  return opsRequestJson(opts, 'DELETE', `/api/v1/ops/devices/${opts.deviceId}`);
}

/** Telemetry query filters; see `src/telemetry.ts` for each route. */
export interface TelemetryQuery {
  since?: number;
  until?: number;
  platform?: string;
  kind?: string;
  code?: string;
  build?: string;
  outcome?: string;
  groupBy?: string;
  bucket?: number;
  limit?: number;
  all?: boolean;
}

function telemetryQueryString(q: TelemetryQuery): string {
  const params = new URLSearchParams();
  const set = (key: string, value: string | number | undefined) => {
    if (value !== undefined && value !== '') params.set(key, String(value));
  };
  set('since', q.since);
  set('until', q.until);
  set('platform', q.platform);
  set('kind', q.kind);
  set('code', q.code);
  set('build', q.build);
  set('outcome', q.outcome);
  set('group_by', q.groupBy);
  set('bucket', q.bucket);
  set('limit', q.limit);
  if (q.all) params.set('all', '1');
  const text = params.toString();
  return text === '' ? '' : `?${text}`;
}

export async function opsTelemetry(
  opts: OpsClientOptions & { view: 'summary' | 'builds' | 'trend'; query: TelemetryQuery },
): Promise<unknown> {
  return opsRequestJson(opts, 'GET', `/api/v1/ops/telemetry/${opts.view}${telemetryQueryString(opts.query)}`);
}

export async function opsTelemetryDevice(
  opts: OpsClientOptions & { deviceId: number; query: TelemetryQuery },
): Promise<unknown> {
  if (!Number.isInteger(opts.deviceId) || opts.deviceId <= 0) {
    throw new Error('deviceId must be a positive integer');
  }
  return opsRequestJson(
    opts,
    'GET',
    `/api/v1/ops/telemetry/devices/${opts.deviceId}${telemetryQueryString(opts.query)}`,
  );
}

/** `24h`, `7d`, `90m` ago from `nowSecs`, or unix seconds as given. */
export function parseSinceFlag(raw: string | undefined, nowSecs: number): number | undefined {
  if (raw === undefined || raw === '') return undefined;
  const rel = /^([0-9]+)([mhd])$/.exec(raw.trim());
  if (rel) {
    const unit = rel[2] === 'm' ? 60 : rel[2] === 'h' ? 3600 : 86400;
    return nowSecs - Number(rel[1]) * unit;
  }
  if (/^[0-9]+$/.test(raw.trim())) return Number(raw.trim());
  throw new Error(`time must be unix seconds or like 24h, 7d, 90m: ${raw}`);
}
