import { KERNEL_AI_CIDRS, KERNEL_AI_SUFFIXES, TONO_AI_SUFFIXES } from './ai-lock.js';
import {
  CATALOG_SIG_CONTEXT,
  POLICY_SIG_CONTEXT,
  RELEASE_SIG_CONTEXT,
  canonicalDomain,
  isNonNegInt,
  isValidPlan,
  signEnvelope,
  validateAndNormalizePolicyBody,
  type RuleAction,
  type RuleSpec,
  type SignedEnvelope,
} from './contracts.js';
import {
  canonicalJson,
  generateEd25519Keypair as generateKeypairInternal,
  utf8Encode,
} from './crypto.js';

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

export interface OpsUserRow {
  id: number;
  email: string;
  status: string;
  plan: string;
  device_limit: number;
  expires_at: number | null;
  home_line_id: string | null;
  updated_at: number;
}

export async function opsGetUser(
  opts: OpsClientOptions & { email: string },
): Promise<{ user: OpsUserRow | null }> {
  return opsRequestJson(opts, 'GET', `/api/v1/ops/users?email=${encodeURIComponent(opts.email)}`);
}

export interface TonoUserImportReport {
  dry_run: boolean;
  /** Accounts created (in a dry run: accounts that would be created). */
  created: string[];
  /** Emails that already had a Segue account. Those accounts are left untouched. */
  skipped: string[];
  invalid: Array<{ row: number; email: string | null; reason: string }>;
}

interface TonoUserFields {
  email: string;
  status: 'active' | 'disabled';
  plan: string;
  deviceLimit: number;
  expiresAt: number | null;
}

/** Returns the checked fields, or the reason the row cannot be imported. */
function readTonoUser(entry: unknown): TonoUserFields | string {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
    return 'row is not an object';
  }
  const row = entry as Record<string, unknown>;
  const email = typeof row.email === 'string' ? row.email.trim().toLowerCase() : '';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return 'email is missing or invalid';
  }
  if (row.status !== 'active' && row.status !== 'disabled') {
    return 'status must be active or disabled';
  }
  const plan = row.plan === undefined ? 'beta' : row.plan;
  if (typeof plan !== 'string' || plan === '' || !isValidPlan(plan)) {
    return 'plan must be 1..=32 ASCII [A-Za-z0-9_-]';
  }
  const deviceLimit = row.device_limit === undefined ? 2 : row.device_limit;
  if (typeof deviceLimit !== 'number' || !Number.isInteger(deviceLimit) || deviceLimit < 1 || deviceLimit > 25) {
    return 'device_limit must be an integer 1..=25';
  }
  const expiresAt = row.expires_at === undefined ? null : row.expires_at;
  if (expiresAt !== null && !isNonNegInt(expiresAt)) {
    return 'expires_at must be a non-negative integer or null';
  }
  return { email, status: row.status, plan, deviceLimit, expiresAt };
}

/**
 * Creates a Segue account for each Tono user that has none yet. An email that
 * already has an account is skipped, never rewritten, so a rerun changes
 * nothing and a disabled account stays disabled. Sends no email.
 */
export async function importTonoUsers(
  opts: OpsClientOptions & { users: unknown[]; dryRun?: boolean },
): Promise<TonoUserImportReport> {
  const report: TonoUserImportReport = {
    dry_run: opts.dryRun ?? false,
    created: [],
    skipped: [],
    invalid: [],
  };
  const seen = new Set<string>();
  for (const [index, entry] of opts.users.entries()) {
    const row = index + 1;
    const rawEmail = (entry as { email?: unknown } | null)?.email;
    const parsed = readTonoUser(entry);
    if (typeof parsed === 'string') {
      report.invalid.push({ row, email: typeof rawEmail === 'string' ? rawEmail : null, reason: parsed });
      continue;
    }
    if (seen.has(parsed.email)) {
      report.invalid.push({ row, email: parsed.email, reason: 'duplicate email in file' });
      continue;
    }
    seen.add(parsed.email);
    const existing = await opsGetUser({ ...opts, email: parsed.email });
    if (existing.user) {
      report.skipped.push(parsed.email);
      continue;
    }
    if (!opts.dryRun) {
      await opsUpsertUser({
        ...opts,
        email: parsed.email,
        status: parsed.status,
        plan: parsed.plan,
        deviceLimit: parsed.deviceLimit,
        expiresAt: parsed.expiresAt,
      });
    }
    report.created.push(parsed.email);
  }
  return report;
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

export async function opsPublishRelease(
  opts: OpsClientOptions & {
    pkcs8Base64: string;
    keyId: number;
    release: Record<string, unknown>;
  },
): Promise<{ build: number; version?: string; idempotent: boolean }> {
  const envelope = await signReleaseEnvelope(opts.pkcs8Base64, opts.keyId, opts.release);
  return opsRequestJson(opts, 'PUT', '/api/v1/ops/release', envelope);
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
