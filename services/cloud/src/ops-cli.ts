import {
  CATALOG_SIG_CONTEXT,
  POLICY_SIG_CONTEXT,
  RELEASE_SIG_CONTEXT,
  signEnvelope,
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

export async function opsPublishPolicyTwoPhase(
  opts: OpsClientOptions & {
    pkcs8Base64: string;
    keyId: number;
    preview: PolicyPreviewInput;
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
  const envelope = await signPolicyEnvelope(opts.pkcs8Base64, opts.keyId, preview.body_json);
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
