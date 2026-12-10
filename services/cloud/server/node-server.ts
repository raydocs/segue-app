import fs from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import net, { type AddressInfo } from 'node:net';
import type { Env, WorkerDeps } from '../src/env.js';
import { createWorkerHandler } from '../src/index.js';
import { handleDownloads, type DownloadsOptions } from './downloads.js';
import type { SqliteD1Database } from './sqlite-d1.js';

const MAX_HTTP_BODY_BYTES = 10 * 1024 * 1024;
const DEFAULT_CRON_INTERVAL_MS = 5 * 60 * 1000;

function readEnvOrFile(
  envMap: Record<string, string | undefined>,
  name: string,
  required: boolean,
): string | undefined {
  const direct = envMap[name];
  if (direct !== undefined && direct.trim() !== '') {
    return direct.trim();
  }
  const filePath = envMap[`${name}_FILE`];
  if (filePath !== undefined && filePath.trim() !== '') {
    const content = fs.readFileSync(filePath.trim(), 'utf8').trim();
    if (content !== '') {
      return content;
    }
  }
  if (required) {
    throw new Error(`Missing required configuration: ${name} or ${name}_FILE`);
  }
  return undefined;
}

export function loadNodeEnvFromProcess(
  envMap: Record<string, string | undefined>,
  db: D1Database,
): Env {
  const env: Env = {
    DB: db,
    JWT_SECRET: readEnvOrFile(envMap, 'JWT_SECRET', true)!,
    TICKET_SIGNING_KEY_PKCS8: readEnvOrFile(envMap, 'TICKET_SIGNING_KEY_PKCS8', true)!,
    OPS_AUTH_TOKEN: readEnvOrFile(envMap, 'OPS_AUTH_TOKEN', true)!,
    RELAY_SYNC_TOKEN: readEnvOrFile(envMap, 'RELAY_SYNC_TOKEN', true)!,
  };

  const otpSecret = readEnvOrFile(envMap, 'OTP_HMAC_SECRET', false);
  if (otpSecret) env.OTP_HMAC_SECRET = otpSecret;

  const ticketPublicKeys = readEnvOrFile(envMap, 'TICKET_PUBLIC_KEYS_JSON', false);
  if (ticketPublicKeys) env.TICKET_PUBLIC_KEYS_JSON = ticketPublicKeys;

  const catalogPublicKeys = readEnvOrFile(envMap, 'CATALOG_PUBLIC_KEYS_JSON', false);
  if (catalogPublicKeys) env.CATALOG_PUBLIC_KEYS_JSON = catalogPublicKeys;

  const policyPublicKeys = readEnvOrFile(envMap, 'POLICY_PUBLIC_KEYS_JSON', false);
  if (policyPublicKeys) env.POLICY_PUBLIC_KEYS_JSON = policyPublicKeys;

  const resendApiKey = readEnvOrFile(envMap, 'RESEND_API_KEY', false);
  if (resendApiKey) env.RESEND_API_KEY = resendApiKey;

  if (envMap.TICKET_KEY_ID) env.TICKET_KEY_ID = envMap.TICKET_KEY_ID;
  if (envMap.RESEND_FROM_EMAIL) env.RESEND_FROM_EMAIL = envMap.RESEND_FROM_EMAIL;
  if (envMap.TICKET_TTL_SECS) env.TICKET_TTL_SECS = envMap.TICKET_TTL_SECS;
  if (envMap.ACCESS_TTL_SECS) env.ACCESS_TTL_SECS = envMap.ACCESS_TTL_SECS;
  if (envMap.REFRESH_TTL_SECS) env.REFRESH_TTL_SECS = envMap.REFRESH_TTL_SECS;
  if (envMap.BUILD_SHA) env.BUILD_SHA = envMap.BUILD_SHA;

  return env;
}

class PayloadTooLargeError extends Error {}

function readBoundedRequestBody(req: IncomingMessage, maxBytes: number): Promise<Uint8Array> {
  const lenHeader = req.headers['content-length'];
  if (lenHeader !== undefined) {
    const parsed = Number(Array.isArray(lenHeader) ? lenHeader[0] : lenHeader);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      req.resume();
      return Promise.reject(new PayloadTooLargeError(`Body exceeds ${maxBytes} bytes`));
    }
  }
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on('data', (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        req.destroy();
        reject(new PayloadTooLargeError(`Body exceeds ${maxBytes} bytes`));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(new Uint8Array(Buffer.concat(chunks, total)));
    });
    req.on('error', (err) => fail(err));
  });
}

export function parseTrustedProxyCidrs(raw: string | undefined): string[] {
  if (!raw || raw.trim() === '') return [];
  return raw
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part !== '');
}

function normalizePeer(peer: string): string {
  const zoneStripped = peer.split('%')[0] ?? peer;
  return zoneStripped.startsWith('::ffff:') ? zoneStripped.slice('::ffff:'.length) : zoneStripped;
}

export function peerIsTrustedProxy(peer: string, cidrs: string[]): boolean {
  if (cidrs.length === 0) return false;
  const block = new net.BlockList();
  for (const cidr of cidrs) {
    const slash = cidr.lastIndexOf('/');
    const addr = slash === -1 ? cidr : cidr.slice(0, slash);
    const prefix = slash === -1 ? null : Number(cidr.slice(slash + 1));
    const familyNum = net.isIP(addr);
    if (familyNum === 0 || (prefix !== null && (!Number.isInteger(prefix) || prefix < 0))) {
      throw new Error(`Invalid TRUSTED_PROXY_CIDRS entry: ${cidr}`);
    }
    const family = familyNum === 6 ? 'ipv6' : 'ipv4';
    if (prefix === null) {
      block.addAddress(addr, family);
    } else {
      block.addSubnet(addr, prefix, family);
    }
  }
  const normalized = normalizePeer(peer);
  const familyNum = net.isIP(normalized);
  if (familyNum === 0) return false;
  return block.check(normalized, familyNum === 6 ? 'ipv6' : 'ipv4');
}

/**
 * Drop client-supplied forwarding headers unless TRUST_PROXY is on and the
 * TCP peer is in the trusted proxy list. Workers never use this path:
 * Cloudflare overwrites CF-Connecting-IP before the Worker runs.
 */
export function sanitizeInboundHeaders(
  raw: Headers,
  peer: string,
  trustProxy: boolean,
  trustedProxyCidrs: string[],
): Headers {
  const headers = new Headers(raw);
  const forwardedCf = headers.get('cf-connecting-ip');
  const forwardedFor = headers.get('x-forwarded-for');
  headers.delete('cf-connecting-ip');
  headers.delete('x-forwarded-for');
  const trustForwarded = trustProxy && peerIsTrustedProxy(peer, trustedProxyCidrs);
  if (trustForwarded && forwardedCf && forwardedCf.trim() !== '') {
    headers.set('cf-connecting-ip', forwardedCf.trim());
  } else if (trustForwarded && forwardedFor && forwardedFor.trim() !== '') {
    headers.set('x-forwarded-for', forwardedFor.trim());
  } else {
    headers.set('x-forwarded-for', normalizePeer(peer));
  }
  return headers;
}

function buildHeaders(
  req: IncomingMessage,
  trustProxy: boolean,
  trustedProxyCidrs: string[],
): Headers {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue;
    if (Array.isArray(v)) {
      for (const item of v) headers.append(k, item);
    } else {
      headers.set(k, v);
    }
  }
  const peer = req.socket.remoteAddress ?? 'unknown';
  return sanitizeInboundHeaders(headers, peer, trustProxy, trustedProxyCidrs);
}

export interface NodeCloudServerOptions {
  env: Env;
  db?: SqliteD1Database | (D1Database & { close?: () => void });
  host?: string;
  port?: number;
  trustProxy?: boolean;
  trustedProxyCidrs?: string[];
  deps?: WorkerDeps;
  cronIntervalMs?: number;
  /** Serve release downloads from this folder (Node origin only). */
  downloads?: Omit<DownloadsOptions, 'opsToken'>;
}

export interface NodeCloudServerHandle {
  server: http.Server;
  listen: () => Promise<AddressInfo>;
  address: () => AddressInfo | null;
  close: () => Promise<void>;
}

export function createNodeCloudServer(options: NodeCloudServerOptions): NodeCloudServerHandle {
  const worker = createWorkerHandler(options.deps);
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 8787;
  const trustProxy = options.trustProxy ?? false;
  const trustedProxyCidrs = options.trustedProxyCidrs ?? [];
  const cronIntervalMs = options.cronIntervalMs ?? DEFAULT_CRON_INTERVAL_MS;

  const execCtx = {
    waitUntil: () => {},
    passThroughOnException: () => {},
  } as unknown as ExecutionContext;

  const server = http.createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      try {
        if (
          options.downloads &&
          (await handleDownloads(req, res, { ...options.downloads, opsToken: options.env.OPS_AUTH_TOKEN }))
        ) {
          return;
        }
        const method = (req.method ?? 'GET').toUpperCase();
        const rawUrl = req.url ?? '/';
        const normalizedPath = rawUrl === '/healthz' ? '/api/v1/health' : rawUrl;
        const hostHeader = req.headers.host ?? `${host}:${port}`;
        const url = `http://${hostHeader}${normalizedPath.startsWith('/') ? normalizedPath : `/${normalizedPath}`}`;
        const headers = buildHeaders(req, trustProxy, trustedProxyCidrs);

        let body: Uint8Array | undefined;
        if (method !== 'GET' && method !== 'HEAD') {
          try {
            const raw = await readBoundedRequestBody(req, MAX_HTTP_BODY_BYTES);
            if (raw.byteLength > 0) {
              body = raw;
            }
          } catch (err) {
            if (err instanceof PayloadTooLargeError) {
              res.writeHead(413, {
                'Content-Type': 'application/json; charset=utf-8',
                'Cache-Control': 'private, no-store',
                'X-Content-Type-Options': 'nosniff',
              });
              res.end(
                JSON.stringify({
                  error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds limit' },
                }),
              );
              return;
            }
            throw err;
          }
        }

        const webReq = new Request(url, {
          method,
          headers,
          body: body !== undefined ? Buffer.from(body) : undefined,
        });
        const webRes = await worker.fetch!(
          webReq as unknown as Request<unknown, IncomingRequestCfProperties>,
          options.env,
          execCtx,
        );

        const respHeaders: Record<string, string> = {};
        webRes.headers.forEach((value, key) => {
          respHeaders[key] = value;
        });
        const buf = Buffer.from(await webRes.arrayBuffer());
        res.writeHead(webRes.status, respHeaders);
        res.end(buf);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Internal server error';
        console.error('Unhandled node server error:', msg);
        if (!res.headersSent) {
          res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
        }
        res.end(
          JSON.stringify({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error' } }),
        );
      }
    })();
  });

  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;

  let cronRunning = false;
  let cronTimer: NodeJS.Timeout | undefined;
  if (cronIntervalMs > 0 && worker.scheduled) {
    cronTimer = setInterval(() => {
      if (cronRunning) return;
      cronRunning = true;
      void Promise.resolve(
        worker.scheduled!(
          {
            scheduledTime: Date.now(),
            cron: '*/5 * * * *',
            noRetry: () => {},
          },
          options.env,
          execCtx,
        ),
      )
        .catch((err: unknown) => {
          console.error('Scheduled cleanup failed:', err instanceof Error ? err.message : err);
        })
        .finally(() => {
          cronRunning = false;
        });
    }, cronIntervalMs);
    cronTimer.unref();
  }

  return {
    server,
    listen(): Promise<AddressInfo> {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.off('error', reject);
          resolve(server.address() as AddressInfo);
        });
      });
    },
    address(): AddressInfo | null {
      const addr = server.address();
      return typeof addr === 'object' ? addr : null;
    },
    close(): Promise<void> {
      if (cronTimer) {
        clearInterval(cronTimer);
        cronTimer = undefined;
      }
      return new Promise((resolve, reject) => {
        server.close((err) => {
          if (err) {
            reject(err);
            return;
          }
          resolve();
        });
      });
    },
  };
}
