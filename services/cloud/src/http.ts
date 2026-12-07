import { ApiError, badRequest } from './errors.js';

export const SMALL_JSON_LIMIT_BYTES = 64 * 1024;
export const ARTIFACT_JSON_LIMIT_BYTES = 10 * 1024 * 1024;

export function jsonResponse(
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
  });
}

export function textResponse(
  status: number,
  body: string,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(body, {
    status,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
  });
}

export function errorResponse(err: unknown): Response {
  if (err instanceof ApiError) {
    return jsonResponse(
      err.status,
      { error: { code: err.code, message: err.message } },
      err.extraHeaders,
    );
  }
  const message = err instanceof Error ? err.message : 'Internal server error';
  console.error('Unhandled worker error:', message);
  return jsonResponse(500, {
    error: { code: 'INTERNAL_ERROR', message: 'Internal server error' },
  });
}

export async function readBoundedText(request: Request, maxBytes: number): Promise<string> {
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const contentLength = Number(contentLengthHeader);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      throw new ApiError(413, 'PAYLOAD_TOO_LARGE', `Request body exceeds ${maxBytes} bytes`);
    }
  }
  if (!request.body) {
    return '';
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new ApiError(413, 'PAYLOAD_TOO_LARGE', `Request body exceeds ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(combined);
  } catch {
    throw badRequest('INVALID_UTF8', 'Request body is not valid UTF-8');
  }
}

export async function readJsonObject(
  request: Request,
  maxBytes = SMALL_JSON_LIMIT_BYTES,
): Promise<Record<string, unknown>> {
  const text = await readBoundedText(request, maxBytes);
  if (text.trim() === '') {
    throw badRequest('EMPTY_BODY', 'Expected a JSON object body');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw badRequest('BAD_JSON', 'Request body is not valid JSON');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw badRequest('BAD_JSON', 'Request body must be a JSON object');
  }
  return parsed as Record<string, unknown>;
}

export function clientIpOf(request: Request): string {
  // Workers set CF-Connecting-IP and overwrite any client-supplied value.
  // Node only forwards that header, or X-Forwarded-For, after the TCP peer
  // is confirmed to be a trusted proxy. The rightmost XFF hop is the one
  // appended closest to us; the leftmost hop is client-controlled.
  const cfIp = request.headers.get('cf-connecting-ip');
  if (cfIp && cfIp.trim() !== '') {
    return cfIp.trim();
  }
  const xff = request.headers.get('x-forwarded-for');
  if (xff && xff.trim() !== '') {
    const parts = xff
      .split(',')
      .map((part) => part.trim())
      .filter((part) => part !== '');
    const last = parts[parts.length - 1];
    if (last) return last;
  }
  return 'unknown';
}
