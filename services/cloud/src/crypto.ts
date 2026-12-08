const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export function utf8Encode(text: string): Uint8Array {
  return encoder.encode(text);
}

export function utf8Decode(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/** Recursive compact JSON with sorted object keys matching `crates/segue-client/src/canonical.rs`. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const parts: string[] = [];
  for (const key of keys) {
    const val = record[key];
    if (val === undefined) continue;
    parts.push(`${JSON.stringify(key)}:${canonicalJson(val)}`);
  }
  return `{${parts.join(',')}}`;
}

export function b64Encode(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    const slice = bytes.subarray(i, i + chunk);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function b64Decode(text: string): Uint8Array {
  const trimmed = text.trim();
  if (trimmed === '' || !/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) || trimmed.length % 4 !== 0) {
    throw new Error('Invalid standard base64 input');
  }
  const binary = atob(trimmed);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function b64UrlEncode(bytes: Uint8Array): string {
  return b64Encode(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function b64UrlDecode(text: string): Uint8Array {
  if (text === '' || !/^[A-Za-z0-9_-]+$/.test(text)) {
    throw new Error('Invalid unpadded base64url input');
  }
  const remainder = text.length % 4;
  if (remainder === 1) {
    throw new Error('Invalid base64url length');
  }
  const padded =
    text.replace(/-/g, '+').replace(/_/g, '/') +
    (remainder === 2 ? '==' : remainder === 3 ? '=' : '');
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(data));
  return new Uint8Array(digest);
}

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, '0');
  }
  return out;
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === 'string' ? utf8Encode(data) : data;
  return toHex(await sha256Bytes(bytes));
}

export async function hmacSha256(secret: string | Uint8Array, message: string | Uint8Array): Promise<Uint8Array> {
  const secretBytes = typeof secret === 'string' ? utf8Encode(secret) : secret;
  const msgBytes = typeof message === 'string' ? utf8Encode(message) : message;
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(secretBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, toArrayBuffer(msgBytes));
  return new Uint8Array(sig);
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  return toHex(await hmacSha256(secret, message));
}

export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([
    sha256Bytes(utf8Encode(a)),
    sha256Bytes(utf8Encode(b)),
  ]);
  return timingSafeEqualBytes(ha, hb);
}

export function randomTokenHex(byteLen = 32): string {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return toHex(buf);
}

export function randomOtpCode(): string {
  // Rejection sampling in [0, 1_000_000) to avoid modulo bias.
  const limit = Math.floor(0x1_0000_0000 / 1_000_000) * 1_000_000;
  const arr = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(arr);
    const val = arr[0] ?? 0;
    if (val < limit) {
      return String(val % 1_000_000).padStart(6, '0');
    }
  }
}

export async function signEd25519(
  pkcs8B64: string,
  context: Uint8Array,
  payload: Uint8Array,
): Promise<Uint8Array> {
  const der = b64Decode(pkcs8B64);
  const key = await crypto.subtle.importKey(
    'pkcs8',
    toArrayBuffer(der),
    { name: 'Ed25519' },
    false,
    ['sign'],
  );
  const msg = new Uint8Array(context.length + payload.length);
  msg.set(context, 0);
  msg.set(payload, context.length);
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, key, toArrayBuffer(msg));
  return new Uint8Array(sig);
}

export async function verifyEd25519(
  rawPublicB64: string,
  context: Uint8Array,
  payload: Uint8Array,
  sig: Uint8Array,
): Promise<boolean> {
  const raw = b64Decode(rawPublicB64);
  if (raw.length !== 32 || sig.length !== 64) {
    return false;
  }
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(raw),
    { name: 'Ed25519' },
    false,
    ['verify'],
  );
  const msg = new Uint8Array(context.length + payload.length);
  msg.set(context, 0);
  msg.set(payload, context.length);
  return crypto.subtle.verify({ name: 'Ed25519' }, key, toArrayBuffer(sig), toArrayBuffer(msg));
}

export async function generateEd25519Keypair(): Promise<{
  pkcs8B64: string;
  publicKeyB64: string;
}> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const rawPub = spki.subarray(spki.length - 32);
  return {
    pkcs8B64: b64Encode(pkcs8),
    publicKeyB64: b64Encode(rawPub),
  };
}

export interface AccessJwtClaims {
  sub: string; // session id
  uid: number;
  did: number;
  plan: string;
  iat: number;
  exp: number;
}

export async function signAccessJwt(claims: AccessJwtClaims, secret: string): Promise<string> {
  const header = b64UrlEncode(utf8Encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const payload = b64UrlEncode(utf8Encode(JSON.stringify(claims)));
  const signingInput = `${header}.${payload}`;
  const sig = b64UrlEncode(await hmacSha256(secret, signingInput));
  return `${signingInput}.${sig}`;
}

export async function verifyAccessJwt(
  token: string,
  secret: string,
  nowSecs: number,
): Promise<AccessJwtClaims | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  let headerRaw: Uint8Array;
  let payloadRaw: Uint8Array;
  let sigBytes: Uint8Array;
  try {
    headerRaw = b64UrlDecode(headerB64);
    payloadRaw = b64UrlDecode(payloadB64);
    sigBytes = b64UrlDecode(sigB64);
  } catch {
    return null;
  }
  const expectedSig = await hmacSha256(secret, `${headerB64}.${payloadB64}`);
  if (!timingSafeEqualBytes(sigBytes, expectedSig)) {
    return null;
  }
  try {
    const header = JSON.parse(utf8Decode(headerRaw)) as Record<string, unknown>;
    if (header.alg !== 'HS256') return null;
    const claims = JSON.parse(utf8Decode(payloadRaw)) as Record<string, unknown>;
    if (
      typeof claims.sub !== 'string' ||
      typeof claims.uid !== 'number' ||
      !Number.isInteger(claims.uid) ||
      claims.uid <= 0 ||
      typeof claims.did !== 'number' ||
      !Number.isInteger(claims.did) ||
      claims.did <= 0 ||
      typeof claims.plan !== 'string' ||
      typeof claims.iat !== 'number' ||
      typeof claims.exp !== 'number'
    ) {
      return null;
    }
    if (nowSecs >= claims.exp) {
      return null;
    }
    return {
      sub: claims.sub,
      uid: claims.uid,
      did: claims.did,
      plan: claims.plan,
      iat: claims.iat,
      exp: claims.exp,
    };
  } catch {
    return null;
  }
}
