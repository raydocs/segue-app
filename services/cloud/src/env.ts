import type { TrustedKey } from './contracts.js';

export interface Env {
  DB: D1Database;
  JWT_SECRET: string;
  TICKET_SIGNING_KEY_PKCS8: string;
  TICKET_KEY_ID?: string;
  TICKET_PUBLIC_KEYS_JSON?: string;
  CATALOG_PUBLIC_KEYS_JSON?: string;
  POLICY_PUBLIC_KEYS_JSON?: string;
  OTP_HMAC_SECRET?: string;
  OPS_AUTH_TOKEN: string;
  RELAY_SYNC_TOKEN: string;
  RESEND_API_KEY?: string;
  RESEND_FROM_EMAIL?: string;
  TICKET_TTL_SECS?: string;
  ACCESS_TTL_SECS?: string;
  REFRESH_TTL_SECS?: string;
  BUILD_SHA?: string;
}

export interface MailMessage {
  to: string;
  code: string;
  expiresInSecs: number;
}

export interface WorkerDeps {
  nowSeconds?: () => number;
  sendMail?: (msg: MailMessage, env: Env) => Promise<void>;
}

export function parseTrustedKeys(jsonText: string | undefined, name: string): TrustedKey[] {
  if (!jsonText || jsonText.trim() === '') {
    return [];
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new Error(`${name} is not valid JSON`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`${name} must be a JSON array`);
  }
  return parsed.map((entry, idx) => {
    if (typeof entry !== 'object' || entry === null) {
      throw new Error(`${name}[${idx}] must be an object`);
    }
    const obj = entry as Record<string, unknown>;
    if (typeof obj.key_id !== 'number' || !Number.isInteger(obj.key_id) || obj.key_id < 0) {
      throw new Error(`${name}[${idx}].key_id must be a non-negative integer`);
    }
    if (typeof obj.public_key !== 'string' || obj.public_key.trim() === '') {
      throw new Error(`${name}[${idx}].public_key must be a non-empty base64 string`);
    }
    return {
      key_id: obj.key_id,
      public_key: obj.public_key.trim(),
    };
  });
}

export function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) {
    return fallback;
  }
  return n;
}
