import {
  b64Decode,
  b64Encode,
  b64UrlEncode,
  canonicalJson,
  sha256Hex,
  signEd25519,
  utf8Decode,
  utf8Encode,
  verifyEd25519,
} from './crypto.js';
import { KERNEL_AI_CIDRS, KERNEL_AI_SUFFIXES, TONO_AI_SUFFIXES } from './ai-lock.js';
import { badRequest } from './errors.js';

export const CATALOG_SIG_CONTEXT = utf8Encode('segue-catalog-v1\0');
export const POLICY_SIG_CONTEXT = utf8Encode('segue-policy-v1\0');
export const RELEASE_SIG_CONTEXT = utf8Encode('segue-release-v1\0');
export const TICKET_SIG_DOMAIN = utf8Encode('segue-ticket-v1\n');

export const MAX_CATALOG_BYTES = 1 << 20;
export const MAX_POLICY_BYTES = 8 << 20;
export const MAX_RELEASE_BYTES = 64 << 10;
export const MAX_TICKET_BYTES = 2048;

const MAX_NODES = 200;
const RESERVED_ROUTE_NAMES = new Set(['auto', 'direct', 'reject', 'block', 'proxy', 'overseas']);
const FORBIDDEN_OUTBOUND_KEYS = new Set([
  'skip-cert-verify',
  'skip_cert_verify',
  'skipCertVerify',
  'allowInsecure',
  'allow_insecure',
  'insecure',
  'danger_accept_invalid_certs',
]);
const CATALOG_DOC_KEYS = new Set([
  'schemaVersion',
  'revision',
  'issued_at',
  'expires_at',
  'ai_route',
  'nodes',
]);
const CATALOG_NODE_KEYS = new Set([
  'id',
  'name',
  'region',
  'outbound',
  'relay',
  'node_id',
  'egress_group',
  'roles',
  'fallbacks',
]);
/** Carriers after a node's first; the kernel takes at most 3. */
const MAX_FALLBACKS = 3;
/** Carrier kinds in the order a node may list them (fallback ladder). */
export const CARRIER_ORDER = ['reality', 'hy2', 'xhttp_reality'] as const;
export type CarrierKind = (typeof CARRIER_ORDER)[number] | 'other';
const POLICY_BODY_KEYS = new Set([
  'version',
  'expires_at',
  'ai_domains',
  'ai_cidrs',
  'ai_processes',
  'rules',
  'default',
  'chnroute',
  'ech_public_names',
]);
const RULE_SPEC_KEYS = new Set([
  'domain_suffix',
  'domain',
  'domain_keyword',
  'ip_cidr',
  'action',
]);

export interface TrustedKey {
  key_id: number;
  public_key: string;
}

export type RuleAction =
  | { type: 'proxy'; outbound: string }
  | { type: 'direct' }
  | { type: 'reject' };

export interface RuleSpec {
  domain_suffix?: string;
  domain?: string;
  domain_keyword?: string;
  ip_cidr?: string;
  action: RuleAction;
}

export interface PolicyBodyInput {
  version: number;
  expires_at: number;
  ai_domains?: string[];
  ai_cidrs?: string[];
  ai_processes?: string[];
  rules?: RuleSpec[];
  default: RuleAction;
  chnroute?: string[];
  ech_public_names?: string[];
}

export interface SignedEnvelope {
  key_id: number;
  body: string;
  sig: string;
}

export function isNonNegInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0 && Number.isSafeInteger(v);
}

export function isKernelExitName(name: string): boolean {
  return /^[a-z0-9-]{1,32}$/.test(name) && !RESERVED_ROUTE_NAMES.has(name);
}

export function isValidRegion(name: string): boolean {
  return /^[A-Za-z0-9_-]{1,32}$/.test(name);
}

export function isValidEgressGroup(name: string): boolean {
  return /^[A-Za-z0-9_-]{1,64}$/.test(name);
}

export function isValidPlan(name: string): boolean {
  return /^[A-Za-z0-9_-]{0,32}$/.test(name);
}

/** Matches macOS `BootstrapAdmission`/`AILockList` hostname label syntax. */
export function canonicalDomain(raw: string): string | null {
  const withoutTrailingDot = raw.endsWith('.') ? raw.slice(0, -1) : raw;
  const lowered = withoutTrailingDot.toLowerCase();
  if (lowered.length === 0 || lowered.length > 253) {
    return null;
  }
  const labels = lowered.split('.');
  for (const label of labels) {
    if (
      label.length === 0 ||
      label.length > 63 ||
      label.startsWith('-') ||
      label.endsWith('-') ||
      !/^[a-z0-9-]+$/.test(label)
    ) {
      return null;
    }
  }
  return lowered;
}

export function parseIpv4(raw: string): number[] | null {
  const parts = raw.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const p of parts) {
    if (!/^(0|[1-9][0-9]*)$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    octets.push(n);
  }
  return octets;
}

export function parseIpv6(raw: string): number[] | null {
  if (raw === '' || raw.includes('%')) return null;
  const pieces = raw.split('::');
  if (pieces.length > 2) return null;

  const parseSide = (side: string, allowTrailingV4: boolean): number[] | null => {
    if (side === '') return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i] ?? '';
      if (tok.includes('.')) {
        if (!allowTrailingV4 || i !== tokens.length - 1) return null;
        const v4 = parseIpv4(tok);
        if (!v4) return null;
        out.push(((v4[0] ?? 0) << 8) | (v4[1] ?? 0));
        out.push(((v4[2] ?? 0) << 8) | (v4[3] ?? 0));
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  if (pieces.length === 1) {
    const groups = parseSide(pieces[0] ?? '', true);
    if (!groups || groups.length !== 8) return null;
    return groups;
  }

  const left = parseSide(pieces[0] ?? '', false);
  const right = parseSide(pieces[1] ?? '', true);
  if (!left || !right) return null;
  const total = left.length + right.length;
  if (total >= 8) return null;
  const zeros = new Array<number>(8 - total).fill(0);
  return [...left, ...zeros, ...right];
}

export function parseIpAddr(raw: string): { kind: 'v4'; octets: number[] } | { kind: 'v6'; segments: number[] } | null {
  const v4 = parseIpv4(raw);
  if (v4) return { kind: 'v4', octets: v4 };
  const v6 = parseIpv6(raw);
  if (v6) return { kind: 'v6', segments: v6 };
  return null;
}

export function isPublicV4(o: number[]): boolean {
  const a = o[0] ?? 0;
  const b = o[1] ?? 0;
  const c = o[2] ?? 0;
  if (a === 10) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 255 && b === 255 && c === 255 && (o[3] ?? 0) === 255) return false;
  if (a === 0 || a >= 224) return false; // 0/8, multicast 224-239, >=240
  if (a === 100 && (b & 0b1100_0000) === 64) return false; // 100.64.0.0/10
  if (a === 198 && (b === 18 || b === 19)) return false; // 198.18.0.0/15
  if (a === 192 && b === 0 && c === 0) return false; // 192.0.0.0/24 (192.0.2.0/24 allowed)
  return true;
}

export function isPublicV6(s: number[]): boolean {
  const isAllZero = s.every((x) => x === 0);
  const isLoopback =
    s[0] === 0 && s[1] === 0 && s[2] === 0 && s[3] === 0 && s[4] === 0 && s[5] === 0 && s[6] === 0 && s[7] === 1;
  const isMulticast = ((s[0] ?? 0) & 0xff00) === 0xff00;
  if (isAllZero || isLoopback || isMulticast) return false;
  const first = s[0] ?? 0;
  if ((first & 0xffc0) === 0xfe80) return false; // fe80::/10
  if ((first & 0xfe00) === 0xfc00) return false; // fc00::/7
  const isV4Mapped =
    s[0] === 0 && s[1] === 0 && s[2] === 0 && s[3] === 0 && s[4] === 0 && s[5] === 0xffff;
  if (isV4Mapped) {
    const hi = s[6] ?? 0;
    const lo = s[7] ?? 0;
    return isPublicV4([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
  }
  return true;
}

export function isPublicLiteralIp(raw: string): boolean {
  const parsed = parseIpAddr(raw);
  if (!parsed) return false;
  return parsed.kind === 'v4' ? isPublicV4(parsed.octets) : isPublicV6(parsed.segments);
}

/** Matches `SocketAddr::from_str` for relay (`ip:port` or `[ipv6]:port`), non-zero port, non-unspecified, non-multicast. */
export function isValidRelayAddr(raw: string): boolean {
  let ipStr: string;
  let portStr: string;
  if (raw.startsWith('[')) {
    const closeIdx = raw.indexOf(']:');
    if (closeIdx === -1) return false;
    ipStr = raw.slice(1, closeIdx);
    portStr = raw.slice(closeIdx + 2);
    const v6 = parseIpv6(ipStr);
    if (!v6) return false;
    const isZero = v6.every((s) => s === 0);
    const isMulticast = ((v6[0] ?? 0) & 0xff00) === 0xff00;
    if (isZero || isMulticast) return false;
  } else {
    const colon = raw.lastIndexOf(':');
    if (colon === -1) return false;
    ipStr = raw.slice(0, colon);
    portStr = raw.slice(colon + 1);
    const v4 = parseIpv4(ipStr);
    if (!v4) return false;
    const isZero = v4.every((o) => o === 0);
    const isMulticast = (v4[0] ?? 0) >= 224 && (v4[0] ?? 0) <= 239;
    if (isZero || isMulticast) return false;
  }
  if (!/^[1-9][0-9]*$/.test(portStr)) return false;
  const port = Number(portStr);
  return port >= 1 && port <= 65535;
}

function wordsHostBitsAreZero(words: number[], bitsPerWord: number, prefix: number): boolean {
  for (let i = 0; i < words.length; i += 1) {
    const bitBase = i * bitsPerWord;
    const w = words[i] ?? 0;
    if (bitBase >= prefix) {
      if (w !== 0) return false;
    } else if (bitBase + bitsPerWord > prefix) {
      const hostBits = bitBase + bitsPerWord - prefix;
      const mask = (1 << hostBits) - 1;
      if ((w & mask) !== 0) return false;
    }
  }
  return true;
}

export function isValidCidr(raw: string): boolean {
  const parts = raw.split('/');
  if (parts.length !== 2) return false;
  const addr = parseIpAddr(parts[0] ?? '');
  if (!addr) return false;
  const pText = parts[1] ?? '';
  if (!/^(0|[1-9][0-9]*)$/.test(pText)) return false;
  const p = Number(pText);
  if (addr.kind === 'v4') {
    return p >= 0 && p <= 32 && wordsHostBitsAreZero(addr.octets, 8, p);
  }
  return p >= 0 && p <= 128 && wordsHostBitsAreZero(addr.segments, 16, p);
}

function suffixesOverlap(a: string, b: string): boolean {
  return a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
}

/** True when the two prefixes share an address: the shorter one matches the other's leading bits. */
export function cidrsOverlap(a: string, b: string): boolean {
  const [aText = '', aLen = ''] = a.split('/');
  const [bText = '', bLen = ''] = b.split('/');
  const x = parseIpAddr(aText);
  const y = parseIpAddr(bText);
  if (!x || !y || x.kind !== y.kind) return false;
  const xs = x.kind === 'v4' ? x.octets : x.segments;
  const ys = y.kind === 'v4' ? y.octets : (y as { segments: number[] }).segments;
  const width = x.kind === 'v4' ? 8 : 16;
  let bitsLeft = Math.min(Number(aLen), Number(bLen));
  for (let i = 0; i < xs.length && bitsLeft > 0; i += 1) {
    const take = Math.min(width, bitsLeft);
    const shift = width - take;
    if (((xs[i] ?? 0) >> shift) !== ((ys[i] ?? 0) >> shift)) return false;
    bitsLeft -= take;
  }
  return true;
}

export interface DirectRuleConflict {
  index: number;
  rule: string;
  ai: string;
}

/**
 * Rule 9: no direct rule may cover an AI name or an AI prefix.
 *
 * A domain rule covers a name when it equals, is a parent of, or is a child of
 * an AI suffix. A keyword rule covers one when the keyword occurs in the suffix.
 * A CIDR rule covers a prefix when the two overlap, whichever is wider. The AI
 * set is the policy's own lists plus the kernel's built-ins, so a bundle that
 * leaves a name out cannot make it routable.
 */
export function findDirectRuleAiConflict(
  rules: RuleSpec[],
  aiDomains: string[],
  aiCidrs: string[],
): DirectRuleConflict | null {
  const names = [...new Set([...aiDomains, ...KERNEL_AI_SUFFIXES, ...TONO_AI_SUFFIXES])];
  const prefixes = [...new Set([...aiCidrs, ...KERNEL_AI_CIDRS])];
  for (let index = 0; index < rules.length; index += 1) {
    const rule = rules[index];
    if (!rule || rule.action.type !== 'direct') continue;
    const name = rule.domain_suffix ?? rule.domain;
    if (name !== undefined) {
      const bare = name.toLowerCase().replace(/^\.+/, '').replace(/\.+$/, '');
      const hit = names.find((ai) => suffixesOverlap(bare, ai));
      if (hit) return { index, rule: name, ai: hit };
    }
    if (rule.domain_keyword !== undefined) {
      const keyword = rule.domain_keyword.toLowerCase();
      const hit = names.find((ai) => ai.includes(keyword));
      if (hit) return { index, rule: rule.domain_keyword, ai: hit };
    }
    if (rule.ip_cidr !== undefined) {
      const cidr = rule.ip_cidr;
      const hit = prefixes.find((ai) => cidrsOverlap(cidr, ai));
      if (hit) return { index, rule: cidr, ai: hit };
    }
  }
  return null;
}

export async function openSignedEnvelope(
  envelopeBytes: Uint8Array,
  trustedKeys: TrustedKey[],
  context: Uint8Array,
  maxBytes: number,
  label: string,
): Promise<{ envelope: SignedEnvelope; bodyBytes: Uint8Array; bodyJson: unknown }> {
  if (envelopeBytes.byteLength > maxBytes) {
    throw badRequest('OVERSIZED', `${label} exceeds ${maxBytes} bytes`);
  }
  if (trustedKeys.length === 0) {
    throw badRequest('NO_TRUSTED_KEYS', `No trusted ${label} public keys configured`);
  }
  const keyMap = new Map<number, string>();
  for (const key of trustedKeys) {
    if (keyMap.has(key.key_id)) {
      throw badRequest('DUPLICATE_KEY', `Duplicate key_id ${key.key_id} in ${label} keys`);
    }
    keyMap.set(key.key_id, key.public_key);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(utf8Decode(envelopeBytes));
  } catch {
    throw badRequest('MALFORMED', `${label} envelope is not valid JSON`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw badRequest('MALFORMED', `${label} envelope must be an object`);
  }
  const obj = parsed as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (
    keys.length !== 3 ||
    !keys.includes('key_id') ||
    !keys.includes('body') ||
    !keys.includes('sig') ||
    !isNonNegInt(obj.key_id) ||
    typeof obj.body !== 'string' ||
    typeof obj.sig !== 'string'
  ) {
    throw badRequest('MALFORMED', `${label} envelope must have exact fields {key_id, body, sig}`);
  }
  const pubKeyB64 = keyMap.get(obj.key_id);
  if (!pubKeyB64) {
    throw badRequest('UNKNOWN_KEY', `${label} signed with unknown key_id ${obj.key_id}`);
  }
  let bodyBytes: Uint8Array;
  let sigBytes: Uint8Array;
  try {
    bodyBytes = b64Decode(obj.body);
    sigBytes = b64Decode(obj.sig);
  } catch {
    throw badRequest('MALFORMED', `${label} envelope contains invalid base64`);
  }
  const validSig = await verifyEd25519(pubKeyB64, context, bodyBytes, sigBytes);
  if (!validSig) {
    throw badRequest('BAD_SIGNATURE', `${label} signature verification failed`);
  }
  let bodyJson: unknown;
  try {
    bodyJson = JSON.parse(utf8Decode(bodyBytes));
  } catch {
    throw badRequest('MALFORMED', `${label} body is not valid UTF-8 JSON`);
  }
  return {
    envelope: {
      key_id: obj.key_id,
      body: obj.body.trim(),
      sig: obj.sig.trim(),
    },
    bodyBytes,
    bodyJson,
  };
}

function checkCatalogOutbound(value: unknown): void {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw badRequest('CATALOG_OUTBOUND', 'Node outbound must be a JSON object');
  }
  let sawAddress = false;
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) {
      for (const item of v) walk(item);
      return;
    }
    if (typeof v === 'object' && v !== null) {
      const rec = v as Record<string, unknown>;
      for (const [k, child] of Object.entries(rec)) {
        if (FORBIDDEN_OUTBOUND_KEYS.has(k)) {
          throw badRequest('CATALOG_TRUST_BYPASS', `Forbidden outbound key ${k}`);
        }
        if (k === 'role' && child !== 'proxy') {
          throw badRequest('CATALOG_ROLE', 'Outbound role cannot be home');
        }
        if (k === 'server' || k === 'address') {
          if (typeof child !== 'string' || !isPublicLiteralIp(child)) {
            throw badRequest('CATALOG_PUBLIC_IP', `Outbound ${k} must be a public literal IP`);
          }
          sawAddress = true;
        }
        walk(child);
      }
    }
  };
  walk(value);
  if (!sawAddress) {
    throw badRequest('CATALOG_PUBLIC_IP', 'Outbound must specify a public literal IP');
  }
}

type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec | undefined =>
  typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Rec) : undefined;
const str = (v: unknown): string => (typeof v === 'string' ? v : '');

/** The same fixed codes as the kernel's `carrier_kind`. */
export function carrierKind(outbound: unknown): CarrierKind {
  const o = rec(outbound) ?? {};
  const stream = rec(o.streamSettings) ?? {};
  const network = str(stream.network);
  const security = str(stream.security);
  const protocol = str(o.protocol);
  if (protocol === 'hysteria' || protocol === 'hysteria2') return 'hy2';
  if (protocol === 'vless' && security === 'reality') {
    if (network === 'tcp' || network === 'raw' || network === '') return 'reality';
    if (network === 'xhttp') return 'xhttp_reality';
  }
  return 'other';
}

function carrierError(label: string, message: string): never {
  throw badRequest('CATALOG_CARRIER', `${label}: ${message}`);
}

/** Every server address an outbound names. */
function serverAddresses(outbound: unknown, out: Set<string>): void {
  if (Array.isArray(outbound)) {
    for (const item of outbound) serverAddresses(item, out);
    return;
  }
  const o = rec(outbound);
  if (!o) return;
  for (const [k, v] of Object.entries(o)) {
    if ((k === 'address' || k === 'server') && typeof v === 'string') out.add(v);
    else serverAddresses(v, out);
  }
}

/** The VLESS user, in either the flat or the `vnext` form. */
function vlessUser(settings: Rec): Rec | undefined {
  const vnext = settings.vnext;
  if (Array.isArray(vnext)) {
    if (vnext.length !== 1) return undefined;
    const users = rec(vnext[0])?.users;
    return Array.isArray(users) && users.length === 1 ? rec(users[0]) : undefined;
  }
  return settings;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The three carriers a node may offer, checked for the fields a client needs
 * to dial them: REALITY's public key, server name and short id; Vision only
 * over TCP; Hysteria 2's version, password and TLS name. The engine refuses
 * the same gaps, so this only moves the error to publish time. Other outbounds
 * pass as before, but only as a node's first carrier.
 */
function checkCarrier(outbound: unknown, label: string): CarrierKind {
  const kind = carrierKind(outbound);
  if (kind === 'other') return kind;
  const o = rec(outbound)!;
  const settings = rec(o.settings) ?? {};
  const stream = rec(o.streamSettings) ?? {};
  if (kind === 'hy2') {
    if (settings.version !== 2) carrierError(label, 'Hysteria settings.version must be 2');
    const hy = rec(stream.hysteriaSettings);
    if (!hy || hy.version !== 2 || str(hy.auth) === '') {
      carrierError(label, 'Hysteria 2 needs streamSettings.hysteriaSettings {version: 2, auth}');
    }
    if (str(stream.security) !== 'tls' || str(rec(stream.tlsSettings)?.serverName) === '') {
      carrierError(label, 'Hysteria 2 needs TLS with a serverName');
    }
    return kind;
  }
  const reality = rec(stream.realitySettings);
  if (
    !reality ||
    !/^[A-Za-z0-9_-]{43}$/.test(str(reality.publicKey)) ||
    str(reality.serverName) === '' ||
    !/^([0-9a-f]{2}){0,8}$/.test(str(reality.shortId)) ||
    typeof reality.shortId !== 'string'
  ) {
    carrierError(label, 'REALITY needs publicKey (base64url x25519), serverName and shortId (hex)');
  }
  const user = vlessUser(settings);
  if (!user || !UUID_RE.test(str(user.id))) carrierError(label, 'VLESS needs one user with a UUID id');
  const flow = str(user.flow);
  if (kind === 'reality' && flow !== '' && flow !== 'xtls-rprx-vision') {
    carrierError(label, 'REALITY over TCP takes flow xtls-rprx-vision or none');
  }
  if (kind === 'xhttp_reality') {
    if (flow !== '') carrierError(label, 'XHTTP cannot use a flow (Vision is TCP only)');
    if (str(rec(stream.xhttpSettings)?.path) === '') carrierError(label, 'XHTTP needs xhttpSettings.path');
  }
  return kind;
}

/**
 * A node's carriers: `outbound` then `fallbacks`. With fallbacks, each one
 * is a known kind, in REALITY → Hysteria 2 → XHTTP REALITY order, at most
 * once, and every carrier names the same server: one node is one server,
 * so a fallback never changes where AI traffic leaves.
 */
function checkNodeCarriers(node: Rec, name: string): void {
  checkCatalogOutbound(node.outbound);
  const primary = checkCarrier(node.outbound, `${name}.outbound`);
  if (node.fallbacks === undefined) return;
  if (!Array.isArray(node.fallbacks) || node.fallbacks.length === 0 || node.fallbacks.length > MAX_FALLBACKS) {
    throw badRequest('CATALOG_FALLBACKS', `${name}.fallbacks must list 1..=${MAX_FALLBACKS} outbounds`);
  }
  const kinds: CarrierKind[] = [primary];
  node.fallbacks.forEach((fb, i) => {
    checkCatalogOutbound(fb);
    kinds.push(checkCarrier(fb, `${name}.fallbacks[${i}]`));
  });
  const rank = kinds.map((k) => (CARRIER_ORDER as readonly string[]).indexOf(k));
  if (rank.some((r) => r < 0) || rank.some((r, i) => i > 0 && r <= rank[i - 1]!)) {
    throw badRequest(
      'CATALOG_FALLBACKS',
      `${name}: carriers must be ${CARRIER_ORDER.join(' → ')}, each at most once (got ${kinds.join(', ')})`,
    );
  }
  const servers = new Set<string>();
  serverAddresses([node.outbound, ...node.fallbacks], servers);
  if (servers.size !== 1) {
    throw badRequest('CATALOG_FALLBACKS', `${name}: every carrier must name the same server IP`);
  }
}

export interface ValidatedCatalog {
  revision: number;
  issuedAt: number;
  expiresAt: number;
  aiRoute: string;
  nodeNames: Set<string>;
  envelopeJson: string;
  contentSha256: string;
}

export async function validateCatalogEnvelope(
  envelopeBytes: Uint8Array,
  nowSecs: number,
  trustedKeys: TrustedKey[],
): Promise<ValidatedCatalog> {
  const { envelope, bodyBytes, bodyJson } = await openSignedEnvelope(
    envelopeBytes,
    trustedKeys,
    CATALOG_SIG_CONTEXT,
    MAX_CATALOG_BYTES,
    'catalog',
  );
  if (typeof bodyJson !== 'object' || bodyJson === null || Array.isArray(bodyJson)) {
    throw badRequest('CATALOG_MALFORMED', 'Catalog body must be an object');
  }
  if (utf8Decode(bodyBytes) !== canonicalJson(bodyJson)) {
    throw badRequest('CATALOG_NON_CANONICAL', 'Catalog body must use canonical sorted JSON');
  }
  const doc = bodyJson as Record<string, unknown>;
  for (const key of Object.keys(doc)) {
    if (!CATALOG_DOC_KEYS.has(key)) {
      throw badRequest('CATALOG_UNKNOWN_FIELD', `Unknown catalog field: ${key}`);
    }
  }
  if (doc.schemaVersion !== 1) {
    throw badRequest('CATALOG_SCHEMA', 'Catalog schemaVersion must equal 1');
  }
  if (!isNonNegInt(doc.revision) || !isNonNegInt(doc.issued_at) || !isNonNegInt(doc.expires_at)) {
    throw badRequest('CATALOG_MALFORMED', 'Catalog revision/issued_at/expires_at must be integers');
  }
  if (doc.issued_at >= doc.expires_at) {
    throw badRequest('CATALOG_MALFORMED', 'Catalog issued_at must precede expires_at');
  }
  if (nowSecs >= doc.expires_at) {
    throw badRequest('CATALOG_EXPIRED', 'Catalog is already expired');
  }
  if (typeof doc.ai_route !== 'string' || !isKernelExitName(doc.ai_route)) {
    throw badRequest('CATALOG_AI_ROUTE', 'Catalog ai_route is invalid');
  }
  if (!Array.isArray(doc.nodes) || doc.nodes.length === 0 || doc.nodes.length > MAX_NODES) {
    throw badRequest('CATALOG_NODES', `Catalog must carry 1..=${MAX_NODES} nodes`);
  }

  const seenNames = new Set<string>();
  const seenIds = new Set<number>();
  for (const rawNode of doc.nodes) {
    if (typeof rawNode !== 'object' || rawNode === null || Array.isArray(rawNode)) {
      throw badRequest('CATALOG_NODE', 'Each node must be an object');
    }
    const node = rawNode as Record<string, unknown>;
    for (const key of Object.keys(node)) {
      if (!CATALOG_NODE_KEYS.has(key)) {
        throw badRequest('CATALOG_UNKNOWN_FIELD', `Unknown node field: ${key}`);
      }
    }
    if (
      !isNonNegInt(node.id) ||
      !isNonNegInt(node.node_id) ||
      node.id !== node.node_id ||
      typeof node.name !== 'string' ||
      typeof node.region !== 'string' ||
      typeof node.relay !== 'string'
    ) {
      throw badRequest('CATALOG_NODE', 'Node is missing required fields or id != node_id');
    }
    if (!isKernelExitName(node.name) || node.name === doc.ai_route) {
      throw badRequest('CATALOG_NAME', `Node name ${node.name} is invalid or collides with ai_route`);
    }
    if (seenNames.has(node.name)) {
      throw badRequest('CATALOG_DUPLICATE_NAME', `Duplicate node name: ${node.name}`);
    }
    seenNames.add(node.name);
    if (seenIds.has(node.id)) {
      throw badRequest('CATALOG_DUPLICATE_ID', `Duplicate node id: ${node.id}`);
    }
    seenIds.add(node.id);
    if (!isValidRegion(node.region)) {
      throw badRequest('CATALOG_REGION', `Invalid region: ${node.region}`);
    }
    if (!isValidRelayAddr(node.relay)) {
      throw badRequest('CATALOG_RELAY', `Invalid relay address: ${node.relay}`);
    }
    if (node.egress_group !== undefined) {
      if (typeof node.egress_group !== 'string' || !isValidEgressGroup(node.egress_group)) {
        throw badRequest('CATALOG_EGRESS_GROUP', 'Invalid node egress_group');
      }
    }
    if (node.roles !== undefined) {
      if (!Array.isArray(node.roles)) {
        throw badRequest('CATALOG_ROLE', 'Node roles must be an array');
      }
      const roleSet = new Set<string>();
      for (const r of node.roles) {
        if (r !== 'overseas' || roleSet.has(r)) {
          throw badRequest('CATALOG_ROLE', 'Node roles may only contain unique "overseas"');
        }
        roleSet.add(r);
      }
    }
    checkNodeCarriers(node, node.name);
  }

  const normalizedEnvelopeJson = JSON.stringify(envelope);
  const contentSha256 = await sha256Hex(normalizedEnvelopeJson);
  return {
    revision: doc.revision,
    issuedAt: doc.issued_at,
    expiresAt: doc.expires_at,
    aiRoute: doc.ai_route,
    nodeNames: seenNames,
    envelopeJson: normalizedEnvelopeJson,
    contentSha256,
  };
}

function validateRuleAction(action: unknown, label: string): RuleAction {
  if (typeof action !== 'object' || action === null || Array.isArray(action)) {
    throw badRequest('POLICY_ACTION', `${label} must be an object`);
  }
  const obj = action as Record<string, unknown>;
  if (obj.type === 'direct' && Object.keys(obj).length === 1) {
    return { type: 'direct' };
  }
  if (obj.type === 'reject' && Object.keys(obj).length === 1) {
    return { type: 'reject' };
  }
  if (
    obj.type === 'proxy' &&
    Object.keys(obj).length === 2 &&
    typeof obj.outbound === 'string' &&
    obj.outbound !== ''
  ) {
    return { type: 'proxy', outbound: obj.outbound };
  }
  throw badRequest('POLICY_ACTION', `${label} is not a valid Action`);
}

function validateRuleSpec(rule: unknown, index: number): RuleSpec {
  if (typeof rule !== 'object' || rule === null || Array.isArray(rule)) {
    throw badRequest('POLICY_RULE', `rules[${index}] must be an object`);
  }
  const obj = rule as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!RULE_SPEC_KEYS.has(key)) {
      throw badRequest('POLICY_RULE', `rules[${index}] contains unknown key ${key}`);
    }
  }
  const matchers: string[] = [];
  if (obj.domain_suffix !== undefined) {
    if (typeof obj.domain_suffix !== 'string' || obj.domain_suffix === '') {
      throw badRequest('POLICY_RULE', `rules[${index}].domain_suffix must be non-empty string`);
    }
    matchers.push('domain_suffix');
  }
  if (obj.domain !== undefined) {
    if (typeof obj.domain !== 'string' || obj.domain === '') {
      throw badRequest('POLICY_RULE', `rules[${index}].domain must be non-empty string`);
    }
    matchers.push('domain');
  }
  if (obj.domain_keyword !== undefined) {
    if (typeof obj.domain_keyword !== 'string' || obj.domain_keyword === '') {
      throw badRequest('POLICY_RULE', `rules[${index}].domain_keyword must be non-empty string`);
    }
    matchers.push('domain_keyword');
  }
  if (obj.ip_cidr !== undefined) {
    if (typeof obj.ip_cidr !== 'string' || !isValidCidr(obj.ip_cidr)) {
      throw badRequest('POLICY_RULE', `rules[${index}].ip_cidr is invalid`);
    }
    matchers.push('ip_cidr');
  }
  if (matchers.length !== 1) {
    throw badRequest('POLICY_RULE', `rules[${index}] must specify exactly one matcher`);
  }
  const action = validateRuleAction(obj.action, `rules[${index}].action`);
  const out: RuleSpec = { action };
  if (typeof obj.domain_suffix === 'string') out.domain_suffix = obj.domain_suffix;
  if (typeof obj.domain === 'string') out.domain = obj.domain;
  if (typeof obj.domain_keyword === 'string') out.domain_keyword = obj.domain_keyword;
  if (typeof obj.ip_cidr === 'string') out.ip_cidr = obj.ip_cidr;
  return out;
}

export function validateAndNormalizePolicyBody(
  rawBody: unknown,
  aiRoute = 'ai',
  knownProxyTags?: Set<string>,
): { bodyJson: string; version: number; expiresAt: number } {
  if (typeof rawBody !== 'object' || rawBody === null || Array.isArray(rawBody)) {
    throw badRequest('POLICY_MALFORMED', 'Policy body must be an object');
  }
  const doc = rawBody as Record<string, unknown>;
  for (const key of Object.keys(doc)) {
    if (!POLICY_BODY_KEYS.has(key)) {
      throw badRequest('POLICY_UNKNOWN_FIELD', `Unknown policy field: ${key}`);
    }
  }
  if (!isNonNegInt(doc.version) || !isNonNegInt(doc.expires_at)) {
    throw badRequest('POLICY_MALFORMED', 'Policy version and expires_at must be integers');
  }
  const def = validateRuleAction(doc.default, 'default');
  if (def.type === 'proxy' && def.outbound === aiRoute) {
    throw badRequest('POLICY_DEFAULT_HOME', `default must not target home route "${aiRoute}"`);
  }
  if (def.type === 'proxy' && knownProxyTags && !knownProxyTags.has(def.outbound)) {
    throw badRequest('POLICY_UNKNOWN_ROUTE', `default references unknown route "${def.outbound}"`);
  }

  const aiDomains: string[] = [];
  const seenDomains = new Set<string>();
  if (doc.ai_domains !== undefined) {
    if (!Array.isArray(doc.ai_domains)) {
      throw badRequest('POLICY_AI_DOMAINS', 'ai_domains must be an array');
    }
    for (let i = 0; i < doc.ai_domains.length; i += 1) {
      const raw = doc.ai_domains[i];
      if (typeof raw !== 'string') {
        throw badRequest('POLICY_AI_DOMAINS', `ai_domains[${i}] must be a string`);
      }
      const canon = canonicalDomain(raw);
      if (!canon) {
        throw badRequest('POLICY_AI_DOMAINS', `ai_domains[${i}] is not a canonical domain`);
      }
      if (!seenDomains.has(canon)) {
        seenDomains.add(canon);
        aiDomains.push(canon);
      }
    }
  }

  const missingFloor = TONO_AI_SUFFIXES.filter((name) => !seenDomains.has(name));
  if (missingFloor.length > 0) {
    throw badRequest(
      'POLICY_AI_FLOOR_MISSING',
      `ai_domains must keep every floor name; missing ${missingFloor.join(', ')}`,
    );
  }

  const aiCidrs: string[] = [];
  if (doc.ai_cidrs !== undefined) {
    if (!Array.isArray(doc.ai_cidrs)) {
      throw badRequest('POLICY_AI_CIDRS', 'ai_cidrs must be an array');
    }
    for (let i = 0; i < doc.ai_cidrs.length; i += 1) {
      const raw = doc.ai_cidrs[i];
      if (typeof raw !== 'string' || !isValidCidr(raw)) {
        throw badRequest('POLICY_AI_CIDRS', `ai_cidrs[${i}] is not a valid CIDR`);
      }
      aiCidrs.push(raw);
    }
  }

  const aiProcesses: string[] = [];
  if (doc.ai_processes !== undefined) {
    if (!Array.isArray(doc.ai_processes) || doc.ai_processes.some((x) => typeof x !== 'string')) {
      throw badRequest('POLICY_AI_PROCESSES', 'ai_processes must be an array of strings');
    }
    aiProcesses.push(...(doc.ai_processes as string[]));
  }

  const rules: RuleSpec[] = [];
  if (doc.rules !== undefined) {
    if (!Array.isArray(doc.rules)) {
      throw badRequest('POLICY_RULES', 'rules must be an array');
    }
    for (let i = 0; i < doc.rules.length; i += 1) {
      const spec = validateRuleSpec(doc.rules[i], i);
      if (
        spec.action.type === 'proxy' &&
        knownProxyTags &&
        !knownProxyTags.has(spec.action.outbound)
      ) {
        throw badRequest(
          'POLICY_UNKNOWN_ROUTE',
          `rules[${i}] references unknown route "${spec.action.outbound}"`,
        );
      }
      rules.push(spec);
    }
  }

  const conflict = findDirectRuleAiConflict(rules, aiDomains, aiCidrs);
  if (conflict) {
    throw badRequest(
      'POLICY_DIRECT_RULE_COVERS_AI',
      `rules[${conflict.index}] routes ${conflict.rule} direct, which covers AI destination ${conflict.ai}`,
    );
  }

  const chnroute: string[] = [];
  if (doc.chnroute !== undefined) {
    if (!Array.isArray(doc.chnroute)) {
      throw badRequest('POLICY_CHNROUTE', 'chnroute must be an array');
    }
    for (let i = 0; i < doc.chnroute.length; i += 1) {
      const raw = doc.chnroute[i];
      if (typeof raw !== 'string' || !isValidCidr(raw)) {
        throw badRequest('POLICY_CHNROUTE', `chnroute[${i}] is not a valid CIDR`);
      }
      chnroute.push(raw);
    }
  }

  const echPublicNames: string[] = [];
  if (doc.ech_public_names !== undefined) {
    if (!Array.isArray(doc.ech_public_names)) {
      throw badRequest('POLICY_ECH_NAMES', 'ech_public_names must be an array');
    }
    for (let i = 0; i < doc.ech_public_names.length; i += 1) {
      const raw = doc.ech_public_names[i];
      if (typeof raw !== 'string') {
        throw badRequest('POLICY_ECH_NAMES', `ech_public_names[${i}] must be a string`);
      }
      const canon = canonicalDomain(raw);
      if (!canon) {
        throw badRequest('POLICY_ECH_NAMES', `ech_public_names[${i}] is not a canonical domain`);
      }
      echPublicNames.push(canon);
    }
  } else {
    echPublicNames.push('cloudflare-ech.com');
  }

  const canonicalObj: Record<string, unknown> = {
    version: doc.version,
    expires_at: doc.expires_at,
    ai_domains: aiDomains,
    ai_cidrs: aiCidrs,
    ai_processes: aiProcesses,
    rules,
    default: def,
    chnroute,
    ech_public_names: echPublicNames,
  };

  return {
    bodyJson: canonicalJson(canonicalObj),
    version: doc.version,
    expiresAt: doc.expires_at,
  };
}

export async function validatePolicyEnvelope(
  envelopeBytes: Uint8Array,
  nowSecs: number,
  trustedKeys: TrustedKey[],
  aiRoute = 'ai',
  knownProxyTags?: Set<string>,
): Promise<{ version: number; expiresAt: number; bodyJson: string; envelopeJson: string }> {
  const { envelope, bodyBytes, bodyJson } = await openSignedEnvelope(
    envelopeBytes,
    trustedKeys,
    POLICY_SIG_CONTEXT,
    MAX_POLICY_BYTES,
    'policy',
  );
  const validated = validateAndNormalizePolicyBody(bodyJson, aiRoute, knownProxyTags);
  if (nowSecs >= validated.expiresAt) {
    throw badRequest('POLICY_EXPIRED', 'Policy bundle is already expired');
  }
  return {
    version: validated.version,
    expiresAt: validated.expiresAt,
    bodyJson: utf8Decode(bodyBytes),
    envelopeJson: JSON.stringify(envelope),
  };
}

const RELEASE_BODY_KEYS = ['build', 'minimumBuild', 'sha256', 'url', 'version'];

export interface ReleaseBody {
  build: number;
  version: string;
  url: string;
  sha256: string;
  minimumBuild: number;
}

/** `{build, version, url, sha256, minimumBuild}` signed under `RELEASE_SIG_CONTEXT`. */
/** Parses as a URL with an https scheme, a real host and no credentials. */
function isUsableHttpsUrl(raw: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  const authority = raw.slice('https://'.length).split(/[/?#]/, 1)[0] ?? '';
  const hostPart = authority.startsWith('[')
    ? authority.slice(0, authority.indexOf(']') + 1)
    : (authority.split(':', 1)[0] ?? '');
  // An explicit port must be a real one: `:0`, `:00` or `:` are refused
  // (the client would have nothing to connect to).
  const portPart = authority.slice(hostPart.length);
  if (portPart !== '') {
    const port = portPart.slice(1);
    if (!portPart.startsWith(':') || !/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) {
      return false;
    }
  }
  // Same host grammar as the Rust client (`release.rs`): letters, digits
  // and inner hyphens per label, or a bracketed IPv6 literal. A host the
  // client would refuse must not become the highest published release.
  if (!hostPart.startsWith('[')) {
    const labels = hostPart.split('.');
    if (
      hostPart.length > 253 ||
      !labels.every((l) => /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(l))
    ) {
      return false;
    }
  }
  return (
    parsed.protocol === 'https:' &&
    parsed.username === '' &&
    parsed.password === '' &&
    parsed.hostname !== '' &&
    // The URL parser percent-decodes and lowercases a host; refuse any host
    // it had to rewrite, such as `%41` or a trailing-dot-only name.
    hostPart.toLowerCase() === parsed.hostname &&
    !parsed.hostname.split('.').some((label) => label === '' && !parsed.hostname.startsWith('['))
  );
}

export async function validateReleaseEnvelope(
  envelopeBytes: Uint8Array,
  trustedKeys: TrustedKey[],
): Promise<{ release: ReleaseBody; bodyJson: string; envelopeJson: string }> {
  const { envelope, bodyBytes, bodyJson } = await openSignedEnvelope(
    envelopeBytes,
    trustedKeys,
    RELEASE_SIG_CONTEXT,
    MAX_RELEASE_BYTES,
    'release',
  );
  if (typeof bodyJson !== 'object' || bodyJson === null || Array.isArray(bodyJson)) {
    throw badRequest('RELEASE_MALFORMED', 'Release body must be an object');
  }
  if (utf8Decode(bodyBytes) !== canonicalJson(bodyJson)) {
    throw badRequest('RELEASE_NON_CANONICAL', 'Release body must use canonical sorted JSON');
  }
  const doc = bodyJson as Record<string, unknown>;
  const keys = Object.keys(doc).sort();
  if (keys.join(',') !== RELEASE_BODY_KEYS.join(',')) {
    throw badRequest(
      'RELEASE_FIELDS',
      'Release body must have exactly build, minimumBuild, sha256, url, version',
    );
  }
  const { build, minimumBuild, sha256, url, version } = doc;
  if (!isNonNegInt(build) || build < 1 || !isNonNegInt(minimumBuild) || minimumBuild > build) {
    throw badRequest('RELEASE_BUILD', 'build must be >= 1 and minimumBuild must not exceed it');
  }
  if (typeof version !== 'string' || !/^[0-9A-Za-z.+-]{1,32}$/.test(version)) {
    throw badRequest('RELEASE_VERSION', 'version is not a plain version string');
  }
  if (typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(sha256)) {
    throw badRequest('RELEASE_SHA256', 'sha256 must be 64 lowercase hex characters');
  }
  if (
    typeof url !== 'string' ||
    url.length > 2048 ||
    !/^https:\/\/[^/?#@\s\x00-\x1f\x7f]+(\/[^\s\x00-\x1f\x7f]*)?$/.test(url) ||
    !isUsableHttpsUrl(url)
  ) {
    throw badRequest('RELEASE_URL', 'url must be an https URL without credentials');
  }
  return {
    release: { build, version, url, sha256, minimumBuild },
    bodyJson: utf8Decode(bodyBytes),
    envelopeJson: JSON.stringify(envelope),
  };
}

export async function signEnvelope(
  pkcs8B64: string,
  keyId: number,
  context: Uint8Array,
  bodyBytes: Uint8Array,
): Promise<SignedEnvelope> {
  const sig = await signEd25519(pkcs8B64, context, bodyBytes);
  return {
    key_id: keyId,
    body: b64Encode(bodyBytes),
    sig: b64Encode(sig),
  };
}

export interface TicketClaimsInput {
  signingKeyPkcs8: string;
  keyId: number;
  deviceId: number;
  accountId: number;
  plan: string;
  exitClasses: ('overseas' | 'ai')[];
  aiAnchorNodeId: number;
  notBefore: number;
  notAfter: number;
}

export async function mintDeviceTicket(input: TicketClaimsInput): Promise<{
  ticket: string;
  claimsJson: string;
}> {
  if (
    !Number.isInteger(input.deviceId) ||
    input.deviceId <= 0 ||
    !Number.isInteger(input.accountId) ||
    input.accountId <= 0 ||
    !isValidPlan(input.plan) ||
    input.exitClasses.length === 0 ||
    input.notAfter <= input.notBefore
  ) {
    throw new Error('Invalid ticket claims input');
  }
  const claimsObj = {
    v: 1,
    key_id: input.keyId,
    device_id: input.deviceId,
    account_id: input.accountId,
    plan: input.plan,
    exit_classes: input.exitClasses,
    ai_anchor_node_id: input.aiAnchorNodeId,
    not_before: input.notBefore,
    not_after: input.notAfter,
  };
  const claimsJson = JSON.stringify(claimsObj);
  const payloadBytes = utf8Encode(claimsJson);
  const sigBytes = await signEd25519(input.signingKeyPkcs8, TICKET_SIG_DOMAIN, payloadBytes);
  const ticket = `SGT1.${b64UrlEncode(payloadBytes)}.${b64UrlEncode(sigBytes)}`;
  if (utf8Encode(ticket).byteLength > MAX_TICKET_BYTES) {
    throw new Error('Minted ticket exceeds MAX_TICKET_BYTES');
  }
  return { ticket, claimsJson };
}

export function renderRevocationSnapshot(
  seq: number,
  syncedAt: number,
  revokedDeviceIds: number[],
): string {
  const sorted = [...new Set(revokedDeviceIds)]
    .filter((id) => Number.isInteger(id) && id > 0)
    .sort((a, b) => a - b);
  const lines = [`seq ${seq}`, `synced_at ${syncedAt}`, ...sorted.map(String), `end ${sorted.length}`];
  return `${lines.join('\n')}\n`;
}
