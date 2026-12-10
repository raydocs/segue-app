#!/usr/bin/env node
// Builds the production cloud.json that is sealed into the macOS app (and the
// Windows app, which reads the same file) from the three entry URLs and the
// public keys written by keygen-offline.sh. Public keys only: the script
// refuses input that carries private key material.
//
//   node make-cloud-json.mjs --values values.env --keys public-keys.json --out cloud.json
//   node make-cloud-json.mjs --api-url https://a --api-url https://b --keys k.json
//
// Plain Node, no dependencies, so it runs on the operator's laptop.

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const KEY_CLASSES = ['catalog_public_keys', 'policy_public_keys', 'ticket_public_keys'];
const PLACEHOLDER_SUFFIXES = ['.example', '.test', '.invalid', '.localhost', '.local'];

export function parseValuesEnv(text) {
  const out = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === '' || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if (!value.startsWith('"') && !value.startsWith("'")) {
      value = value.replace(/\s+#.*$/, '');
    }
    if (
      value.length >= 2 &&
      ((value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'")))
    ) {
      value = value.slice(1, -1);
    }
    out[key] = value;
  }
  return out;
}

function isPlaceholderHost(host) {
  return (
    host === 'localhost' ||
    PLACEHOLDER_SUFFIXES.some((s) => host === s.slice(1) || host.endsWith(s))
  );
}

export function normalizeApiUrl(raw, { allowPlaceholder = false } = {}) {
  const trimmed = String(raw ?? '').trim();
  let url;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error(`api url is not a URL: ${JSON.stringify(trimmed)}`);
  }
  if (url.protocol !== 'https:') {
    throw new Error(`api url must use https://: ${trimmed}`);
  }
  if (url.username || url.password || url.search || url.hash || trimmed.includes('@')) {
    throw new Error(`api url must not carry credentials, a query or a fragment: ${trimmed}`);
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(host) !== 0) {
    throw new Error(`api url must use a domain name, not an IP address: ${trimmed}`);
  }
  if (!allowPlaceholder && isPlaceholderHost(host)) {
    throw new Error(`api url still points at a placeholder or local host: ${trimmed}`);
  }
  const pathname = url.pathname.replace(/\/+$/, '');
  return `https://${url.host.toLowerCase()}${pathname}`;
}

function assertNoPrivateMaterial(value, where) {
  if (Array.isArray(value)) {
    value.forEach((v, i) => assertNoPrivateMaterial(v, `${where}[${i}]`));
    return;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (/pkcs8|private|secret/i.test(k)) {
        throw new Error(`${where}.${k} looks like private key material; cloud.json takes public keys only`);
      }
      assertNoPrivateMaterial(v, `${where}.${k}`);
    }
  }
}

export function validatePublicKeys(obj, { minPerClass = 2 } = {}) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error('public keys file must be a JSON object');
  }
  assertNoPrivateMaterial(obj, 'keys');
  const out = {};
  for (const cls of KEY_CLASSES) {
    const list = obj[cls];
    if (!Array.isArray(list)) {
      throw new Error(`keys.${cls} must be an array`);
    }
    if (list.length < minPerClass) {
      throw new Error(
        `keys.${cls} has ${list.length} key(s); ship at least ${minPerClass} (one in use, one offline spare)`,
      );
    }
    const seenIds = new Set();
    const seenKeys = new Set();
    out[cls] = list.map((entry, idx) => {
      const where = `keys.${cls}[${idx}]`;
      if (!entry || typeof entry !== 'object') throw new Error(`${where} must be an object`);
      const extra = Object.keys(entry).filter((k) => k !== 'key_id' && k !== 'public_key');
      if (extra.length > 0) throw new Error(`${where} has unexpected fields: ${extra.join(', ')}`);
      const id = entry.key_id;
      if (!Number.isInteger(id) || id < 0 || id > 0xffffffff) {
        throw new Error(`${where}.key_id must be an integer between 0 and 4294967295`);
      }
      if (seenIds.has(id)) throw new Error(`${where}.key_id ${id} is duplicated`);
      seenIds.add(id);
      const pk = typeof entry.public_key === 'string' ? entry.public_key.trim() : '';
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(pk) || Buffer.from(pk, 'base64').length !== 32) {
        throw new Error(`${where}.public_key must be a base64 raw Ed25519 public key (32 bytes)`);
      }
      if (seenKeys.has(pk)) throw new Error(`${where}.public_key repeats another key in ${cls}`);
      seenKeys.add(pk);
      return { key_id: id, public_key: pk };
    });
  }
  // A key must never be trusted for two purposes.
  const all = KEY_CLASSES.flatMap((cls) => out[cls].map((k) => k.public_key));
  if (new Set(all).size !== all.length) {
    throw new Error('the same public key appears in more than one key class');
  }
  return out;
}

export function buildCloudJson({ apiUrls, keys, allowPlaceholder = false, minKeysPerClass = 2 }) {
  if (!Array.isArray(apiUrls) || apiUrls.length === 0) {
    throw new Error('at least one api url is required');
  }
  const urls = [];
  for (const raw of apiUrls) {
    const u = normalizeApiUrl(raw, { allowPlaceholder });
    if (urls.includes(u)) throw new Error(`api url listed twice: ${u}`);
    urls.push(u);
  }
  const checked = validatePublicKeys(keys, { minPerClass: minKeysPerClass });
  return {
    api_urls: urls,
    catalog_public_keys: checked.catalog_public_keys,
    policy_public_keys: checked.policy_public_keys,
    ticket_public_keys: checked.ticket_public_keys,
  };
}

function usage() {
  return [
    'Usage: make-cloud-json.mjs --keys <public-keys.json> (--values <values.env> | --api-url <url> ...)',
    '                           [--out <cloud.json>] [--allow-placeholder] [--min-keys <n>]',
    '',
    'Entry order is DOMAIN_A, DOMAIN_B, DOMAIN_C from values.env, or the --api-url order.',
  ].join('\n');
}

function main(argv) {
  const apiUrls = [];
  let valuesPath = '';
  let keysPath = '';
  let outPath = '';
  let allowPlaceholder = false;
  let minKeysPerClass = 2;
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    const val = argv[i + 1];
    if (flag === '--api-url' && val) {
      apiUrls.push(val);
      i += 1;
    } else if (flag === '--values' && val) {
      valuesPath = val;
      i += 1;
    } else if (flag === '--keys' && val) {
      keysPath = val;
      i += 1;
    } else if (flag === '--out' && val) {
      outPath = val;
      i += 1;
    } else if (flag === '--min-keys' && val) {
      minKeysPerClass = Number(val);
      i += 1;
    } else if (flag === '--allow-placeholder') {
      allowPlaceholder = true;
    } else {
      throw new Error(usage());
    }
  }
  if (!keysPath) throw new Error(usage());
  if (apiUrls.length === 0) {
    if (!valuesPath) throw new Error(usage());
    const values = parseValuesEnv(fs.readFileSync(valuesPath, 'utf8'));
    for (const name of ['DOMAIN_A', 'DOMAIN_B', 'DOMAIN_C']) {
      if (!values[name]) throw new Error(`${valuesPath}: ${name} is empty`);
      apiUrls.push(`https://${values[name]}`);
    }
  }
  const keys = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
  const cloud = buildCloudJson({ apiUrls, keys, allowPlaceholder, minKeysPerClass });
  const text = `${JSON.stringify(cloud, null, 2)}\n`;
  if (outPath) {
    fs.writeFileSync(outPath, text);
    console.error(`wrote ${path.resolve(outPath)} (${cloud.api_urls.join(', ')})`);
  } else {
    process.stdout.write(text);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
