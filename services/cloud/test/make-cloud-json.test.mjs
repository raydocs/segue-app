import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { buildCloudJson } from '../deploy/production/make-cloud-json.mjs';

function rawPublicKey() {
  const { publicKey } = crypto.generateKeyPairSync('ed25519');
  return publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
}

function keys(perClass = 2) {
  const cls = () => Array.from({ length: perClass }, (_, i) => ({ key_id: i + 1, public_key: rawPublicKey() }));
  return { catalog_public_keys: cls(), policy_public_keys: cls(), ticket_public_keys: cls() };
}

const URLS = ['https://api.alpha.net/', 'https://api.beta.org', 'https://api.gamma.io'];

describe('make-cloud-json', () => {
  it('keeps the entry order and only the fields the client reads', () => {
    const k = keys();
    const out = buildCloudJson({ apiUrls: URLS, keys: k });
    expect(out).toEqual({
      api_urls: ['https://api.alpha.net', 'https://api.beta.org', 'https://api.gamma.io'],
      catalog_public_keys: k.catalog_public_keys,
      policy_public_keys: k.policy_public_keys,
      ticket_public_keys: k.ticket_public_keys,
    });
  });

  it.each([
    ['http://api.alpha.net', /https/],
    ['https://203.0.113.5', /domain name/],
    ['https://api.primary.example', /placeholder/],
    ['https://user:pw@api.alpha.net', /credentials/],
  ])('refuses entry %s', (bad, message) => {
    expect(() => buildCloudJson({ apiUrls: [URLS[0], bad], keys: keys() })).toThrow(message);
  });

  it('refuses a private key, a missing spare, and one key used for two purposes', () => {
    const withPrivate = keys();
    withPrivate.ticket_public_keys[0].pkcs8_base64 = 'AAAA';
    expect(() => buildCloudJson({ apiUrls: URLS, keys: withPrivate })).toThrow(/private key material/);

    expect(() => buildCloudJson({ apiUrls: URLS, keys: keys(1) })).toThrow(/at least 2/);

    const shared = keys();
    shared.policy_public_keys[1].public_key = shared.catalog_public_keys[0].public_key;
    expect(() => buildCloudJson({ apiUrls: URLS, keys: shared })).toThrow(/more than one key class/);

    const short = keys();
    short.catalog_public_keys[0].public_key = Buffer.alloc(31).toString('base64');
    expect(() => buildCloudJson({ apiUrls: URLS, keys: short })).toThrow(/32 bytes/);
  });
});
