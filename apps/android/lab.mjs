// Run after pnpm --dir ../../services/cloud build:node. No SMTP, disk database or public listener.
import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createWorkerHandler } from '../../services/cloud/dist-node/src/index.js';
import { createSqliteD1 } from '../../services/cloud/dist-node/server/sqlite-d1.js';
import { CATALOG_SIG_CONTEXT, POLICY_SIG_CONTEXT, signEnvelope } from '../../services/cloud/dist-node/src/contracts.js';
import { canonicalJson } from '../../services/cloud/dist-node/src/crypto.js';

const fixture = name => JSON.parse(readFileSync(new URL(`../../crates/segue-client/vectors/cloud/${name}.json`, import.meta.url)));
const keys = fixture('keys');
// Match export-contract-fixtures.ts. These public test vectors have no production authority.
function signer(kind) {
  const seed = createHash('sha256').update(`segue-cloud-contract-${kind}-v1`).digest();
  return Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]).toString('base64');
}
const nonce = () => randomBytes(32).toString('hex');
const env = {
  DB: createSqliteD1(fileURLToPath(new URL('../../services/cloud/migrations', import.meta.url))),
  JWT_SECRET: nonce(), OTP_HMAC_SECRET: nonce(), OPS_AUTH_TOKEN: nonce(), RELAY_SYNC_TOKEN: nonce(),
  TICKET_SIGNING_KEY_PKCS8: signer('ticket'), TICKET_KEY_ID: '1',
  ...Object.fromEntries(['catalog','policy','ticket'].map(k =>
    [`${k.toUpperCase()}_PUBLIC_KEYS_JSON`, JSON.stringify(keys[`${k}_public_keys`])])),
};
const worker = createWorkerHandler({ sendMail: async ({code}) => console.log(`Test inbox: ${code}`) });
const call = (path, options) => worker.fetch(new Request(`https://lab.example/api/v1/${path}`, options), env,
  { waitUntil() {}, passThroughOnException() {} });
async function publish(path, body) {
  const res = await call(`ops/${path}`, { method: path.endsWith('preview') ? 'POST' : 'PUT',
    headers: { Authorization: `Bearer ${env.OPS_AUTH_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body) });
  if (!res.ok) throw Error(`${path}: ${await res.text()}`);
  return res.json();
}
await publish('users', {email:'android@segue.example', status:'active', plan:'beta', device_limit:5});
const now = Math.floor(Date.now()/1000);
const catalog = JSON.parse(Buffer.from(fixture('catalog.envelope').body, 'base64'));
catalog.revision = now;
catalog.issued_at = now - 1;
catalog.expires_at = now + 86400;
const first = catalog.nodes[0];
delete first.fallbacks;
first.name = 'lab-west';
first.outbound.streamSettings.realitySettings.publicKey = createHash('sha256').update('lab').digest('base64url');
catalog.nodes.push({...first, name:'lab-east', id:8, node_id:8, region:'jp', egress_group:'jp-east'});
await publish('catalog', await signEnvelope(signer('catalog'), 1, CATALOG_SIG_CONTEXT, Buffer.from(canonicalJson(catalog))));
const preview = await publish('policy/preview', {ttl_hours:24, rules:[], default:{type:'proxy',outbound:'overseas'}, chnroute:[]});
const policy = JSON.parse(preview.body_json);
policy.version = now;
await publish('policy', await signEnvelope(signer('policy'), 1, POLICY_SIG_CONTEXT, Buffer.from(canonicalJson(policy))));

createServer(async (req, res) => {
  if (!/^\/api\/v1\/(bootstrap|auth\/(email\/(start|verify)|refresh|logout))$/.test(req.url)) return res.writeHead(404).end();
  try {
    let body = '';
    for await (const chunk of req) {
      body += chunk;
      if (body.length > 65536) return res.writeHead(413).end();
    }
    const result = await call(req.url.slice(8), {method:req.method, headers:req.headers, body:body || undefined});
    res.writeHead(result.status, Object.fromEntries(result.headers)).end(await result.text());
  } catch { res.writeHead(500).end(); }
}).listen(18764, '127.0.0.1', () => console.log('Segue lab ready. Only android@segue.example receives codes.'));
