import fs from 'node:fs';
import { buildCloudJson, KEY_CLASSES } from '../../services/cloud/deploy/production/make-cloud-json.mjs';

const mode = process.argv[2];
const read = path => JSON.parse(fs.readFileSync(path, 'utf8'));
const fixtures = read('../../crates/segue-client/vectors/cloud/keys.json');
const labKeys = Object.fromEntries(KEY_CLASSES.map(name => [name, fixtures[name]]));
let config;
if (mode === 'debug') {
  config = { api_urls: ['http://127.0.0.1:18764'], ...labKeys };
} else {
  if (mode !== 'release' || !process.env.SEGUE_CLOUD_JSON) {
    throw Error('Release requires the trusted SEGUE_CLOUD_JSON file');
  }
  const { api_urls, ...keys } = read(process.env.SEGUE_CLOUD_JSON);
  config = buildCloudJson({ apiUrls: api_urls, keys });
  const synthetic = new Set(Object.values(labKeys).flat().map(k => k.public_key));
  for (const { public_key } of KEY_CLASSES.flatMap(name => config[name])) {
    if (Buffer.from(public_key, 'base64').toString('base64') !== public_key) {
      throw Error('Release requires canonical base64 public keys');
    }
    if (synthetic.has(public_key)) throw Error('Release cannot trust lab keys');
  }
}
fs.mkdirSync(`build/cloud/${mode}`, { recursive: true });
fs.writeFileSync(`build/cloud/${mode}/cloud.json`, JSON.stringify(config));
