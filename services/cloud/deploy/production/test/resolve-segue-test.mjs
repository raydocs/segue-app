// test/smoke.sh only: Node resolves *.segue.test to this host, as curl's
// --resolve does, so scripts/release/feed.mjs can reach the local entries.
import dns from 'node:dns';

const lookup = dns.lookup;
dns.lookup = function (host, options, callback) {
  if (typeof host === 'string' && host.endsWith('.segue.test')) {
    const cb = typeof options === 'function' ? options : callback;
    const all = typeof options === 'object' && options?.all;
    process.nextTick(() => (all ? cb(null, [{ address: '127.0.0.1', family: 4 }]) : cb(null, '127.0.0.1', 4)));
    return;
  }
  return lookup.call(this, host, options, callback);
};
