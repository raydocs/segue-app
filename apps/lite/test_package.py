import base64
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


class PrivateBuild(unittest.TestCase):
    @unittest.skipUnless(os.name == 'posix' and shutil.which('flock') and shutil.which('timeout'), 'Ubuntu launcher')
    def test_connect(self):
        import fcntl
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = Path(__file__).with_name('connect').read_text()
            script = script.replace('/usr/lib/segue-lite', tmp).replace('/run/segue-lite.lock', 'lock')
            script = script.replace('/usr/bin/', '')
            (root / 'probe.ip').write_text('192.0.2.1')
            (root / 'probe.url').write_text('primary')
            (root / 'backup.url').write_text('backup')
            engine = root / 'sing-box'
            engine.write_text('''#!/bin/sh
echo "$*" >> calls
case "$*" in
    *primary) exit 1 ;;
    *backup) echo "ip=$EXIT_IP" ;;
    check*) test -f smart.json ;;
esac
''')
            engine.chmod(0o700)

            def run(mode, ip='192.0.2.1'):
                return subprocess.run(['sh', '-c', script, 'connect', mode], capture_output=True,
                                      env=dict(os.environ, EXIT_IP=ip)).returncode

            with (root / 'lock').open('w') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                self.assertEqual(run('smart'), 75)
                self.assertFalse((root / 'calls').exists())
            self.assertEqual(run('smart', '192.0.2.10'), 69)
            self.assertEqual(run('check'), 0)
            self.assertEqual(run('smart'), 78)
            self.assertNotIn('run -c', (root / 'calls').read_text())
            self.assertEqual(run('global'), 0)
            (root / 'smart.json').touch()
            self.assertEqual(run('smart'), 0)
            self.assertEqual((root / 'calls').read_text().splitlines()[-1], 'run -c smart.json')

    def test_profile_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / 'personal.json'
            profile.write_text(json.dumps({
                'experimental': {'clash_api': {'external_controller': 'localhost:9090'}},
                'inbounds': [{'type': 'tun', 'auto_route': True}],
                'outbounds': [{'type': 'vless', 'tag': 'node', 'server': '192.0.2.1',
                               'server_port': 8443, 'uuid': '00000000-0000-4000-8000-000000000000',
                               'tls': {'server_name': 'node.example', 'certificate_path': 'ignored',
                                       'reality': {'short_id': 'abcd', 'public_key': base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip('=')}}}],
                'route': {'final': 'node', 'rules': [{'port': 53, 'action': 'hijack-dns'}]},
                'dns': {'servers': [{'type': 'https', 'server': '192.0.2.2', 'detour': 'node'}]},
            }))
            script = Path(__file__).with_name('package.py')
            command = [sys.executable, script, 'profiles', profile, root / 'out', '--domestic-dns', '192.0.2.3',
                       '--backup-trace', '192.0.2.4']
            subprocess.run(command, check=True)
            self.assertEqual((root / 'out' / 'backup.url').read_text(), 'https://192.0.2.4/cdn-cgi/trace')
            probe = root / 'out' / 'probe.json'
            self.assertTrue(probe.is_file(), 'Need an outbound-only check before activating TUN')
            self.assertEqual(set(json.loads(probe.read_text())), {'log', 'outbounds'})
            self.assertEqual((root / 'out' / 'probe.url').read_text(), 'https://192.0.2.2/cdn-cgi/trace')
            for mode in ['smart', 'global']:
                path = root / 'out' / f'{mode}.json'
                if os.name == 'posix':
                    self.assertEqual(path.stat().st_mode & 0o077, 0)
                data = json.loads(path.read_text())
                self.assertNotIn('experimental', data)
                self.assertNotIn('certificate_path', data['outbounds'][0]['tls'])
                self.assertEqual(data['route']['final'], 'node')
                self.assertEqual(data['dns']['servers'][0]['detour'], 'node')
                rules = data['route']['rules']
                self.assertEqual(rules[0]['action'], 'hijack-dns')
                self.assertTrue(rules[1]['ip_is_private'])
                self.assertFalse(any('domain_regex' in r or 'domain_suffix' in r for r in rules))
                self.assertEqual(json.loads(probe.read_text())['outbounds'], data['outbounds'][:1])
                self.assertEqual(data['dns']['final'], 'remote')
                lan = data['dns']['rules'][0]
                self.assertEqual(lan['server'], 'system')
                self.assertIn('localhost', lan['domain_suffix'])
                self.assertIn('168.192.in-addr.arpa', lan['domain_suffix'])
                self.assertIn('31.172.in-addr.arpa', lan['domain_suffix'])
                self.assertNotIn('32.172.in-addr.arpa', lan['domain_suffix'])
                self.assertIn('d.f.ip6.arpa', lan['domain_suffix'])
                self.assertTrue(any(re.fullmatch(pattern, 'printer') for pattern in lan['domain_regex']))
                self.assertFalse(any(re.fullmatch(pattern, 'printer.example') for pattern in lan['domain_regex']))
                if mode == 'smart':
                    self.assertTrue(data['dns']['reverse_mapping'])
                    self.assertEqual(rules[2]['action'], 'sniff')
                    self.assertEqual([(r['rule_set'], r['outbound']) for r in rules if 'rule_set' in r],
                                     [('overseas', 'node'), ('domestic', 'local'), ('cn', 'local')])
                    self.assertEqual([(r['rule_set'], r['server']) for r in data['dns']['rules'] if 'rule_set' in r],
                                     [('overseas', 'remote'), ('domestic', 'domestic')])
                    self.assertNotIn('detour', data['dns']['servers'][-1])
                else:
                    self.assertNotIn('rule_set', data['route'])
                    self.assertEqual([s['tag'] for s in data['dns']['servers']], ['remote', 'system'])
                    self.assertNotIn('domestic', json.dumps(data))
                self.assertEqual(data['inbounds'][0]['type'], 'tun')
                self.assertTrue(data['inbounds'][0]['strict_route'])
                self.assertEqual(data['inbounds'][0]['route_exclude_address'], ['192.0.2.1/32'])
                if os.environ.get('LITE_CHECK_DIR'):
                    engine = Path(os.environ['LITE_CHECK_DIR']).resolve()
                    binary = engine / ('sing-box.exe' if os.name == 'nt' else 'sing-box')
                    subprocess.run([binary, 'check', '-D', engine, '-c', path], check=True)
