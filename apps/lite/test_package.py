import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class PrivateBuild(unittest.TestCase):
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
            subprocess.run([sys.executable, script, 'profiles', profile, root / 'out'], check=True)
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
                self.assertEqual([r.get('rule_set') for r in rules[2:]], ['cn'] if mode == 'smart' else [])
                self.assertEqual(data['inbounds'][0]['type'], 'tun')
                self.assertTrue(data['inbounds'][0]['strict_route'])
                if os.environ.get('LITE_CHECK_DIR'):
                    engine = Path(os.environ['LITE_CHECK_DIR']).resolve()
                    binary = engine / ('sing-box.exe' if os.name == 'nt' else 'sing-box')
                    subprocess.run([binary, 'check', '-D', engine, '-c', path], check=True)
