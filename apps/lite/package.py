"""Build personal, offline desktop bundles. Never publish the output."""

import argparse
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VERSION = '1.14.10'
PINS = {
    'windows-amd64.zip': 'd7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77',
    'linux-amd64.tar.gz': '735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef',
    'geoip-cn.srs': 'd6e50145ad38551756968453daa4477a4b8446870db93d4720fe1a2e5a390592',
    'wintun.zip': '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51',
    'COPYING': '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986',
}


def verified(cache, name):
    payload = (cache / name).read_bytes()
    if hashlib.sha256(payload).hexdigest() != PINS[name]:
        raise ValueError(f'Unexpected checksum: {name}')
    return payload


def profiles(source, stage):
    data = json.loads(source.read_text())
    tun, = data['inbounds']
    node, = data['outbounds']
    if tun['type'] != 'tun' or node['type'] != 'vless' or not tun['auto_route']:
        raise ValueError('Expected one auto-routing TUN and one VLESS outbound')
    # Only consume connection parameters. Never promote an imported config to admin.
    dns, = data['dns']['servers']
    tls = node['tls']
    reality = tls['reality']
    data = {
        'log': {'level': 'warn'},
        'dns': {'strategy': 'ipv4_only', 'servers': [
            {'type': 'https', 'server': str(ipaddress.IPv4Address(dns['server'])), 'detour': 'node'}
        ]},
        'inbounds': [{'type': 'tun', 'interface_name': 'SegueLite', 'stack': 'mixed',
                      'address': ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'], 'mtu': 1400,
                      'auto_route': True, 'strict_route': True}],
        'outbounds': [{
            'type': 'vless', 'tag': 'node', 'flow': 'xtls-rprx-vision',
            'server': str(ipaddress.IPv4Address(node['server'])), 'server_port': node['server_port'],
            'uuid': node['uuid'],
            'tls': {'enabled': True, 'server_name': tls['server_name'],
                    'utls': {'enabled': True, 'fingerprint': 'chrome'},
                    'reality': {'enabled': True, 'public_key': reality['public_key'],
                                'short_id': reality['short_id']}},
        }, {'type': 'direct', 'tag': 'local'}],
    }
    rules = [{'port': 53, 'action': 'hijack-dns'}, {'ip_is_private': True, 'outbound': 'local'}]
    data['route'] = {'auto_detect_interface': True, 'rules': rules, 'final': 'node'}
    (stage / 'global.json').write_text(json.dumps(data))
    data['route']['rule_set'] = [
        {'tag': 'cn', 'type': 'local', 'format': 'binary', 'path': 'geoip-cn.srs'}
    ]
    rules.append({'rule_set': 'cn', 'outbound': 'local'})
    (stage / 'smart.json').write_text(json.dumps(data))


def unpack_engine(stage, cache, target):
    if target == 'windows':
        with zipfile.ZipFile(io.BytesIO(verified(cache, 'windows-amd64.zip'))) as archive:
            for name in ['sing-box.exe', 'libcronet.dll', 'LICENSE']:
                (stage / name).write_bytes(archive.read(f'sing-box-{VERSION}-windows-amd64/{name}'))
        return
    with tarfile.open(fileobj=io.BytesIO(verified(cache, 'linux-amd64.tar.gz'))) as archive:
        for name in ['sing-box', 'libcronet.so', 'LICENSE']:
            with archive.extractfile(f'sing-box-{VERSION}-linux-amd64/{name}') as f:
                (stage / name).write_bytes(f.read())
    (stage / 'sing-box').chmod(0o755)


def ubuntu(stage, cache, output):
    root = stage.parents[2]
    for src, dst in [('control', 'DEBIAN/control'), ('launch', 'usr/bin/segue-lite'),
                     ('segue-lite.desktop', 'usr/share/applications/segue-lite.desktop'),
                     ('../../assets/icon/segue.svg', 'usr/share/icons/hicolor/scalable/apps/segue-lite.svg')]:
        path = root / dst
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HERE / src, path)
        path.chmod(0o755 if src == 'launch' else 0o644)
    for directory in root.rglob('*'):
        if directory.is_dir():
            directory.chmod(0o755)
    root.chmod(0o755)
    subprocess.run(['dpkg-deb', '--root-owner-group', '-Zgzip', '--build', root,
                    output / 'Segue-Lite-Ubuntu-amd64.deb'], check=True)


def windows(stage, cache, output):
    with zipfile.ZipFile(io.BytesIO(verified(cache, 'wintun.zip'))) as archive:
        (stage / 'wintun.dll').write_bytes(archive.read('wintun/bin/amd64/wintun.dll'))
        (stage / 'Wintun-LICENSE.txt').write_bytes(archive.read('wintun/LICENSE.txt'))
    subprocess.run(['makensis', '-V2', '-NOCD', f'-DOUTPUT={output / "Segue-Lite-Win10-x64.exe"}',
                    HERE / 'launch.nsi'], cwd=stage, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=['ubuntu', 'windows', 'profiles'])
    parser.add_argument('profile', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--cache', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    output = args.output.resolve()
    if output.is_relative_to(ROOT) or args.profile.resolve().is_relative_to(ROOT):
        parser.error('Keep private profiles and output outside the checkout')
    output.mkdir(mode=0o700)
    if args.target == 'profiles':
        profiles(args.profile, output)
        return
    if not args.cache:
        parser.error('Supply --cache with verified release archives')
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / 'deb/usr/lib/segue-lite'
        stage.mkdir(parents=True)
        profiles(args.profile, stage)
        unpack_engine(stage, args.cache, args.target)
        for name in ['COPYING', 'geoip-cn.srs']:
            (stage / name).write_bytes(verified(args.cache, name))
        shutil.copyfile(HERE / 'NOTICE', stage / 'NOTICE')
        build = ubuntu if args.target == 'ubuntu' else windows
        build(stage, args.cache, output)


if __name__ == '__main__':
    main()
