#!/usr/bin/env python3
"""Writes the fixture the matrix's -BundleDir rows need, with a real kernel.

    python make-bundle.py <folder with segue-kernel.exe and segue-relay.exe> <out folder>

<out>\\cloud.json          the keys; package it into the setup
<out>\\install-bundle.json the request the service installs
<out>\\install-bundle-2.json  the same with policy version 2
<out>\\relay.json          the relay the matrix starts, stops and starts again
Every key is made here for this run.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

RELAY, METRICS, HOME = 7443, 7444, 18081
AI_NAME = "ailock-fixture.example.com"
# The matrix's $AiIp too: the relay knows only the signed policy's AI list, not
# the one built into the kernel, and sends nothing else to the Home line.
AI_CIDRS = ["160.79.104.0/23", "198.51.100.0/24"]


def main():
    tools, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)

    def run(tool, *words):
        return subprocess.run([str(tools / tool), *map(str, words)], check=True,
                              stdout=subprocess.PIPE, text=True).stdout.strip()

    policy_key, relay_key = out / "policy.key", out / "relay.key"
    policy_public = run("segue-kernel.exe", "policy-keygen", policy_key)
    relay_public = run("segue-relay.exe", "keygen", relay_key)

    def policy(version):
        body = out / "policy-body.json"
        # The client admits only canonical JSON: sorted keys, no spaces.
        body.write_text(json.dumps({
            "version": version, "expires_at": 4000000000, "ai_domains": [AI_NAME],
            "ai_cidrs": AI_CIDRS, "default": {"type": "direct"},
        }, sort_keys=True, separators=(",", ":")), encoding="ascii", newline="\n")
        return run("segue-kernel.exe", "sign-bundle", "--key", policy_key, "--key-id", 1, body)

    signed = policy(1)
    (out / "policy.bundle").write_text(signed, encoding="ascii")
    ticket = run("segue-relay.exe", "issue-ticket", "--key", relay_key, "--key-id", 1,
                 "--device", 7, "--classes", "ai,overseas", "--ttl", 86400)

    def key(public):
        return [{"key_id": 1, "public_key": public}]

    kernel = {
        "listen": "127.0.0.1:18080",
        "outbounds": {"direct": {"protocol": "freedom"}},
        "policy": {"ai_route": "ai"},
        "exits": [{"name": "lab", "carrier": "direct", "relay": f"127.0.0.1:{RELAY}", "node_id": 1}],
        "segue": {"ai": {"exit_class": "ai", "role": "home"}},
        "control": {"listen": "127.0.0.1:0", "token_file": "control.json"},
        "dns": {"domestic": ["223.5.5.5:53", "119.29.29.29:53"], "fake_ip_state": "fakeip.state"},
        "tun": {},
        "sniff": {"timeout_ms": 300, "max_bytes": 16384},
    }

    def install(policy_bundle):
        return {"version": 1, "kind": "install_bundle", "install_bundle": {
            "schemaVersion": 1, "kernel_config_json": json.dumps(kernel), "policy_bundle_json": policy_bundle,
            "device_ticket": ticket, "ai_lock_extra_text": f"suffix {AI_NAME}\n" + "".join(f"cidr {c}\n" for c in AI_CIDRS),
        }}

    documents = {
        "cloud.json": {
            "api_urls": ["https://cloud.example.test"], "catalog_public_keys": key(policy_public),
            "policy_public_keys": key(policy_public), "ticket_public_keys": key(relay_public),
        },
        "install-bundle.json": install(signed),
        "install-bundle-2.json": install(policy(2)),
        "relay.json": {
            "listen": f"127.0.0.1:{RELAY}", "node_id": 1, "metrics_listen": f"127.0.0.1:{METRICS}",
            "ticket_keys": key(relay_public),
            "policy": {"public_keys": key(policy_public), "bundle": str(out.resolve() / "policy.bundle")},
            "home_lines": [{"id": "lab", "server": f"127.0.0.1:{HOME}", "isp": "lab"}],
        },
    }
    for name, value in documents.items():
        (out / name).write_text(json.dumps(value), encoding="utf-8")
    shutil.copy(tools / "segue-relay.exe", out)


if __name__ == "__main__":
    main()
