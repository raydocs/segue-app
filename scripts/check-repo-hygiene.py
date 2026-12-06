#!/usr/bin/env python3
"""Enforce public-repo hygiene rules for segue-app in CI."""

from __future__ import annotations

import ipaddress
import pathlib
import re
import subprocess
import sys

LOCAL_USER_PATH_RE = re.compile(r"/Users/(?!example[0-9]*\b)[A-Za-z0-9._-]+/")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
GPL_RE = re.compile(r"\bGNU General Public License\b|GPL-3\.0")
FORBIDDEN_REF_RE = re.compile(r"/Volumes/dev/(?:ref/apps/)?tono\b|\btono-next\b")
IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
SCRIPT_DOC_REF_RE = re.compile(r"(?<![A-Za-z0-9_./-])(docs/[A-Za-z0-9_./-]+\.(?:md|json|txt))")

RFC5737_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def is_allowed_example_ip(raw_ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return True
    if addr.is_loopback or addr.is_private or addr.is_unspecified:
        return True
    return any(addr in net for net in RFC5737_NETS)


def scan_text(rel_path: str, text: str) -> list[str]:
    errs: list[str] = []
    check_paths = rel_path.startswith(("apps/", "crates/", "services/", "scripts/", ".github/")) or rel_path in (
        "AGENTS.md",
        "README.md",
    )
    if not check_paths:
        return errs
    if "node_modules/" in rel_path or rel_path.startswith("docs/research/"):
        return errs
    # Allow self-test literals inside this checker itself
    if rel_path == "scripts/check-repo-hygiene.py":
        return errs

    for i, line in enumerate(text.splitlines(), 1):
        if LOCAL_USER_PATH_RE.search(line):
            errs.append(f"{rel_path}:{i}: local developer home path leaked")
        if FORBIDDEN_REF_RE.search(line):
            errs.append(f"{rel_path}:{i}: private reference repo path leaked")
        if PRIVATE_KEY_RE.search(line) and "Tests/" not in rel_path and "test/" not in rel_path:
            errs.append(f"{rel_path}:{i}: PEM private key material present")
        if GPL_RE.search(line):
            errs.append(f"{rel_path}:{i}: GPL license marker found in MIT/Proprietary repo")
        if rel_path.startswith("services/cloud/deploy/") and ".example" in rel_path:
            for m in IPV4_RE.finditer(line):
                if not is_allowed_example_ip(m.group(1)):
                    errs.append(f"{rel_path}:{i}: non-RFC5737 public IPv4 `{m.group(1)}` in example config")
    return errs


def check_agents_contract(repo_root: pathlib.Path, tracked: list[str], text: str) -> list[str]:
    errs: list[str] = []
    if ".bees/rules.md" in tracked:
        errs.append(".bees/rules.md: must not be tracked in git (use compact AGENTS.md)")
    if len(text.encode("utf-8")) > 2048:
        errs.append(f"AGENTS.md: exceeds 2048-byte bloat cap ({len(text.encode('utf-8'))} bytes)")
    for ref in re.findall(r"`((?:docs/|README\.md|services/|apps/|crates/)[^`\s]+)`", text):
        if "<" in ref or "*" in ref or not ref.endswith((".md", ".json")):
            continue
        if not (repo_root / ref).exists():
            errs.append(f"AGENTS.md: broken referenced doc path `{ref}`")
    return errs


def check_script_doc_refs(repo_root: pathlib.Path, rel_path: str, text: str) -> list[str]:
    if rel_path == "scripts/check-repo-hygiene.py" or rel_path.startswith("scripts/tests/"):
        return []
    if not rel_path.startswith((".github/", "scripts/")):
        return []
    errs: list[str] = []
    for i, line in enumerate(text.splitlines(), 1):
        for ref in SCRIPT_DOC_REF_RE.findall(line):
            if not (repo_root / ref).exists():
                errs.append(f"{rel_path}:{i}: broken doc reference `{ref}`")
    return errs


def run_self_test() -> None:
    assert scan_text("apps/macos/Sources/Foo.swift", 'let p = "/Users/alice/dev"')
    assert scan_text("services/cloud/deploy/relay.example.json", '{"server":"8.8.8.8:443"}')
    assert scan_text("crates/segue-client/src/lib.rs", "// /Volumes/dev/tono")
    assert not scan_text("apps/macos/Tests/FooTests.swift", 'let p = "/Users/example"')
    assert not scan_text("services/cloud/deploy/relay.example.json", '{"server":"198.51.100.10:443"}')
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    assert any("2048-byte bloat cap" in e for e in check_agents_contract(repo_root, [], "x" * 2049))
    assert any("broken referenced doc path" in e for e in check_agents_contract(repo_root, [], "see `docs/does-not-exist-xyz.md`"))
    assert any("must not be tracked" in e for e in check_agents_contract(repo_root, [".bees/rules.md"], "# ok"))
    assert any("broken doc reference" in e for e in check_script_doc_refs(repo_root, ".github/workflows/ci.yml", 'cat docs/does-not-exist-xyz.md'))


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        run_self_test()
        print("check-repo-hygiene self-test: OK")
        return 0

    repo_root = pathlib.Path(__file__).resolve().parents[1]
    tracked = subprocess.check_output(["git", "-C", str(repo_root), "ls-files"], text=True).splitlines()
    errs: list[str] = []
    for rel in tracked:
        p = repo_root / rel
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        errs.extend(scan_text(rel, text))
        errs.extend(check_script_doc_refs(repo_root, rel, text))
        if rel == "AGENTS.md":
            errs.extend(check_agents_contract(repo_root, tracked, text))

    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 1
    print("check-repo-hygiene: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
