#!/usr/bin/env python3
"""Stage, compile, and emit release metadata for the Segue Windows NSIS installer.

Two-step signing workflow (used identically for dev test-certificate builds and
Azure Artifact Signing builds in GitHub Actions):

  1. `package.py stage ...`
     Verifies wintun.dll 0.14.1 (fetching the official WireGuard archive when
     --wintun-dll is omitted), validates ai-lock.txt, copies all binaries into
     `<stage-dir>/payload/{bin,app}`, compiles `<stage-dir>/uninstall.exe` via
     `makensis`, and writes `<stage-dir>/sign-inner.txt` (the 6 Segue `.exe`
     files to Authenticode-sign; `wintun.dll` is never re-signed).
  2. Sign the 6 paths in `<stage-dir>/sign-inner.txt` (via `sign-dev.ps1` or
     `azure/artifact-signing-action@v2`).
  3. `package.py pack ...`
     Re-verifies that `wintun.dll` still matches 0.14.1 amd64 SHA-256, then
     compiles `segue.nsi` into `SegueSetup-<version>-<build>.exe`.
  4. Sign `SegueSetup-<version>-<build>.exe` with the same certificate, verify
     all signatures with `verify-signatures.ps1`, and run `package.py manifest`
     on the final signed setup `.exe` to produce `release.json` for
     `ops publish-release --platform windows`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile

WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
WINTUN_ZIP_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
WINTUN_DLL_MEMBER = "wintun/bin/amd64/wintun.dll"
WINTUN_DLL_SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

SERVICE_EXES = ("SegueService.exe", "SegueRelease.exe", "segue-update.exe")
BUILD_RE = re.compile(r"^[1-9][0-9]{0,17}$")
SEMVER_RE = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)(?:[-+][A-Za-z0-9._-]+)?$")

INSTALLER_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = INSTALLER_DIR.parents[2]
# Written by the UI crate's build.rs from the placeholder icon drawing, so
# build the UI before staging.
APP_ICON = REPO_ROOT / "apps" / "windows" / "ui" / "src-tauri" / "icons" / "icon.ico"
DEFAULT_AI_LOCK = REPO_ROOT / "apps" / "macos" / "Tests" / "SegueAILayerTests" / "Fixtures" / "ai-lock.txt"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def vi_version(version: str, build: int) -> str:
    m = SEMVER_RE.match(version)
    if not m:
        raise ValueError(f"version must start with MAJOR.MINOR.PATCH, got {version!r}")
    major, minor, patch = (min(int(m.group(i)), 65535) for i in (1, 2, 3))
    fourth = min(build, 65535)
    return f"{major}.{minor}.{patch}.{fourth}"


def validate_build_and_version(build_str: str, version: str) -> tuple[int, str]:
    if not BUILD_RE.match(build_str):
        raise ValueError(f"build must be a positive integer without leading zeros, got {build_str!r}")
    build = int(build_str)
    vi = vi_version(version, build)
    return build, vi


def validate_ai_lock(path: pathlib.Path) -> tuple[int, int]:
    if not path.is_file():
        raise FileNotFoundError(f"ai-lock.txt not found: {path}")
    suffixes = 0
    cidrs = 0
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or parts[0] not in ("suffix", "cidr"):
            raise ValueError(f"malformed ai-lock.txt line in {path}: {raw!r}")
        if parts[0] == "suffix":
            suffixes += 1
        else:
            cidrs += 1
    if suffixes < 42 or cidrs < 3:
        raise ValueError(
            f"ai-lock.txt at {path} has too few entries (suffixes={suffixes}, cidrs={cidrs}; expected >=42 and >=3)"
        )
    return suffixes, cidrs


def validate_cloud_json(path: pathlib.Path, *, release: bool = False) -> dict[str, object]:
    if not path.is_file():
        raise FileNotFoundError(f"cloud.json not found: {path}")
    raw = path.read_text(encoding="utf-8")
    if len(raw.encode("utf-8")) > 256 * 1024:
        raise ValueError(f"cloud.json exceeds 256 KiB: {path}")
    lowered = raw.lower()
    for secret_marker in ("pkcs8", "private_key", "-----begin"):
        if secret_marker in lowered:
            raise ValueError(f"cloud.json must not contain private key material ({secret_marker}): {path}")
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError(f"cloud.json must be a JSON object: {path}")

    allow_loopback = doc.get("allow_insecure_loopback") is True
    if release and allow_loopback:
        raise ValueError("release cloud.json must not enable allow_insecure_loopback")

    urls: list[str] = []
    api_urls = doc.get("api_urls")
    if api_urls is not None:
        if not isinstance(api_urls, list) or not all(isinstance(u, str) for u in api_urls):
            raise ValueError("cloud.json api_urls must be a list of strings")
        urls.extend(u.strip() for u in api_urls)
    base_url = doc.get("base_url")
    if base_url is not None:
        if not isinstance(base_url, str):
            raise ValueError("cloud.json base_url must be a string")
        urls.append(base_url.strip())
    if not urls:
        raise ValueError("cloud.json must provide at least one URL in api_urls or base_url")

    for u in urls:
        parsed = urllib.parse.urlsplit(u)
        host = (parsed.hostname or "").lower()
        if not host or "@" in u or "#" in u or parsed.query:
            raise ValueError(f"invalid cloud endpoint URL in cloud.json: {u!r}")
        is_loopback = host in ("127.0.0.1", "::1", "localhost")
        if parsed.scheme == "https":
            pass
        elif parsed.scheme == "http" and is_loopback and allow_loopback and not release:
            pass
        else:
            raise ValueError(f"cloud endpoint must use https://: {u!r}")
        if release:
            if any(host == s or host.endswith(f".{s}") for s in ("example", "example.com", "example.net", "example.org", "test", "invalid", "localhost")):
                raise ValueError(f"release cloud.json refuses placeholder host {host!r}")
            try:
                ipaddress.ip_address(host)
                raise ValueError(f"release cloud.json refuses raw IP host {host!r}")
            except ValueError as exc:
                if "raw IP host" in str(exc):
                    raise

    for field in ("catalog_public_keys", "policy_public_keys", "ticket_public_keys"):
        entries = doc.get(field)
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"cloud.json {field} must be a non-empty list")
        for item in entries:
            if not isinstance(item, dict):
                raise ValueError(f"cloud.json {field} entry must be an object")
            key_id = item.get("key_id")
            pub_b64 = item.get("public_key")
            if isinstance(key_id, bool) or not isinstance(key_id, int) or key_id < 0 or key_id > 0xFFFFFFFF:
                raise ValueError(f"cloud.json {field} has invalid key_id: {key_id!r}")
            if not isinstance(pub_b64, str):
                raise ValueError(f"cloud.json {field} has non-string public_key")
            try:
                decoded = base64.b64decode(pub_b64.strip(), validate=True)
            except Exception as exc:
                raise ValueError(f"cloud.json {field} has invalid base64 public_key") from exc
            if len(decoded) != 32:
                raise ValueError(f"cloud.json {field} public_key must decode to 32 bytes, got {len(decoded)}")

    return doc


def ensure_wintun_dll(explicit_dll: pathlib.Path | None, cache_dir: pathlib.Path) -> pathlib.Path:
    if explicit_dll is not None:
        if not explicit_dll.is_file():
            raise FileNotFoundError(f"wintun.dll not found: {explicit_dll}")
        actual = sha256_file(explicit_dll)
        if actual != WINTUN_DLL_SHA256:
            raise ValueError(
                f"wintun.dll at {explicit_dll} failed SHA-256 check: got {actual}, expected {WINTUN_DLL_SHA256}"
            )
        return explicit_dll

    cache_dir.mkdir(parents=True, exist_ok=True)
    cached_dll = cache_dir / "wintun-0.14.1-amd64.dll"
    if cached_dll.is_file() and sha256_file(cached_dll) == WINTUN_DLL_SHA256:
        return cached_dll

    with urllib.request.urlopen(WINTUN_URL, timeout=60) as resp:
        zip_bytes = resp.read()
    zip_hash = sha256_bytes(zip_bytes)
    if zip_hash != WINTUN_ZIP_SHA256:
        raise ValueError(
            f"downloaded wintun-0.14.1.zip SHA-256 mismatch: got {zip_hash}, expected {WINTUN_ZIP_SHA256}"
        )

    zip_tmp = cache_dir / "wintun-0.14.1.zip"
    zip_tmp.write_bytes(zip_bytes)
    with zipfile.ZipFile(zip_tmp) as zf:
        dll_bytes = zf.read(WINTUN_DLL_MEMBER)
    dll_hash = sha256_bytes(dll_bytes)
    if dll_hash != WINTUN_DLL_SHA256:
        raise ValueError(
            f"{WINTUN_DLL_MEMBER} SHA-256 mismatch: got {dll_hash}, expected {WINTUN_DLL_SHA256}"
        )
    cached_dll.write_bytes(dll_bytes)
    return cached_dll


def find_makensis(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    found = shutil.which("makensis") or shutil.which("makensis.exe")
    if found:
        return found
    for candidate in (
        r"C:\Program Files (x86)\NSIS\makensis.exe",
        r"C:\Program Files\NSIS\makensis.exe",
    ):
        if os.path.isfile(candidate):
            return candidate
    raise FileNotFoundError("makensis not found on PATH or standard NSIS install directories")


def stage_payload(
    *,
    stage_dir: pathlib.Path,
    build_str: str,
    version: str,
    service_bin_dir: pathlib.Path,
    app_exe: pathlib.Path,
    kernel_exe: pathlib.Path,
    cloud_json: pathlib.Path,
    wintun_dll: pathlib.Path | None,
    ai_lock: pathlib.Path,
    publisher: str,
    release: bool = False,
    makensis: str | None,
    compile_uninstaller: bool = True,
) -> list[pathlib.Path]:
    _, vi = validate_build_and_version(build_str, version)
    validate_ai_lock(ai_lock)
    validate_cloud_json(cloud_json, release=release)

    cache_dir = stage_dir / ".cache"
    verified_wintun = ensure_wintun_dll(wintun_dll, cache_dir)

    if stage_dir.exists():
        for child in stage_dir.iterdir():
            if child.name == ".cache":
                continue
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()
    bin_out = stage_dir / "payload" / "bin"
    app_out = stage_dir / "payload" / "app"
    bin_out.mkdir(parents=True, exist_ok=True)
    app_out.mkdir(parents=True, exist_ok=True)

    inner_to_sign: list[pathlib.Path] = []
    for name in SERVICE_EXES:
        src = service_bin_dir / name
        if not src.is_file():
            raise FileNotFoundError(f"missing service binary: {src}")
        dst = bin_out / name
        shutil.copy2(src, dst)
        inner_to_sign.append(dst.resolve())

    if not kernel_exe.is_file():
        raise FileNotFoundError(f"missing kernel binary: {kernel_exe}")
    kernel_dst = bin_out / "segue-kernel.exe"
    shutil.copy2(kernel_exe, kernel_dst)
    inner_to_sign.append(kernel_dst.resolve())

    if not app_exe.is_file():
        raise FileNotFoundError(f"missing app binary: {app_exe}")
    app_dst = app_out / "Segue.exe"
    shutil.copy2(app_exe, app_dst)
    inner_to_sign.append(app_dst.resolve())

    wintun_dst = bin_out / "wintun.dll"
    shutil.copy2(verified_wintun, wintun_dst)
    if sha256_file(wintun_dst) != WINTUN_DLL_SHA256:
        raise ValueError("copied wintun.dll digest mismatch")

    if not APP_ICON.is_file():
        raise FileNotFoundError(f"missing app icon (build the UI first): {APP_ICON}")
    icon = (stage_dir / "segue.ico").resolve()
    shutil.copy2(APP_ICON, icon)

    shutil.copy2(ai_lock, bin_out / "ai-lock.txt")
    shutil.copy2(cloud_json, bin_out / "cloud.json")
    shutil.copy2(cloud_json, app_out / "cloud.json")

    uninstall_out = (stage_dir / "uninstall.exe").resolve()
    if compile_uninstaller:
        nsis_bin = find_makensis(makensis)
        cmd = [
            nsis_bin,
            "/V2",
            f"-DSEGUE_VERSION={version}",
            f"-DSEGUE_VI_VERSION={vi}",
            f"-DSEGUE_PUBLISHER={publisher}",
            f"-DSEGUE_OUT_FILE={uninstall_out}",
            f"-DSEGUE_ICON={icon}",
            str(INSTALLER_DIR / "uninstall.nsi"),
        ]
        subprocess.run(cmd, check=True)
        inner_to_sign.append(uninstall_out)

    sign_list = stage_dir / "sign-inner.txt"
    sign_list.write_text("\n".join(str(p) for p in inner_to_sign) + "\n", encoding="utf-8")
    return inner_to_sign


def pack_installer(
    *,
    stage_dir: pathlib.Path,
    build_str: str,
    version: str,
    out_file: pathlib.Path,
    publisher: str,
    allow_dev: bool,
    makensis: str | None,
) -> pathlib.Path:
    _, vi = validate_build_and_version(build_str, version)

    wintun_staged = stage_dir / "payload" / "bin" / "wintun.dll"
    if not wintun_staged.is_file() or sha256_file(wintun_staged) != WINTUN_DLL_SHA256:
        raise ValueError("staged wintun.dll is missing or was modified during inner signing")
    validate_ai_lock(stage_dir / "payload" / "bin" / "ai-lock.txt")
    bin_cloud = stage_dir / "payload" / "bin" / "cloud.json"
    app_cloud = stage_dir / "payload" / "app" / "cloud.json"
    validate_cloud_json(bin_cloud, release=not allow_dev)
    validate_cloud_json(app_cloud, release=not allow_dev)
    if sha256_file(bin_cloud) != sha256_file(app_cloud):
        raise ValueError("staged bin/cloud.json and app/cloud.json differ")

    for required in (
        stage_dir / "payload" / "bin" / "SegueService.exe",
        stage_dir / "payload" / "bin" / "SegueRelease.exe",
        stage_dir / "payload" / "bin" / "segue-update.exe",
        stage_dir / "payload" / "bin" / "segue-kernel.exe",
        stage_dir / "payload" / "app" / "Segue.exe",
        stage_dir / "uninstall.exe",
        stage_dir / "segue.ico",
    ):
        if not required.is_file():
            raise FileNotFoundError(f"missing staged artifact before NSIS pack: {required}")

    out_resolved = out_file.resolve()
    out_resolved.parent.mkdir(parents=True, exist_ok=True)
    nsis_bin = find_makensis(makensis)
    cmd = [
        nsis_bin,
        "/V2",
        f"-DSEGUE_VERSION={version}",
        f"-DSEGUE_BUILD={build_str}",
        f"-DSEGUE_VI_VERSION={vi}",
        f"-DSEGUE_PUBLISHER={publisher}",
        f"-DSEGUE_ALLOW_DEV={'1' if allow_dev else '0'}",
        f"-DSEGUE_STAGE_DIR={stage_dir.resolve()}",
        f"-DSEGUE_ICON={(stage_dir / 'segue.ico').resolve()}",
        f"-DSEGUE_OUT_FILE={out_resolved}",
        str(INSTALLER_DIR / "segue.nsi"),
    ]
    subprocess.run(cmd, check=True)
    return out_resolved


def write_release_manifest(
    *,
    setup_exe: pathlib.Path,
    build_str: str,
    version: str,
    url: str,
    minimum_build_str: str | None,
    out_json: pathlib.Path,
) -> dict[str, object]:
    build, _ = validate_build_and_version(build_str, version)
    min_build = build if minimum_build_str is None else validate_build_and_version(minimum_build_str, version)[0]
    if min_build > build:
        raise ValueError(f"minimumBuild ({min_build}) cannot exceed build ({build})")
    if not url.startswith("https://"):
        raise ValueError(f"release url must start with https://, got {url!r}")
    if not setup_exe.is_file():
        raise FileNotFoundError(f"setup executable not found: {setup_exe}")
    doc: dict[str, object] = {
        "build": build,
        "minimumBuild": min_build,
        "sha256": sha256_file(setup_exe),
        "url": url,
        "version": version,
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return doc


def run_self_test() -> None:
    assert vi_version("0.1.0", 42) == "0.1.0.42"
    assert vi_version("1.2.3-beta.1", 70000) == "1.2.3.65535"
    suffixes, cidrs = validate_ai_lock(DEFAULT_AI_LOCK)
    assert suffixes >= 55 and cidrs == 3, (suffixes, cidrs)

    with tempfile.TemporaryDirectory(prefix="segue-win-pkg-test-") as tmp:
        root = pathlib.Path(tmp)
        svc_dir = root / "svc"
        svc_dir.mkdir()
        for name in SERVICE_EXES:
            (svc_dir / name).write_bytes(f"stub-{name}".encode())
        kernel = root / "segue-kernel.exe"
        kernel.write_bytes(b"stub-kernel")
        app = root / "Segue.exe"
        app.write_bytes(b"stub-app")

        bad_wintun = root / "bad-wintun.dll"
        bad_wintun.write_bytes(b"wrong")
        try:
            ensure_wintun_dll(bad_wintun, root / "cache")
            raise AssertionError("expected bad wintun digest failure")
        except ValueError as exc:
            assert "SHA-256" in str(exc)

        fake_setup = root / "SegueSetup-0.1.0-42.exe"
        fake_setup.write_bytes(b"signed-setup-bytes")
        manifest_path = root / "release.json"
        doc = write_release_manifest(
            setup_exe=fake_setup,
            build_str="42",
            version="0.1.0",
            url="https://downloads.example.test/SegueSetup-0.1.0-42.exe",
            minimum_build_str="40",
            out_json=manifest_path,
        )
        assert list(sorted(doc.keys())) == ["build", "minimumBuild", "sha256", "url", "version"]
        assert doc["build"] == 42 and doc["minimumBuild"] == 40

        cloud_file = root / "cloud.json"
        key_b64 = base64.b64encode(b"\x11" * 32).decode("ascii")
        good_cloud = {
            "api_urls": ["https://a.segue-cloud.org", "https://b.segue-cloud.net"],
            "catalog_public_keys": [{"key_id": 1, "public_key": key_b64}],
            "policy_public_keys": [{"key_id": 1, "public_key": key_b64}],
            "ticket_public_keys": [{"key_id": 1, "public_key": key_b64}],
        }
        cloud_file.write_text(json.dumps(good_cloud), encoding="utf-8")
        validate_cloud_json(cloud_file, release=True)

        placeholder_cloud = dict(good_cloud, api_urls=["https://cloud.example.test"])
        cloud_file.write_text(json.dumps(placeholder_cloud), encoding="utf-8")
        validate_cloud_json(cloud_file, release=False)
        try:
            validate_cloud_json(cloud_file, release=True)
            raise AssertionError("expected release cloud.json to reject placeholder .test host")
        except ValueError as exc:
            assert "placeholder" in str(exc)

        leaked_priv = dict(good_cloud, pkcs8="secret")
        cloud_file.write_text(json.dumps(leaked_priv), encoding="utf-8")
        try:
            validate_cloud_json(cloud_file, release=False)
            raise AssertionError("expected private key rejection")
        except ValueError as exc:
            assert "private key" in str(exc)

    print("package.py self-test: OK")


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        run_self_test()
        return 0

    parser = argparse.ArgumentParser(description="Package Segue for Windows (NSIS + wintun.dll 0.14.1)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_stage = sub.add_parser("stage", help="Stage binaries, cloud.json, verify wintun.dll 0.14.1, and build uninstall.exe")
    p_stage.add_argument("--stage-dir", type=pathlib.Path, required=True)
    p_stage.add_argument("--build", required=True)
    p_stage.add_argument("--version", required=True)
    p_stage.add_argument("--service-bin-dir", type=pathlib.Path, required=True)
    p_stage.add_argument("--app-exe", type=pathlib.Path, required=True)
    p_stage.add_argument("--kernel-exe", type=pathlib.Path, required=True)
    p_stage.add_argument(
        "--cloud-json",
        type=pathlib.Path,
        default=pathlib.Path(os.environ["SEGUE_CLOUD_JSON"]) if os.environ.get("SEGUE_CLOUD_JSON") else None,
        help="Path to cloud.json (or set SEGUE_CLOUD_JSON); copied next to SegueService.exe and Segue.exe",
    )
    p_stage.add_argument("--release", action="store_true", help="Enforce production cloud.json checks (no placeholders or loopback)")
    p_stage.add_argument("--wintun-dll", type=pathlib.Path, default=None)
    p_stage.add_argument("--ai-lock", type=pathlib.Path, default=DEFAULT_AI_LOCK)
    p_stage.add_argument("--publisher", default="Segue")
    p_stage.add_argument("--makensis", default=None)

    p_pack = sub.add_parser("pack", help="Compile outer SegueSetup .exe from signed staged files")
    p_pack.add_argument("--stage-dir", type=pathlib.Path, required=True)
    p_pack.add_argument("--build", required=True)
    p_pack.add_argument("--version", required=True)
    p_pack.add_argument("--out", type=pathlib.Path, required=True)
    p_pack.add_argument("--publisher", default="Segue")
    p_pack.add_argument("--allow-dev", action="store_true")
    p_pack.add_argument("--makensis", default=None)

    p_man = sub.add_parser("manifest", help="Write release.json for ops publish-release --platform windows")
    p_man.add_argument("--setup-exe", type=pathlib.Path, required=True)
    p_man.add_argument("--build", required=True)
    p_man.add_argument("--version", required=True)
    p_man.add_argument("--url", required=True)
    p_man.add_argument("--minimum-build", default=None)
    p_man.add_argument("--out", type=pathlib.Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "stage":
        if args.cloud_json is None:
            parser.error("stage requires --cloud-json <path> (or SEGUE_CLOUD_JSON)")
        paths = stage_payload(
            stage_dir=args.stage_dir,
            build_str=args.build,
            version=args.version,
            service_bin_dir=args.service_bin_dir,
            app_exe=args.app_exe,
            kernel_exe=args.kernel_exe,
            cloud_json=args.cloud_json,
            wintun_dll=args.wintun_dll,
            ai_lock=args.ai_lock,
            publisher=args.publisher,
            release=args.release,
            makensis=args.makensis,
        )
        print(json.dumps({"stage_dir": str(args.stage_dir.resolve()), "sign_inner": [str(p) for p in paths]}))
        return 0

    if args.cmd == "pack":
        out = pack_installer(
            stage_dir=args.stage_dir,
            build_str=args.build,
            version=args.version,
            out_file=args.out,
            publisher=args.publisher,
            allow_dev=args.allow_dev,
            makensis=args.makensis,
        )
        print(json.dumps({"setup_exe": str(out)}))
        return 0

    if args.cmd == "manifest":
        doc = write_release_manifest(
            setup_exe=args.setup_exe,
            build_str=args.build,
            version=args.version,
            url=args.url,
            minimum_build_str=args.minimum_build,
            out_json=args.out,
        )
        print(json.dumps(doc))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
