#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
MACOS_DIR="$ROOT/apps/macos"

OUT_DIR="$MACOS_DIR/.build/dist"
CLOUD_JSON=""
CORE_REPO=""
KERNEL_BIN=""
AI_LOCK=""
SIGN_ID="-"
BUNDLE_ID="com.raydocs.segue"
ZIP_PATH=""
SKIP_SWIFT_BUILD=0
ALLOW_MISSING_KERNEL=0

usage() {
  cat <<'EOF'
usage: package-macos.sh [options]
  --out <dir>              Directory to write Segue.app into (default: apps/macos/.build/dist)
  --cloud-json <path>      Public cloud.json to embed in Contents/Resources/cloud.json
  --core-repo <dir>        Path to segue-core checkout to build release segue-kernel + ai-lock.txt
  --kernel-bin <path>      Prebuilt release segue-kernel binary
  --ai-lock <path>         Path to built-in ai-lock.txt
  --sign-identity <id>     codesign identity (default: "-" ad-hoc)
  --bundle-id <id>         CFBundleIdentifier (default: com.raydocs.segue)
  --zip <path>             Write zipped bundle via ditto and verify with unzip -t
  --skip-swift-build       Reuse existing apps/macos/.build/release binaries
  --allow-missing-kernel   Allow packaging without segue-kernel (for Swift-only smoke checks)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="${2:?}"; shift 2 ;;
    --cloud-json) CLOUD_JSON="${2:?}"; shift 2 ;;
    --core-repo) CORE_REPO="${2:?}"; shift 2 ;;
    --kernel-bin) KERNEL_BIN="${2:?}"; shift 2 ;;
    --ai-lock) AI_LOCK="${2:?}"; shift 2 ;;
    --sign-identity) SIGN_ID="${2:?}"; shift 2 ;;
    --bundle-id) BUNDLE_ID="${2:?}"; shift 2 ;;
    --zip) ZIP_PATH="${2:?}"; shift 2 ;;
    --skip-swift-build) SKIP_SWIFT_BUILD=1; shift ;;
    --allow-missing-kernel) ALLOW_MISSING_KERNEL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$SKIP_SWIFT_BUILD" -eq 0 ]]; then
  echo "Building macOS Swift release products..."
  (cd "$MACOS_DIR" && swift build -c release)
fi

RELEASE_DIR="$MACOS_DIR/.build/release"
for bin in Segue segue-core-helper segue-release segue-release-ctl; do
  if [[ ! -x "$RELEASE_DIR/$bin" ]]; then
    echo "missing release binary: $RELEASE_DIR/$bin" >&2
    exit 1
  fi
done

if [[ -n "$CORE_REPO" ]]; then
  if [[ -z "$KERNEL_BIN" ]]; then
    echo "Building release segue-kernel from $CORE_REPO..."
    (cd "$CORE_REPO" && cargo build --release -p segue-kernel)
    KERNEL_BIN="$CORE_REPO/target/release/segue-kernel"
  fi
  if [[ -z "$AI_LOCK" && -f "$CORE_REPO/crates/segue-kernel/data/ai-lock.txt" ]]; then
    AI_LOCK="$CORE_REPO/crates/segue-kernel/data/ai-lock.txt"
  fi
fi

if [[ -z "$KERNEL_BIN" && "$ALLOW_MISSING_KERNEL" -eq 0 ]]; then
  echo "error: pass --core-repo or --kernel-bin (or --allow-missing-kernel)" >&2
  exit 2
fi
if [[ -n "$KERNEL_BIN" && ! -x "$KERNEL_BIN" ]]; then
  echo "missing segue-kernel executable: $KERNEL_BIN" >&2
  exit 1
fi
if [[ -n "$AI_LOCK" && ! -f "$AI_LOCK" ]]; then
  echo "missing ai-lock file: $AI_LOCK" >&2
  exit 1
fi
if [[ -n "$CLOUD_JSON" ]]; then
  python3 -m json.tool "$CLOUD_JSON" >/dev/null
fi

APP_PATH="$OUT_DIR/Segue.app"
rm -rf "$APP_PATH"
mkdir -p \
  "$APP_PATH/Contents/MacOS" \
  "$APP_PATH/Contents/Helpers" \
  "$APP_PATH/Contents/Resources"

cat >"$APP_PATH/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>Segue</string>
	<key>CFBundleIdentifier</key>
	<string>${BUNDLE_ID}</string>
	<key>CFBundleName</key>
	<string>Segue</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>0.1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSMinimumSystemVersion</key>
	<string>13.0</string>
	<key>LSUIElement</key>
	<true/>
</dict>
</plist>
EOF
chmod 644 "$APP_PATH/Contents/Info.plist"
plutil -lint "$APP_PATH/Contents/Info.plist"

install -m 755 "$RELEASE_DIR/Segue" "$APP_PATH/Contents/MacOS/Segue"
install -m 755 "$RELEASE_DIR/segue-core-helper" "$APP_PATH/Contents/Helpers/segue-core-helper"
install -m 755 "$RELEASE_DIR/segue-release" "$APP_PATH/Contents/Helpers/segue-release"
install -m 755 "$RELEASE_DIR/segue-release-ctl" "$APP_PATH/Contents/Helpers/segue-release-ctl"

if [[ -n "$KERNEL_BIN" ]]; then
  install -m 755 "$KERNEL_BIN" "$APP_PATH/Contents/Helpers/segue-kernel"
fi

install -m 644 "$MACOS_DIR/Resources/com.segue.core-helper.plist" "$APP_PATH/Contents/Resources/com.segue.core-helper.plist"
install -m 644 "$MACOS_DIR/Resources/com.segue.release.plist" "$APP_PATH/Contents/Resources/com.segue.release.plist"
install -m 755 "$MACOS_DIR/scripts/install-helper.sh" "$APP_PATH/Contents/Resources/install-helper.sh"

if [[ -n "$AI_LOCK" ]]; then
  install -m 644 "$AI_LOCK" "$APP_PATH/Contents/Resources/ai-lock.txt"
fi
if [[ -n "$CLOUD_JSON" ]]; then
  install -m 644 "$CLOUD_JSON" "$APP_PATH/Contents/Resources/cloud.json"
fi

if [[ "$SIGN_ID" == "-" ]]; then
  codesign --force --deep --sign - "$APP_PATH"
else
  # Sign nested helpers individually first, then outer app with hardened runtime
  # for Developer ID distribution (or standard dev identity without runtime if dev cert).
  # `notarytool` rejects a Developer ID signature without a secure timestamp,
  # so Developer ID builds get `--timestamp`; the ad-hoc branch above keeps
  # `--sign -` (which cannot be timestamped).
  for helper in "$APP_PATH/Contents/Helpers/"*; do
    if [[ -f "$helper" ]]; then
      codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$helper"
    fi
  done
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP_PATH"
fi

codesign --verify --deep --strict --verbose=2 "$APP_PATH"
echo "Packaged: $APP_PATH"

if [[ -n "$ZIP_PATH" ]]; then
  mkdir -p "$(dirname "$ZIP_PATH")"
  rm -f "$ZIP_PATH"
  ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$ZIP_PATH"
  unzip -t "$ZIP_PATH" | tail -n 5
  echo "Zipped: $ZIP_PATH ($(stat -f%z "$ZIP_PATH" 2>/dev/null || wc -c < "$ZIP_PATH") bytes)"
fi
