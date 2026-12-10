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
AAR_PATH=""
DMG_PATH=""
NOTARY_PROFILE=""
VERSION="0.1.0"
BUILD="1"
SKIP_SWIFT_BUILD=0
ALLOW_MISSING_KERNEL=0
RELEASE=0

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
  --version <x.y.z>        CFBundleShortVersionString (default: 0.1.0)
  --build <n>              CFBundleVersion, a positive integer (default: 1). The installer
                           uses it as the bin/<build> directory and refuses a lower one.
  --zip <path>             Write zipped bundle via ditto and verify with unzip -t
  --aar <path>             Write the bundle as an LZMA Apple Archive (the smaller
                           update format) and verify its signature after extracting
  --dmg <path>             Write a DMG holding Segue.app and an Applications link
                           (signed with --sign-identity when it is not "-")
  --notarize <profile>     Notarize and staple the app (and the DMG with --dmg) with
                           `xcrun notarytool` and this keychain profile. Needs a
                           Developer ID --sign-identity.
  --release                Bundle install-helper.sh with its test-only flags disabled
                           (--helper-arg, --release-arg, --allow-root-uid,
                           --dev-requirement, --sandbox-root). Implied by a
                           Developer ID --sign-identity; ad-hoc builds keep them.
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
    --version) VERSION="${2:?}"; shift 2 ;;
    --build) BUILD="${2:?}"; shift 2 ;;
    --zip) ZIP_PATH="${2:?}"; shift 2 ;;
    --aar) AAR_PATH="${2:?}"; shift 2 ;;
    --dmg) DMG_PATH="${2:?}"; shift 2 ;;
    --notarize) NOTARY_PROFILE="${2:?}"; shift 2 ;;
    --release) RELEASE=1; shift ;;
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

if [[ ! "$BUILD" =~ ^[1-9][0-9]{0,17}$ ]]; then
  echo "error: --build must be a positive integer without leading zeros, got '$BUILD'" >&2
  exit 2
fi
if [[ -n "$NOTARY_PROFILE" && "$SIGN_ID" == "-" ]]; then
  echo "error: --notarize needs a Developer ID --sign-identity, not ad-hoc" >&2
  exit 2
fi

# The LaunchDaemon plists must name bin/current and log under /Library/Logs/Segue
# (never /dev/null); the installer and the stage-5 updater rely on both.
check_daemon_plist() {
  local plist="$1" binary="$2" exe out err
  exe="$(plutil -extract ProgramArguments.0 raw -o - "$plist")"
  out="$(plutil -extract StandardOutPath raw -o - "$plist")"
  err="$(plutil -extract StandardErrorPath raw -o - "$plist")"
  if [[ "$exe" != "/Library/Application Support/Segue/bin/current/$binary" \
      || "$out" != /Library/Logs/Segue/* || "$err" != /Library/Logs/Segue/* ]]; then
    echo "error: $plist must run bin/current/$binary and log under /Library/Logs/Segue" >&2
    exit 1
  fi
}
check_daemon_plist "$MACOS_DIR/Resources/com.segue.core-helper.plist" segue-core-helper
check_daemon_plist "$MACOS_DIR/Resources/com.segue.release.plist" segue-release

check_installer_plist() {
  local plist="$1" label prog sock out err
  label="$(plutil -extract Label raw -o - "$plist")"
  prog="$(plutil -extract BundleProgram raw -o - "$plist")"
  sock="$(plutil -extract Sockets.InstallerSocket.SockPathName raw -o - "$plist")"
  out="$(plutil -extract StandardOutPath raw -o - "$plist")"
  err="$(plutil -extract StandardErrorPath raw -o - "$plist")"
  if [[ "$label" != "com.segue.installer" \
      || "$prog" != "Contents/Helpers/segue-installer" \
      || "$sock" != "/var/run/segue-installer.sock" \
      || "$out" != /Library/Logs/Segue/* || "$err" != /Library/Logs/Segue/* ]] \
      || plutil -extract ProgramArguments raw -o - "$plist" >/dev/null 2>&1; then
    echo "error: $plist must use BundleProgram Contents/Helpers/segue-installer without ProgramArguments, bind /var/run/segue-installer.sock, and log under /Library/Logs/Segue" >&2
    exit 1
  fi
}
check_installer_plist "$MACOS_DIR/Resources/com.segue.installer.plist"

notarize() {
  local path="$1" out
  echo "Notarizing $path ..."
  out="$(xcrun notarytool submit "$path" --keychain-profile "$NOTARY_PROFILE" --wait 2>&1)" || {
    echo "$out" >&2
    exit 1
  }
  echo "$out"
  if ! grep -q "status: Accepted" <<<"$out"; then
    echo "error: notarization of $path was not accepted" >&2
    exit 1
  fi
}

if [[ "$SKIP_SWIFT_BUILD" -eq 0 ]]; then
  echo "Building macOS Swift release products..."
  (cd "$MACOS_DIR" && swift build -c release)
fi

RELEASE_DIR="$MACOS_DIR/.build/release"
for bin in Segue segue-core-helper segue-release segue-release-ctl segue-installer; do
  if [[ ! -x "$RELEASE_DIR/$bin" ]]; then
    echo "missing release binary: $RELEASE_DIR/$bin" >&2
    exit 1
  fi
done

if [[ -n "$CORE_REPO" ]]; then
  if [[ -z "$KERNEL_BIN" ]]; then
    echo "Building release segue-kernel from $CORE_REPO..."
    (cd "$CORE_REPO" && cargo build --profile release-kernel -p segue-kernel)
    KERNEL_BIN="$CORE_REPO/target/release-kernel/segue-kernel"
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
# A release build without these is not a tester build: the app would have
# no trusted keys or endpoints, and admission no built-in AI list.
if [[ "$RELEASE" -eq 1 || "$SIGN_ID" != "-" ]]; then
  [[ -n "$AI_LOCK" ]] || { echo "error: a release build needs --ai-lock (or --core-repo)" >&2; exit 2; }
  [[ -n "$CLOUD_JSON" ]] || { echo "error: a release build needs --cloud-json" >&2; exit 2; }
fi
if [[ -n "$AI_LOCK" && ! -f "$AI_LOCK" ]]; then
  echo "missing ai-lock file: $AI_LOCK" >&2
  exit 1
fi
# A valid but empty or truncated list must not ship: it has to carry
# every entry of ai-lock.floor.txt (AILockList.productFloor* in SegueAILayer).
# Whole-line fixed-string match, so a dot is a dot.
if [[ -n "$AI_LOCK" ]]; then
  FLOOR_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ai-lock.floor.txt"
  [[ -f "$FLOOR_FILE" ]] || { echo "error: missing $FLOOR_FILE" >&2; exit 1; }
  # Normalized copy of the list: comments and surrounding blanks removed.
  NORMALIZED_LOCK=$(sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/[[:space:]][[:space:]]*/ /g' "$AI_LOCK")
  while IFS= read -r entry; do
    [[ -z "$entry" || "$entry" == \#* ]] && continue
    if ! printf '%s\n' "$NORMALIZED_LOCK" | grep -Fxq -- "$entry"; then
      echo "error: $AI_LOCK lacks '$entry'; refusing to package a truncated AI list" >&2
      exit 1
    fi
  done < "$FLOOR_FILE"
fi
if [[ -n "$CLOUD_JSON" ]]; then
  python3 -m json.tool "$CLOUD_JSON" >/dev/null
fi

APP_PATH="$OUT_DIR/Segue.app"
rm -rf "$APP_PATH"
mkdir -p \
  "$APP_PATH/Contents/MacOS" \
  "$APP_PATH/Contents/Helpers" \
  "$APP_PATH/Contents/Library/LaunchDaemons" \
  "$APP_PATH/Contents/Resources"

cat >"$APP_PATH/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>Segue</string>
	<key>CFBundleIconFile</key>
	<string>Segue</string>
	<key>CFBundleIdentifier</key>
	<string>${BUNDLE_ID}</string>
	<key>CFBundleName</key>
	<string>Segue</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>${VERSION}</string>
	<key>CFBundleVersion</key>
	<string>${BUILD}</string>
	<key>LSMinimumSystemVersion</key>
	<string>13.0</string>
	<key>LSUIElement</key>
	<true/>
	<key>LSEnvironment</key>
	<dict>
		<key>MallocSpaceEfficient</key>
		<string>1</string>
	</dict>
</dict>
</plist>
EOF
chmod 644 "$APP_PATH/Contents/Info.plist"
plutil -lint "$APP_PATH/Contents/Info.plist"

# The app icon is rendered from the placeholder SVG at package time, so the
# repository carries no image files (assets/icon/segue.svg).
ICON_TMP="$(mktemp -d "${TMPDIR:-/tmp}/segue-icon.XXXXXX")"
swift "$MACOS_DIR/scripts/render-icon.swift" "$ROOT/assets/icon/segue.svg" "$ICON_TMP/Segue.iconset"
iconutil -c icns "$ICON_TMP/Segue.iconset" -o "$APP_PATH/Contents/Resources/Segue.icns"
chmod 644 "$APP_PATH/Contents/Resources/Segue.icns"
rm -rf "$ICON_TMP"

install -m 755 "$RELEASE_DIR/Segue" "$APP_PATH/Contents/MacOS/Segue"
install -m 755 "$RELEASE_DIR/segue-core-helper" "$APP_PATH/Contents/Helpers/segue-core-helper"
install -m 755 "$RELEASE_DIR/segue-release" "$APP_PATH/Contents/Helpers/segue-release"
install -m 755 "$RELEASE_DIR/segue-release-ctl" "$APP_PATH/Contents/Helpers/segue-release-ctl"
install -m 755 "$RELEASE_DIR/segue-installer" "$APP_PATH/Contents/Helpers/segue-installer"
# Ship the Swift binaries without local symbols, about half their size. The
# dSYMs written next to the app (UUID-matched) symbolicate crash logs.
for bin in MacOS/Segue Helpers/segue-core-helper Helpers/segue-release Helpers/segue-release-ctl Helpers/segue-installer; do
  name="$(basename "$bin")"
  rm -rf "$OUT_DIR/dSYMs/$name.dSYM"
  dsymutil "$RELEASE_DIR/$name" -o "$OUT_DIR/dSYMs/$name.dSYM"
  strip -x "$APP_PATH/Contents/$bin"
done

if [[ -n "$KERNEL_BIN" ]]; then
  install -m 755 "$KERNEL_BIN" "$APP_PATH/Contents/Helpers/segue-kernel"
fi

install -m 644 "$MACOS_DIR/Resources/com.segue.installer.plist" "$APP_PATH/Contents/Library/LaunchDaemons/com.segue.installer.plist"
install -m 644 "$MACOS_DIR/Resources/com.segue.core-helper.plist" "$APP_PATH/Contents/Resources/com.segue.core-helper.plist"
install -m 644 "$MACOS_DIR/Resources/com.segue.release.plist" "$APP_PATH/Contents/Resources/com.segue.release.plist"
install -m 755 "$MACOS_DIR/scripts/install-helper.sh" "$APP_PATH/Contents/Resources/install-helper.sh"
if [[ "$SIGN_ID" != "-" ]]; then
  RELEASE=1
fi
if [[ "$RELEASE" -eq 1 ]]; then
  # The bundled installer runs as root. Its test-only flags (extra daemon
  # arguments, a root allowed-uid, a weaker code requirement) must not exist in
  # a build that is signed and handed out. The code signature seals the edit.
  INSTALLER_COPY="$APP_PATH/Contents/Resources/install-helper.sh"
  sed 's/^DEV_FLAGS=1$/DEV_FLAGS=0/' "$INSTALLER_COPY" > "$INSTALLER_COPY.tmp"
  mv "$INSTALLER_COPY.tmp" "$INSTALLER_COPY"
  chmod 755 "$INSTALLER_COPY"
  if ! grep -qx 'DEV_FLAGS=0' "$INSTALLER_COPY" || grep -qx 'DEV_FLAGS=1' "$INSTALLER_COPY"; then
    echo "error: could not disable the test-only flags in $INSTALLER_COPY" >&2
    exit 1
  fi
fi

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
echo "Packaged: $APP_PATH (version $VERSION, build $BUILD)"

if [[ -n "$NOTARY_PROFILE" ]]; then
  NOTARY_TMP="$(mktemp -d "${TMPDIR:-/tmp}/segue-notarize.XXXXXX")"
  trap 'rm -rf "$NOTARY_TMP"' EXIT
  ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$NOTARY_TMP/Segue.zip"
  notarize "$NOTARY_TMP/Segue.zip"
  xcrun stapler staple "$APP_PATH"
  xcrun stapler validate "$APP_PATH"
fi

if [[ -n "$ZIP_PATH" ]]; then
  mkdir -p "$(dirname "$ZIP_PATH")"
  rm -f "$ZIP_PATH"
  ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$ZIP_PATH"
  unzip -t "$ZIP_PATH" | tail -n 5
  echo "Zipped: $ZIP_PATH ($(stat -f%z "$ZIP_PATH" 2>/dev/null || wc -c < "$ZIP_PATH") bytes)"
fi

if [[ -n "$AAR_PATH" ]]; then
  # Read by AppUpdater with `aa extract`. Extended attributes ride along as
  # they do in the ditto zip; owners do not, so the user extracting owns it.
  mkdir -p "$(dirname "$AAR_PATH")"
  rm -f "$AAR_PATH"
  aa archive -a lzma -include-field xat -exclude-field uid,gid \
    -d "$(dirname "$APP_PATH")" -subdir "$(basename "$APP_PATH")" -o "$AAR_PATH"
  AAR_CHECK="$(mktemp -d "${TMPDIR:-/tmp}/segue-aar.XXXXXX")"
  aa extract -i "$AAR_PATH" -d "$AAR_CHECK"
  codesign --verify --deep --strict "$AAR_CHECK/$(basename "$APP_PATH")"
  rm -rf "$AAR_CHECK"
  echo "Archived: $AAR_PATH ($(stat -f%z "$AAR_PATH" 2>/dev/null || wc -c < "$AAR_PATH") bytes)"
fi

if [[ -n "$DMG_PATH" ]]; then
  # The DMG holds the stapled app. The helper is installed from inside the app
  # (Contents/Resources/install-helper.sh --apply), which lays down
  # bin/<build> and the current symlink the same way an update does.
  DMG_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/segue-dmg.XXXXXX")"
  trap 'rm -rf "$DMG_STAGE" "${NOTARY_TMP:-}"' EXIT
  ditto "$APP_PATH" "$DMG_STAGE/Segue.app"
  ln -s /Applications "$DMG_STAGE/Applications"
  mkdir -p "$(dirname "$DMG_PATH")"
  rm -f "$DMG_PATH"
  hdiutil create -volname Segue -srcfolder "$DMG_STAGE" -ov -format ULMO "$DMG_PATH" >/dev/null
  if [[ "$SIGN_ID" != "-" ]]; then
    codesign --force --timestamp --sign "$SIGN_ID" "$DMG_PATH"
    codesign --verify --strict --verbose=2 "$DMG_PATH"
  fi
  if [[ -n "$NOTARY_PROFILE" ]]; then
    notarize "$DMG_PATH"
    xcrun stapler staple "$DMG_PATH"
    xcrun stapler validate "$DMG_PATH"
  fi
  hdiutil verify "$DMG_PATH" >/dev/null
  echo "DMG: $DMG_PATH ($(stat -f%z "$DMG_PATH" 2>/dev/null || wc -c < "$DMG_PATH") bytes)"
fi
