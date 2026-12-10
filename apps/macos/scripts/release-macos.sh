#!/bin/bash
# Cut a Segue macOS beta: build, Developer ID sign (team YY57758GS7), notarize
# and staple the app and DMG, attach the DMG and update zip and LZMA archive
# to a GitHub prerelease, upload them to the cloud's download page (served by
# every entry in cloud.json), then publish the zip to the signed release feed
# and the archive to release-lzma.json beside it, signed with the same key.
#
# Builds that read LZMA fetch release-lzma.json and the .aar (about a third
# smaller); older builds only know the feed and the zip. Once --minimum-build
# reaches LZMA_READER_BUILD below, the feed itself names the .aar.
#
#   apps/macos/scripts/release-macos.sh --version 0.1.0 --build 7
#   apps/macos/scripts/release-macos.sh --version 0.1.0 --build 7 --dry-run
#
# --dry-run runs the same build and packaging ad-hoc signed with a dev
# cloud.json, then rehearses the publish against a throwaway local origin. It
# signs, notarizes, uploads and publishes nothing, and needs no credentials.
# The rehearsal uploads the DMG and zip to that throwaway origin too.
#
# Credentials (never in the repo; see services/cloud/deploy/production/RELEASE.md):
#   keychain             "Developer ID Application: … (YY57758GS7)" identity
#   SEGUE_NOTARY_PROFILE notarytool keychain profile (default segue-notary)
#   SEGUE_CLOUD_JSON     production cloud.json (default ~/segue-release/cloud.json)
#   SEGUE_CLOUD_URL      ops base URL (default https://$DOMAIN_A from values.env)
#   SEGUE_RELEASE_KEY_FILE  policy-1.pkcs8 (default $KEYS_DIR/policy-1.pkcs8), or SEGUE_OPS_KEY_PKCS8
#   SEGUE_OPS_TOKEN_FILE    ops token file (default $KEYS_DIR/ops_auth_token), or SEGUE_OPS_TOKEN;
#                           also authorizes the download upload
#   gh                   signed in with write access to the repository
set -euo pipefail

TEAM_ID="YY57758GS7"
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
MACOS_DIR="$ROOT/apps/macos"
FEED="$ROOT/scripts/release/feed.mjs"

VERSION=""
BUILD=""
MINIMUM_BUILD=1
DRY_RUN=0
PUBLISH=1
CORE_REPO="${SEGUE_CORE_REPO:-}"
CORE_REF="${SEGUE_CORE_REF:-main}"
VALUES="${VALUES:-$ROOT/services/cloud/deploy/production/values.env}"
REPO="${GITHUB_REPOSITORY:-raydocs/segue-app}"
NOTARY_PROFILE="${SEGUE_NOTARY_PROFILE:-segue-notary}"
OUT=""

usage() {
  sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
  cat <<'EOF'

Options:
  --version <x.y.z>       CFBundleShortVersionString (required)
  --build <n>             CFBundleVersion; must be above the live feed's build (required)
  --minimum-build <n>     Builds below this get the stronger update notice (default 1)
  --dry-run               Build and rehearse only; no signing, notarizing, upload or publish
  --no-publish            Sign, notarize and upload, then print the publish command
                          (uploads to the download page only when the ops token is there)
  --core-repo <dir>       segue-core checkout (default: clone raydocs/segue-core at $SEGUE_CORE_REF or main)
  --values <file>         values.env with DOMAIN_A and KEYS_DIR (default services/cloud/deploy/production/values.env)
  --out <dir>             Output folder (default apps/macos/.build/release/<version>-<build>)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:?}"; shift 2 ;;
    --build) BUILD="${2:?}"; shift 2 ;;
    --minimum-build) MINIMUM_BUILD="${2:?}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-publish) PUBLISH=0; shift ;;
    --core-repo) CORE_REPO="${2:?}"; shift 2 ;;
    --values) VALUES="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }
step() { echo; echo "==> $*"; }

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version must be MAJOR.MINOR.PATCH, got '$VERSION'"
[[ "$BUILD" =~ ^[1-9][0-9]{0,17}$ ]] || die "--build must be a positive integer, got '$BUILD'"
[[ "$MINIMUM_BUILD" =~ ^[1-9][0-9]{0,17}$ && "$MINIMUM_BUILD" -le "$BUILD" ]] ||
  die "--minimum-build must be between 1 and --build"

TAG="macos-v$VERSION-$BUILD"
OUT="${OUT:-$MACOS_DIR/.build/release/$VERSION-$BUILD}"
ZIP="$OUT/Segue-$VERSION-$BUILD.zip"
DMG="$OUT/Segue-$VERSION-$BUILD.dmg"
AAR="$OUT/Segue-$VERSION-$BUILD.aar"
RELEASE_JSON="$OUT/release.json"
LZMA_JSON="$OUT/release-lzma.json"
# The first published build whose updater reads .aar. Empty until it ships:
# until then every release publishes both formats.
LZMA_READER_BUILD=""
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"

for tool in xcrun swift cargo node ditto aa hdiutil shasum git; do
  command -v "$tool" >/dev/null || die "$tool is not installed"
done
[[ -d "$ROOT/services/cloud/node_modules" ]] ||
  die "run 'pnpm install --frozen-lockfile' in services/cloud first (the publish step uses the ops CLI)"

if [[ -f "$VALUES" ]]; then
  # Only names and addresses; secrets stay in KEYS_DIR.
  set -a
  # shellcheck disable=SC1090
  . "$VALUES"
  set +a
fi
mkdir -p "$OUT"

step "Preflight ($([[ $DRY_RUN -eq 1 ]] && echo dry run || echo release) $TAG)"
if [[ "$DRY_RUN" -eq 1 ]]; then
  SIGN_ID="-"
  CLOUD_JSON="$OUT/cloud.dev.json"
  # Test-only public keys and a placeholder host: a dry-run app cannot sign in.
  node -e '
    const fs = require("fs");
    const k = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const doc = { api_urls: ["https://cloud.example.test"] };
    for (const c of ["catalog_public_keys", "policy_public_keys", "ticket_public_keys"]) doc[c] = k[c];
    fs.writeFileSync(process.argv[2], JSON.stringify(doc, null, 2) + "\n");
  ' "$ROOT/crates/segue-client/vectors/cloud/keys.json" "$CLOUD_JSON"
  node "$FEED" check-cloud-json --file "$CLOUD_JSON" --dev true
else
  command -v gh >/dev/null || die "gh is not installed"
  gh auth status >/dev/null 2>&1 || die "gh is not signed in (gh auth login)"
  if [[ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ]]; then
    die "the worktree has uncommitted changes; release from a clean checkout"
  fi
  COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
  git -C "$ROOT" fetch -q origin main
  git -C "$ROOT" merge-base --is-ancestor "$COMMIT" origin/main ||
    die "HEAD $COMMIT is not on origin/main; macOS releases ship from main"
  if gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
    die "GitHub release $TAG already exists"
  fi

  # Identity by SHA-1 hash, so two certificates with one name cannot clash.
  SIGN_ID="$(security find-identity -v -p codesigning |
    awk -v team="($TEAM_ID)" '/Developer ID Application/ && index($0, team) { print $2; exit }')"
  [[ -n "$SIGN_ID" ]] || die "no valid 'Developer ID Application: … ($TEAM_ID)' identity in the keychain"
  xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null ||
    die "notarytool profile '$NOTARY_PROFILE' does not work (xcrun notarytool store-credentials $NOTARY_PROFILE …)"

  CLOUD_JSON="${SEGUE_CLOUD_JSON:-$HOME/segue-release/cloud.json}"
  [[ -f "$CLOUD_JSON" ]] || die "missing production cloud.json at $CLOUD_JSON (deploy.sh cloud-json)"
  node "$FEED" check-cloud-json --file "$CLOUD_JSON"

  if [[ -z "${SEGUE_CLOUD_URL:-}" ]]; then
    [[ -n "${DOMAIN_A:-}" ]] || die "set SEGUE_CLOUD_URL or DOMAIN_A in $VALUES"
    SEGUE_CLOUD_URL="https://$DOMAIN_A"
  fi
  if [[ "$PUBLISH" -eq 1 ]]; then
    if [[ -z "${SEGUE_OPS_KEY_PKCS8:-}" ]]; then
      export SEGUE_RELEASE_KEY_FILE="${SEGUE_RELEASE_KEY_FILE:-${KEYS_DIR:-$HOME/segue-keys}/policy-1.pkcs8}"
      [[ -f "$SEGUE_RELEASE_KEY_FILE" ]] || die "missing release key $SEGUE_RELEASE_KEY_FILE (policy-1.pkcs8)"
    fi
    if [[ -z "${SEGUE_OPS_TOKEN:-}" ]]; then
      export SEGUE_OPS_TOKEN_FILE="${SEGUE_OPS_TOKEN_FILE:-${KEYS_DIR:-$HOME/segue-keys}/ops_auth_token}"
      [[ -f "$SEGUE_OPS_TOKEN_FILE" ]] || die "missing ops token file $SEGUE_OPS_TOKEN_FILE"
    fi
  fi
  LIVE="$(node "$FEED" current --platform macos --cloud-url "$SEGUE_CLOUD_URL")"
  [[ "$BUILD" -gt "$LIVE" ]] || die "the macOS feed already serves build $LIVE; pass --build above it"
  echo "Feed $SEGUE_CLOUD_URL serves build $LIVE; releasing $BUILD."
  # Upload to the download page whenever the ops token is there, even with --no-publish.
  if [[ -z "${SEGUE_OPS_TOKEN:-}" && -z "${SEGUE_OPS_TOKEN_FILE:-}" &&
        -f "${KEYS_DIR:-$HOME/segue-keys}/ops_auth_token" ]]; then
    export SEGUE_OPS_TOKEN_FILE="${KEYS_DIR:-$HOME/segue-keys}/ops_auth_token"
  fi
fi
# The feed points at the cloud's own download path; the app fetches the same
# path from each cloud.json entry in turn. Dry runs use the placeholder host.
DOWNLOAD_BASE="${SEGUE_CLOUD_URL:-https://cloud.example.test}"
URL="${DOWNLOAD_BASE%/}/downloads/macos/$VERSION-$BUILD/$(basename "$ZIP")"
ENTRIES="$(node "$FEED" entries --file "$CLOUD_JSON")"

step "Building segue-kernel"
if [[ -z "$CORE_REPO" ]]; then
  CORE_REPO="$MACOS_DIR/.build/segue-core"
  if [[ ! -d "$CORE_REPO/.git" ]]; then
    git clone -q https://github.com/raydocs/segue-core.git "$CORE_REPO"
  fi
  git -C "$CORE_REPO" fetch -q origin "$CORE_REF"
  git -C "$CORE_REPO" checkout -q --detach FETCH_HEAD
fi
echo "segue-core $(git -C "$CORE_REPO" rev-parse HEAD)"
# release-kernel: fat LTO, size-optimized (segue-core Cargo.toml).
(cd "$CORE_REPO" && cargo build --profile release-kernel --locked -p segue-kernel)

step "Packaging"
PACKAGE_ARGS=(
  --out "$OUT"
  --version "$VERSION"
  --build "$BUILD"
  --cloud-json "$CLOUD_JSON"
  --kernel-bin "$CORE_REPO/target/release-kernel/segue-kernel"
  --ai-lock "$CORE_REPO/crates/segue-kernel/data/ai-lock.txt"
  --sign-identity "$SIGN_ID"
  --zip "$ZIP"
  --aar "$AAR"
  --dmg "$DMG"
  --release
)
[[ "$DRY_RUN" -eq 1 ]] || PACKAGE_ARGS+=(--notarize "$NOTARY_PROFILE")
bash "$MACOS_DIR/scripts/package-macos.sh" "${PACKAGE_ARGS[@]}"

step "Checking the artifacts"
APP="$OUT/Segue.app"
[[ "$(plutil -extract CFBundleVersion raw -o - "$APP/Contents/Info.plist")" == "$BUILD" ]] || die "app build mismatch"
cmp -s "$CLOUD_JSON" "$APP/Contents/Resources/cloud.json" || die "the app does not carry $CLOUD_JSON"
grep -qx 'DEV_FLAGS=0' "$APP/Contents/Resources/install-helper.sh" || die "the bundled installer keeps its test-only flags"
CHECK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/segue-release-check.XXXXXX")"
trap 'rm -rf "$CHECK_DIR"' EXIT
ditto -x -k "$ZIP" "$CHECK_DIR"
codesign --verify --deep --strict "$CHECK_DIR/Segue.app"
if [[ "$DRY_RUN" -eq 0 ]]; then
  for target in "$APP" "$DMG"; do
    team="$(codesign -dv "$target" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
    [[ "$team" == "$TEAM_ID" ]] || die "$target is signed by team '$team', not $TEAM_ID"
  done
  xcrun stapler validate "$CHECK_DIR/Segue.app"
  spctl --assess --type execute --verbose=2 "$CHECK_DIR/Segue.app"
  spctl --assess --type open --context context:primary-signature --verbose=2 "$DMG"
fi

AAR_CHECK="$CHECK_DIR/aar"
mkdir -p "$AAR_CHECK"
aa extract -i "$AAR" -d "$AAR_CHECK"
codesign --verify --deep --strict "$AAR_CHECK/Segue.app"
[[ "$DRY_RUN" -eq 1 ]] || xcrun stapler validate "$AAR_CHECK/Segue.app"

write_release() { # <file> <artifact> <url>
  cat >"$1" <<EOF
{
  "build": $BUILD,
  "minimumBuild": $MINIMUM_BUILD,
  "sha256": "$(shasum -a 256 "$2" | cut -d' ' -f1)",
  "url": "$3",
  "version": "$VERSION"
}
EOF
}
AAR_URL="${URL%/*}/$(basename "$AAR")"
FEED_ARTIFACT="$ZIP"
LZMA_ARGS=(--lzma-json "$LZMA_JSON" --lzma-artifact "$AAR")
if [[ -n "$LZMA_READER_BUILD" && "$MINIMUM_BUILD" -ge "$LZMA_READER_BUILD" ]]; then
  # Every build the feed still serves reads LZMA: the feed names the .aar.
  FEED_ARTIFACT="$AAR"
  URL="$AAR_URL"
  LZMA_ARGS=()
fi
write_release "$RELEASE_JSON" "$FEED_ARTIFACT" "$URL"
write_release "$LZMA_JSON" "$AAR" "$AAR_URL"
(cd "$OUT" && shasum -a 256 "$(basename "$DMG")" "$(basename "$ZIP")" "$(basename "$AAR")" >SHA256SUMS)
cat "$RELEASE_JSON"

if [[ "$DRY_RUN" -eq 1 ]]; then
  step "Rehearsing the publish against a throwaway local origin"
  node "$FEED" rehearse --platform macos --release-json "$RELEASE_JSON" --artifact "$FEED_ARTIFACT" \
    --files "$DMG,$ZIP,$AAR" ${LZMA_ARGS[@]+"${LZMA_ARGS[@]}"}
  echo
  echo "Dry run OK: $DMG, $ZIP, $AAR (ad-hoc signed, dev cloud.json). Nothing was signed, uploaded or published."
  exit 0
fi

step "Uploading to GitHub release $TAG"
gh release create "$TAG" --repo "$REPO" --target "$COMMIT" --prerelease \
  --title "Segue for Mac $VERSION ($BUILD)" \
  --notes "Segue for Mac beta $VERSION, build $BUILD. Testers: open the DMG and drag Segue to Applications; installed copies update from the app menu." \
  "$DMG" "$ZIP" "$AAR" "$RELEASE_JSON" "$LZMA_JSON" "$OUT/SHA256SUMS"

UPLOAD_CMD=(node "$FEED" upload --platform macos --cloud-url "$SEGUE_CLOUD_URL" --release-json "$RELEASE_JSON"
  --files "$DMG,$ZIP,$AAR" --check-urls "$ENTRIES")
if [[ -n "${SEGUE_OPS_TOKEN:-}" || -n "${SEGUE_OPS_TOKEN_FILE:-}" ]]; then
  step "Uploading to the download page on $SEGUE_CLOUD_URL (checked through $ENTRIES)"
  "${UPLOAD_CMD[@]}"
else
  echo
  echo "No ops token: not uploaded to the download page. With SEGUE_OPS_TOKEN_FILE set, run:"
  printf '  %q' "${UPLOAD_CMD[@]}"; echo
fi

PUBLISH_CMD=(node "$FEED" publish --platform macos --cloud-url "$SEGUE_CLOUD_URL" --release-json "$RELEASE_JSON"
  --artifact "$FEED_ARTIFACT" ${LZMA_ARGS[@]+"${LZMA_ARGS[@]}"})
if [[ "$PUBLISH" -eq 0 ]]; then
  echo
  echo "Uploaded $TAG. To publish it to the feed with the offline release key:"
  printf '  %q' "${PUBLISH_CMD[@]}"; echo
  exit 0
fi
step "Publishing build $BUILD to $SEGUE_CLOUD_URL/api/v1/release"
"${PUBLISH_CMD[@]}"
echo
echo "Released $TAG: ${SEGUE_CLOUD_URL%/}/downloads/ (also https://github.com/$REPO/releases/tag/$TAG)"
