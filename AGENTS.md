# Segue Apps

- Public clean-room repo: never copy private reference code/comments, GPL text, or commit secrets, live keys/endpoints, or real user data (synthetic RFC 5737/3849 & `.example` only). Never push to `main`.
- Safety: never run `sudo`/root commands, install helpers, or modify host PF/routes/DNS/`utun`.
- Toolchains (`-j 4` max for Cargo):
  - Rust: `export CARGO_HOME=/Volumes/dev/ci/cargo RUSTUP_HOME=/Volumes/dev/ci/rustup CARGO_TARGET_DIR=/Volumes/dev/ci/app-target.noindex PATH=/Volumes/dev/ci/cargo/bin:$PATH`
  - Swift: `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test`
  - Cloud: `cd services/cloud && PATH="$HOME/.local/node/bin:$PATH" corepack pnpm run typecheck && PATH="$HOME/.local/node/bin:$PATH" corepack pnpm test`
- Before finishing, run `python3 scripts/check-repo-hygiene.py` and `python3 apps/macos/scripts/check-swift-compat.py`.

## Domain Docs
- Cloud API & session lifecycle: `docs/design/segue-cloud-mvp.md`, `services/cloud/README.md`.
