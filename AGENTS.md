# Segue Apps

- Clean-room public repo: never copy private reference code/comments or GPL text, and never commit secrets, live keys/endpoints, or real user data (synthetic RFC 5737/3849 and `.example` only). Never push directly to `main`.
- Never run `sudo`/root commands, install helpers, or modify PF/routes/DNS/`utun` on a dev or CI host. Privileged macOS matrix/E2E runs require a throwaway VM (`SEGUE_VM_MATRIX=throwaway`); see `apps/macos/scripts/vm/README.md`.
- Validation (`-j 4` max for Cargo on shared Mac hosts; on the owner's Mac mini, Cargo lives under `/Volumes/dev/ci/{cargo,rustup}`):
  - Rust (`1.96.0`): `cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked`
  - macOS Swift: `cd apps/macos && swift test`
  - Cloud: `cd services/cloud && pnpm typecheck && pnpm test`
  - Checks: `python3 scripts/check-repo-hygiene.py && python3 apps/macos/scripts/check-swift-compat.py`
- Cloud: edit `services/cloud` only on `main` (production deploys it); `feat/segue-windows` gets a byte-identical copy (CI checks). After wire changes, rerun `pnpm export-contract-fixtures` (CI diffs the vectors).
- AI-lock floor: `apps/macos/scripts/ai-lock.floor.txt`, `apps/macos/Sources/SegueAILayer/AILockList.swift`, and `services/cloud/src/ai-lock.ts` mirror `raydocs/segue-core`'s `crates/segue-kernel/data/ai-lock.txt` (add-only).
- CI: hosted `rust`, `cloud`, and `macos` (`macos-26`) jobs run on PRs into `main` and `feat/**`. `macos-xcode27` is opt-in (`workflow_dispatch` with `run_xcode27=true`).

## Telemetry: check it first
- Debugging a client bug? Query telemetry first: `pnpm ops telemetry summary|builds|trend|device` in `services/cloud`. New failure paths report a code (`docs/design/telemetry.md`).

## Domain Docs
- macOS: `docs/design/macos.md`, `apps/macos/scripts/vm/README.md`
- Windows: `docs/design/windows.md`
- Client & cloud: `docs/design/segue-client.md`, `docs/design/segue-cloud-mvp.md`, `services/cloud/README.md`, `docs/design/telemetry.md`
