# Segue apps

The Segue consumer apps: macOS first, then Windows, phones later. The core
(engine, kernel, transports, FFI) lives in `raydocs/segue-core`; this repository
holds everything above it: `segue-client`, the app shells, privileged helpers,
the control plane, and their design documents.

- `docs/design/` — macOS, Windows, `segue-client`, `segue-cloud` MVP
- `docs/research/` — client and kill-switch studies, AI destination list sources

## Rust development

Run `scripts/rust-dev test [package]` or `scripts/rust-dev build [package]` for
one host package (default `segue-client`). Both use the root Cargo manifests
and `--locked` on Rust 1.96.0. Keep `cargo test --workspace --locked` for full
validation, including doctests. The separate Windows UI workspace is unchanged.

On Linux x86-64 with glibc, tests for `segue-client` and `segue-service` use
Subrosa 0.2.0 in Cargo trial mode. `--verify-reuse` reruns previously passing
tests. The first run downloads the official archive, checks its OpenSSH signature,
and caches `sr` under `$XDG_CACHE_HOME/segue-app` (default `~/.cache/segue-app`).
Each run checks the binary digest. Set `SEGUE_RUST_TOOL=cargo` to skip Subrosa,
including downloads. Other hosts, CI and explicit Cargo targets stay on Cargo.
A failed verification or test stops the command.

Across five source edits on Linux, median test time fell from 1.64 to 1.30 s
for the client (45 tests) and 1.72 to 1.48 s for the service (55 tests).
`segue-helper` stayed on Cargo because edited tests slowed from 0.73 to 0.78 s;
`segue-app-core` took longer on its initial build. Builds after edits were slower
for both selected packages, so builds default to Cargo. To reuse a warm store
in a second worktree, run `SEGUE_RUST_TOOL=sr scripts/rust-dev build segue-client`.
Trial outputs live under `target/.subrosa`, not `target/debug`.
