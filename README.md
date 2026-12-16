# Segue apps

The Segue consumer apps: macOS first, then Windows, phones later. The core
(engine, kernel, transports, FFI) lives in `raydocs/segue-core`; this repository
holds everything above it: `segue-client`, the app shells, privileged helpers,
the control plane, and their design documents.

- `docs/design/` — macOS, Windows, `segue-client`, `segue-cloud` MVP
- `docs/research/` — client and kill-switch studies, AI destination list sources
- `docs/beta/` — beta tester guides (Chinese and English)

## Rust development

Run `scripts/rust-dev test` for `segue-client` and `scripts/rust-dev build` for a
host debug build. Both use the root Cargo manifests and `--locked` on Rust 1.96.0.
Keep `cargo test --workspace --locked` for full validation, including doctests.

On Linux x86-64 with glibc, the test command uses Subrosa 0.2.0 in Cargo trial
mode. `--verify-reuse` reruns previously passing tests. The first run downloads
the official archive, checks its OpenSSH signature, and caches `sr` under
`$XDG_CACHE_HOME/segue-app` (default `~/.cache/segue-app`). Each run checks the
binary digest. Set `SEGUE_RUST_TOOL=cargo` to skip Subrosa, including downloads.
Other hosts, CI and explicit Cargo targets stay on Cargo. A failed verification
or test stops the command.

Across five source edits on Linux, median test time fell from 1.65 to 1.34 s
with the same 45 tests. Builds after edits took 0.59 vs 0.63 s, so builds still
default to Cargo. To reuse a warm store in a second worktree, run
`SEGUE_RUST_TOOL=sr scripts/rust-dev build` (6.78 vs 0.17 s before wrapper
overhead). Trial outputs live under `target/.subrosa`, not `target/debug`.
