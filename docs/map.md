# Segue apps: project map

Read this before exploring; open only the module and doc section the task needs. The design docs run 400–850 lines, so list their headings (`grep -n '^## ' docs/design/<doc>.md`) and read one section instead of the whole file.
- `crates/segue-client/` – portable Rust product logic every app shell links; no OS calls. `fsm.rs` connect state machine, `client.rs` shell-facing owner + ports, `catalog.rs`/`policy.rs`/`envelope.rs` signed catalog and policy, `ai_lock.rs` rule 9, `release.rs` signed release feed, `ticket.rs`/`account.rs` device ticket and session, `status.rs` UI snapshot. `vectors/` are conformance fixtures shared with cloud. Doc: `docs/design/segue-client.md`.
- `apps/macos/` – one SwiftPM package (`Package.swift`). Process layout in `docs/design/macos.md` §3:
  - `Sources/Segue` menu-bar SwiftUI app; `Sources/SegueKit` app-side models and clients (cloud, helper IPC, updater, diagnostics, telemetry).
  - `Sources/SegueCoreHelper` + `SegueHelperCore` root LaunchDaemon that supervises `segue-kernel` (from `raydocs/segue-core`); `SegueHelperProtocol` the socket wire types.
  - `Sources/SegueAILayer` AI lock outside the process (PF anchor, resolver files, lock list).
  - `Sources/SegueRelease*` "Restore network" daemon; `Sources/SegueInstaller*` on-demand installer daemon.
  - `Tests/<Target>Tests`; `scripts/` packaging, release, VM matrix (`scripts/vm/README.md`).
- `services/cloud/` – TypeScript control plane, one handler set for the Worker and the Node origin. `src/` handlers (`login`, `auth`, `bootstrap`, `relay`, `release`, `telemetry`, `ops`), `server/` Node origin, `migrations/` SQL, `test/` vitest, `deploy/` go-live kit (`deploy/node/` adds a node: server templates and the catalog entry), `scripts/ops-cli.ts` the `pnpm ops` CLI. Doc: `services/cloud/README.md`, then `docs/design/segue-cloud-mvp.md`.
- `apps/android/` – ARM64 engineering preview. Compose, VPN service and local lab setup in `apps/android/README.md`. `native/` is a separate Rust workspace for the JNI adapter.
- `apps/windows/` – tray UI (`ui`), app logic (`app-core`), protection and updates (`service`), NSIS packaging (`installer`) and VM checks (`scripts/vm`). Shared rules: `crates/segue-helper/`. See `docs/design/windows.md` and `apps/windows/AGENTS.md`.
- `docs/beta/` tester guides; `docs/changelog.d/` one note per change; `docs/research/` background only, rarely needed.
- CI: `.github/workflows/ci.yml` (skips `docs/**`-only pushes); `release-macos.yml`. Orb bootstrap: `.agents/setup`.
- Design docs: macOS `docs/design/macos.md` (+ `apps/macos/scripts/vm/README.md`), Windows `docs/design/windows.md`, client `docs/design/segue-client.md`, cloud `docs/design/segue-cloud-mvp.md` and `services/cloud/README.md`, telemetry `docs/design/telemetry.md`.
