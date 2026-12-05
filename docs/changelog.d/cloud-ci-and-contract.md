- CI gates the control plane: a new `cloud` job on `ubuntu-latest` installs
  Node 24 + pnpm 10 and `services/cloud/pnpm-lock.yaml` with
  `--frozen-lockfile`, then runs `pnpm typecheck` (Worker and Node projects),
  `pnpm test` (vitest), and regenerates the contract fixtures into a temp dir
  to `diff` them against `crates/segue-client/vectors/cloud/`. Any change to
  served bytes fails CI before the Rust contract test runs.
- `services/cloud/README.md` states the canonical runtime: Node + SQLite WAL
  (`server/node-server.ts`, `node:sqlite` via the D1 shim, `PRAGMA
  journal_mode = WAL`) is the production origin, and the Cloudflare Worker
  (`src/index.ts`) runs the same D1-compatible handlers. Also documents
  develop/publish and the fixture export flow.
- `crates/segue-client/tests/cloud_contract.rs` adds edge-case assertions:
  tampered bodies are `BadSignature`, unknown/no keys are refused, catalog and
  policy floors produce `DigestConflict`/`Rollback`, expired artifacts fail,
  a ticket for another device is `DeviceMismatch`, out-of-window tickets are
  `NotYetValid`/`Expired`, and a flipped signature is `BadSignature`. A second
  test checks `bootstrap.json` carries the exact envelope bytes and that
  `revocations.txt` is the `seq`/`synced_at`/ids/`end` form segue-relay parses.
