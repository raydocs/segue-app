# `segue-cloud`: the Segue control plane

TypeScript control plane for Segue: accounts, devices, catalog/policy
publication, device tickets, home-line assignment and the relay revocation
feed. The wire contract it emits is verified against `crates/segue-client`
(see [Contract parity](#contract-parity)).

Design: [`docs/design/segue-cloud-mvp.md`](../../docs/design/segue-cloud-mvp.md).

## One handler set, two runtimes

Every route lives in `src/` as a D1-compatible handler. Two entry points load
the same handlers:

| Runtime | Entry point | Database | Status |
| --- | --- | --- | --- |
| **Node + SQLite (WAL)** | `server/node-server.ts` (`scripts/serve-node.ts`) | `node:sqlite` through a D1 shim (`server/sqlite-d1.ts`) | **Canonical production origin.** This is what `deploy/segue-cloud.service` runs and what the contract fixtures are exported from. |
| Cloudflare Worker | `src/index.ts` | D1 (`wrangler.jsonc`) | Same handlers, D1 storage. Kept for the eventual edge deployment; not the MVP's origin. |

The Node origin serves exactly the Worker's `fetch` handler
(`createWorkerHandler`) over `node:http`, plus the 5-minute `scheduled` job as a
timer. Keeping one handler set means a route cannot drift between the two
runtimes: `pnpm typecheck` compiles `src/` twice (Worker types, then Node
types) and `pnpm test` runs the e2e suite against the Worker handler on the
SQLite shim.

`server/sqlite-d1.ts` sets `PRAGMA journal_mode = WAL` and checkpoints with
`wal_checkpoint(TRUNCATE)` on shutdown, so an on-disk `.db` plus its `-wal` are
the durable state; `scripts/backup-sqlite.ts` takes a consistent snapshot with
`VACUUM INTO`.

## Layout

```
src/        handlers shared by both runtimes (routing, auth, ops, relay, ...)
server/     Node origin: node:http server + D1-over-node:sqlite shim
scripts/    serve / backup / ops-cli / export-contract-fixtures (.ts + .mjs wrappers)
migrations/ D1-dialect SQL, applied by the SQLite shim and by wrangler
test/       vitest: Worker e2e, Node origin WAL/backup, ops CLI
deploy/     systemd unit, Caddyfiles, env example
            production/: Docker go-live kit (origin, forwarder, cloud.json, runbook)
```

## Develop

Node 24 and pnpm 10+ (the lockfile is v9; CI pins pnpm 10 and Node 24).

```sh
cd services/cloud
pnpm install --frozen-lockfile
pnpm typecheck        # tsc Worker project, then the Node project
pnpm test             # vitest
pnpm serve            # Node + SQLite origin (compiles to a temp dir unless dist-node exists)
pnpm build:node       # dist-node/, as deploy/segue-cloud.service expects
pnpm ops --help       # operator CLI (keygen, publish catalog/policy, revoke device)
```

The Node origin reads `HOST`, `PORT`, `SQLITE_DB_PATH`, secrets and public-key
lists from the process environment or `*_FILE` paths; see `deploy/env.example`.

## Production go-live

[`deploy/production/`](deploy/production/README.md) runs the Node origin on Bun
(same code, bundled with `bun build`; CI also runs the test suite on Bun) with
Caddy TLS for entries A (direct) and B (Cloudflare), a SQLite backup sidecar and
rotated logs; a Caddy forwarder for entry C; and builds the production
`cloud.json` from the three entry URLs and the public keys. Everything is driven
by one git-ignored `values.env`. The runbook is in Chinese, for the operator.
`deploy/production/test/smoke.sh` exercises the whole kit on one Docker host.

## AI lock and release feed

Every published policy carries the 25 Tono AI names (`src/ai-lock.ts`) in
`ai_domains` ahead of the ops-managed list; a signed policy that drops one is
refused with `POLICY_AI_FLOOR_MISSING`. A `direct` rule that equals, is a parent
or child of, or (for prefixes) overlaps an AI name or prefix is refused with
`POLICY_DIRECT_RULE_COVERS_AI`, on preview and on publish. `crates/segue-client`
refuses the same bundles with `direct_rule_covers_ai`.

`GET /api/v1/release` (macOS) and `GET /api/v1/release/windows` (Windows) serve
each platform's newest signed `{build, version, url, sha256, minimumBuild}`
envelope (no auth; signed under `segue-release-v1\0` with a policy key).
`PUT /api/v1/ops/release` (`pnpm ops publish-release`) and
`PUT /api/v1/ops/release/windows` (`pnpm ops publish-release --platform windows`)
publish them; builds only move forward on each platform.

## Telemetry

`POST /api/v1/telemetry` takes batches of closed-set events from signed-in
devices; `pnpm ops telemetry summary|builds|trend|device` queries them
(`docs/design/telemetry.md`). Rows are kept 30 days.
`pnpm telemetry-e2e-cloud --dir <dir>` starts a throwaway origin for client
end-to-end runs.

## Contract parity

`scripts/export-contract-fixtures.ts` drives the real Worker handler over
SQLite D1 with deterministic synthetic Ed25519 keys, then writes the exact wire
bytes it would serve:

```
bootstrap.json  catalog.envelope.json  policy.envelope.json
device.ticket   revocations.txt        keys.json
```

into `crates/segue-client/vectors/cloud/`, where
`crates/segue-client/tests/cloud_contract.rs` admits the catalog and policy,
validates the `SGT1` ticket, and prepares a kernel config from them. The CI
`cloud` job regenerates the fixtures into a temp dir and `diff`s them against
the committed vectors, so a handler change that alters served bytes fails
before the Rust contract test can do anything else. Regenerate deliberately
after an intended wire change:

```sh
pnpm export-contract-fixtures            # writes crates/segue-client/vectors/cloud
pnpm export-contract-fixtures <dir>      # writes elsewhere (CI uses this)
```

The keys in `keys.json` are derived from fixed labels (`SHA-256` seeds) — test
fixtures only, never used in a deployment.
