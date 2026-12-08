- `docs/design/macos.md` now describes Segue as the product that replaces
  Tono. It adds nine rules that rule out Tono's update and recovery bugs
  (only a user action clears intent, no process owns protection, no system
  proxy or per-service DNS writes, no stored "verified" flags, durable
  failure reasons, refusal codes mapped to actions, updates consume nothing,
  updates never gate IPC, no direct rule over an AI name or CIDR). The
  update transaction plan is replaced by a `bin/<build>` symlink swap, the
  AI lock covers Tono's 25 AI names, and a new §8 moves Tono users with
  Tono's own emergency commands without touching its update ledger. Stages
  follow the L1/L2/L3 lanes on `feat/segue-rebuild`.
