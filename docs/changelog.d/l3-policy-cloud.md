- `services/cloud`: every signed policy carries Tono's 25 AI names in
  `ai_domains` (`src/ai-lock.ts`), ahead of the ops-managed list. Ops can add
  names (`put-ai-list`, `ai_extra_domains`) and cannot remove these:
  a policy that drops one fails with `POLICY_AI_FLOOR_MISSING`. Tono's
  hard-coded `160.79.104.0/23` is not carried.
- Rule 9: a `direct` rule equal to, a parent or child of an AI suffix, a
  keyword inside one, or a CIDR overlapping an AI prefix (either direction)
  is refused, never dropped. Cloud preview and publish return
  `POLICY_DIRECT_RULE_COVERS_AI`; `segue-client` bundle admission returns
  `PolicyError::DirectRuleCoversAi` (`direct_rule_covers_ai`);
  `AILockList.firstDirectRuleConflict(rules:)` is the Mac check, still to be
  called from `BootstrapAdmission`. New policy vectors cover child, parent,
  `grok.x.com`, and wider and narrower CIDRs.
- Release feed: `GET /api/v1/release` (public) and `PUT /api/v1/ops/release`
  (`pnpm ops publish-release`) serve and publish `{build, version, url,
  sha256, minimumBuild}` in the policy Ed25519 envelope. It reuses the policy
  key under the signature context `segue-release-v1\0`. Builds only move
  forward on the server. `segue_client::admit_release` verifies it and keeps
  no floor. Migration `0006_release_feed.sql`; the contract fixtures now
  include `release.envelope.json`.
- `apps/macos` test fixture `ai-lock.txt` follows segue-core PR 93 (42 to 55
  suffixes); `AILockListTests` asserts all 25 Tono names are in it.
