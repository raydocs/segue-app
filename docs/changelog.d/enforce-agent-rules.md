CI & macOS tooling:
- Add `apps/macos/scripts/check-swift-compat.py` to enforce explicit `init` on structs with `private let/var` stored properties (Swift 6.3 / Xcode 26.6 compatibility).
- Add `scripts/check-repo-hygiene.py` to catch local developer paths, private keys, GPL headers, private reference paths, non-RFC5737 public IPs in example deploy configs, `AGENTS.md` bloat (> 2 KiB), and broken doc pointers.
- Split `requireActiveSession` from `requireAuth` in `services/cloud/src/auth.ts` so session-only endpoints work even on plan-expired accounts, and prune 0/9 unopened non-CI docs per blinded ablation evaluation.
- Wire both checks into `.github/workflows/ci.yml`.
