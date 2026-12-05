CI & macOS tooling:
- Add `apps/macos/scripts/check-swift-compat.py` to enforce explicit `init` on structs with `private let/var` stored properties (Swift 6.3 / Xcode 26.6 compatibility).
- Add `scripts/check-repo-hygiene.py` to catch local developer paths, private keys, GPL headers, private reference paths, and non-RFC5737 public IPs in example deploy configs.
- Wire both checks into `.github/workflows/ci.yml`.
