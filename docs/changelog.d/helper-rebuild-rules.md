- The macOS helper keeps rebuild rules 1, 2, 4, 5 and 8, each pinned by a test
  (`RebuildRulesTests`): only an explicit `disarm` (or the release daemon's
  `restore`) clears intent; a watchdog stops a kernel that stays in
  `reconnecting` for 12 s and does nothing else; a corrupt intent file is never
  rewritten at start; a new helper converges from the intent file; status is
  read from the machine; the helper never reads update state.
- Each daemon writes `<daemon>.last-failure.json` (stage plus an allowlisted
  reason code) next to the intent file, at the failure and before a fatal exit.
- Rule 3: `AILayerController.restoreLegacySnapshot` and its per-service DNS
  writer are gone; the AI layer makes no `networksetup` call.
- Helper refusals carry their own codes (`HelperErrorCode`, table in
  `docs/design/macos.md`). A failed intent save refuses the arm or disarm with
  `intent_write_failed` and changes nothing. `kernel_pause` on a production
  helper is `dev_verb_refused`, not `unauthorized`.
