- The macOS product floor (`apps/macos/scripts/ai-lock.floor.txt` and
  `AILockList.productFloorSuffixes`) follows segue-core main at 7d2b007,
  which merged PR 93: 42 to 55 suffixes, adding Tono's 13 names. Packaging
  and packaged-app admission now refuse an `ai-lock.txt` without them, so a
  release must be built from segue-core 7d2b007 or later.
