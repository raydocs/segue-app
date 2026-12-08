## review-9-round5

Fourth review of #9 (`13cf4bb`), fixed only where a test reproduced the
finding on the unchanged code.

- Release removes every resolver file carrying Segue's marker, not only the
  current list's. A suffix dropped while armed, or a helper restarted after a
  crash mid-disarm, used to leave files behind while Restore answered status.
- A failed Restore stays on screen through a later failed helper poll too.
- An offline sign-out whose retry record cannot be saved keeps the session
  instead of dropping the only refresh token.
- The installer keeps a PF token when both `pfctl -X` and the References
  query fail.
- The packaged AI list floor is segue-core's whole built-in list
  (`apps/macos/scripts/ai-lock.floor.txt`), matched as fixed strings.
- `HelperErrorCode.all` lists `stale_generation` and `release_failed`.
- Docs tell manual testers to run `install-helper.sh` only from a copy no
  other user can write.
