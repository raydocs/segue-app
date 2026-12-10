- Release downloads move onto the cloud's own entries. The Node origin
  serves a plain download page at `/downloads/` and the installers under
  `/downloads/<platform>/<version>-<build>/`; ops uploads them in 4 MB pieces
  with the ops token, and a committed file never changes. `feed.mjs upload`
  sends the files, updates the page and reads every file back through each
  `cloud.json` entry; the release scripts run it, and the dry-run rehearsal
  uploads to its throwaway origin too. The feed's `url` now points at the
  download path on entry A, and the macOS updater fetches that path from
  each entry in turn (6 s per entry, like API calls) until the signed
  sha256 matches. GitHub prereleases stay as a backup copy.
