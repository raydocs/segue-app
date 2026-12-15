- Windows release downloads move onto the cloud's own entries, as on main:
  the release feed's `url` points at `/downloads/windows/<version>-<build>/`
  on entry A, `release-windows.yml` uploads `SegueSetup` there with
  `feed.mjs upload` and checks it through every `cloud.json` entry, and the
  tray updater fetches that path from each entry in turn (6 s to connect
  and between bytes) until the signed sha256 matches. The Authenticode
  publisher check is unchanged. The origin download routes and `feed.mjs`
  are the same files as on main.
