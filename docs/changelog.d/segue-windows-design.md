- `docs/design/windows.md` is rewritten for the Windows lanes on
  `feat/segue-windows`. The Windows service is written fresh in Rust (no
  Tono code), links `segue-client`, and holds the AI lock in persistent WFP
  filters (no block-all) and NRPT rules that point at a loopback guard when
  the tunnel is down, so armed names fail closed from the first packet after
  boot. Rules 1–9 from `macos.md` apply with a Windows test each. Updates use
  versioned folders and one pointer file instead of a symlink swap, Windows
  gets its own release route so macOS clients are untouched, and §9 moves
  Tono users with Tono's own recovery commands. Lanes W0–W7 and the
  settled owner decisions (Azure Artifact Signing for Authenticode, the
  owner's Windows machine on Instabox for the VM matrix) close the document.
