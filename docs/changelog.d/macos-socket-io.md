- macOS helper IPC reads and writes in 64 KiB chunks. `SegueHelperProtocol`
  gains `BufferedLineSocketIO` and `BufferedSocketLineReader`; `HelperLineIO`
  (SegueKit) and `LineIO` (SegueHelperCore) delegate to it. The helper and
  release servers hold one reader per accepted connection, so a client that
  pipelines two requests into one `write(2)` keeps the bytes past the first
  newline. An `install_bundle` of 12 MiB now costs about 200 reads instead of
  12 million.
