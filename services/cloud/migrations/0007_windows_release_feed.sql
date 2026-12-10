-- 0007: signed Windows release feed. Separate table so the macOS release_feed
-- stays untouched and each platform's build numbers advance on their own.
CREATE TABLE release_feed_windows (
  build INTEGER PRIMARY KEY,
  envelope_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
