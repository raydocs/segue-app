-- 0006: signed release feed. One row per published build, newest build served.
CREATE TABLE release_feed (
  build INTEGER PRIMARY KEY,
  envelope_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
