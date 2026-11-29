-- 0002: catalog, AI list, signed policy revisions, revocation clock
CREATE TABLE managed_catalog (
  singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
  revision INTEGER NOT NULL,
  envelope_json TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE managed_ai_list (
  singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
  revision INTEGER NOT NULL,
  domains_json TEXT NOT NULL,
  cidrs_json TEXT NOT NULL,
  processes_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE policy_revisions (
  version INTEGER PRIMARY KEY,
  body_json TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE revocation_clock (
  singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
  seq INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO revocation_clock (singleton_id, seq, updated_at) VALUES (1, 1, 0);

CREATE INDEX idx_policy_expires ON policy_revisions(expires_at, version);
