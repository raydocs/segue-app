-- 0004: residential home line pool and per-account pinning
CREATE TABLE home_lines (
  id TEXT PRIMARY KEY,
  isp TEXT NOT NULL DEFAULT 'default',
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
  max_accounts INTEGER NOT NULL DEFAULT 10 CHECK(max_accounts BETWEEN 1 AND 50),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

ALTER TABLE users ADD COLUMN home_line_id TEXT REFERENCES home_lines(id) ON DELETE SET NULL;
CREATE INDEX idx_users_home_line ON users(home_line_id, status);
