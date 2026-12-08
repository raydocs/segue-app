-- 0003: issued non-secret ticket metadata
CREATE TABLE issued_tickets (
  device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  key_id INTEGER NOT NULL,
  issued_at INTEGER NOT NULL,
  not_before INTEGER NOT NULL,
  not_after INTEGER NOT NULL,
  claims_json TEXT NOT NULL
);
