-- 0008: automatic client telemetry. One row per event a signed-in device
-- reported. Only closed-set codes and allowlisted attributes are stored
-- (see src/telemetry.ts); rows older than 30 days are deleted by the cron.
CREATE TABLE telemetry_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  event_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  platform TEXT NOT NULL,
  app_version TEXT,
  app_build TEXT,
  helper_build TEXT,
  kernel_build TEXT,
  os_version TEXT,
  kind TEXT NOT NULL,
  code TEXT,
  step TEXT,
  outcome TEXT,
  duration_ms INTEGER,
  attrs_json TEXT NOT NULL DEFAULT '{}',
  UNIQUE(device_id, event_id)
);

CREATE INDEX idx_telemetry_received ON telemetry_events(received_at);
CREATE INDEX idx_telemetry_kind_code ON telemetry_events(kind, code, at);
CREATE INDEX idx_telemetry_device ON telemetry_events(device_id, at);
