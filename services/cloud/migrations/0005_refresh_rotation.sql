-- 0005: detect rotated refresh-token replay, and mark devices evicted in one transaction
ALTER TABLE sessions ADD COLUMN previous_refresh_hash TEXT;
ALTER TABLE sessions ADD COLUMN rotated_at INTEGER;

CREATE INDEX idx_sessions_prev_refresh ON sessions(previous_refresh_hash);

ALTER TABLE devices ADD COLUMN evict_nonce TEXT;
