-- 012_perf.sql - faster category-scoped correlation and retention indexes.
CREATE INDEX IF NOT EXISTS events_category_ts_idx ON events (category, ts DESC);
CREATE INDEX IF NOT EXISTS audit_events_ts_idx ON audit_events (ts DESC);
CREATE INDEX IF NOT EXISTS source_health_seen_idx ON source_health (last_seen);
