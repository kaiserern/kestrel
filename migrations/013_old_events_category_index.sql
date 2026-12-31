-- 013: the events partition created before 2027 holds all rows until 2027-01-01;
-- attach-day partitions get the parent index automatically, but this pre-existing
-- partition needs the category/time index explicitly for global correlation.
CREATE INDEX IF NOT EXISTS events_until_20270101_category_ts_idx
    ON events_until_20270101 (category, ts DESC);
