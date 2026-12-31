-- 013: the pre-cutoff events partition holds all rows until the next cutoff;
-- attach-day partitions get the parent index automatically, but pre-existing
-- events_until_* tables need the category/time index explicitly for scoped
-- correlation queries. Use a loop because the cutoff name depends on the day
-- the initial migration ran.
DO $$
DECLARE r record;
BEGIN
    FOR r IN
        SELECT tablename FROM pg_tables
        WHERE schemaname = current_schema() AND tablename LIKE 'events_until_%'
    LOOP
        EXECUTE format('CREATE INDEX IF NOT EXISTS %I ON %I (category, ts DESC)',
                       r.tablename || '_category_ts_idx', r.tablename);
    END LOOP;
END $$;
