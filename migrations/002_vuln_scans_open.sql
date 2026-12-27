-- Chunked vulnerability reports open a vuln_scans row on the first chunk and close it
-- on the last one, so finished_at must be nullable while a scan is in flight.
ALTER TABLE vuln_scans ALTER COLUMN finished_at DROP NOT NULL;
ALTER TABLE vuln_scans ALTER COLUMN finished_at DROP DEFAULT;
