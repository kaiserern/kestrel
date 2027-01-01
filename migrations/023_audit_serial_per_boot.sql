-- 023_audit_serial_per_boot.sql - auditd restarts its serial numbers at every boot, so the serial
-- alone overwrote older records. The record time makes the key unique again.
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_agent_id_serial_key;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_agent_serial_ts_key UNIQUE (agent_id, serial, ts);

-- Longest normal pause of a log source: a source that writes once a day is not silent after an hour.
ALTER TABLE source_health ADD COLUMN IF NOT EXISTS max_gap interval NOT NULL DEFAULT interval '0';
