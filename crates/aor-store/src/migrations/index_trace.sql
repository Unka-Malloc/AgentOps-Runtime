ALTER TABLE records ADD COLUMN trace_id TEXT;
CREATE INDEX IF NOT EXISTS idx_records_trace_ts ON records(trace_id, ts_ms);
