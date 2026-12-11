-- Tamper-evident audit log: each entry stores the hash of the entry before
-- it and its own hash (SHA-256, hex; see db/audit.rs). Entries written
-- before this migration have neither and are reported as unchained.
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS prev_hash TEXT;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS entry_hash TEXT;
