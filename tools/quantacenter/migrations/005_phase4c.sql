-- ===========================================================================
-- QuantaCenter Phase 4C — Audit Logging
-- File: tools/quantacenter/migrations/005_phase4c.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================

-- Audit log — immutable record of every mutating API call
CREATE TABLE IF NOT EXISTS audit_log (
    id              BIGSERIAL PRIMARY KEY,
    timestamp       TEXT NOT NULL DEFAULT NOW(),
    user_id         TEXT,
    username        TEXT,
    action          TEXT NOT NULL,           -- e.g. "create", "update", "delete", "login"
    resource_type   TEXT NOT NULL,           -- e.g. "vm", "host", "user", "api_key"
    resource_id     TEXT,
    source_ip       TEXT,
    user_agent      TEXT,
    request_method  TEXT,                    -- GET, POST, PUT, DELETE
    request_path    TEXT,
    status_code     INTEGER,
    old_value       TEXT,                    -- JSON snapshot before change (nullable)
    new_value       TEXT                     -- JSON snapshot after change (nullable)
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_user_id ON audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_resource ON audit_log(resource_type, resource_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);

-- NOTE: ALTER TABLE events ADD COLUMN user_id/source_ip is handled in Rust
-- (db/mod.rs) because PostgreSQL ALTER TABLE ADD COLUMN IF NOT EXISTS
-- requires version 9.6+.
