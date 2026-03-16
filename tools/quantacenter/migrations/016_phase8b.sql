-- =========================================================================
-- Migration 016: Phase 8B — Compliance Scanning & Policy Versioning
-- =========================================================================

-- Policy version history — tracks rule changes over time
CREATE TABLE IF NOT EXISTS policy_versions (
    id              TEXT PRIMARY KEY,
    policy_id       TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    version         INTEGER NOT NULL DEFAULT 1,
    rules           JSONB NOT NULL DEFAULT '[]',
    enforcement     TEXT NOT NULL DEFAULT 'enforce',
    changed_by      TEXT REFERENCES users(id) ON DELETE SET NULL,
    change_summary  TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL DEFAULT (NOW()::TEXT),
    UNIQUE (policy_id, version)
);

-- Compliance scan records — each background scan run
CREATE TABLE IF NOT EXISTS compliance_scans (
    id              TEXT PRIMARY KEY,
    scan_type       TEXT NOT NULL DEFAULT 'scheduled' CHECK(scan_type IN ('scheduled','manual')),
    status          TEXT NOT NULL DEFAULT 'running' CHECK(status IN ('running','completed','failed')),
    total_resources INTEGER NOT NULL DEFAULT 0,
    total_policies  INTEGER NOT NULL DEFAULT 0,
    violations_found INTEGER NOT NULL DEFAULT 0,
    resources_clean INTEGER NOT NULL DEFAULT 0,
    duration_ms     BIGINT,
    started_at      TEXT NOT NULL DEFAULT (NOW()::TEXT),
    completed_at    TEXT,
    error_message   TEXT
);
