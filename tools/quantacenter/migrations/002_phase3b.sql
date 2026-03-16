-- ===========================================================================
-- QuantaCenter Phase 3B Schema — Enterprise Features
-- File: tools/quantacenter/migrations/002_phase3b.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================

-- HA Policies (per-VM HA configuration)
CREATE TABLE IF NOT EXISTS ha_policies (
    vm_id       TEXT PRIMARY KEY REFERENCES vms(id) ON DELETE CASCADE,
    enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    priority    INTEGER NOT NULL DEFAULT 0,
    restart_order INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT NOW()
);

-- HA Events
CREATE TABLE IF NOT EXISTS ha_events (
    id          BIGSERIAL PRIMARY KEY,
    timestamp   TEXT NOT NULL DEFAULT NOW(),
    event_type  TEXT NOT NULL,
    entity_id   TEXT NOT NULL,
    details     TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_ha_events_timestamp ON ha_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_ha_events_entity ON ha_events(entity_id);

-- Time-Series Metrics
CREATE TABLE IF NOT EXISTS metrics (
    id          BIGSERIAL PRIMARY KEY,
    timestamp   TEXT NOT NULL DEFAULT NOW(),
    host_id     TEXT NOT NULL,
    metric_name TEXT NOT NULL,
    value       DOUBLE PRECISION NOT NULL,
    labels      TEXT DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_metrics_host_time ON metrics(host_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_metrics_name_time ON metrics(metric_name, timestamp);

-- Alert Rules
CREATE TABLE IF NOT EXISTS alert_rules (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    metric_name TEXT NOT NULL,
    operator    TEXT NOT NULL DEFAULT '>',
    threshold   DOUBLE PRECISION NOT NULL,
    duration_secs INTEGER NOT NULL DEFAULT 0,
    severity    TEXT NOT NULL DEFAULT 'warning',
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    notify      TEXT NOT NULL DEFAULT '[]',
    created_at  TEXT NOT NULL DEFAULT NOW()
);

-- Alert History (firing / resolved)
CREATE TABLE IF NOT EXISTS alert_history (
    id          BIGSERIAL PRIMARY KEY,
    rule_id     TEXT NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    host_id     TEXT,
    state       TEXT NOT NULL DEFAULT 'firing',
    fired_at    TEXT NOT NULL DEFAULT NOW(),
    resolved_at TEXT,
    value       DOUBLE PRECISION
);

CREATE INDEX IF NOT EXISTS idx_alert_history_rule ON alert_history(rule_id);
CREATE INDEX IF NOT EXISTS idx_alert_history_state ON alert_history(state);

-- DRS Configuration
CREATE TABLE IF NOT EXISTS drs_config (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    mode        TEXT NOT NULL DEFAULT 'manual',
    threshold   DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    max_migrations_per_cycle INTEGER NOT NULL DEFAULT 2,
    interval_secs INTEGER NOT NULL DEFAULT 300,
    enabled     BOOLEAN NOT NULL DEFAULT FALSE
);

-- Insert default DRS config
INSERT INTO drs_config (id, mode, threshold, max_migrations_per_cycle, interval_secs, enabled)
VALUES (1, 'manual', 1.0, 2, 300, FALSE)
ON CONFLICT (id) DO NOTHING;

-- DRS Recommendations
CREATE TABLE IF NOT EXISTS drs_recommendations (
    id          TEXT PRIMARY KEY,
    vm_id       TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    src_host_id TEXT NOT NULL,
    dst_host_id TEXT NOT NULL,
    benefit     DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    state       TEXT NOT NULL DEFAULT 'pending',
    reason      TEXT,
    created_at  TEXT NOT NULL DEFAULT NOW(),
    resolved_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_drs_recs_state ON drs_recommendations(state);

-- Affinity Rules
CREATE TABLE IF NOT EXISTS affinity_rules (
    id          TEXT PRIMARY KEY,
    vm_id       TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    rule_type   TEXT NOT NULL,
    target_vm_id TEXT REFERENCES vms(id) ON DELETE CASCADE,
    target_host_id TEXT REFERENCES hosts(id) ON DELETE CASCADE,
    created_at  TEXT NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_affinity_vm ON affinity_rules(vm_id);

-- Image Registry
CREATE TABLE IF NOT EXISTS images (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    version     TEXT NOT NULL DEFAULT '1.0',
    image_type  TEXT NOT NULL DEFAULT 'template',
    format      TEXT NOT NULL DEFAULT 'qcow2',
    size_bytes  INTEGER NOT NULL DEFAULT 0,
    checksum    TEXT,
    tags        TEXT NOT NULL DEFAULT '[]',
    file_path   TEXT,
    description TEXT,
    created_at  TEXT NOT NULL DEFAULT NOW(),
    updated_at  TEXT NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_images_name ON images(name);
CREATE INDEX IF NOT EXISTS idx_images_type ON images(image_type);

-- Automation Stacks
CREATE TABLE IF NOT EXISTS stacks (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    definition  TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'active',
    vm_count    INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT NOW(),
    updated_at  TEXT NOT NULL DEFAULT NOW()
);

-- Stack-VM association
CREATE TABLE IF NOT EXISTS stack_vms (
    stack_id    TEXT NOT NULL REFERENCES stacks(id) ON DELETE CASCADE,
    vm_id       TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    PRIMARY KEY (stack_id, vm_id)
);

-- DR Pairs (Site Recovery)
CREATE TABLE IF NOT EXISTS dr_pairs (
    id          TEXT PRIMARY KEY,
    remote_url  TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'paired',
    last_sync   TEXT,
    replication_lag_secs INTEGER DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT NOW()
);

-- DR Protected VMs
CREATE TABLE IF NOT EXISTS dr_protected_vms (
    vm_id       TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    dr_pair_id  TEXT NOT NULL REFERENCES dr_pairs(id) ON DELETE CASCADE,
    state       TEXT NOT NULL DEFAULT 'synced',
    last_sync   TEXT,
    PRIMARY KEY (vm_id, dr_pair_id)
);
