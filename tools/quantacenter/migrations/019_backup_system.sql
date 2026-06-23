-- ===========================================================================
-- QuantaCenter Migration 019: Backup & Protection System
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================
-- Adds tables for Track A (VADP-compatible CBT API) and Track B
-- (QuantaProtect native backup) systems.
-- ===========================================================================

-- Backup targets: S3 buckets, local/NFS paths
CREATE TABLE IF NOT EXISTS backup_targets (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    type            TEXT NOT NULL CHECK (type IN ('s3', 'local')),
    config          TEXT NOT NULL,
    credential_id   TEXT,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Protection policies: schedule + retention configuration
CREATE TABLE IF NOT EXISTS protection_policies (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    target_id         TEXT NOT NULL REFERENCES backup_targets(id),
    schedule_cron     TEXT,
    retention_days    INTEGER NOT NULL DEFAULT 30,
    retention_count   INTEGER NOT NULL DEFAULT 10,
    full_interval     INTEGER NOT NULL DEFAULT 7,
    encryption        BOOLEAN NOT NULL DEFAULT TRUE,
    compression       TEXT NOT NULL DEFAULT 'lz4',
    enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- VM-to-policy assignments (many-to-many)
CREATE TABLE IF NOT EXISTS vm_protection (
    vm_id       TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    policy_id   TEXT NOT NULL REFERENCES protection_policies(id) ON DELETE CASCADE,
    PRIMARY KEY (vm_id, policy_id)
);

-- Backup records
CREATE TABLE IF NOT EXISTS backups (
    id                  TEXT PRIMARY KEY,
    vm_id               TEXT NOT NULL,
    policy_id           TEXT REFERENCES protection_policies(id),
    target_id           TEXT REFERENCES backup_targets(id),
    type                TEXT NOT NULL CHECK (type IN ('full', 'incremental')),
    parent_id           TEXT REFERENCES backups(id),
    generation          BIGINT NOT NULL DEFAULT 0,
    state               TEXT NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending', 'running', 'completed', 'failed', 'verified', 'cancelled')),
    size_bytes          BIGINT,
    disk_size_bytes     BIGINT,
    manifest_key        TEXT,
    checksum            TEXT,
    encryption_key_id   TEXT,
    started_at          TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    error               TEXT
);

CREATE INDEX IF NOT EXISTS idx_backups_vm_id ON backups(vm_id);
CREATE INDEX IF NOT EXISTS idx_backups_state ON backups(state);
CREATE INDEX IF NOT EXISTS idx_backups_started_at ON backups(started_at DESC);

-- CBT tracking state per virtual disk
CREATE TABLE IF NOT EXISTS cbt_state (
    disk_id         TEXT PRIMARY KEY,
    vm_id           TEXT NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT FALSE,
    generation      BIGINT NOT NULL DEFAULT 0,
    block_size      INTEGER NOT NULL DEFAULT 65536,
    last_bitmap_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_cbt_state_vm_id ON cbt_state(vm_id);
