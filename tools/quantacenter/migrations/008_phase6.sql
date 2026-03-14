-- =========================================================================
-- Migration 008: Phase 6A — VM Snapshots
-- File: tools/quantacenter/migrations/008_phase6.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
--
-- Snapshot tree for VMs. Supports parent-child chains for linked snapshots,
-- memory snapshots (full VM state), and disk-only snapshots.
-- =========================================================================

-- VM Snapshots
CREATE TABLE IF NOT EXISTS snapshots (
    id          TEXT PRIMARY KEY,
    vm_id       TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL DEFAULT 'creating',  -- creating, ready, reverting, error
    parent_id   TEXT REFERENCES snapshots(id) ON DELETE SET NULL,
    size_bytes  INTEGER NOT NULL DEFAULT 0,
    disk_refs   TEXT NOT NULL DEFAULT '[]',  -- JSON array of disk IDs included
    memory      INTEGER NOT NULL DEFAULT 0,  -- 1 = includes memory state
    created_by  TEXT REFERENCES users(id) ON DELETE SET NULL,
    project_id  TEXT REFERENCES projects(id) ON DELETE SET NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_snapshots_vm ON snapshots(vm_id);
CREATE INDEX IF NOT EXISTS idx_snapshots_parent ON snapshots(parent_id);
CREATE INDEX IF NOT EXISTS idx_snapshots_project ON snapshots(project_id);
