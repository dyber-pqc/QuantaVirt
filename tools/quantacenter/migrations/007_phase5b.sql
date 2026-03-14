-- =========================================================================
-- Migration 007: Phase 5B — Resource Quotas
-- File: tools/quantacenter/migrations/007_phase5b.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
--
-- Per-project resource quotas with hard limits and usage tracking.
-- Enforced transactionally before any create/allocate operation.
-- =========================================================================

-- Resource quotas per project
CREATE TABLE IF NOT EXISTS quotas (
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    resource    TEXT NOT NULL,  -- vcpus, memory_mb, vms, disks, storage_bytes, networks
    hard_limit  INTEGER NOT NULL DEFAULT -1,  -- -1 = unlimited
    used        INTEGER NOT NULL DEFAULT 0,
    updated_at  TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (project_id, resource)
);
