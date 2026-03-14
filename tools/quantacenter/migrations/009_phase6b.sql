-- =========================================================================
-- Migration 009: Phase 6B — VM Templates
-- File: tools/quantacenter/migrations/009_phase6b.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
--
-- VM templates capture a VM's configuration (CPU, memory, disk, network,
-- PQC, cloud-init) as a reusable blueprint for rapid deployment.
-- Templates can be created from an existing VM or from scratch.
-- =========================================================================

CREATE TABLE IF NOT EXISTS vm_templates (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    description     TEXT NOT NULL DEFAULT '',
    source_vm_id    TEXT REFERENCES vms(id) ON DELETE SET NULL,
    source_image_id TEXT REFERENCES images(id) ON DELETE SET NULL,
    vcpus           INTEGER NOT NULL DEFAULT 2,
    memory_mb       INTEGER NOT NULL DEFAULT 2048,
    disk_size_bytes INTEGER NOT NULL DEFAULT 10737418240,  -- 10 GB
    pqc_enabled     INTEGER NOT NULL DEFAULT 1,
    cloud_init      TEXT NOT NULL DEFAULT '',               -- cloud-init userdata (YAML)
    network_ids     TEXT NOT NULL DEFAULT '[]',             -- JSON array of network IDs
    tags            TEXT NOT NULL DEFAULT '[]',             -- JSON array of tags
    project_id      TEXT REFERENCES projects(id) ON DELETE SET NULL,
    created_by      TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_vm_templates_project ON vm_templates(project_id);
CREATE INDEX IF NOT EXISTS idx_vm_templates_name ON vm_templates(name);
