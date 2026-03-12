-- ===========================================================================
-- QuantaCenter Initial Schema
-- File: tools/quantacenter/migrations/001_initial.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================

CREATE TABLE IF NOT EXISTS hosts (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    address     TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'registering',
    vcpus_total INTEGER NOT NULL DEFAULT 0,
    vcpus_used  INTEGER NOT NULL DEFAULT 0,
    memory_mb   INTEGER NOT NULL DEFAULT 0,
    memory_used INTEGER NOT NULL DEFAULT 0,
    pqc_capable INTEGER NOT NULL DEFAULT 0,
    version     TEXT,
    last_seen   TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS vms (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    host_id     TEXT REFERENCES hosts(id) ON DELETE SET NULL,
    state       TEXT NOT NULL DEFAULT 'stopped',
    vcpus       INTEGER NOT NULL,
    memory_mb   INTEGER NOT NULL,
    pqc_enabled INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    started_at  TEXT
);

CREATE TABLE IF NOT EXISTS disks (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    host_id     TEXT REFERENCES hosts(id) ON DELETE SET NULL,
    vm_id       TEXT REFERENCES vms(id) ON DELETE SET NULL,
    format      TEXT NOT NULL DEFAULT 'qcow2',
    size_bytes  INTEGER NOT NULL,
    state       TEXT NOT NULL DEFAULT 'detached',
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS migrations (
    id           TEXT PRIMARY KEY,
    vm_id        TEXT NOT NULL REFERENCES vms(id),
    src_host     TEXT NOT NULL REFERENCES hosts(id),
    dst_host     TEXT NOT NULL REFERENCES hosts(id),
    state        TEXT NOT NULL DEFAULT 'pending',
    started_at   TEXT,
    completed_at TEXT,
    error        TEXT
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL DEFAULT (datetime('now')),
    entity_type TEXT NOT NULL,
    entity_id   TEXT NOT NULL,
    action      TEXT NOT NULL,
    details     TEXT
);

CREATE INDEX IF NOT EXISTS idx_vms_host_id ON vms(host_id);
CREATE INDEX IF NOT EXISTS idx_disks_host_id ON disks(host_id);
CREATE INDEX IF NOT EXISTS idx_disks_vm_id ON disks(vm_id);
CREATE INDEX IF NOT EXISTS idx_migrations_vm_id ON migrations(vm_id);
CREATE INDEX IF NOT EXISTS idx_events_entity ON events(entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
