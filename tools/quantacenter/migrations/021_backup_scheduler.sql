-- ===========================================================================
-- QuantaCenter Migration 021: Backup scheduler state
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================
-- Per VM/policy assignment, the scheduler records when it last ran and how
-- that went. The next run is computed from last_run_at (or assigned_at for a
-- VM that has never run), so it survives QuantaCenter restarts.
--
-- At most one backup per VM may be 'running' at a time; a partial unique
-- index enforces that in the database itself, so two schedulers (or a
-- scheduler and a stale row) can never run the same VM concurrently.
--
-- Safe to re-run on every start.
-- ===========================================================================

ALTER TABLE vm_protection ADD COLUMN IF NOT EXISTS assigned_at    TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE vm_protection ADD COLUMN IF NOT EXISTS last_run_at    TIMESTAMPTZ;
ALTER TABLE vm_protection ADD COLUMN IF NOT EXISTS last_status    TEXT;
ALTER TABLE vm_protection ADD COLUMN IF NOT EXISTS last_error     TEXT;
ALTER TABLE vm_protection ADD COLUMN IF NOT EXISTS last_backup_id TEXT;

-- Before the unique index can exist, at most one 'running' row per VM may
-- remain. Older duplicates can only be leftovers of a crash.
UPDATE backups b
   SET state = 'failed',
       error = COALESCE(b.error, 'superseded by a newer running backup of the same VM'),
       completed_at = COALESCE(b.completed_at, NOW())
 WHERE b.state = 'running'
   AND EXISTS (
         SELECT 1 FROM backups o
          WHERE o.vm_id = b.vm_id
            AND o.state = 'running'
            AND (COALESCE(o.started_at, 'epoch'::timestamptz), o.id)
              > (COALESCE(b.started_at, 'epoch'::timestamptz), b.id)
       );

CREATE UNIQUE INDEX IF NOT EXISTS idx_backups_one_running_per_vm
    ON backups (vm_id) WHERE state = 'running';

CREATE INDEX IF NOT EXISTS idx_backups_manifest_key ON backups (manifest_key);
