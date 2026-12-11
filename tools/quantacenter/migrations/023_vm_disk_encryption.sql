-- ===========================================================================
-- QuantaCenter Migration 023: encrypted VM disks
-- Copyright (c) 2026 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================
-- A VM created with "encrypted_disk": true has a qcow2 disk with LUKS
-- encryption. Its passphrase is a vault secret; disk_key_secret_id names it.
-- QuantaCenter wraps it to a host's ML-KEM-768 disk key each time it
-- registers the VM on that host (start, migration); hosts never store it in
-- clear. RESTRICT: the passphrase cannot be deleted while its VM exists.
--
-- Safe to re-run on every start.
-- ===========================================================================

ALTER TABLE vms ADD COLUMN IF NOT EXISTS disk_key_secret_id TEXT
    REFERENCES secrets(id) ON DELETE RESTRICT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_vms_disk_key_secret
    ON vms (disk_key_secret_id) WHERE disk_key_secret_id IS NOT NULL;
