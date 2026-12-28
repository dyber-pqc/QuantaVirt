-- ===========================================================================
-- QuantaCenter Migration 027: per-VM TPM 2.0 (QuantaTPM Path A)
-- Copyright (c) 2026 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================
-- A VM may have a TPM 2.0 device. tpm_mode is NULL (no TPM), 'simulator'
-- (a software TPM the host agent runs, its state sealed to the host's
-- ML-KEM-768 key) or 'passthrough' (a host TPM device). tpm_device names the
-- host device for passthrough (e.g. /dev/tpm0); it is NULL otherwise.
-- QuantaCenter forwards both to the host agent when it registers the VM.
--
-- Safe to re-run on every start.
-- ===========================================================================

ALTER TABLE vms ADD COLUMN IF NOT EXISTS tpm_mode TEXT
    CHECK (tpm_mode IN ('simulator', 'passthrough'));
ALTER TABLE vms ADD COLUMN IF NOT EXISTS tpm_device TEXT;
