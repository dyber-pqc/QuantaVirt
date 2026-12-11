-- ===========================================================================
-- QuantaCenter Migration 022: Vault key derivation salt and check value
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================
-- The vault master key is Argon2id(passphrase, kdf_salt). kdf_salt is random
-- per installation; it used to be the fixed string "QuantaCenter-Vault-v1",
-- the same everywhere. verifier is a value sealed with the key, so a wrong
-- passphrase is detected at startup instead of on the first secret read.
-- Existing secret versions are re-encrypted by QuantaCenter on the first
-- start with the passphrase (src/api/vault.rs, unseal).
--
-- Safe to re-run on every start.
-- ===========================================================================

CREATE TABLE IF NOT EXISTS vault_meta (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    kdf_salt    BYTEA NOT NULL,
    verifier    BYTEA,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
