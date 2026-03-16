-- ===========================================================================
-- Phase 7C: Secrets Vault
-- File: tools/quantacenter/migrations/014_phase7c.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
--
-- Encrypted secrets storage with versioning. Values are encrypted at rest
-- using AES-256-GCM with a master key derived from a passphrase via Argon2id.
-- ===========================================================================

-- Secrets — metadata for encrypted secret entries
CREATE TABLE IF NOT EXISTS secrets (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    project_id      TEXT REFERENCES projects(id) ON DELETE CASCADE,
    created_by      TEXT REFERENCES users(id) ON DELETE SET NULL,
    current_version INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL DEFAULT NOW(),
    updated_at      TEXT NOT NULL DEFAULT NOW(),
    UNIQUE(name, project_id)
);

CREATE INDEX IF NOT EXISTS idx_secrets_project ON secrets(project_id);
CREATE INDEX IF NOT EXISTS idx_secrets_name ON secrets(name);

-- Secret versions — immutable encrypted blobs
CREATE TABLE IF NOT EXISTS secret_versions (
    id              BIGSERIAL PRIMARY KEY,
    secret_id       TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    version         INTEGER NOT NULL,
    encrypted_value BYTEA NOT NULL,          -- nonce(12) || ciphertext || tag(16)
    created_by      TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at      TEXT NOT NULL DEFAULT NOW(),
    UNIQUE(secret_id, version)
);

CREATE INDEX IF NOT EXISTS idx_secret_versions_secret ON secret_versions(secret_id);
