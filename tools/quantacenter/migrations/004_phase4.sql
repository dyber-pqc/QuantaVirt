-- ===========================================================================
-- QuantaCenter Phase 4 — Identity, RBAC & Audit
-- File: tools/quantacenter/migrations/004_phase4.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================

-- Users table — local authentication
CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    email           TEXT,
    password_hash   TEXT NOT NULL,           -- argon2id hash
    role            TEXT NOT NULL DEFAULT 'viewer',  -- admin, operator, viewer
    enabled         INTEGER NOT NULL DEFAULT 1,
    mfa_secret      TEXT,                    -- TOTP secret (future)
    last_login      TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- API keys — programmatic access (long-lived tokens)
CREATE TABLE IF NOT EXISTS api_keys (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    key_hash        TEXT NOT NULL,            -- SHA-256 hash of the key
    prefix          TEXT NOT NULL,            -- first 8 chars for display (e.g. "qvk_abc1")
    permissions     TEXT NOT NULL DEFAULT '[]', -- JSON array of allowed scopes
    expires_at      TEXT,
    last_used       TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Sessions — track active JWT sessions for explicit logout/revocation
CREATE TABLE IF NOT EXISTS sessions (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL UNIQUE,     -- SHA-256 hash of JWT
    ip_address      TEXT,
    user_agent      TEXT,
    expires_at      TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_api_keys_user_id ON api_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys(prefix);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
