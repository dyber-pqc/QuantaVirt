-- ===========================================================================
-- Phase 7A: LDAP / Active Directory — Auth Providers & Group Mappings
-- File: migrations/012_phase7a.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================

-- Auth providers: local, LDAP, OIDC
CREATE TABLE IF NOT EXISTS auth_providers (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    provider_type       TEXT NOT NULL,           -- 'local', 'ldap', 'oidc'
    config              TEXT NOT NULL DEFAULT '{}',  -- JSON config blob
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    priority            INTEGER NOT NULL DEFAULT 100,
    jit_provisioning    BOOLEAN NOT NULL DEFAULT TRUE,
    default_role        TEXT NOT NULL DEFAULT 'viewer',
    sync_interval_secs  INTEGER NOT NULL DEFAULT 3600,
    last_sync_at        TEXT,
    created_at          TEXT NOT NULL DEFAULT NOW(),
    updated_at          TEXT NOT NULL DEFAULT NOW()
);

-- Group-to-role mappings (LDAP group → QuantaCenter role + optional project)
CREATE TABLE IF NOT EXISTS group_mappings (
    id              TEXT PRIMARY KEY,
    provider_id     TEXT NOT NULL REFERENCES auth_providers(id) ON DELETE CASCADE,
    external_group  TEXT NOT NULL,
    role            TEXT NOT NULL,
    project_id      TEXT REFERENCES projects(id) ON DELETE SET NULL,
    created_at      TEXT NOT NULL DEFAULT NOW()
);
