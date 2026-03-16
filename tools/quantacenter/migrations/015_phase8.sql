-- ===========================================================================
-- Phase 8A: Policy Engine / Admission Control
-- File: tools/quantacenter/migrations/015_phase8.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
--
-- Declarative policy engine with JSON-based rules for admission control,
-- scheduling constraints, and compliance auditing. Supports three
-- enforcement modes (enforce/audit/disabled) and project-scoped or
-- global policies.
-- ===========================================================================

-- Policies — declarative rules evaluated at admission time
CREATE TABLE IF NOT EXISTS policies (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    description     TEXT NOT NULL DEFAULT '',
    policy_type     TEXT NOT NULL CHECK(policy_type IN ('admission','scheduling','compliance')),
    resource_type   TEXT NOT NULL CHECK(resource_type IN ('vm','host','disk','network','image','stack')),
    rules           JSONB NOT NULL DEFAULT '[]',
    enforcement     TEXT NOT NULL DEFAULT 'enforce' CHECK(enforcement IN ('enforce','audit','disabled')),
    scope           TEXT NOT NULL DEFAULT 'global' CHECK(scope IN ('global','project')),
    project_id      TEXT REFERENCES projects(id) ON DELETE CASCADE,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    priority        INTEGER NOT NULL DEFAULT 100,
    created_by      TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at      TEXT NOT NULL DEFAULT (NOW()::TEXT),
    updated_at      TEXT NOT NULL DEFAULT (NOW()::TEXT)
);

CREATE INDEX IF NOT EXISTS idx_policies_type_resource
    ON policies(policy_type, resource_type, enabled);
CREATE INDEX IF NOT EXISTS idx_policies_project
    ON policies(project_id);

-- Policy violations — audit trail of every rule match
CREATE TABLE IF NOT EXISTS policy_violations (
    id              TEXT PRIMARY KEY,
    policy_id       TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    policy_name     TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     TEXT,
    action          TEXT NOT NULL CHECK(action IN ('blocked','warned')),
    message         TEXT NOT NULL,
    user_id         TEXT REFERENCES users(id) ON DELETE SET NULL,
    project_id      TEXT REFERENCES projects(id) ON DELETE SET NULL,
    details         JSONB NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL DEFAULT (NOW()::TEXT)
);

CREATE INDEX IF NOT EXISTS idx_violations_policy ON policy_violations(policy_id);
CREATE INDEX IF NOT EXISTS idx_violations_resource ON policy_violations(resource_type, resource_id);
CREATE INDEX IF NOT EXISTS idx_violations_created ON policy_violations(created_at);
