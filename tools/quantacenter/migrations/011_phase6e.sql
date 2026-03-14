-- ===========================================================================
-- Phase 6E: Webhooks / Event Subscriptions
-- File: tools/quantacenter/migrations/011_phase6e.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================

-- Webhook registrations — subscribe to platform events.
CREATE TABLE IF NOT EXISTS webhooks (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    url             TEXT NOT NULL,
    secret          TEXT NOT NULL DEFAULT '',
    events          TEXT NOT NULL DEFAULT '["*"]',
    enabled         INTEGER NOT NULL DEFAULT 1,
    retry_count     INTEGER NOT NULL DEFAULT 3,
    project_id      TEXT REFERENCES projects(id) ON DELETE SET NULL,
    created_by      TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Webhook delivery log — tracks each delivery attempt.
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    webhook_id      TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_type      TEXT NOT NULL,
    payload         TEXT NOT NULL DEFAULT '{}',
    status_code     INTEGER,
    response        TEXT,
    attempt         INTEGER NOT NULL DEFAULT 1,
    state           TEXT NOT NULL DEFAULT 'pending',
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    delivered_at    TEXT
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_webhook_id
    ON webhook_deliveries(webhook_id);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_state
    ON webhook_deliveries(state);
