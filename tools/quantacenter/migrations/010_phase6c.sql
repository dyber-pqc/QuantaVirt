-- =========================================================================
-- Migration 010: Phase 6C — Notification Channels
-- File: tools/quantacenter/migrations/010_phase6c.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
--
-- Notification channels for alert delivery (email, Slack, webhook,
-- PagerDuty). The notification_log tracks every delivery attempt
-- for auditing and retry management.
-- =========================================================================

-- Notification Channels
CREATE TABLE IF NOT EXISTS notification_channels (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    channel_type TEXT NOT NULL,       -- email, slack, webhook, pagerduty
    config       TEXT NOT NULL DEFAULT '{}',  -- JSON: url, token, recipients, etc.
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_by   TEXT REFERENCES users(id) ON DELETE SET NULL,
    project_id   TEXT REFERENCES projects(id) ON DELETE SET NULL,
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at   TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_notification_channels_type ON notification_channels(channel_type);
CREATE INDEX IF NOT EXISTS idx_notification_channels_project ON notification_channels(project_id);

-- Notification Delivery Log
CREATE TABLE IF NOT EXISTS notification_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id   TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    alert_id     INTEGER REFERENCES alert_history(id) ON DELETE SET NULL,
    subject      TEXT NOT NULL DEFAULT '',
    body         TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL DEFAULT 'pending',  -- pending, sent, failed
    error        TEXT,
    attempt      INTEGER NOT NULL DEFAULT 1,
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    sent_at      TEXT
);

CREATE INDEX IF NOT EXISTS idx_notification_log_channel ON notification_log(channel_id);
CREATE INDEX IF NOT EXISTS idx_notification_log_state ON notification_log(state);
CREATE INDEX IF NOT EXISTS idx_notification_log_alert ON notification_log(alert_id);
