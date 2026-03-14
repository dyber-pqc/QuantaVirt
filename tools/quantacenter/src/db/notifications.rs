// ===========================================================================
// QuantaCenter Notification Channel Database Operations
// File: tools/quantacenter/src/db/notifications.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 6C: Notification channels (email, Slack, webhook, PagerDuty)
// and delivery log for alert-driven notifications.
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

pub const CHANNEL_TYPES: &[&str] = &["email", "slack", "webhook", "pagerduty"];
pub const DELIVERY_STATES: &[&str] = &["pending", "sent", "failed"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationChannel {
    pub id: String,
    pub name: String,
    pub channel_type: String,
    pub config: String, // JSON
    pub enabled: bool,
    pub created_by: Option<String>,
    pub project_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateChannel {
    pub name: String,
    pub channel_type: String,
    /// JSON object with channel-specific config.
    /// - email:     {"smtp_host", "smtp_port", "from", "recipients": [...]}
    /// - slack:     {"webhook_url"}
    /// - webhook:   {"url", "method", "headers": {...}, "secret"}
    /// - pagerduty: {"routing_key", "severity"}
    #[serde(default = "default_config")]
    pub config: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateChannel {
    pub name: Option<String>,
    pub channel_type: Option<String>,
    pub config: Option<String>,
    pub enabled: Option<bool>,
}

fn default_config() -> String {
    "{}".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationEntry {
    pub id: i64,
    pub channel_id: String,
    pub alert_id: Option<i64>,
    pub subject: String,
    pub body: String,
    pub state: String,
    pub error: Option<String>,
    pub attempt: i64,
    pub created_at: String,
    pub sent_at: Option<String>,
}

/// Query parameters for notification log.
#[derive(Debug, Deserialize)]
pub struct NotificationLogQuery {
    pub channel_id: Option<String>,
    pub state: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    50
}

// ---------------------------------------------------------------------------
// Channel CRUD
// ---------------------------------------------------------------------------

impl Database {
    /// Create a notification channel.
    pub fn insert_channel(
        &self,
        id: &str,
        req: &CreateChannel,
        created_by: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<NotificationChannel> {
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO notification_channels \
                 (id, name, channel_type, config, created_by, project_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    id,
                    req.name,
                    req.channel_type,
                    req.config,
                    created_by,
                    project_id,
                ],
            )?;
        }
        self.get_channel(id)
    }

    /// Get a channel by ID.
    pub fn get_channel(&self, id: &str) -> Result<NotificationChannel> {
        let conn = self.conn();
        let ch = conn.query_row(
            "SELECT id, name, channel_type, config, enabled, \
             created_by, project_id, created_at, updated_at \
             FROM notification_channels WHERE id = ?1",
            [id],
            Self::map_channel_row,
        )?;
        Ok(ch)
    }

    /// Get a channel by name.
    pub fn get_channel_by_name(&self, name: &str) -> Result<Option<NotificationChannel>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, channel_type, config, enabled, \
             created_by, project_id, created_at, updated_at \
             FROM notification_channels WHERE name = ?1",
        )?;
        let mut rows = stmt.query([name])?;
        match rows.next()? {
            Some(row) => Ok(Some(Self::map_channel_row(row)?)),
            None => Ok(None),
        }
    }

    /// List all channels, optionally filtered by type or project.
    pub fn list_channels(
        &self,
        channel_type: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<Vec<NotificationChannel>> {
        let conn = self.conn();
        let mut conditions = vec!["1=1".to_string()];
        let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

        if let Some(ct) = channel_type {
            params.push(Box::new(ct.to_string()));
            conditions.push(format!("channel_type = ?{}", params.len()));
        }
        if let Some(pid) = project_id {
            params.push(Box::new(pid.to_string()));
            conditions.push(format!("project_id = ?{}", params.len()));
        }

        let sql = format!(
            "SELECT id, name, channel_type, config, enabled, \
             created_by, project_id, created_at, updated_at \
             FROM notification_channels WHERE {} ORDER BY name",
            conditions.join(" AND ")
        );

        let mut stmt = conn.prepare(&sql)?;
        let params_refs: Vec<&dyn rusqlite::types::ToSql> =
            params.iter().map(|p| p.as_ref()).collect();
        let channels = stmt
            .query_map(params_refs.as_slice(), Self::map_channel_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(channels)
    }

    /// List all enabled channels (for dispatching notifications).
    pub fn list_enabled_channels(&self) -> Result<Vec<NotificationChannel>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, channel_type, config, enabled, \
             created_by, project_id, created_at, updated_at \
             FROM notification_channels WHERE enabled = 1 ORDER BY name",
        )?;
        let channels = stmt
            .query_map([], Self::map_channel_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(channels)
    }

    /// Update a channel.
    pub fn update_channel(&self, id: &str, req: &UpdateChannel) -> Result<NotificationChannel> {
        let conn = self.conn();
        if let Some(ref name) = req.name {
            conn.execute(
                "UPDATE notification_channels SET name = ?1, updated_at = datetime('now') WHERE id = ?2",
                rusqlite::params![name, id],
            )?;
        }
        if let Some(ref ct) = req.channel_type {
            conn.execute(
                "UPDATE notification_channels SET channel_type = ?1, updated_at = datetime('now') WHERE id = ?2",
                rusqlite::params![ct, id],
            )?;
        }
        if let Some(ref config) = req.config {
            conn.execute(
                "UPDATE notification_channels SET config = ?1, updated_at = datetime('now') WHERE id = ?2",
                rusqlite::params![config, id],
            )?;
        }
        if let Some(enabled) = req.enabled {
            conn.execute(
                "UPDATE notification_channels SET enabled = ?1, updated_at = datetime('now') WHERE id = ?2",
                rusqlite::params![enabled as i64, id],
            )?;
        }
        drop(conn);
        self.get_channel(id)
    }

    /// Delete a channel. Returns true if deleted.
    pub fn delete_channel(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute(
            "DELETE FROM notification_channels WHERE id = ?1",
            [id],
        )?;
        Ok(rows > 0)
    }

    /// Count channels.
    pub fn count_channels(&self) -> Result<i64> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM notification_channels",
            [],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    // -----------------------------------------------------------------------
    // Notification Log
    // -----------------------------------------------------------------------

    /// Insert a notification delivery entry.
    pub fn insert_notification(
        &self,
        channel_id: &str,
        alert_id: Option<i64>,
        subject: &str,
        body: &str,
    ) -> Result<i64> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO notification_log (channel_id, alert_id, subject, body) \
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![channel_id, alert_id, subject, body],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Mark a notification as sent.
    pub fn mark_notification_sent(&self, id: i64) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE notification_log SET state = 'sent', sent_at = datetime('now') WHERE id = ?1",
            [id],
        )?;
        Ok(())
    }

    /// Mark a notification as failed.
    pub fn mark_notification_failed(&self, id: i64, error: &str, attempt: i64) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE notification_log SET state = 'failed', error = ?1, attempt = ?2 WHERE id = ?3",
            rusqlite::params![error, attempt, id],
        )?;
        Ok(())
    }

    /// Query notification log with filters and pagination.
    pub fn query_notification_log(
        &self,
        query: &NotificationLogQuery,
    ) -> Result<Vec<NotificationEntry>> {
        let conn = self.conn();
        let mut conditions = vec!["1=1".to_string()];
        let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

        if let Some(ref cid) = query.channel_id {
            params.push(Box::new(cid.clone()));
            conditions.push(format!("channel_id = ?{}", params.len()));
        }
        if let Some(ref state) = query.state {
            params.push(Box::new(state.clone()));
            conditions.push(format!("state = ?{}", params.len()));
        }

        params.push(Box::new(query.limit));
        let limit_pos = params.len();
        params.push(Box::new(query.offset));
        let offset_pos = params.len();

        let sql = format!(
            "SELECT id, channel_id, alert_id, subject, body, state, error, \
             attempt, created_at, sent_at \
             FROM notification_log WHERE {} \
             ORDER BY created_at DESC LIMIT ?{} OFFSET ?{}",
            conditions.join(" AND "),
            limit_pos,
            offset_pos,
        );

        let mut stmt = conn.prepare(&sql)?;
        let params_refs: Vec<&dyn rusqlite::types::ToSql> =
            params.iter().map(|p| p.as_ref()).collect();
        let entries = stmt
            .query_map(params_refs.as_slice(), Self::map_notification_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(entries)
    }

    /// Get pending notifications (for background dispatch).
    pub fn list_pending_notifications(&self) -> Result<Vec<NotificationEntry>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, channel_id, alert_id, subject, body, state, error, \
             attempt, created_at, sent_at \
             FROM notification_log WHERE state = 'pending' \
             ORDER BY created_at ASC LIMIT 100",
        )?;
        let entries = stmt
            .query_map([], Self::map_notification_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(entries)
    }

    /// Count notification log entries.
    pub fn count_notification_log(&self) -> Result<i64> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM notification_log",
            [],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    /// Delete old notification log entries (retention cleanup).
    pub fn delete_old_notifications(&self, before: &str) -> Result<usize> {
        let conn = self.conn();
        let rows = conn.execute(
            "DELETE FROM notification_log WHERE created_at < ?1",
            [before],
        )?;
        Ok(rows)
    }

    // -----------------------------------------------------------------------
    // Row mappers
    // -----------------------------------------------------------------------

    fn map_channel_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NotificationChannel> {
        Ok(NotificationChannel {
            id: row.get(0)?,
            name: row.get(1)?,
            channel_type: row.get(2)?,
            config: row.get(3)?,
            enabled: row.get::<_, i64>(4)? != 0,
            created_by: row.get(5)?,
            project_id: row.get(6)?,
            created_at: row.get(7)?,
            updated_at: row.get(8)?,
        })
    }

    fn map_notification_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NotificationEntry> {
        Ok(NotificationEntry {
            id: row.get(0)?,
            channel_id: row.get(1)?,
            alert_id: row.get(2)?,
            subject: row.get(3)?,
            body: row.get(4)?,
            state: row.get(5)?,
            error: row.get(6)?,
            attempt: row.get(7)?,
            created_at: row.get(8)?,
            sent_at: row.get(9)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> Database {
        let db = Database::open_in_memory().expect("Failed to open test database");
        use crate::db::users::CreateUser;
        db.insert_user(
            "user-1",
            &CreateUser {
                username: "admin".to_string(),
                password: "testpass".to_string(),
                email: None,
                role: "admin".to_string(),
            },
        )
        .unwrap();
        use crate::db::projects::CreateProject;
        db.insert_project(
            "proj-1",
            &CreateProject {
                name: "test-project".to_string(),
                description: "".to_string(),
            },
            "user-1",
        )
        .unwrap();
        db
    }

    #[test]
    fn test_create_and_get_channel() {
        let db = test_db();
        let ch = db
            .insert_channel(
                "ch-1",
                &CreateChannel {
                    name: "ops-slack".to_string(),
                    channel_type: "slack".to_string(),
                    config: r#"{"webhook_url":"https://hooks.slack.com/xxx"}"#.to_string(),
                },
                Some("user-1"),
                Some("proj-1"),
            )
            .unwrap();

        assert_eq!(ch.id, "ch-1");
        assert_eq!(ch.name, "ops-slack");
        assert_eq!(ch.channel_type, "slack");
        assert!(ch.config.contains("hooks.slack.com"));
        assert!(ch.enabled);
        assert_eq!(ch.created_by, Some("user-1".to_string()));
        assert_eq!(ch.project_id, Some("proj-1".to_string()));

        let fetched = db.get_channel("ch-1").unwrap();
        assert_eq!(fetched.name, "ops-slack");
    }

    #[test]
    fn test_get_channel_by_name() {
        let db = test_db();
        db.insert_channel(
            "ch-1",
            &CreateChannel {
                name: "my-webhook".to_string(),
                channel_type: "webhook".to_string(),
                config: r#"{"url":"https://example.com/hook"}"#.to_string(),
            },
            None,
            None,
        )
        .unwrap();

        let found = db.get_channel_by_name("my-webhook").unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, "ch-1");

        let missing = db.get_channel_by_name("nope").unwrap();
        assert!(missing.is_none());
    }

    #[test]
    fn test_list_channels() {
        let db = test_db();
        db.insert_channel(
            "ch-1",
            &CreateChannel {
                name: "alpha-slack".to_string(),
                channel_type: "slack".to_string(),
                config: "{}".to_string(),
            },
            None,
            None,
        )
        .unwrap();
        db.insert_channel(
            "ch-2",
            &CreateChannel {
                name: "beta-email".to_string(),
                channel_type: "email".to_string(),
                config: "{}".to_string(),
            },
            None,
            None,
        )
        .unwrap();

        let all = db.list_channels(None, None).unwrap();
        assert_eq!(all.len(), 2);

        let slack_only = db.list_channels(Some("slack"), None).unwrap();
        assert_eq!(slack_only.len(), 1);
        assert_eq!(slack_only[0].name, "alpha-slack");

        let email_only = db.list_channels(Some("email"), None).unwrap();
        assert_eq!(email_only.len(), 1);
        assert_eq!(email_only[0].name, "beta-email");
    }

    #[test]
    fn test_update_channel() {
        let db = test_db();
        db.insert_channel(
            "ch-1",
            &CreateChannel {
                name: "old-name".to_string(),
                channel_type: "slack".to_string(),
                config: "{}".to_string(),
            },
            None,
            None,
        )
        .unwrap();

        let updated = db
            .update_channel(
                "ch-1",
                &UpdateChannel {
                    name: Some("new-name".to_string()),
                    channel_type: None,
                    config: Some(r#"{"webhook_url":"https://new.url"}"#.to_string()),
                    enabled: Some(false),
                },
            )
            .unwrap();

        assert_eq!(updated.name, "new-name");
        assert!(!updated.enabled);
        assert!(updated.config.contains("new.url"));
    }

    #[test]
    fn test_delete_channel() {
        let db = test_db();
        db.insert_channel(
            "ch-del",
            &CreateChannel {
                name: "to-delete".to_string(),
                channel_type: "webhook".to_string(),
                config: "{}".to_string(),
            },
            None,
            None,
        )
        .unwrap();

        assert!(db.delete_channel("ch-del").unwrap());
        assert!(!db.delete_channel("ch-del").unwrap());
        assert_eq!(db.count_channels().unwrap(), 0);
    }

    #[test]
    fn test_list_enabled_channels() {
        let db = test_db();
        db.insert_channel(
            "ch-1",
            &CreateChannel {
                name: "enabled-one".to_string(),
                channel_type: "slack".to_string(),
                config: "{}".to_string(),
            },
            None,
            None,
        )
        .unwrap();
        db.insert_channel(
            "ch-2",
            &CreateChannel {
                name: "disabled-one".to_string(),
                channel_type: "slack".to_string(),
                config: "{}".to_string(),
            },
            None,
            None,
        )
        .unwrap();
        db.update_channel(
            "ch-2",
            &UpdateChannel {
                name: None,
                channel_type: None,
                config: None,
                enabled: Some(false),
            },
        )
        .unwrap();

        let enabled = db.list_enabled_channels().unwrap();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].name, "enabled-one");
    }

    #[test]
    fn test_notification_log_lifecycle() {
        let db = test_db();
        // Create channel first
        db.insert_channel(
            "ch-1",
            &CreateChannel {
                name: "test-channel".to_string(),
                channel_type: "webhook".to_string(),
                config: "{}".to_string(),
            },
            None,
            None,
        )
        .unwrap();

        // Insert notification
        let nid = db
            .insert_notification("ch-1", None, "Alert fired", "CPU > 90%")
            .unwrap();
        assert!(nid > 0);

        // Should be pending
        let pending = db.list_pending_notifications().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].subject, "Alert fired");
        assert_eq!(pending[0].state, "pending");

        // Mark as sent
        db.mark_notification_sent(nid).unwrap();
        let pending = db.list_pending_notifications().unwrap();
        assert_eq!(pending.len(), 0);

        // Query all log entries
        let log = db
            .query_notification_log(&NotificationLogQuery {
                channel_id: Some("ch-1".to_string()),
                state: None,
                limit: 50,
                offset: 0,
            })
            .unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].state, "sent");
        assert!(log[0].sent_at.is_some());
    }

    #[test]
    fn test_notification_failure() {
        let db = test_db();
        db.insert_channel(
            "ch-1",
            &CreateChannel {
                name: "fail-channel".to_string(),
                channel_type: "webhook".to_string(),
                config: "{}".to_string(),
            },
            None,
            None,
        )
        .unwrap();

        let nid = db
            .insert_notification("ch-1", None, "Test", "Body")
            .unwrap();

        db.mark_notification_failed(nid, "Connection refused", 1)
            .unwrap();

        let log = db
            .query_notification_log(&NotificationLogQuery {
                channel_id: None,
                state: Some("failed".to_string()),
                limit: 50,
                offset: 0,
            })
            .unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].error, Some("Connection refused".to_string()));
        assert_eq!(log[0].attempt, 1);
    }

    #[test]
    fn test_duplicate_channel_name_rejected() {
        let db = test_db();
        let make = |id: &str| {
            db.insert_channel(
                id,
                &CreateChannel {
                    name: "same-name".to_string(),
                    channel_type: "slack".to_string(),
                    config: "{}".to_string(),
                },
                None,
                None,
            )
        };

        assert!(make("ch-1").is_ok());
        assert!(make("ch-2").is_err());
    }

    #[test]
    fn test_channel_types_constant() {
        assert!(CHANNEL_TYPES.contains(&"email"));
        assert!(CHANNEL_TYPES.contains(&"slack"));
        assert!(CHANNEL_TYPES.contains(&"webhook"));
        assert!(CHANNEL_TYPES.contains(&"pagerduty"));
        assert_eq!(CHANNEL_TYPES.len(), 4);
    }

    #[test]
    fn test_delivery_states_constant() {
        assert!(DELIVERY_STATES.contains(&"pending"));
        assert!(DELIVERY_STATES.contains(&"sent"));
        assert!(DELIVERY_STATES.contains(&"failed"));
        assert_eq!(DELIVERY_STATES.len(), 3);
    }
}
