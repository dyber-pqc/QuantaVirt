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
// Row mappers
// ---------------------------------------------------------------------------

fn map_channel_row(row: &tokio_postgres::Row) -> NotificationChannel {
    NotificationChannel {
        id: row.get(0),
        name: row.get(1),
        channel_type: row.get(2),
        config: row.get(3),
        enabled: row.get::<usize, bool>(4),
        created_by: row.get(5),
        project_id: row.get(6),
        created_at: row.get(7),
        updated_at: row.get(8),
    }
}

fn map_notification_row(row: &tokio_postgres::Row) -> NotificationEntry {
    NotificationEntry {
        id: row.get(0),
        channel_id: row.get(1),
        alert_id: row.get::<_, Option<i32>>(2).map(|v| v as i64),
        subject: row.get(3),
        body: row.get(4),
        state: row.get(5),
        error: row.get(6),
        attempt: row.get::<_, i32>(7) as i64,
        created_at: row.get(8),
        sent_at: row.get(9),
    }
}

// ---------------------------------------------------------------------------
// Channel CRUD
// ---------------------------------------------------------------------------

impl Database {
    /// Create a notification channel.
    pub async fn insert_channel(
        &self,
        id: &str,
        req: &CreateChannel,
        created_by: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<NotificationChannel> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO notification_channels \
             (id, name, channel_type, config, created_by, project_id) \
             VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &id,
                    &req.name,
                    &req.channel_type,
                    &req.config,
                    &created_by as &(dyn tokio_postgres::types::ToSql + Sync),
                    &project_id as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await?;
        self.get_channel(id).await
    }

    /// Get a channel by ID.
    pub async fn get_channel(&self, id: &str) -> Result<NotificationChannel> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, name, channel_type, config, enabled, \
             created_by, project_id, created_at, updated_at \
             FROM notification_channels WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(map_channel_row(&row))
    }

    /// Get a channel by name.
    pub async fn get_channel_by_name(&self, name: &str) -> Result<Option<NotificationChannel>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, name, channel_type, config, enabled, \
             created_by, project_id, created_at, updated_at \
             FROM notification_channels WHERE name = $1",
                &[&name],
            )
            .await?;
        Ok(row.as_ref().map(map_channel_row))
    }

    /// List all channels, optionally filtered by type or project.
    pub async fn list_channels(
        &self,
        channel_type: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<Vec<NotificationChannel>> {
        let client = self.pool.get().await?;
        let mut conditions = vec!["1=1".to_string()];
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();

        if let Some(ct) = channel_type {
            params.push(Box::new(ct.to_string()));
            conditions.push(format!("channel_type = ${}", params.len()));
        }
        if let Some(pid) = project_id {
            params.push(Box::new(pid.to_string()));
            conditions.push(format!("project_id = ${}", params.len()));
        }

        let sql = format!(
            "SELECT id, name, channel_type, config, enabled, \
             created_by, project_id, created_at, updated_at \
             FROM notification_channels WHERE {} ORDER BY name",
            conditions.join(" AND ")
        );

        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
            .iter()
            .map(|p| p.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
            .collect();
        let rows = client.query(&sql, &param_refs).await?;
        Ok(rows.iter().map(map_channel_row).collect())
    }

    /// List channels with pagination.
    pub async fn list_channels_paged(
        &self,
        channel_type: Option<&str>,
        project_id: Option<&str>,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<NotificationChannel>> {
        let client = self.pool.get().await?;
        let mut conditions = vec!["1=1".to_string()];
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();

        if let Some(ct) = channel_type {
            params.push(Box::new(ct.to_string()));
            conditions.push(format!("channel_type = ${}", params.len()));
        }
        if let Some(pid) = project_id {
            params.push(Box::new(pid.to_string()));
            conditions.push(format!("project_id = ${}", params.len()));
        }

        let where_clause = conditions.join(" AND ");
        let count_sql = format!(
            "SELECT COUNT(*) FROM notification_channels WHERE {}",
            where_clause
        );
        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
            .iter()
            .map(|p| p.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
            .collect();
        let total: i64 = client.query_one(&count_sql, &param_refs).await?.get(0);

        let limit = page.limit();
        let offset = page.offset();
        let idx = params.len() + 1;
        params.push(Box::new(limit));
        params.push(Box::new(offset));

        let data_sql = format!(
            "SELECT id, name, channel_type, config, enabled, \
             created_by, project_id, created_at, updated_at \
             FROM notification_channels WHERE {} ORDER BY name LIMIT ${} OFFSET ${}",
            where_clause,
            idx,
            idx + 1
        );
        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
            .iter()
            .map(|p| p.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
            .collect();
        let rows = client.query(&data_sql, &param_refs).await?;
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_channel_row).collect(),
            total,
            page,
        ))
    }

    /// List all enabled channels (for dispatching notifications).
    pub async fn list_enabled_channels(&self) -> Result<Vec<NotificationChannel>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, name, channel_type, config, enabled, \
             created_by, project_id, created_at, updated_at \
             FROM notification_channels WHERE enabled = true ORDER BY name",
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_channel_row).collect())
    }

    /// Update a channel.
    pub async fn update_channel(
        &self,
        id: &str,
        req: &UpdateChannel,
    ) -> Result<NotificationChannel> {
        let client = self.pool.get().await?;
        if let Some(ref name) = req.name {
            client
                .execute(
                    "UPDATE notification_channels SET name = $1, updated_at = NOW() WHERE id = $2",
                    &[&name, &id],
                )
                .await?;
        }
        if let Some(ref ct) = req.channel_type {
            client.execute(
                "UPDATE notification_channels SET channel_type = $1, updated_at = NOW() WHERE id = $2",
                &[&ct, &id],
            ).await?;
        }
        if let Some(ref config) = req.config {
            client.execute(
                "UPDATE notification_channels SET config = $1, updated_at = NOW() WHERE id = $2",
                &[&config, &id],
            ).await?;
        }
        if let Some(enabled) = req.enabled {
            client.execute(
                "UPDATE notification_channels SET enabled = $1, updated_at = NOW() WHERE id = $2",
                &[&enabled, &id],
            ).await?;
        }
        self.get_channel(id).await
    }

    /// Delete a channel. Returns true if deleted.
    pub async fn delete_channel(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM notification_channels WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// Count channels.
    pub async fn count_channels(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM notification_channels", &[])
            .await?;
        Ok(row.get(0))
    }

    // -----------------------------------------------------------------------
    // Notification Log
    // -----------------------------------------------------------------------

    /// Insert a notification delivery entry.
    pub async fn insert_notification(
        &self,
        channel_id: &str,
        alert_id: Option<i64>,
        subject: &str,
        body: &str,
    ) -> Result<i64> {
        let client = self.pool.get().await?;
        let alert_id_i32 = alert_id.map(|v| v as i32);
        let row = client
            .query_one(
                "INSERT INTO notification_log (channel_id, alert_id, subject, body) \
             VALUES ($1, $2, $3, $4) RETURNING id",
                &[
                    &channel_id,
                    &alert_id_i32 as &(dyn tokio_postgres::types::ToSql + Sync),
                    &subject,
                    &body,
                ],
            )
            .await?;
        Ok(row.get::<usize, i64>(0))
    }

    /// Mark a notification as sent.
    pub async fn mark_notification_sent(&self, id: i64) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE notification_log SET state = 'sent', sent_at = NOW() WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(())
    }

    /// Mark a notification as failed.
    pub async fn mark_notification_failed(&self, id: i64, error: &str, attempt: i64) -> Result<()> {
        let client = self.pool.get().await?;
        client.execute(
            "UPDATE notification_log SET state = 'failed', error = $1, attempt = $2 WHERE id = $3",
            &[&error, &(attempt as i32), &id],
        ).await?;
        Ok(())
    }

    /// Query notification log with filters and pagination.
    pub async fn query_notification_log(
        &self,
        query: &NotificationLogQuery,
    ) -> Result<Vec<NotificationEntry>> {
        let client = self.pool.get().await?;
        let mut conditions = vec!["1=1".to_string()];
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();

        if let Some(ref cid) = query.channel_id {
            params.push(Box::new(cid.clone()));
            conditions.push(format!("channel_id = ${}", params.len()));
        }
        if let Some(ref state) = query.state {
            params.push(Box::new(state.clone()));
            conditions.push(format!("state = ${}", params.len()));
        }

        params.push(Box::new(query.limit));
        let limit_pos = params.len();
        params.push(Box::new(query.offset));
        let offset_pos = params.len();

        let sql = format!(
            "SELECT id, channel_id, alert_id, subject, body, state, error, \
             attempt, created_at, sent_at \
             FROM notification_log WHERE {} \
             ORDER BY created_at DESC LIMIT ${} OFFSET ${}",
            conditions.join(" AND "),
            limit_pos,
            offset_pos,
        );

        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
            .iter()
            .map(|p| p.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
            .collect();
        let rows = client.query(&sql, &param_refs).await?;
        Ok(rows.iter().map(map_notification_row).collect())
    }

    /// Get pending notifications (for background dispatch).
    pub async fn list_pending_notifications(&self) -> Result<Vec<NotificationEntry>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, channel_id, alert_id, subject, body, state, error, \
             attempt, created_at, sent_at \
             FROM notification_log WHERE state = 'pending' \
             ORDER BY created_at ASC LIMIT 100",
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_notification_row).collect())
    }

    /// Count notification log entries.
    pub async fn count_notification_log(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM notification_log", &[])
            .await?;
        Ok(row.get(0))
    }

    /// Delete old notification log entries (retention cleanup).
    pub async fn delete_old_notifications(&self, before: &str) -> Result<usize> {
        let client = self.pool.get().await?;
        let rows = client
            .execute(
                "DELETE FROM notification_log WHERE created_at < $1",
                &[&before],
            )
            .await?;
        Ok(rows as usize)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_db() -> Database {
        let db = Database::connect_test().await.unwrap();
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
        .await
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
        .await
        .unwrap();
        db
    }

    #[tokio::test]
    async fn test_create_and_get_channel() {
        let db = test_db().await;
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
            .await
            .unwrap();

        assert_eq!(ch.id, "ch-1");
        assert_eq!(ch.name, "ops-slack");
        assert_eq!(ch.channel_type, "slack");
        assert!(ch.config.contains("hooks.slack.com"));
        assert!(ch.enabled);
        assert_eq!(ch.created_by, Some("user-1".to_string()));
        assert_eq!(ch.project_id, Some("proj-1".to_string()));

        let fetched = db.get_channel("ch-1").await.unwrap();
        assert_eq!(fetched.name, "ops-slack");
    }

    #[tokio::test]
    async fn test_get_channel_by_name() {
        let db = test_db().await;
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
        .await
        .unwrap();

        let found = db.get_channel_by_name("my-webhook").await.unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, "ch-1");

        let missing = db.get_channel_by_name("nope").await.unwrap();
        assert!(missing.is_none());
    }

    #[tokio::test]
    async fn test_list_channels() {
        let db = test_db().await;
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
        .await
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
        .await
        .unwrap();

        let all = db.list_channels(None, None).await.unwrap();
        assert_eq!(all.len(), 2);

        let slack_only = db.list_channels(Some("slack"), None).await.unwrap();
        assert_eq!(slack_only.len(), 1);
        assert_eq!(slack_only[0].name, "alpha-slack");

        let email_only = db.list_channels(Some("email"), None).await.unwrap();
        assert_eq!(email_only.len(), 1);
        assert_eq!(email_only[0].name, "beta-email");
    }

    #[tokio::test]
    async fn test_update_channel() {
        let db = test_db().await;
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
        .await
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
            .await
            .unwrap();

        assert_eq!(updated.name, "new-name");
        assert!(!updated.enabled);
        assert!(updated.config.contains("new.url"));
    }

    #[tokio::test]
    async fn test_delete_channel() {
        let db = test_db().await;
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
        .await
        .unwrap();

        assert!(db.delete_channel("ch-del").await.unwrap());
        assert!(!db.delete_channel("ch-del").await.unwrap());
        assert_eq!(db.count_channels().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_list_enabled_channels() {
        let db = test_db().await;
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
        .await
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
        .await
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
        .await
        .unwrap();

        let enabled = db.list_enabled_channels().await.unwrap();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].name, "enabled-one");
    }

    #[tokio::test]
    async fn test_notification_log_lifecycle() {
        let db = test_db().await;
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
        .await
        .unwrap();

        // Insert notification
        let nid = db
            .insert_notification("ch-1", None, "Alert fired", "CPU > 90%")
            .await
            .unwrap();
        assert!(nid > 0);

        // Should be pending
        let pending = db.list_pending_notifications().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].subject, "Alert fired");
        assert_eq!(pending[0].state, "pending");

        // Mark as sent
        db.mark_notification_sent(nid).await.unwrap();
        let pending = db.list_pending_notifications().await.unwrap();
        assert_eq!(pending.len(), 0);

        // Query all log entries
        let log = db
            .query_notification_log(&NotificationLogQuery {
                channel_id: Some("ch-1".to_string()),
                state: None,
                limit: 50,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].state, "sent");
        assert!(log[0].sent_at.is_some());
    }

    #[tokio::test]
    async fn test_notification_failure() {
        let db = test_db().await;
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
        .await
        .unwrap();

        let nid = db
            .insert_notification("ch-1", None, "Test", "Body")
            .await
            .unwrap();

        db.mark_notification_failed(nid, "Connection refused", 1)
            .await
            .unwrap();

        let log = db
            .query_notification_log(&NotificationLogQuery {
                channel_id: None,
                state: Some("failed".to_string()),
                limit: 50,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].error, Some("Connection refused".to_string()));
        assert_eq!(log[0].attempt, 1);
    }

    #[tokio::test]
    async fn test_duplicate_channel_name_rejected() {
        let db = test_db().await;
        let r1 = db
            .insert_channel(
                "ch-1",
                &CreateChannel {
                    name: "same-name".to_string(),
                    channel_type: "slack".to_string(),
                    config: "{}".to_string(),
                },
                None,
                None,
            )
            .await;
        assert!(r1.is_ok());

        let r2 = db
            .insert_channel(
                "ch-2",
                &CreateChannel {
                    name: "same-name".to_string(),
                    channel_type: "slack".to_string(),
                    config: "{}".to_string(),
                },
                None,
                None,
            )
            .await;
        assert!(r2.is_err());
    }

    #[tokio::test]
    async fn test_channel_types_constant() {
        assert!(CHANNEL_TYPES.contains(&"email"));
        assert!(CHANNEL_TYPES.contains(&"slack"));
        assert!(CHANNEL_TYPES.contains(&"webhook"));
        assert!(CHANNEL_TYPES.contains(&"pagerduty"));
        assert_eq!(CHANNEL_TYPES.len(), 4);
    }

    #[tokio::test]
    async fn test_delivery_states_constant() {
        assert!(DELIVERY_STATES.contains(&"pending"));
        assert!(DELIVERY_STATES.contains(&"sent"));
        assert!(DELIVERY_STATES.contains(&"failed"));
        assert_eq!(DELIVERY_STATES.len(), 3);
    }
}
