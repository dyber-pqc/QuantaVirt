// ===========================================================================
// QuantaCenter Events Database Operations
// File: tools/quantacenter/src/db/events.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: i64,
    pub timestamp: String,
    pub entity_type: String,
    pub entity_id: String,
    pub action: String,
    pub details: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationRecord {
    pub id: String,
    pub vm_id: String,
    pub src_host: String,
    pub dst_host: String,
    pub state: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub error: Option<String>,
    /// Bandwidth cap, downtime limit, auto-converge (JSON).
    #[serde(default)]
    pub options: Option<serde_json::Value>,
    /// Last QEMU `query-migrate` report from the source agent.
    #[serde(default)]
    pub progress: Option<serde_json::Value>,
    /// Why it ran: `manual`, `evacuation`.
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

const MIGRATION_COLS: &str = "id, vm_id, src_host, dst_host, state, started_at, completed_at, \
    error, options, progress, reason, updated_at";

fn map_migration(row: &tokio_postgres::Row) -> MigrationRecord {
    let json = |i: usize| {
        row.get::<_, Option<String>>(i)
            .and_then(|s| serde_json::from_str(&s).ok())
    };
    MigrationRecord {
        id: row.get(0),
        vm_id: row.get(1),
        src_host: row.get(2),
        dst_host: row.get(3),
        state: row.get(4),
        started_at: row.get(5),
        completed_at: row.get(6),
        error: row.get(7),
        options: json(8),
        progress: json(9),
        reason: row.get(10),
        updated_at: row.get(11),
    }
}

/// Migration states that are finished.
pub const MIGRATION_DONE_STATES: &[&str] = &["completed", "failed", "cancelled"];

impl Database {
    pub async fn insert_event(
        &self,
        entity_type: &str,
        entity_id: &str,
        action: &str,
        details: Option<&str>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO events (entity_type, entity_id, action, details) \
                 VALUES ($1, $2, $3, $4)",
                &[
                    &entity_type,
                    &entity_id,
                    &action,
                    &details as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await?;
        Ok(())
    }

    pub async fn list_events(&self, limit: i64) -> Result<Vec<Event>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, timestamp, entity_type, entity_id, action, details \
                 FROM events ORDER BY id DESC LIMIT $1",
                &[&limit],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| Event {
                id: row.get::<_, i64>(0),
                timestamp: row.get(1),
                entity_type: row.get(2),
                entity_id: row.get(3),
                action: row.get(4),
                details: row.get(5),
            })
            .collect())
    }

    pub async fn list_events_paged(
        &self,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<Event>> {
        let client = self.pool.get().await?;
        let total: i64 = client
            .query_one("SELECT COUNT(*) FROM events", &[])
            .await?
            .get(0);
        let limit = page.limit();
        let offset = page.offset();
        let rows = client
            .query(
                "SELECT id, timestamp, entity_type, entity_id, action, details \
                 FROM events ORDER BY id DESC LIMIT $1 OFFSET $2",
                &[&limit, &offset],
            )
            .await?;
        let data = rows
            .iter()
            .map(|row| Event {
                id: row.get::<_, i64>(0),
                timestamp: row.get(1),
                entity_type: row.get(2),
                entity_id: row.get(3),
                action: row.get(4),
                details: row.get(5),
            })
            .collect();
        Ok(super::pagination::PaginatedResponse::new(data, total, page))
    }

    pub async fn count_events(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client.query_one("SELECT COUNT(*) FROM events", &[]).await?;
        Ok(row.get(0))
    }

    pub async fn insert_migration(&self, record: &MigrationRecord) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO migrations (id, vm_id, src_host, dst_host, state, started_at, \
                 options, reason, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $6)",
                &[
                    &record.id.as_str(),
                    &record.vm_id.as_str(),
                    &record.src_host.as_str(),
                    &record.dst_host.as_str(),
                    &record.state.as_str(),
                    &record.started_at as &(dyn tokio_postgres::types::ToSql + Sync),
                    &record.options.as_ref().map(|o| o.to_string()),
                    &record.reason,
                ],
            )
            .await?;
        Ok(())
    }

    pub async fn update_migration_state(
        &self,
        id: &str,
        state: &str,
        error: Option<&str>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        if MIGRATION_DONE_STATES.contains(&state) {
            client
                .execute(
                    "UPDATE migrations SET state = $1, completed_at = $2, error = $3, \
                     updated_at = $2 WHERE id = $4",
                    &[
                        &state,
                        &now.as_str(),
                        &error as &(dyn tokio_postgres::types::ToSql + Sync),
                        &id,
                    ],
                )
                .await?;
        } else {
            client
                .execute(
                    "UPDATE migrations SET state = $1, updated_at = $2 WHERE id = $3",
                    &[&state, &now.as_str(), &id],
                )
                .await?;
        }
        Ok(())
    }

    /// Store the source agent's latest progress report.
    pub async fn update_migration_progress(
        &self,
        id: &str,
        progress: &serde_json::Value,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client
            .execute(
                "UPDATE migrations SET progress = $1, updated_at = $2 WHERE id = $3",
                &[&progress.to_string(), &now.as_str(), &id],
            )
            .await?;
        Ok(())
    }

    pub async fn get_migration(&self, id: &str) -> Result<Option<MigrationRecord>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {MIGRATION_COLS} FROM migrations WHERE id = $1"),
                &[&id],
            )
            .await?;
        Ok(row.as_ref().map(map_migration))
    }

    /// Migrations not yet finished (queued or in progress).
    pub async fn list_active_migrations(&self) -> Result<Vec<MigrationRecord>> {
        let client = self.pool.get().await?;
        let done: Vec<String> = MIGRATION_DONE_STATES
            .iter()
            .map(|s| s.to_string())
            .collect();
        let rows = client
            .query(
                &format!(
                    "SELECT {MIGRATION_COLS} FROM migrations WHERE NOT (state = ANY($1)) \
                     ORDER BY started_at"
                ),
                &[&done],
            )
            .await?;
        Ok(rows.iter().map(map_migration).collect())
    }

    pub async fn list_migrations(&self) -> Result<Vec<MigrationRecord>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {MIGRATION_COLS} FROM migrations ORDER BY started_at DESC"),
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_migration).collect())
    }
}
