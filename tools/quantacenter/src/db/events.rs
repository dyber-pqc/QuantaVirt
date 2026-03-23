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
}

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
                id: row.get::<_, i32>(0) as i64,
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
                id: row.get::<_, i32>(0) as i64,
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
                "INSERT INTO migrations (id, vm_id, src_host, dst_host, state, started_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &record.id.as_str(),
                    &record.vm_id.as_str(),
                    &record.src_host.as_str(),
                    &record.dst_host.as_str(),
                    &record.state.as_str(),
                    &record.started_at as &(dyn tokio_postgres::types::ToSql + Sync),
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
        if state == "completed" || state == "failed" {
            let now = chrono::Utc::now().to_rfc3339();
            client
                .execute(
                    "UPDATE migrations SET state = $1, completed_at = $2, error = $3 WHERE id = $4",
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
                    "UPDATE migrations SET state = $1 WHERE id = $2",
                    &[&state, &id],
                )
                .await?;
        }
        Ok(())
    }

    pub async fn list_migrations(&self) -> Result<Vec<MigrationRecord>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, vm_id, src_host, dst_host, state, started_at, completed_at, error \
                 FROM migrations ORDER BY started_at DESC",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| MigrationRecord {
                id: row.get(0),
                vm_id: row.get(1),
                src_host: row.get(2),
                dst_host: row.get(3),
                state: row.get(4),
                started_at: row.get(5),
                completed_at: row.get(6),
                error: row.get(7),
            })
            .collect())
    }
}
