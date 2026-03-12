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
    pub fn insert_event(
        &self,
        entity_type: &str,
        entity_id: &str,
        action: &str,
        details: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO events (entity_type, entity_id, action, details) \
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![entity_type, entity_id, action, details],
        )?;
        Ok(())
    }

    pub fn list_events(&self, limit: i64) -> Result<Vec<Event>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, entity_type, entity_id, action, details \
             FROM events ORDER BY id DESC LIMIT ?1",
        )?;
        let events = stmt
            .query_map([limit], |row| {
                Ok(Event {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    entity_type: row.get(2)?,
                    entity_id: row.get(3)?,
                    action: row.get(4)?,
                    details: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(events)
    }

    pub fn insert_migration(&self, record: &MigrationRecord) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO migrations (id, vm_id, src_host, dst_host, state, started_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                record.id,
                record.vm_id,
                record.src_host,
                record.dst_host,
                record.state,
                record.started_at
            ],
        )?;
        Ok(())
    }

    pub fn update_migration_state(
        &self,
        id: &str,
        state: &str,
        error: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn();
        if state == "completed" || state == "failed" {
            let now = chrono::Utc::now().to_rfc3339();
            conn.execute(
                "UPDATE migrations SET state = ?1, completed_at = ?2, error = ?3 WHERE id = ?4",
                rusqlite::params![state, now, error, id],
            )?;
        } else {
            conn.execute(
                "UPDATE migrations SET state = ?1 WHERE id = ?2",
                rusqlite::params![state, id],
            )?;
        }
        Ok(())
    }

    pub fn list_migrations(&self) -> Result<Vec<MigrationRecord>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, vm_id, src_host, dst_host, state, started_at, completed_at, error \
             FROM migrations ORDER BY started_at DESC",
        )?;
        let records = stmt
            .query_map([], |row| {
                Ok(MigrationRecord {
                    id: row.get(0)?,
                    vm_id: row.get(1)?,
                    src_host: row.get(2)?,
                    dst_host: row.get(3)?,
                    state: row.get(4)?,
                    started_at: row.get(5)?,
                    completed_at: row.get(6)?,
                    error: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }
}
