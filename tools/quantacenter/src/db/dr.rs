// ===========================================================================
// QuantaCenter DR (Disaster Recovery) Database Operations
// File: tools/quantacenter/src/db/dr.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrPair {
    pub id: String,
    pub remote_url: String,
    pub state: String,
    pub last_sync: Option<String>,
    pub replication_lag_secs: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrProtectedVm {
    pub vm_id: String,
    pub dr_pair_id: String,
    pub state: String,
    pub last_sync: Option<String>,
}

impl Database {
    /// Create a DR pair.
    pub fn insert_dr_pair(&self, id: &str, remote_url: &str) -> Result<DrPair> {
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO dr_pairs (id, remote_url) VALUES (?1, ?2)",
                rusqlite::params![id, remote_url],
            )?;
        }
        self.get_dr_pair(id)
    }

    /// Get a DR pair.
    pub fn get_dr_pair(&self, id: &str) -> Result<DrPair> {
        let conn = self.conn();
        let pair = conn.query_row(
            "SELECT id, remote_url, state, last_sync, replication_lag_secs, created_at \
             FROM dr_pairs WHERE id = ?1",
            [id],
            |row| {
                Ok(DrPair {
                    id: row.get(0)?,
                    remote_url: row.get(1)?,
                    state: row.get(2)?,
                    last_sync: row.get(3)?,
                    replication_lag_secs: row.get(4)?,
                    created_at: row.get(5)?,
                })
            },
        )?;
        Ok(pair)
    }

    /// List all DR pairs.
    pub fn list_dr_pairs(&self) -> Result<Vec<DrPair>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, remote_url, state, last_sync, replication_lag_secs, created_at \
             FROM dr_pairs ORDER BY created_at",
        )?;
        let pairs = stmt
            .query_map([], |row| {
                Ok(DrPair {
                    id: row.get(0)?,
                    remote_url: row.get(1)?,
                    state: row.get(2)?,
                    last_sync: row.get(3)?,
                    replication_lag_secs: row.get(4)?,
                    created_at: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(pairs)
    }

    /// Update DR pair state.
    pub fn update_dr_pair_state(&self, id: &str, state: &str) -> Result<()> {
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE dr_pairs SET state = ?1, last_sync = ?2 WHERE id = ?3",
            rusqlite::params![state, now, id],
        )?;
        Ok(())
    }

    /// Delete a DR pair.
    pub fn delete_dr_pair(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM dr_pairs WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    /// Protect a VM with DR.
    pub fn add_dr_protected_vm(&self, vm_id: &str, dr_pair_id: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT OR IGNORE INTO dr_protected_vms (vm_id, dr_pair_id) VALUES (?1, ?2)",
            rusqlite::params![vm_id, dr_pair_id],
        )?;
        Ok(())
    }

    /// Get DR status summary.
    pub fn get_dr_status(&self) -> Result<DrStatus> {
        let conn = self.conn();
        let pairs_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM dr_pairs",
            [],
            |row| row.get(0),
        )?;
        let protected_vms: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT vm_id) FROM dr_protected_vms",
            [],
            |row| row.get(0),
        )?;
        let active_pairs: i64 = conn.query_row(
            "SELECT COUNT(*) FROM dr_pairs WHERE state = 'paired'",
            [],
            |row| row.get(0),
        )?;
        Ok(DrStatus {
            pairs_total: pairs_count,
            pairs_active: active_pairs,
            vms_protected: protected_vms,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct DrStatus {
    pub pairs_total: i64,
    pub pairs_active: i64,
    pub vms_protected: i64,
}
