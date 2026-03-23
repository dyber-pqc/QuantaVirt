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
    pub async fn insert_dr_pair(&self, id: &str, remote_url: &str) -> Result<DrPair> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO dr_pairs (id, remote_url) VALUES ($1, $2)",
                &[&id, &remote_url],
            )
            .await?;
        self.get_dr_pair(id).await
    }

    /// Get a DR pair.
    pub async fn get_dr_pair(&self, id: &str) -> Result<DrPair> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, remote_url, state, last_sync, replication_lag_secs, created_at \
             FROM dr_pairs WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(DrPair {
            id: row.get(0),
            remote_url: row.get(1),
            state: row.get(2),
            last_sync: row.get(3),
            replication_lag_secs: row.get::<_, i32>(4) as i64,
            created_at: row.get(5),
        })
    }

    /// List all DR pairs.
    pub async fn list_dr_pairs(&self) -> Result<Vec<DrPair>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, remote_url, state, last_sync, replication_lag_secs, created_at \
             FROM dr_pairs ORDER BY created_at",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| DrPair {
                id: row.get(0),
                remote_url: row.get(1),
                state: row.get(2),
                last_sync: row.get(3),
                replication_lag_secs: row.get::<_, i32>(4) as i64,
                created_at: row.get(5),
            })
            .collect())
    }

    /// Update DR pair state.
    pub async fn update_dr_pair_state(&self, id: &str, state: &str) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client
            .execute(
                "UPDATE dr_pairs SET state = $1, last_sync = $2 WHERE id = $3",
                &[&state, &now, &id],
            )
            .await?;
        Ok(())
    }

    /// Delete a DR pair.
    pub async fn delete_dr_pair(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM dr_pairs WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// Protect a VM with DR.
    pub async fn add_dr_protected_vm(&self, vm_id: &str, dr_pair_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO dr_protected_vms (vm_id, dr_pair_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            &[&vm_id, &dr_pair_id],
        ).await?;
        Ok(())
    }

    /// Get DR status summary.
    pub async fn get_dr_status(&self) -> Result<DrStatus> {
        let client = self.pool.get().await?;
        let row1 = client
            .query_one("SELECT COUNT(*) FROM dr_pairs", &[])
            .await?;
        let pairs_count: i64 = row1.get(0);

        let row2 = client
            .query_one("SELECT COUNT(DISTINCT vm_id) FROM dr_protected_vms", &[])
            .await?;
        let protected_vms: i64 = row2.get(0);

        let row3 = client
            .query_one("SELECT COUNT(*) FROM dr_pairs WHERE state = 'paired'", &[])
            .await?;
        let active_pairs: i64 = row3.get(0);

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
