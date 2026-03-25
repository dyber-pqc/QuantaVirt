// ===========================================================================
// QuantaCenter DRS Database Operations
// File: tools/quantacenter/src/db/drs.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrsConfig {
    pub mode: String,
    pub threshold: f64,
    pub max_migrations_per_cycle: i64,
    pub interval_secs: i64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrsRecommendation {
    pub id: String,
    pub vm_id: String,
    pub src_host_id: String,
    pub dst_host_id: String,
    pub benefit: f64,
    pub state: String,
    pub reason: Option<String>,
    pub created_at: String,
    pub resolved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AffinityRule {
    pub id: String,
    pub vm_id: String,
    pub rule_type: String,
    pub target_vm_id: Option<String>,
    pub target_host_id: Option<String>,
    pub created_at: String,
}

impl Database {
    /// Get DRS configuration.
    pub async fn get_drs_config(&self) -> Result<DrsConfig> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT mode, threshold, max_migrations_per_cycle, interval_secs, enabled \
             FROM drs_config WHERE id = 1",
                &[],
            )
            .await?;
        Ok(DrsConfig {
            mode: row.get(0),
            threshold: row.get(1),
            max_migrations_per_cycle: row.get::<_, i32>(2) as i64,
            interval_secs: row.get::<_, i32>(3) as i64,
            enabled: row.get::<usize, bool>(4),
        })
    }

    /// Update DRS configuration.
    pub async fn update_drs_config(&self, config: &DrsConfig) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE drs_config SET mode = $1, threshold = $2, \
             max_migrations_per_cycle = $3, interval_secs = $4, enabled = $5 WHERE id = 1",
                &[
                    &config.mode,
                    &config.threshold,
                    &(config.max_migrations_per_cycle as i32),
                    &(config.interval_secs as i32),
                    &config.enabled,
                ],
            )
            .await?;
        Ok(())
    }

    /// Insert a DRS recommendation.
    pub async fn insert_drs_recommendation(
        &self,
        id: &str,
        vm_id: &str,
        src_host_id: &str,
        dst_host_id: &str,
        benefit: f64,
        reason: Option<&str>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO drs_recommendations (id, vm_id, src_host_id, dst_host_id, benefit, reason) \
             VALUES ($1, $2, $3, $4, $5, $6)",
            &[&id, &vm_id, &src_host_id, &dst_host_id, &benefit,
              &reason as &(dyn tokio_postgres::types::ToSql + Sync)],
        ).await?;
        Ok(())
    }

    /// List pending DRS recommendations.
    pub async fn list_drs_recommendations(&self) -> Result<Vec<DrsRecommendation>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, vm_id, src_host_id, dst_host_id, benefit, state, reason, \
             created_at, resolved_at FROM drs_recommendations \
             WHERE state = 'pending' ORDER BY benefit DESC",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| DrsRecommendation {
                id: row.get(0),
                vm_id: row.get(1),
                src_host_id: row.get(2),
                dst_host_id: row.get(3),
                benefit: row.get(4),
                state: row.get(5),
                reason: row.get(6),
                created_at: row.get(7),
                resolved_at: row.get(8),
            })
            .collect())
    }

    /// Approve a DRS recommendation (mark as approved).
    pub async fn approve_drs_recommendation(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        let rows = client.execute(
            "UPDATE drs_recommendations SET state = 'approved', resolved_at = $1 WHERE id = $2 AND state = 'pending'",
            &[&now, &id],
        ).await?;
        Ok(rows > 0)
    }

    /// Dismiss a DRS recommendation.
    pub async fn dismiss_drs_recommendation(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        let rows = client.execute(
            "UPDATE drs_recommendations SET state = 'dismissed', resolved_at = $1 WHERE id = $2",
            &[&now, &id],
        ).await?;
        Ok(rows > 0)
    }

    /// Insert an affinity rule.
    pub async fn insert_affinity_rule(
        &self,
        id: &str,
        vm_id: &str,
        rule_type: &str,
        target_vm_id: Option<&str>,
        target_host_id: Option<&str>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO affinity_rules (id, vm_id, rule_type, target_vm_id, target_host_id) \
             VALUES ($1, $2, $3, $4, $5)",
                &[
                    &id,
                    &vm_id,
                    &rule_type,
                    &target_vm_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &target_host_id as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await?;
        Ok(())
    }

    /// List affinity rules for a VM.
    pub async fn list_affinity_rules(&self, vm_id: &str) -> Result<Vec<AffinityRule>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, vm_id, rule_type, target_vm_id, target_host_id, created_at \
             FROM affinity_rules WHERE vm_id = $1 ORDER BY created_at",
                &[&vm_id],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| AffinityRule {
                id: row.get(0),
                vm_id: row.get(1),
                rule_type: row.get(2),
                target_vm_id: row.get(3),
                target_host_id: row.get(4),
                created_at: row.get(5),
            })
            .collect())
    }

    /// Delete an affinity rule.
    pub async fn delete_affinity_rule(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM affinity_rules WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }
}
