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
    pub fn get_drs_config(&self) -> Result<DrsConfig> {
        let conn = self.conn();
        let config = conn.query_row(
            "SELECT mode, threshold, max_migrations_per_cycle, interval_secs, enabled \
             FROM drs_config WHERE id = 1",
            [],
            |row| {
                Ok(DrsConfig {
                    mode: row.get(0)?,
                    threshold: row.get(1)?,
                    max_migrations_per_cycle: row.get(2)?,
                    interval_secs: row.get(3)?,
                    enabled: row.get::<_, i64>(4)? != 0,
                })
            },
        )?;
        Ok(config)
    }

    /// Update DRS configuration.
    pub fn update_drs_config(&self, config: &DrsConfig) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE drs_config SET mode = ?1, threshold = ?2, \
             max_migrations_per_cycle = ?3, interval_secs = ?4, enabled = ?5 WHERE id = 1",
            rusqlite::params![
                config.mode,
                config.threshold,
                config.max_migrations_per_cycle,
                config.interval_secs,
                config.enabled as i64
            ],
        )?;
        Ok(())
    }

    /// Insert a DRS recommendation.
    pub fn insert_drs_recommendation(
        &self,
        id: &str,
        vm_id: &str,
        src_host_id: &str,
        dst_host_id: &str,
        benefit: f64,
        reason: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO drs_recommendations (id, vm_id, src_host_id, dst_host_id, benefit, reason) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![id, vm_id, src_host_id, dst_host_id, benefit, reason],
        )?;
        Ok(())
    }

    /// List pending DRS recommendations.
    pub fn list_drs_recommendations(&self) -> Result<Vec<DrsRecommendation>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, vm_id, src_host_id, dst_host_id, benefit, state, reason, \
             created_at, resolved_at FROM drs_recommendations \
             WHERE state = 'pending' ORDER BY benefit DESC",
        )?;
        let recs = stmt
            .query_map([], |row| {
                Ok(DrsRecommendation {
                    id: row.get(0)?,
                    vm_id: row.get(1)?,
                    src_host_id: row.get(2)?,
                    dst_host_id: row.get(3)?,
                    benefit: row.get(4)?,
                    state: row.get(5)?,
                    reason: row.get(6)?,
                    created_at: row.get(7)?,
                    resolved_at: row.get(8)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(recs)
    }

    /// Approve a DRS recommendation (mark as approved).
    pub fn approve_drs_recommendation(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();
        let rows = conn.execute(
            "UPDATE drs_recommendations SET state = 'approved', resolved_at = ?1 WHERE id = ?2 AND state = 'pending'",
            rusqlite::params![now, id],
        )?;
        Ok(rows > 0)
    }

    /// Dismiss a DRS recommendation.
    pub fn dismiss_drs_recommendation(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();
        let rows = conn.execute(
            "UPDATE drs_recommendations SET state = 'dismissed', resolved_at = ?1 WHERE id = ?2",
            rusqlite::params![now, id],
        )?;
        Ok(rows > 0)
    }

    /// Insert an affinity rule.
    pub fn insert_affinity_rule(
        &self,
        id: &str,
        vm_id: &str,
        rule_type: &str,
        target_vm_id: Option<&str>,
        target_host_id: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO affinity_rules (id, vm_id, rule_type, target_vm_id, target_host_id) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![id, vm_id, rule_type, target_vm_id, target_host_id],
        )?;
        Ok(())
    }

    /// List affinity rules for a VM.
    pub fn list_affinity_rules(&self, vm_id: &str) -> Result<Vec<AffinityRule>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, vm_id, rule_type, target_vm_id, target_host_id, created_at \
             FROM affinity_rules WHERE vm_id = ?1 ORDER BY created_at",
        )?;
        let rules = stmt
            .query_map([vm_id], |row| {
                Ok(AffinityRule {
                    id: row.get(0)?,
                    vm_id: row.get(1)?,
                    rule_type: row.get(2)?,
                    target_vm_id: row.get(3)?,
                    target_host_id: row.get(4)?,
                    created_at: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rules)
    }

    /// Delete an affinity rule.
    pub fn delete_affinity_rule(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM affinity_rules WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }
}
