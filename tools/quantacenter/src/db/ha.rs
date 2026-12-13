// ===========================================================================
// QuantaCenter HA Database Operations
// File: tools/quantacenter/src/db/ha.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// HA policy for a VM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaPolicy {
    pub vm_id: String,
    pub enabled: bool,
    pub priority: i64,
    pub restart_order: i64,
    /// HA VMs in the same group are never placed on the same host by HA
    /// restart or evacuation.
    #[serde(default)]
    pub anti_affinity_group: Option<String>,
}

/// HA event record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaEvent {
    pub id: i64,
    pub timestamp: String,
    pub event_type: String,
    pub entity_id: String,
    pub details: String,
}

impl Database {
    /// Check if a host should be HA-monitored (default: true for all online hosts).
    pub async fn get_ha_policy_for_host(&self, _host_id: &str) -> Result<bool> {
        // All hosts are HA-monitored by default
        Ok(true)
    }

    /// Check if a VM has HA enabled.
    pub async fn is_vm_ha_enabled(&self, vm_id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT enabled FROM ha_policies WHERE vm_id = $1",
                &[&vm_id],
            )
            .await?;
        match row {
            Some(r) => Ok(r.get::<usize, bool>(0)),
            None => Ok(false),
        }
    }

    /// Set HA policy for a VM.
    pub async fn set_vm_ha_enabled(&self, vm_id: &str, enabled: bool, priority: i64) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO ha_policies (vm_id, enabled, priority, restart_order) \
             VALUES ($1, $2, $3, 0) \
             ON CONFLICT(vm_id) DO UPDATE SET enabled = $2, priority = $3",
                &[&vm_id, &enabled, &(priority as i32)],
            )
            .await?;
        Ok(())
    }

    /// Set a VM's anti-affinity group (`None` clears it). The policy row is
    /// created (HA off) if missing.
    pub async fn set_vm_anti_affinity(&self, vm_id: &str, group: Option<&str>) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO ha_policies (vm_id, enabled, priority, restart_order, anti_affinity_group) \
                 VALUES ($1, false, 0, 0, $2) \
                 ON CONFLICT(vm_id) DO UPDATE SET anti_affinity_group = $2",
                &[&vm_id, &group],
            )
            .await?;
        Ok(())
    }

    /// Every HA policy row (enabled or not), by VM id.
    pub async fn list_ha_policies(&self) -> Result<std::collections::HashMap<String, HaPolicy>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT vm_id, enabled, priority, restart_order, anti_affinity_group \
                 FROM ha_policies",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let p = HaPolicy {
                    vm_id: r.get(0),
                    enabled: r.get::<usize, bool>(1),
                    priority: r.get::<_, i32>(2) as i64,
                    restart_order: r.get::<_, i32>(3) as i64,
                    anti_affinity_group: r.get(4),
                };
                (p.vm_id.clone(), p)
            })
            .collect())
    }

    /// Get HA policy for a VM.
    pub async fn get_vm_ha_policy(&self, vm_id: &str) -> Result<Option<HaPolicy>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT vm_id, enabled, priority, restart_order, anti_affinity_group \
                 FROM ha_policies WHERE vm_id = $1",
                &[&vm_id],
            )
            .await?;
        Ok(row.map(|r| HaPolicy {
            vm_id: r.get(0),
            enabled: r.get::<usize, bool>(1),
            priority: r.get::<_, i32>(2) as i64,
            restart_order: r.get::<_, i32>(3) as i64,
            anti_affinity_group: r.get(4),
        }))
    }

    /// List all HA-enabled VMs.
    pub async fn list_ha_vms(&self) -> Result<Vec<HaPolicy>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT vm_id, enabled, priority, restart_order, anti_affinity_group \
             FROM ha_policies WHERE enabled = true ORDER BY priority DESC, restart_order ASC",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| HaPolicy {
                vm_id: row.get(0),
                enabled: row.get::<usize, bool>(1),
                priority: row.get::<_, i32>(2) as i64,
                restart_order: row.get::<_, i32>(3) as i64,
                anti_affinity_group: row.get(4),
            })
            .collect())
    }

    /// Count HA-protected VMs.
    pub async fn count_ha_vms(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM ha_policies WHERE enabled = true", &[])
            .await?;
        Ok(row.get(0))
    }

    /// Insert an HA event.
    pub async fn insert_ha_event(
        &self,
        event_type: &str,
        entity_id: &str,
        details: &str,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO ha_events (event_type, entity_id, details) VALUES ($1, $2, $3)",
                &[&event_type, &entity_id, &details],
            )
            .await?;
        Ok(())
    }

    /// List recent HA events.
    pub async fn list_ha_events(&self, limit: i64) -> Result<Vec<HaEvent>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, timestamp, event_type, entity_id, details \
             FROM ha_events ORDER BY id DESC LIMIT $1",
                &[&limit],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| HaEvent {
                id: row.get(0),
                timestamp: row.get(1),
                event_type: row.get(2),
                entity_id: row.get(3),
                details: row.get(4),
            })
            .collect())
    }
}
