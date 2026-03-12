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
    pub fn get_ha_policy_for_host(&self, _host_id: &str) -> Result<bool> {
        // All hosts are HA-monitored by default
        Ok(true)
    }

    /// Check if a VM has HA enabled.
    pub fn is_vm_ha_enabled(&self, vm_id: &str) -> Result<bool> {
        let conn = self.conn();
        let result = conn.query_row(
            "SELECT enabled FROM ha_policies WHERE vm_id = ?1",
            [vm_id],
            |row| row.get::<_, i64>(0),
        );
        match result {
            Ok(v) => Ok(v != 0),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Set HA policy for a VM.
    pub fn set_vm_ha_enabled(&self, vm_id: &str, enabled: bool, priority: i64) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO ha_policies (vm_id, enabled, priority, restart_order) \
             VALUES (?1, ?2, ?3, 0) \
             ON CONFLICT(vm_id) DO UPDATE SET enabled = ?2, priority = ?3",
            rusqlite::params![vm_id, enabled as i64, priority],
        )?;
        Ok(())
    }

    /// Get HA policy for a VM.
    pub fn get_vm_ha_policy(&self, vm_id: &str) -> Result<Option<HaPolicy>> {
        let conn = self.conn();
        let result = conn.query_row(
            "SELECT vm_id, enabled, priority, restart_order FROM ha_policies WHERE vm_id = ?1",
            [vm_id],
            |row| {
                Ok(HaPolicy {
                    vm_id: row.get(0)?,
                    enabled: row.get::<_, i64>(1)? != 0,
                    priority: row.get(2)?,
                    restart_order: row.get(3)?,
                })
            },
        );
        match result {
            Ok(p) => Ok(Some(p)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// List all HA-enabled VMs.
    pub fn list_ha_vms(&self) -> Result<Vec<HaPolicy>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT vm_id, enabled, priority, restart_order \
             FROM ha_policies WHERE enabled = 1 ORDER BY priority DESC, restart_order ASC",
        )?;
        let policies = stmt
            .query_map([], |row| {
                Ok(HaPolicy {
                    vm_id: row.get(0)?,
                    enabled: row.get::<_, i64>(1)? != 0,
                    priority: row.get(2)?,
                    restart_order: row.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(policies)
    }

    /// Count HA-protected VMs.
    pub fn count_ha_vms(&self) -> Result<i64> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM ha_policies WHERE enabled = 1",
            [],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    /// Insert an HA event.
    pub fn insert_ha_event(
        &self,
        event_type: &str,
        entity_id: &str,
        details: &str,
    ) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO ha_events (event_type, entity_id, details) VALUES (?1, ?2, ?3)",
            rusqlite::params![event_type, entity_id, details],
        )?;
        Ok(())
    }

    /// List recent HA events.
    pub fn list_ha_events(&self, limit: i64) -> Result<Vec<HaEvent>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, event_type, entity_id, details \
             FROM ha_events ORDER BY id DESC LIMIT ?1",
        )?;
        let events = stmt
            .query_map([limit], |row| {
                Ok(HaEvent {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    event_type: row.get(2)?,
                    entity_id: row.get(3)?,
                    details: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(events)
    }
}
