// ===========================================================================
// QuantaCenter Guest Agent Database Operations
// File: tools/quantacenter/src/db/guest.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Guest agent status record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestAgentInfo {
    pub vm_id: String,
    pub agent_version: Option<String>,
    pub os_type: Option<String>,
    pub os_name: Option<String>,
    pub hostname: Option<String>,
    pub state: String,
    pub last_heartbeat: Option<String>,
    pub capabilities: String,
    pub guest_info: String,
}

fn map_guest_agent(row: &tokio_postgres::Row) -> GuestAgentInfo {
    GuestAgentInfo {
        vm_id: row.get(0),
        agent_version: row.get(1),
        os_type: row.get(2),
        os_name: row.get(3),
        hostname: row.get(4),
        state: row.get(5),
        last_heartbeat: row.get(6),
        capabilities: row.get(7),
        guest_info: row.get(8),
    }
}

impl Database {
    /// Upsert guest agent status for a VM.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_guest_agent(
        &self,
        vm_id: &str,
        agent_version: Option<&str>,
        os_type: Option<&str>,
        os_name: Option<&str>,
        hostname: Option<&str>,
        capabilities: &str,
        guest_info: &str,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client.execute(
            "INSERT INTO guest_agents (vm_id, agent_version, os_type, os_name, hostname, state, last_heartbeat, capabilities, guest_info) \
             VALUES ($1, $2, $3, $4, $5, 'connected', $6, $7, $8) \
             ON CONFLICT(vm_id) DO UPDATE SET \
               agent_version = $2, os_type = $3, os_name = $4, hostname = $5, \
               state = 'connected', last_heartbeat = $6, capabilities = $7, guest_info = $8",
            &[&vm_id,
              &agent_version as &(dyn tokio_postgres::types::ToSql + Sync),
              &os_type as &(dyn tokio_postgres::types::ToSql + Sync),
              &os_name as &(dyn tokio_postgres::types::ToSql + Sync),
              &hostname as &(dyn tokio_postgres::types::ToSql + Sync),
              &now, &capabilities, &guest_info],
        ).await?;
        Ok(())
    }

    /// Get guest agent info for a VM.
    pub async fn get_guest_agent(&self, vm_id: &str) -> Result<Option<GuestAgentInfo>> {
        let client = self.pool.get().await?;
        let row = client.query_opt(
            "SELECT vm_id, agent_version, os_type, os_name, hostname, state, last_heartbeat, capabilities, guest_info \
             FROM guest_agents WHERE vm_id = $1",
            &[&vm_id],
        ).await?;
        Ok(row.as_ref().map(map_guest_agent))
    }

    /// List all guest agents with their status.
    pub async fn list_guest_agents(&self) -> Result<Vec<GuestAgentInfo>> {
        let client = self.pool.get().await?;
        let rows = client.query(
            "SELECT vm_id, agent_version, os_type, os_name, hostname, state, last_heartbeat, capabilities, guest_info \
             FROM guest_agents ORDER BY vm_id",
            &[],
        ).await?;
        Ok(rows.iter().map(map_guest_agent).collect())
    }

    /// Mark a guest agent as disconnected.
    pub async fn set_guest_agent_disconnected(&self, vm_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE guest_agents SET state = 'disconnected' WHERE vm_id = $1",
                &[&vm_id],
            )
            .await?;
        Ok(())
    }
}
