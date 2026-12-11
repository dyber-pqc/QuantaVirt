// ===========================================================================
// QuantaCenter Host Database Operations
// File: tools/quantacenter/src/db/hosts.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// A host's own agent credentials (see migration 025).
#[derive(Debug, Clone, PartialEq)]
pub struct HostAgentCredentials {
    pub address: String,
    pub agent_token: Option<String>,
    pub tls_pin: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Host {
    pub id: String,
    pub name: String,
    pub address: String,
    pub state: String,
    pub vcpus_total: i64,
    pub vcpus_used: i64,
    pub memory_mb: i64,
    pub memory_used: i64,
    pub pqc_capable: bool,
    pub version: Option<String>,
    pub last_seen: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateHost {
    pub name: String,
    pub address: String,
    #[serde(default)]
    pub vcpus_total: Option<i64>,
    #[serde(default)]
    pub memory_mb: Option<i64>,
    #[serde(default)]
    pub pqc_capable: Option<bool>,
}

fn map_host(row: &tokio_postgres::Row) -> Host {
    Host {
        id: row.get(0),
        name: row.get(1),
        address: row.get(2),
        state: row.get(3),
        vcpus_total: row.get::<_, i32>(4) as i64,
        vcpus_used: row.get::<_, i32>(5) as i64,
        memory_mb: row.get::<_, i32>(6) as i64,
        memory_used: row.get::<_, i32>(7) as i64,
        pqc_capable: row.get(8),
        version: row.get(9),
        last_seen: row.get(10),
        created_at: row.get(11),
    }
}

const HOST_COLS: &str = "id, name, address, state, vcpus_total, vcpus_used, \
    memory_mb, memory_used, pqc_capable, version, last_seen, created_at";

impl Database {
    pub async fn insert_host(&self, id: &str, req: &CreateHost) -> Result<Host> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO hosts (id, name, address, state, vcpus_total, memory_mb, pqc_capable) \
                 VALUES ($1, $2, $3, 'online', $4, $5, $6)",
                &[
                    &id,
                    &req.name.as_str(),
                    &req.address.as_str(),
                    &(req.vcpus_total.unwrap_or(0) as i32),
                    &(req.memory_mb.unwrap_or(0) as i32),
                    &req.pqc_capable.unwrap_or(false),
                ],
            )
            .await?;
        self.get_host(id).await
    }

    pub async fn get_host(&self, id: &str) -> Result<Host> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                &format!("SELECT {} FROM hosts WHERE id = $1", HOST_COLS),
                &[&id],
            )
            .await?;
        Ok(map_host(&row))
    }

    pub async fn list_hosts(&self) -> Result<Vec<Host>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {} FROM hosts ORDER BY name", HOST_COLS),
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_host).collect())
    }

    pub async fn list_hosts_paged(
        &self,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<Host>> {
        let client = self.pool.get().await?;
        let total: i64 = client
            .query_one("SELECT COUNT(*) FROM hosts", &[])
            .await?
            .get(0);
        let limit = page.limit();
        let offset = page.offset();
        let rows = client
            .query(
                &format!(
                    "SELECT {} FROM hosts ORDER BY name LIMIT $1 OFFSET $2",
                    HOST_COLS
                ),
                &[&limit, &offset],
            )
            .await?;
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_host).collect(),
            total,
            page,
        ))
    }

    pub async fn count_hosts(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client.query_one("SELECT COUNT(*) FROM hosts", &[]).await?;
        Ok(row.get(0))
    }

    pub async fn update_host_state(&self, id: &str, state: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute("UPDATE hosts SET state = $1 WHERE id = $2", &[&state, &id])
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_host_resources(
        &self,
        id: &str,
        vcpus_total: i64,
        vcpus_used: i64,
        memory_mb: i64,
        memory_used: i64,
        pqc_capable: bool,
        version: Option<&str>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client
            .execute(
                "UPDATE hosts SET vcpus_total = $1, vcpus_used = $2, \
                 memory_mb = $3, memory_used = $4, pqc_capable = $5, \
                 version = $6, last_seen = $7, state = 'online' WHERE id = $8",
                &[
                    &(vcpus_total as i32),
                    &(vcpus_used as i32),
                    &(memory_mb as i32),
                    &(memory_used as i32),
                    &pqc_capable,
                    &version as &(dyn tokio_postgres::types::ToSql + Sync),
                    &now.as_str(),
                    &id,
                ],
            )
            .await?;
        Ok(())
    }

    pub async fn update_host_address(&self, id: &str, address: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE hosts SET address = $1 WHERE id = $2",
                &[&address, &id],
            )
            .await?;
        Ok(())
    }

    pub async fn delete_host(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM hosts WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// This host's own agent token and TLS pin, by host id.
    pub async fn get_host_agent_credentials(
        &self,
        id: &str,
    ) -> Result<Option<HostAgentCredentials>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT address, agent_token, tls_pin FROM hosts WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(row.map(|r| HostAgentCredentials {
            address: r.get(0),
            agent_token: r.get(1),
            tls_pin: r.get(2),
        }))
    }

    /// Per-host agent credentials of every host that has any.
    pub async fn list_host_agent_credentials(&self) -> Result<Vec<HostAgentCredentials>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT address, agent_token, tls_pin FROM hosts \
                 WHERE agent_token IS NOT NULL OR tls_pin IS NOT NULL",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| HostAgentCredentials {
                address: r.get(0),
                agent_token: r.get(1),
                tls_pin: r.get(2),
            })
            .collect())
    }

    /// The agent token a heartbeat naming this host must carry, if the host
    /// has its own. `Ok(None)` for unknown hosts and hosts without one.
    pub async fn get_host_agent_token_by_name(&self, name: &str) -> Result<Option<String>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt("SELECT agent_token FROM hosts WHERE name = $1", &[&name])
            .await?;
        Ok(row.and_then(|r| r.get::<_, Option<String>>(0)))
    }

    /// Set (or, with None, clear) a host's agent token and TLS pin.
    pub async fn set_host_agent_credentials(
        &self,
        id: &str,
        agent_token: Option<&str>,
        tls_pin: Option<&str>,
    ) -> Result<bool> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE hosts SET agent_token = $1, tls_pin = $2 WHERE id = $3",
                &[&agent_token, &tls_pin, &id],
            )
            .await?;
        Ok(n == 1)
    }

    pub async fn get_host_by_name(&self, name: &str) -> Result<Option<Host>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {} FROM hosts WHERE name = $1", HOST_COLS),
                &[&name],
            )
            .await?;
        Ok(row.as_ref().map(map_host))
    }

    pub async fn count_hosts_by_state(&self, state: &str) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM hosts WHERE state = $1", &[&state])
            .await?;
        Ok(row.get(0))
    }
}
