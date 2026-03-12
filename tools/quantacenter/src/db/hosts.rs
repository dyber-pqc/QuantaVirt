// ===========================================================================
// QuantaCenter Host Database Operations
// File: tools/quantacenter/src/db/hosts.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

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

impl Database {
    pub fn insert_host(&self, id: &str, req: &CreateHost) -> Result<Host> {
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO hosts (id, name, address, state, vcpus_total, memory_mb, pqc_capable) \
                 VALUES (?1, ?2, ?3, 'online', ?4, ?5, ?6)",
                rusqlite::params![
                    id,
                    req.name,
                    req.address,
                    req.vcpus_total.unwrap_or(0),
                    req.memory_mb.unwrap_or(0),
                    req.pqc_capable.unwrap_or(false) as i64,
                ],
            )?;
        } // drop lock before calling get_host
        self.get_host(id)
    }

    pub fn get_host(&self, id: &str) -> Result<Host> {
        let conn = self.conn();
        let host = conn.query_row(
            "SELECT id, name, address, state, vcpus_total, vcpus_used, \
             memory_mb, memory_used, pqc_capable, version, last_seen, created_at \
             FROM hosts WHERE id = ?1",
            [id],
            |row| {
                Ok(Host {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    address: row.get(2)?,
                    state: row.get(3)?,
                    vcpus_total: row.get(4)?,
                    vcpus_used: row.get(5)?,
                    memory_mb: row.get(6)?,
                    memory_used: row.get(7)?,
                    pqc_capable: row.get::<_, i64>(8)? != 0,
                    version: row.get(9)?,
                    last_seen: row.get(10)?,
                    created_at: row.get(11)?,
                })
            },
        )?;
        Ok(host)
    }

    pub fn list_hosts(&self) -> Result<Vec<Host>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, address, state, vcpus_total, vcpus_used, \
             memory_mb, memory_used, pqc_capable, version, last_seen, created_at \
             FROM hosts ORDER BY name",
        )?;
        let hosts = stmt
            .query_map([], |row| {
                Ok(Host {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    address: row.get(2)?,
                    state: row.get(3)?,
                    vcpus_total: row.get(4)?,
                    vcpus_used: row.get(5)?,
                    memory_mb: row.get(6)?,
                    memory_used: row.get(7)?,
                    pqc_capable: row.get::<_, i64>(8)? != 0,
                    version: row.get(9)?,
                    last_seen: row.get(10)?,
                    created_at: row.get(11)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(hosts)
    }

    pub fn update_host_state(&self, id: &str, state: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE hosts SET state = ?1 WHERE id = ?2",
            rusqlite::params![state, id],
        )?;
        Ok(())
    }

    pub fn update_host_resources(
        &self,
        id: &str,
        vcpus_total: i64,
        vcpus_used: i64,
        memory_mb: i64,
        memory_used: i64,
        pqc_capable: bool,
        version: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE hosts SET vcpus_total = ?1, vcpus_used = ?2, \
             memory_mb = ?3, memory_used = ?4, pqc_capable = ?5, \
             version = ?6, last_seen = ?7, state = 'online' WHERE id = ?8",
            rusqlite::params![
                vcpus_total,
                vcpus_used,
                memory_mb,
                memory_used,
                pqc_capable as i64,
                version,
                now,
                id
            ],
        )?;
        Ok(())
    }

    /// Update a host's address (e.g., when heartbeat reports a new IP).
    pub fn update_host_address(&self, id: &str, address: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE hosts SET address = ?1 WHERE id = ?2",
            rusqlite::params![address, id],
        )?;
        Ok(())
    }

    pub fn delete_host(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM hosts WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    pub fn get_host_by_name(&self, name: &str) -> Result<Option<Host>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, address, state, vcpus_total, vcpus_used, \
             memory_mb, memory_used, pqc_capable, version, last_seen, created_at \
             FROM hosts WHERE name = ?1",
        )?;
        let host = stmt
            .query_row([name], |row| {
                Ok(Host {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    address: row.get(2)?,
                    state: row.get(3)?,
                    vcpus_total: row.get(4)?,
                    vcpus_used: row.get(5)?,
                    memory_mb: row.get(6)?,
                    memory_used: row.get(7)?,
                    pqc_capable: row.get::<_, i64>(8)? != 0,
                    version: row.get(9)?,
                    last_seen: row.get(10)?,
                    created_at: row.get(11)?,
                })
            })
            .ok();
        Ok(host)
    }

    /// Count online hosts.
    pub fn count_hosts_by_state(&self, state: &str) -> Result<i64> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM hosts WHERE state = ?1",
            [state],
            |row| row.get(0),
        )?;
        Ok(count)
    }
}
