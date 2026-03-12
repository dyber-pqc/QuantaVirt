// ===========================================================================
// QuantaCenter VM Database Operations
// File: tools/quantacenter/src/db/vms.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vm {
    pub id: String,
    pub name: String,
    pub host_id: Option<String>,
    pub state: String,
    pub vcpus: i64,
    pub memory_mb: i64,
    pub pqc_enabled: bool,
    pub created_at: String,
    pub started_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateVm {
    pub name: String,
    pub vcpus: i64,
    pub memory_mb: i64,
    #[serde(default)]
    pub pqc_enabled: bool,
    /// If specified, place on this host; otherwise scheduler picks.
    pub host_id: Option<String>,
}

impl Database {
    pub fn insert_vm(&self, id: &str, host_id: &str, req: &CreateVm) -> Result<Vm> {
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO vms (id, name, host_id, vcpus, memory_mb, pqc_enabled) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    id,
                    req.name,
                    host_id,
                    req.vcpus,
                    req.memory_mb,
                    req.pqc_enabled as i64
                ],
            )?;
        } // drop lock before calling get_vm
        self.get_vm(id)
    }

    pub fn get_vm(&self, id: &str) -> Result<Vm> {
        let conn = self.conn();
        let vm = conn.query_row(
            "SELECT id, name, host_id, state, vcpus, memory_mb, \
             pqc_enabled, created_at, started_at FROM vms WHERE id = ?1",
            [id],
            |row| {
                Ok(Vm {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    host_id: row.get(2)?,
                    state: row.get(3)?,
                    vcpus: row.get(4)?,
                    memory_mb: row.get(5)?,
                    pqc_enabled: row.get::<_, i64>(6)? != 0,
                    created_at: row.get(7)?,
                    started_at: row.get(8)?,
                })
            },
        )?;
        Ok(vm)
    }

    pub fn list_vms(&self) -> Result<Vec<Vm>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, host_id, state, vcpus, memory_mb, \
             pqc_enabled, created_at, started_at FROM vms ORDER BY name",
        )?;
        let vms = stmt
            .query_map([], |row| {
                Ok(Vm {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    host_id: row.get(2)?,
                    state: row.get(3)?,
                    vcpus: row.get(4)?,
                    memory_mb: row.get(5)?,
                    pqc_enabled: row.get::<_, i64>(6)? != 0,
                    created_at: row.get(7)?,
                    started_at: row.get(8)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(vms)
    }

    pub fn list_vms_on_host(&self, host_id: &str) -> Result<Vec<Vm>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, host_id, state, vcpus, memory_mb, \
             pqc_enabled, created_at, started_at FROM vms WHERE host_id = ?1 ORDER BY name",
        )?;
        let vms = stmt
            .query_map([host_id], |row| {
                Ok(Vm {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    host_id: row.get(2)?,
                    state: row.get(3)?,
                    vcpus: row.get(4)?,
                    memory_mb: row.get(5)?,
                    pqc_enabled: row.get::<_, i64>(6)? != 0,
                    created_at: row.get(7)?,
                    started_at: row.get(8)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(vms)
    }

    pub fn update_vm_state(&self, id: &str, state: &str) -> Result<()> {
        let conn = self.conn();
        if state == "running" {
            let now = chrono::Utc::now().to_rfc3339();
            conn.execute(
                "UPDATE vms SET state = ?1, started_at = ?2 WHERE id = ?3",
                rusqlite::params![state, now, id],
            )?;
        } else {
            conn.execute(
                "UPDATE vms SET state = ?1 WHERE id = ?2",
                rusqlite::params![state, id],
            )?;
        }
        Ok(())
    }

    pub fn update_vm_host(&self, id: &str, host_id: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE vms SET host_id = ?1 WHERE id = ?2",
            rusqlite::params![host_id, id],
        )?;
        Ok(())
    }

    pub fn delete_vm(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM vms WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    pub fn count_vms(&self) -> Result<i64> {
        let conn = self.conn();
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM vms", [], |row| row.get(0))?;
        Ok(count)
    }

    pub fn count_vms_by_state(&self, state: &str) -> Result<i64> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM vms WHERE state = ?1",
            [state],
            |row| row.get(0),
        )?;
        Ok(count)
    }
}
