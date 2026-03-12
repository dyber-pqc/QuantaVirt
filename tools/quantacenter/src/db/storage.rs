// ===========================================================================
// QuantaCenter Storage Database Operations
// File: tools/quantacenter/src/db/storage.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Disk {
    pub id: String,
    pub name: String,
    pub host_id: Option<String>,
    pub vm_id: Option<String>,
    pub format: String,
    pub size_bytes: i64,
    pub state: String,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateDisk {
    pub name: String,
    pub format: Option<String>,
    pub size_bytes: i64,
    pub host_id: Option<String>,
}

impl Database {
    pub fn insert_disk(&self, id: &str, req: &CreateDisk) -> Result<Disk> {
        {
            let conn = self.conn();
            let format = req.format.as_deref().unwrap_or("qcow2");
            conn.execute(
                "INSERT INTO disks (id, name, host_id, format, size_bytes) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![id, req.name, req.host_id, format, req.size_bytes],
            )?;
        } // drop lock before calling get_disk
        self.get_disk(id)
    }

    pub fn get_disk(&self, id: &str) -> Result<Disk> {
        let conn = self.conn();
        let disk = conn.query_row(
            "SELECT id, name, host_id, vm_id, format, size_bytes, state, created_at \
             FROM disks WHERE id = ?1",
            [id],
            |row| {
                Ok(Disk {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    host_id: row.get(2)?,
                    vm_id: row.get(3)?,
                    format: row.get(4)?,
                    size_bytes: row.get(5)?,
                    state: row.get(6)?,
                    created_at: row.get(7)?,
                })
            },
        )?;
        Ok(disk)
    }

    pub fn list_disks(&self) -> Result<Vec<Disk>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, host_id, vm_id, format, size_bytes, state, created_at \
             FROM disks ORDER BY name",
        )?;
        let disks = stmt
            .query_map([], |row| {
                Ok(Disk {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    host_id: row.get(2)?,
                    vm_id: row.get(3)?,
                    format: row.get(4)?,
                    size_bytes: row.get(5)?,
                    state: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(disks)
    }

    pub fn delete_disk(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM disks WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    pub fn attach_disk(&self, disk_id: &str, vm_id: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE disks SET vm_id = ?1, state = 'attached' WHERE id = ?2",
            rusqlite::params![vm_id, disk_id],
        )?;
        Ok(())
    }

    pub fn detach_disk(&self, disk_id: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE disks SET vm_id = NULL, state = 'detached' WHERE id = ?1",
            [disk_id],
        )?;
        Ok(())
    }
}
