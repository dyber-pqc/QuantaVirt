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

fn map_disk(row: &tokio_postgres::Row) -> Disk {
    Disk {
        id: row.get(0),
        name: row.get(1),
        host_id: row.get(2),
        vm_id: row.get(3),
        format: row.get(4),
        size_bytes: row.get(5),
        state: row.get(6),
        created_at: row.get(7),
    }
}

const DISK_COLS: &str = "id, name, host_id, vm_id, format, size_bytes, state, created_at";

impl Database {
    pub async fn insert_disk(&self, id: &str, req: &CreateDisk) -> Result<Disk> {
        let client = self.pool.get().await?;
        let format = req.format.as_deref().unwrap_or("qcow2");
        client
            .execute(
                "INSERT INTO disks (id, name, host_id, format, size_bytes) \
                 VALUES ($1, $2, $3, $4, $5)",
                &[
                    &id,
                    &req.name.as_str(),
                    &req.host_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &format,
                    &req.size_bytes,
                ],
            )
            .await?;
        self.get_disk(id).await
    }

    pub async fn get_disk(&self, id: &str) -> Result<Disk> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                &format!("SELECT {} FROM disks WHERE id = $1", DISK_COLS),
                &[&id],
            )
            .await?;
        Ok(map_disk(&row))
    }

    pub async fn list_disks(&self) -> Result<Vec<Disk>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {} FROM disks ORDER BY name", DISK_COLS),
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_disk).collect())
    }

    pub async fn list_disks_paged(
        &self,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<Disk>> {
        let client = self.pool.get().await?;
        let total: i64 = client
            .query_one("SELECT COUNT(*) FROM disks", &[])
            .await?
            .get(0);
        let limit = page.limit();
        let offset = page.offset();
        let rows = client
            .query(
                &format!(
                    "SELECT {} FROM disks ORDER BY name LIMIT $1 OFFSET $2",
                    DISK_COLS
                ),
                &[&limit, &offset],
            )
            .await?;
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_disk).collect(),
            total,
            page,
        ))
    }

    pub async fn count_disks(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM disks", &[])
            .await?;
        Ok(row.get(0))
    }

    pub async fn delete_disk(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM disks WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    pub async fn attach_disk(&self, disk_id: &str, vm_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE disks SET vm_id = $1, state = 'attached' WHERE id = $2",
                &[&vm_id, &disk_id],
            )
            .await?;
        Ok(())
    }

    pub async fn detach_disk(&self, disk_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE disks SET vm_id = NULL, state = 'detached' WHERE id = $1",
                &[&disk_id],
            )
            .await?;
        Ok(())
    }
}
