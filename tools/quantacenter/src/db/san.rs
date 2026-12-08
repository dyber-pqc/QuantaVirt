// ===========================================================================
// QuantaCenter SAN Database Operations
// File: tools/quantacenter/src/db/san.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use crate::san::metadata::{PoolMember, SanPool, SanVolume, VolumeHealth};
use crate::san::SanStatus;
use anyhow::Result;

fn map_san_pool(row: &tokio_postgres::Row) -> SanPool {
    SanPool {
        id: row.get(0),
        name: row.get(1),
        state: row.get(2),
        total_bytes: row.get(3),
        used_bytes: row.get(4),
        created_at: row.get(5),
    }
}

fn map_san_volume(row: &tokio_postgres::Row) -> SanVolume {
    SanVolume {
        id: row.get(0),
        name: row.get(1),
        pool_id: row.get(2),
        size_bytes: row.get(3),
        replicas: row.get::<_, i32>(4) as i64,
        state: row.get(5),
        encryption_enabled: row.get::<usize, bool>(6),
        vm_id: row.get(7),
        created_at: row.get(8),
    }
}

impl Database {
    // --- Pool operations ---

    pub async fn insert_san_pool(&self, name: &str) -> Result<SanPool> {
        let id = uuid::Uuid::new_v4().to_string();
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO san_pools (id, name) VALUES ($1, $2)",
                &[&id, &name],
            )
            .await?;
        self.get_san_pool(&id).await
    }

    pub async fn get_san_pool(&self, id: &str) -> Result<SanPool> {
        let client = self.pool.get().await?;
        let row = client.query_one(
            "SELECT id, name, state, total_bytes, used_bytes, created_at FROM san_pools WHERE id = $1",
            &[&id],
        ).await?;
        Ok(map_san_pool(&row))
    }

    pub async fn get_san_pool_by_name(&self, name: &str) -> Result<SanPool> {
        let client = self.pool.get().await?;
        let row = client.query_one(
            "SELECT id, name, state, total_bytes, used_bytes, created_at FROM san_pools WHERE name = $1",
            &[&name],
        ).await?;
        Ok(map_san_pool(&row))
    }

    pub async fn list_san_pools(&self) -> Result<Vec<SanPool>> {
        let client = self.pool.get().await?;
        let rows = client.query(
            "SELECT id, name, state, total_bytes, used_bytes, created_at FROM san_pools ORDER BY name",
            &[],
        ).await?;
        Ok(rows.iter().map(map_san_pool).collect())
    }

    pub async fn list_san_pools_paged(
        &self,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<SanPool>> {
        let client = self.pool.get().await?;
        let total: i64 = client
            .query_one("SELECT COUNT(*) FROM san_pools", &[])
            .await?
            .get(0);
        let limit = page.limit();
        let offset = page.offset();
        let rows = client
            .query(
                "SELECT id, name, state, total_bytes, used_bytes, created_at \
             FROM san_pools ORDER BY name LIMIT $1 OFFSET $2",
                &[&limit, &offset],
            )
            .await?;
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_san_pool).collect(),
            total,
            page,
        ))
    }

    pub async fn delete_san_pool(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM san_pools WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    pub async fn update_san_pool_capacity(&self, id: &str, total: i64, used: i64) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE san_pools SET total_bytes = $1, used_bytes = $2 WHERE id = $3",
                &[&total, &used, &id],
            )
            .await?;
        Ok(())
    }

    pub async fn update_san_pool_state(&self, id: &str, state: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE san_pools SET state = $1 WHERE id = $2",
                &[&state, &id],
            )
            .await?;
        Ok(())
    }

    // --- Pool member operations ---

    pub async fn insert_san_pool_member(
        &self,
        pool_id: &str,
        host_id: &str,
        disk_path: &str,
        capacity: i64,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO san_pool_members (pool_id, host_id, disk_path, capacity_bytes) VALUES ($1, $2, $3, $4)",
            &[&pool_id, &host_id, &disk_path, &capacity],
        ).await?;
        Ok(())
    }

    pub async fn list_san_pool_members(&self, pool_id: &str) -> Result<Vec<PoolMember>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT pool_id, host_id, disk_path, capacity_bytes, used_bytes, state \
             FROM san_pool_members WHERE pool_id = $1",
                &[&pool_id],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| PoolMember {
                pool_id: row.get(0),
                host_id: row.get(1),
                disk_path: row.get(2),
                capacity_bytes: row.get(3),
                used_bytes: row.get(4),
                state: row.get(5),
            })
            .collect())
    }

    // --- Volume operations ---

    pub async fn insert_san_volume(
        &self,
        name: &str,
        pool_id: &str,
        size_bytes: i64,
        replicas: i64,
    ) -> Result<SanVolume> {
        let id = uuid::Uuid::new_v4().to_string();
        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO san_volumes (id, name, pool_id, size_bytes, replicas) VALUES ($1, $2, $3, $4, $5)",
            &[&id, &name, &pool_id, &size_bytes, &(replicas as i32)],
        ).await?;
        self.get_san_volume(&id).await
    }

    pub async fn get_san_volume(&self, id: &str) -> Result<SanVolume> {
        let client = self.pool.get().await?;
        let row = client.query_one(
            "SELECT id, name, pool_id, size_bytes, replicas, state, encryption_enabled, vm_id, created_at \
             FROM san_volumes WHERE id = $1",
            &[&id],
        ).await?;
        Ok(map_san_volume(&row))
    }

    pub async fn list_san_volumes(&self) -> Result<Vec<SanVolume>> {
        let client = self.pool.get().await?;
        let rows = client.query(
            "SELECT id, name, pool_id, size_bytes, replicas, state, encryption_enabled, vm_id, created_at \
             FROM san_volumes ORDER BY name",
            &[],
        ).await?;
        Ok(rows.iter().map(map_san_volume).collect())
    }

    pub async fn delete_san_volume(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM san_volumes WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    pub async fn attach_san_volume(&self, volume_id: &str, vm_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE san_volumes SET vm_id = $1 WHERE id = $2",
                &[&vm_id, &volume_id],
            )
            .await?;
        Ok(())
    }

    pub async fn detach_san_volume(&self, volume_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE san_volumes SET vm_id = NULL WHERE id = $1",
                &[&volume_id],
            )
            .await?;
        Ok(())
    }

    // --- Chunk operations ---

    pub async fn insert_san_chunk(
        &self,
        volume_id: &str,
        chunk_idx: i64,
        host_id: &str,
        disk_path: &str,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO san_chunks (volume_id, chunk_idx, host_id, disk_path) VALUES ($1, $2, $3, $4)",
            &[&volume_id, &(chunk_idx as i32), &host_id, &disk_path],
        ).await?;
        Ok(())
    }

    pub async fn get_volume_health(&self, volume_id: &str) -> Result<VolumeHealth> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM san_chunks WHERE volume_id = $1",
                &[&volume_id],
            )
            .await?;
        let total: i64 = row.get(0);
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM san_chunks WHERE volume_id = $1 AND state = 'synced'",
                &[&volume_id],
            )
            .await?;
        let synced: i64 = row.get(0);
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM san_chunks WHERE volume_id = $1 AND state = 'missing'",
                &[&volume_id],
            )
            .await?;
        let missing: i64 = row.get(0);
        Ok(VolumeHealth {
            volume_id: volume_id.to_string(),
            total_chunks: total,
            synced_chunks: synced,
            degraded_chunks: total - synced - missing,
            missing_chunks: missing,
        })
    }

    // --- SAN Status ---

    pub async fn get_san_status(&self) -> Result<SanStatus> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM san_pools", &[])
            .await?;
        let pools_total: i64 = row.get(0);
        let row = client
            .query_one("SELECT COUNT(*) FROM san_pools WHERE state = 'active'", &[])
            .await?;
        let pools_active: i64 = row.get(0);
        let row = client
            .query_one("SELECT COUNT(*) FROM san_volumes", &[])
            .await?;
        let volumes_total: i64 = row.get(0);
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM san_volumes WHERE state = 'healthy'",
                &[],
            )
            .await?;
        let volumes_healthy: i64 = row.get(0);
        let row = client
            .query_one(
                "SELECT COALESCE(SUM(total_bytes), 0)::BIGINT FROM san_pools",
                &[],
            )
            .await?;
        let total_cap: i64 = row.get(0);
        let row = client
            .query_one(
                "SELECT COALESCE(SUM(used_bytes), 0)::BIGINT FROM san_pools",
                &[],
            )
            .await?;
        let used: i64 = row.get(0);

        Ok(SanStatus {
            pools_total,
            pools_active,
            volumes_total,
            volumes_healthy,
            total_capacity_bytes: total_cap,
            used_bytes: used,
        })
    }
}
