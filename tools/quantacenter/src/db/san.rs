// ===========================================================================
// QuantaCenter SAN Database Operations
// File: tools/quantacenter/src/db/san.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use crate::san::metadata::{ChunkPlacement, PoolMember, SanPool, SanVolume, VolumeHealth};
use crate::san::SanStatus;
use anyhow::Result;

impl Database {
    // --- Pool operations ---

    pub fn insert_san_pool(&self, name: &str) -> Result<SanPool> {
        let id = uuid::Uuid::new_v4().to_string();
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO san_pools (id, name) VALUES (?1, ?2)",
                rusqlite::params![id, name],
            )?;
        }
        self.get_san_pool(&id)
    }

    pub fn get_san_pool(&self, id: &str) -> Result<SanPool> {
        let conn = self.conn();
        let pool = conn.query_row(
            "SELECT id, name, state, total_bytes, used_bytes, created_at FROM san_pools WHERE id = ?1",
            [id],
            |row| Ok(SanPool {
                id: row.get(0)?,
                name: row.get(1)?,
                state: row.get(2)?,
                total_bytes: row.get(3)?,
                used_bytes: row.get(4)?,
                created_at: row.get(5)?,
            }),
        )?;
        Ok(pool)
    }

    pub fn get_san_pool_by_name(&self, name: &str) -> Result<SanPool> {
        let conn = self.conn();
        let pool = conn.query_row(
            "SELECT id, name, state, total_bytes, used_bytes, created_at FROM san_pools WHERE name = ?1",
            [name],
            |row| Ok(SanPool {
                id: row.get(0)?,
                name: row.get(1)?,
                state: row.get(2)?,
                total_bytes: row.get(3)?,
                used_bytes: row.get(4)?,
                created_at: row.get(5)?,
            }),
        )?;
        Ok(pool)
    }

    pub fn list_san_pools(&self) -> Result<Vec<SanPool>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, state, total_bytes, used_bytes, created_at FROM san_pools ORDER BY name",
        )?;
        let pools = stmt.query_map([], |row| Ok(SanPool {
            id: row.get(0)?,
            name: row.get(1)?,
            state: row.get(2)?,
            total_bytes: row.get(3)?,
            used_bytes: row.get(4)?,
            created_at: row.get(5)?,
        }))?.collect::<Result<Vec<_>, _>>()?;
        Ok(pools)
    }

    pub fn delete_san_pool(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM san_pools WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    pub fn update_san_pool_capacity(&self, id: &str, total: i64, used: i64) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE san_pools SET total_bytes = ?1, used_bytes = ?2 WHERE id = ?3",
            rusqlite::params![total, used, id],
        )?;
        Ok(())
    }

    pub fn update_san_pool_state(&self, id: &str, state: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE san_pools SET state = ?1 WHERE id = ?2",
            rusqlite::params![state, id],
        )?;
        Ok(())
    }

    // --- Pool member operations ---

    pub fn insert_san_pool_member(&self, pool_id: &str, host_id: &str, disk_path: &str, capacity: i64) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO san_pool_members (pool_id, host_id, disk_path, capacity_bytes) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![pool_id, host_id, disk_path, capacity],
        )?;
        Ok(())
    }

    pub fn list_san_pool_members(&self, pool_id: &str) -> Result<Vec<PoolMember>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT pool_id, host_id, disk_path, capacity_bytes, used_bytes, state \
             FROM san_pool_members WHERE pool_id = ?1",
        )?;
        let members = stmt.query_map([pool_id], |row| Ok(PoolMember {
            pool_id: row.get(0)?,
            host_id: row.get(1)?,
            disk_path: row.get(2)?,
            capacity_bytes: row.get(3)?,
            used_bytes: row.get(4)?,
            state: row.get(5)?,
        }))?.collect::<Result<Vec<_>, _>>()?;
        Ok(members)
    }

    // --- Volume operations ---

    pub fn insert_san_volume(&self, name: &str, pool_id: &str, size_bytes: i64, replicas: i64) -> Result<SanVolume> {
        let id = uuid::Uuid::new_v4().to_string();
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO san_volumes (id, name, pool_id, size_bytes, replicas) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![id, name, pool_id, size_bytes, replicas],
            )?;
        }
        self.get_san_volume(&id)
    }

    pub fn get_san_volume(&self, id: &str) -> Result<SanVolume> {
        let conn = self.conn();
        let vol = conn.query_row(
            "SELECT id, name, pool_id, size_bytes, replicas, state, encryption_enabled, vm_id, created_at \
             FROM san_volumes WHERE id = ?1",
            [id],
            |row| Ok(SanVolume {
                id: row.get(0)?,
                name: row.get(1)?,
                pool_id: row.get(2)?,
                size_bytes: row.get(3)?,
                replicas: row.get(4)?,
                state: row.get(5)?,
                encryption_enabled: row.get::<_, i64>(6)? != 0,
                vm_id: row.get(7)?,
                created_at: row.get(8)?,
            }),
        )?;
        Ok(vol)
    }

    pub fn list_san_volumes(&self) -> Result<Vec<SanVolume>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, pool_id, size_bytes, replicas, state, encryption_enabled, vm_id, created_at \
             FROM san_volumes ORDER BY name",
        )?;
        let vols = stmt.query_map([], |row| Ok(SanVolume {
            id: row.get(0)?,
            name: row.get(1)?,
            pool_id: row.get(2)?,
            size_bytes: row.get(3)?,
            replicas: row.get(4)?,
            state: row.get(5)?,
            encryption_enabled: row.get::<_, i64>(6)? != 0,
            vm_id: row.get(7)?,
            created_at: row.get(8)?,
        }))?.collect::<Result<Vec<_>, _>>()?;
        Ok(vols)
    }

    pub fn delete_san_volume(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM san_volumes WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    pub fn attach_san_volume(&self, volume_id: &str, vm_id: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE san_volumes SET vm_id = ?1 WHERE id = ?2",
            rusqlite::params![vm_id, volume_id],
        )?;
        Ok(())
    }

    pub fn detach_san_volume(&self, volume_id: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE san_volumes SET vm_id = NULL WHERE id = ?1",
            [volume_id],
        )?;
        Ok(())
    }

    // --- Chunk operations ---

    pub fn insert_san_chunk(&self, volume_id: &str, chunk_idx: i64, host_id: &str, disk_path: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO san_chunks (volume_id, chunk_idx, host_id, disk_path) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![volume_id, chunk_idx, host_id, disk_path],
        )?;
        Ok(())
    }

    pub fn get_volume_health(&self, volume_id: &str) -> Result<VolumeHealth> {
        let conn = self.conn();
        let total: i64 = conn.query_row(
            "SELECT COUNT(*) FROM san_chunks WHERE volume_id = ?1",
            [volume_id],
            |row| row.get(0),
        )?;
        let synced: i64 = conn.query_row(
            "SELECT COUNT(*) FROM san_chunks WHERE volume_id = ?1 AND state = 'synced'",
            [volume_id],
            |row| row.get(0),
        )?;
        let missing: i64 = conn.query_row(
            "SELECT COUNT(*) FROM san_chunks WHERE volume_id = ?1 AND state = 'missing'",
            [volume_id],
            |row| row.get(0),
        )?;
        Ok(VolumeHealth {
            volume_id: volume_id.to_string(),
            total_chunks: total,
            synced_chunks: synced,
            degraded_chunks: total - synced - missing,
            missing_chunks: missing,
        })
    }

    // --- SAN Status ---

    pub fn get_san_status(&self) -> Result<SanStatus> {
        let conn = self.conn();
        let pools_total: i64 = conn.query_row("SELECT COUNT(*) FROM san_pools", [], |row| row.get(0))?;
        let pools_active: i64 = conn.query_row(
            "SELECT COUNT(*) FROM san_pools WHERE state = 'active'",
            [],
            |row| row.get(0),
        )?;
        let volumes_total: i64 = conn.query_row("SELECT COUNT(*) FROM san_volumes", [], |row| row.get(0))?;
        let volumes_healthy: i64 = conn.query_row(
            "SELECT COUNT(*) FROM san_volumes WHERE state = 'healthy'",
            [],
            |row| row.get(0),
        )?;
        let total_cap: i64 = conn
            .query_row("SELECT COALESCE(SUM(total_bytes), 0) FROM san_pools", [], |row| row.get(0))?;
        let used: i64 = conn
            .query_row("SELECT COALESCE(SUM(used_bytes), 0) FROM san_pools", [], |row| row.get(0))?;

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
