// ===========================================================================
// QuantaSAN Pool Manager
// File: tools/quantacenter/src/san/pool.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Manages storage pool lifecycle: create, add/remove members, recalculate
// capacity, and track health.

use crate::db::Database;
use anyhow::Result;

/// Recalculate aggregate pool capacity from its members.
pub fn recalculate_pool_capacity(db: &Database, pool_id: &str) -> Result<()> {
    let members = db.list_san_pool_members(pool_id)?;
    let total: i64 = members.iter().map(|m| m.capacity_bytes).sum();
    let used: i64 = members.iter().map(|m| m.used_bytes).sum();
    db.update_san_pool_capacity(pool_id, total, used)?;

    // Update pool state based on member health
    let online = members.iter().filter(|m| m.state == "online").count();
    let state = if members.is_empty() {
        "offline"
    } else if online == members.len() {
        "active"
    } else if online > 0 {
        "degraded"
    } else {
        "offline"
    };
    db.update_san_pool_state(pool_id, state)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recalculate_empty_pool() {
        let db = Database::open_in_memory().unwrap();
        let pool = db.insert_san_pool("test-pool").unwrap();
        recalculate_pool_capacity(&db, &pool.id).unwrap();
        let updated = db.get_san_pool(&pool.id).unwrap();
        assert_eq!(updated.total_bytes, 0);
        assert_eq!(updated.used_bytes, 0);
        assert_eq!(updated.state, "offline"); // no members = offline
    }

    #[test]
    fn recalculate_with_members() {
        let db = Database::open_in_memory().unwrap();
        let pool = db.insert_san_pool("test-pool-2").unwrap();

        // Add two members
        db.insert_san_pool_member(&pool.id, "host-1", "/dev/sda", 1_000_000).unwrap();
        db.insert_san_pool_member(&pool.id, "host-2", "/dev/sdb", 2_000_000).unwrap();

        recalculate_pool_capacity(&db, &pool.id).unwrap();
        let updated = db.get_san_pool(&pool.id).unwrap();
        assert_eq!(updated.total_bytes, 3_000_000);
        assert_eq!(updated.state, "active");
    }
}
