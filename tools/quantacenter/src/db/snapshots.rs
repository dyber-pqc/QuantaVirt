// ===========================================================================
// QuantaCenter VM Snapshot Database Operations
// File: tools/quantacenter/src/db/snapshots.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 6A: VM snapshots with parent-child tree structure.
// Supports disk-only and memory+disk snapshots.
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

/// Valid snapshot states.
pub const SNAPSHOT_STATES: &[&str] = &["creating", "ready", "reverting", "error"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: String,
    pub vm_id: String,
    pub name: String,
    pub description: String,
    pub state: String,
    pub parent_id: Option<String>,
    pub size_bytes: i64,
    pub disk_refs: String, // JSON array
    pub memory: bool,
    pub created_by: Option<String>,
    pub project_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateSnapshot {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Include memory state in snapshot (live snapshot).
    #[serde(default)]
    pub memory: bool,
}

/// Snapshot with children info for tree display.
#[derive(Debug, Serialize)]
pub struct SnapshotTreeNode {
    #[serde(flatten)]
    pub snapshot: Snapshot,
    pub children: Vec<SnapshotTreeNode>,
}

// ---------------------------------------------------------------------------
// Snapshot CRUD
// ---------------------------------------------------------------------------

impl Database {
    /// Create a new snapshot.
    pub fn insert_snapshot(
        &self,
        id: &str,
        vm_id: &str,
        req: &CreateSnapshot,
        parent_id: Option<&str>,
        created_by: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<Snapshot> {
        // Collect disk refs from VM's attached disks
        let disk_refs = self.get_vm_disk_ids(vm_id)?;
        let disk_refs_json = serde_json::to_string(&disk_refs)
            .unwrap_or_else(|_| "[]".to_string());

        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO snapshots \
                 (id, vm_id, name, description, state, parent_id, disk_refs, memory, created_by, project_id) \
                 VALUES (?1, ?2, ?3, ?4, 'creating', ?5, ?6, ?7, ?8, ?9)",
                rusqlite::params![
                    id,
                    vm_id,
                    req.name,
                    req.description,
                    parent_id,
                    disk_refs_json,
                    req.memory as i64,
                    created_by,
                    project_id,
                ],
            )?;
        }
        self.get_snapshot(id)
    }

    /// Get a snapshot by ID.
    pub fn get_snapshot(&self, id: &str) -> Result<Snapshot> {
        let conn = self.conn();
        let snap = conn.query_row(
            "SELECT id, vm_id, name, description, state, parent_id, size_bytes, \
             disk_refs, memory, created_by, project_id, created_at \
             FROM snapshots WHERE id = ?1",
            [id],
            Self::map_snapshot_row,
        )?;
        Ok(snap)
    }

    /// List all snapshots for a VM, ordered by creation time.
    pub fn list_vm_snapshots(&self, vm_id: &str) -> Result<Vec<Snapshot>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, vm_id, name, description, state, parent_id, size_bytes, \
             disk_refs, memory, created_by, project_id, created_at \
             FROM snapshots WHERE vm_id = ?1 ORDER BY created_at",
        )?;
        let snaps = stmt
            .query_map([vm_id], Self::map_snapshot_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(snaps)
    }

    /// Update snapshot state.
    pub fn update_snapshot_state(&self, id: &str, state: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE snapshots SET state = ?1 WHERE id = ?2",
            rusqlite::params![state, id],
        )?;
        Ok(())
    }

    /// Update snapshot size (set after creation completes).
    pub fn update_snapshot_size(&self, id: &str, size_bytes: i64) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE snapshots SET size_bytes = ?1 WHERE id = ?2",
            rusqlite::params![size_bytes, id],
        )?;
        Ok(())
    }

    /// Delete a snapshot. Returns true if a row was deleted.
    /// Also re-parents any children to this snapshot's parent (unlink from chain).
    pub fn delete_snapshot(&self, id: &str) -> Result<bool> {
        let conn = self.conn();

        // Get this snapshot's parent before deleting
        let parent_id: Option<String> = conn
            .query_row(
                "SELECT parent_id FROM snapshots WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .ok();

        // Re-parent children to point to this snapshot's parent
        conn.execute(
            "UPDATE snapshots SET parent_id = ?1 WHERE parent_id = ?2",
            rusqlite::params![parent_id, id],
        )?;

        let rows = conn.execute("DELETE FROM snapshots WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    /// Delete all snapshots for a VM. Returns count deleted.
    pub fn delete_vm_snapshots(&self, vm_id: &str) -> Result<usize> {
        let conn = self.conn();
        let rows = conn.execute(
            "DELETE FROM snapshots WHERE vm_id = ?1",
            [vm_id],
        )?;
        Ok(rows)
    }

    /// Count snapshots for a VM.
    pub fn count_vm_snapshots(&self, vm_id: &str) -> Result<i64> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM snapshots WHERE vm_id = ?1",
            [vm_id],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    /// Get the latest (most recent) snapshot for a VM.
    pub fn get_latest_snapshot(&self, vm_id: &str) -> Result<Option<Snapshot>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, vm_id, name, description, state, parent_id, size_bytes, \
             disk_refs, memory, created_by, project_id, created_at \
             FROM snapshots WHERE vm_id = ?1 AND state = 'ready' \
             ORDER BY created_at DESC, rowid DESC LIMIT 1",
        )?;
        let mut rows = stmt.query([vm_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(Snapshot {
                id: row.get(0)?,
                vm_id: row.get(1)?,
                name: row.get(2)?,
                description: row.get(3)?,
                state: row.get(4)?,
                parent_id: row.get(5)?,
                size_bytes: row.get(6)?,
                disk_refs: row.get(7)?,
                memory: row.get::<_, i64>(8)? != 0,
                created_by: row.get(9)?,
                project_id: row.get(10)?,
                created_at: row.get(11)?,
            })),
            None => Ok(None),
        }
    }

    /// Build a snapshot tree for a VM (root nodes + recursive children).
    pub fn get_snapshot_tree(&self, vm_id: &str) -> Result<Vec<SnapshotTreeNode>> {
        let all = self.list_vm_snapshots(vm_id)?;
        let roots: Vec<&Snapshot> = all.iter().filter(|s| s.parent_id.is_none()).collect();

        fn build_children(parent_id: &str, all: &[Snapshot]) -> Vec<SnapshotTreeNode> {
            all.iter()
                .filter(|s| s.parent_id.as_deref() == Some(parent_id))
                .map(|s| SnapshotTreeNode {
                    children: build_children(&s.id, all),
                    snapshot: s.clone(),
                })
                .collect()
        }

        let tree = roots
            .into_iter()
            .map(|s| SnapshotTreeNode {
                children: build_children(&s.id, &all),
                snapshot: s.clone(),
            })
            .collect();
        Ok(tree)
    }

    /// Get total snapshot storage for a VM.
    pub fn get_vm_snapshot_size(&self, vm_id: &str) -> Result<i64> {
        let conn = self.conn();
        let size: i64 = conn.query_row(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM snapshots WHERE vm_id = ?1",
            [vm_id],
            |row| row.get(0),
        )?;
        Ok(size)
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// Get disk IDs attached to a VM.
    fn get_vm_disk_ids(&self, vm_id: &str) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id FROM disks WHERE vm_id = ?1",
        )?;
        let ids = stmt
            .query_map([vm_id], |row| row.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(ids)
    }

    /// Row mapper for snapshot queries.
    fn map_snapshot_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Snapshot> {
        Ok(Snapshot {
            id: row.get(0)?,
            vm_id: row.get(1)?,
            name: row.get(2)?,
            description: row.get(3)?,
            state: row.get(4)?,
            parent_id: row.get(5)?,
            size_bytes: row.get(6)?,
            disk_refs: row.get(7)?,
            memory: row.get::<_, i64>(8)? != 0,
            created_by: row.get(9)?,
            project_id: row.get(10)?,
            created_at: row.get(11)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> Database {
        let db = Database::open_in_memory().expect("Failed to open test database");
        // Create test user
        use crate::db::users::CreateUser;
        db.insert_user(
            "user-1",
            &CreateUser {
                username: "admin".to_string(),
                password: "testpass".to_string(),
                email: None,
                role: "admin".to_string(),
            },
        )
        .unwrap();
        // Create test project
        use crate::db::projects::CreateProject;
        db.insert_project(
            "proj-1",
            &CreateProject {
                name: "test-project".to_string(),
                description: "".to_string(),
            },
            "user-1",
        )
        .unwrap();
        // Create test host
        use crate::db::hosts::CreateHost;
        db.insert_host(
            "host-1",
            &CreateHost {
                name: "test-host".to_string(),
                address: "192.168.1.1".to_string(),
                vcpus_total: Some(16),
                memory_mb: Some(32768),
                pqc_capable: Some(true),
            },
        )
        .unwrap();
        // Create test VM
        use crate::db::vms::CreateVm;
        db.insert_vm(
            "vm-1",
            "host-1",
            &CreateVm {
                name: "test-vm".to_string(),
                vcpus: 2,
                memory_mb: 4096,
                pqc_enabled: true,
                host_id: None,
            },
        )
        .unwrap();
        db
    }

    #[test]
    fn test_create_and_get_snapshot() {
        let db = test_db();
        let snap = db
            .insert_snapshot(
                "snap-1",
                "vm-1",
                &CreateSnapshot {
                    name: "initial".to_string(),
                    description: "First snapshot".to_string(),
                    memory: false,
                },
                None,
                Some("user-1"),
                Some("proj-1"),
            )
            .unwrap();

        assert_eq!(snap.id, "snap-1");
        assert_eq!(snap.vm_id, "vm-1");
        assert_eq!(snap.name, "initial");
        assert_eq!(snap.state, "creating");
        assert!(!snap.memory);
        assert!(snap.parent_id.is_none());
        assert_eq!(snap.created_by, Some("user-1".to_string()));
        assert_eq!(snap.project_id, Some("proj-1".to_string()));

        let fetched = db.get_snapshot("snap-1").unwrap();
        assert_eq!(fetched.name, "initial");
    }

    #[test]
    fn test_list_vm_snapshots() {
        let db = test_db();
        db.insert_snapshot(
            "snap-1", "vm-1",
            &CreateSnapshot { name: "s1".to_string(), description: "".to_string(), memory: false },
            None, Some("user-1"), None,
        ).unwrap();
        db.insert_snapshot(
            "snap-2", "vm-1",
            &CreateSnapshot { name: "s2".to_string(), description: "".to_string(), memory: true },
            Some("snap-1"), Some("user-1"), None,
        ).unwrap();

        let snaps = db.list_vm_snapshots("vm-1").unwrap();
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].name, "s1");
        assert_eq!(snaps[1].name, "s2");
        assert_eq!(snaps[1].parent_id, Some("snap-1".to_string()));
    }

    #[test]
    fn test_update_snapshot_state() {
        let db = test_db();
        db.insert_snapshot(
            "snap-1", "vm-1",
            &CreateSnapshot { name: "s1".to_string(), description: "".to_string(), memory: false },
            None, None, None,
        ).unwrap();

        db.update_snapshot_state("snap-1", "ready").unwrap();
        let snap = db.get_snapshot("snap-1").unwrap();
        assert_eq!(snap.state, "ready");

        db.update_snapshot_state("snap-1", "error").unwrap();
        let snap = db.get_snapshot("snap-1").unwrap();
        assert_eq!(snap.state, "error");
    }

    #[test]
    fn test_update_snapshot_size() {
        let db = test_db();
        db.insert_snapshot(
            "snap-1", "vm-1",
            &CreateSnapshot { name: "s1".to_string(), description: "".to_string(), memory: false },
            None, None, None,
        ).unwrap();

        db.update_snapshot_size("snap-1", 1_073_741_824).unwrap(); // 1 GB
        let snap = db.get_snapshot("snap-1").unwrap();
        assert_eq!(snap.size_bytes, 1_073_741_824);
    }

    #[test]
    fn test_delete_snapshot_reparents_children() {
        let db = test_db();
        // Create chain: snap-1 → snap-2 → snap-3
        db.insert_snapshot(
            "snap-1", "vm-1",
            &CreateSnapshot { name: "root".to_string(), description: "".to_string(), memory: false },
            None, None, None,
        ).unwrap();
        db.insert_snapshot(
            "snap-2", "vm-1",
            &CreateSnapshot { name: "middle".to_string(), description: "".to_string(), memory: false },
            Some("snap-1"), None, None,
        ).unwrap();
        db.insert_snapshot(
            "snap-3", "vm-1",
            &CreateSnapshot { name: "leaf".to_string(), description: "".to_string(), memory: false },
            Some("snap-2"), None, None,
        ).unwrap();

        // Delete middle → snap-3 should be re-parented to snap-1
        assert!(db.delete_snapshot("snap-2").unwrap());
        let snap3 = db.get_snapshot("snap-3").unwrap();
        assert_eq!(snap3.parent_id, Some("snap-1".to_string()));
    }

    #[test]
    fn test_delete_all_vm_snapshots() {
        let db = test_db();
        db.insert_snapshot(
            "snap-1", "vm-1",
            &CreateSnapshot { name: "s1".to_string(), description: "".to_string(), memory: false },
            None, None, None,
        ).unwrap();
        db.insert_snapshot(
            "snap-2", "vm-1",
            &CreateSnapshot { name: "s2".to_string(), description: "".to_string(), memory: false },
            None, None, None,
        ).unwrap();

        let deleted = db.delete_vm_snapshots("vm-1").unwrap();
        assert_eq!(deleted, 2);
        assert_eq!(db.count_vm_snapshots("vm-1").unwrap(), 0);
    }

    #[test]
    fn test_count_vm_snapshots() {
        let db = test_db();
        assert_eq!(db.count_vm_snapshots("vm-1").unwrap(), 0);

        db.insert_snapshot(
            "snap-1", "vm-1",
            &CreateSnapshot { name: "s1".to_string(), description: "".to_string(), memory: false },
            None, None, None,
        ).unwrap();
        assert_eq!(db.count_vm_snapshots("vm-1").unwrap(), 1);
    }

    #[test]
    fn test_get_latest_snapshot() {
        let db = test_db();

        // No snapshots
        assert!(db.get_latest_snapshot("vm-1").unwrap().is_none());

        db.insert_snapshot(
            "snap-1", "vm-1",
            &CreateSnapshot { name: "older".to_string(), description: "".to_string(), memory: false },
            None, None, None,
        ).unwrap();
        db.update_snapshot_state("snap-1", "ready").unwrap();

        db.insert_snapshot(
            "snap-2", "vm-1",
            &CreateSnapshot { name: "newer".to_string(), description: "".to_string(), memory: false },
            Some("snap-1"), None, None,
        ).unwrap();
        db.update_snapshot_state("snap-2", "ready").unwrap();

        let latest = db.get_latest_snapshot("vm-1").unwrap().unwrap();
        assert_eq!(latest.name, "newer");
    }

    #[test]
    fn test_snapshot_tree() {
        let db = test_db();
        // root → child1
        //      → child2 → grandchild
        db.insert_snapshot(
            "snap-root", "vm-1",
            &CreateSnapshot { name: "root".to_string(), description: "".to_string(), memory: false },
            None, None, None,
        ).unwrap();
        db.insert_snapshot(
            "snap-child1", "vm-1",
            &CreateSnapshot { name: "child1".to_string(), description: "".to_string(), memory: false },
            Some("snap-root"), None, None,
        ).unwrap();
        db.insert_snapshot(
            "snap-child2", "vm-1",
            &CreateSnapshot { name: "child2".to_string(), description: "".to_string(), memory: false },
            Some("snap-root"), None, None,
        ).unwrap();
        db.insert_snapshot(
            "snap-grandchild", "vm-1",
            &CreateSnapshot { name: "grandchild".to_string(), description: "".to_string(), memory: false },
            Some("snap-child2"), None, None,
        ).unwrap();

        let tree = db.get_snapshot_tree("vm-1").unwrap();
        assert_eq!(tree.len(), 1); // one root
        assert_eq!(tree[0].snapshot.name, "root");
        assert_eq!(tree[0].children.len(), 2); // two children
        // Find child2 and check grandchild
        let child2 = tree[0].children.iter().find(|n| n.snapshot.name == "child2").unwrap();
        assert_eq!(child2.children.len(), 1);
        assert_eq!(child2.children[0].snapshot.name, "grandchild");
    }

    #[test]
    fn test_vm_snapshot_total_size() {
        let db = test_db();
        db.insert_snapshot(
            "snap-1", "vm-1",
            &CreateSnapshot { name: "s1".to_string(), description: "".to_string(), memory: false },
            None, None, None,
        ).unwrap();
        db.update_snapshot_size("snap-1", 500_000_000).unwrap();

        db.insert_snapshot(
            "snap-2", "vm-1",
            &CreateSnapshot { name: "s2".to_string(), description: "".to_string(), memory: true },
            Some("snap-1"), None, None,
        ).unwrap();
        db.update_snapshot_size("snap-2", 300_000_000).unwrap();

        let total = db.get_vm_snapshot_size("vm-1").unwrap();
        assert_eq!(total, 800_000_000);
    }

    #[test]
    fn test_snapshot_disk_refs() {
        let db = test_db();
        // Create and attach a disk to the VM
        use crate::db::storage::CreateDisk;
        db.insert_disk(
            "disk-1",
            &CreateDisk {
                name: "root-disk".to_string(),
                size_bytes: 10_737_418_240,
                format: None,
                host_id: Some("host-1".to_string()),
            },
        ).unwrap();
        db.attach_disk("disk-1", "vm-1").unwrap();

        let snap = db.insert_snapshot(
            "snap-1", "vm-1",
            &CreateSnapshot { name: "with-disk".to_string(), description: "".to_string(), memory: false },
            None, None, None,
        ).unwrap();

        let refs: Vec<String> = serde_json::from_str(&snap.disk_refs).unwrap();
        assert_eq!(refs, vec!["disk-1".to_string()]);
    }

    #[test]
    fn test_snapshot_states_constant() {
        assert!(SNAPSHOT_STATES.contains(&"creating"));
        assert!(SNAPSHOT_STATES.contains(&"ready"));
        assert!(SNAPSHOT_STATES.contains(&"reverting"));
        assert!(SNAPSHOT_STATES.contains(&"error"));
        assert_eq!(SNAPSHOT_STATES.len(), 4);
    }
}
