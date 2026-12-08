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

/// Row mapper for snapshot queries.
fn map_snapshot(row: &tokio_postgres::Row) -> Snapshot {
    Snapshot {
        id: row.get(0),
        vm_id: row.get(1),
        name: row.get(2),
        description: row.get(3),
        state: row.get(4),
        parent_id: row.get(5),
        size_bytes: row.get(6),
        disk_refs: row.get(7),
        memory: row.get::<usize, bool>(8),
        created_by: row.get(9),
        project_id: row.get(10),
        created_at: row.get(11),
    }
}

impl Database {
    /// Create a new snapshot.
    pub async fn insert_snapshot(
        &self,
        id: &str,
        vm_id: &str,
        req: &CreateSnapshot,
        parent_id: Option<&str>,
        created_by: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<Snapshot> {
        // Collect disk refs from VM's attached disks
        let disk_refs = self.get_vm_disk_ids(vm_id).await?;
        let disk_refs_json = serde_json::to_string(&disk_refs).unwrap_or_else(|_| "[]".to_string());

        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO snapshots \
             (id, vm_id, name, description, state, parent_id, disk_refs, memory, created_by, project_id) \
             VALUES ($1, $2, $3, $4, 'creating', $5, $6, $7, $8, $9)",
            &[
                &id, &vm_id, &req.name, &req.description,
                &parent_id as &(dyn tokio_postgres::types::ToSql + Sync),
                &disk_refs_json, &req.memory,
                &created_by as &(dyn tokio_postgres::types::ToSql + Sync),
                &project_id as &(dyn tokio_postgres::types::ToSql + Sync),
            ],
        ).await?;
        self.get_snapshot(id).await
    }

    /// Get a snapshot by ID.
    pub async fn get_snapshot(&self, id: &str) -> Result<Snapshot> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, vm_id, name, description, state, parent_id, size_bytes, \
             disk_refs, memory, created_by, project_id, created_at \
             FROM snapshots WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(map_snapshot(&row))
    }

    /// List all snapshots for a VM, ordered by creation time.
    pub async fn list_vm_snapshots(&self, vm_id: &str) -> Result<Vec<Snapshot>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, vm_id, name, description, state, parent_id, size_bytes, \
             disk_refs, memory, created_by, project_id, created_at \
             FROM snapshots WHERE vm_id = $1 ORDER BY created_at",
                &[&vm_id],
            )
            .await?;
        Ok(rows.iter().map(map_snapshot).collect())
    }

    /// List VM snapshots with pagination.
    pub async fn list_vm_snapshots_paged(
        &self,
        vm_id: &str,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<Snapshot>> {
        let client = self.pool.get().await?;
        let total: i64 = client
            .query_one("SELECT COUNT(*) FROM snapshots WHERE vm_id = $1", &[&vm_id])
            .await?
            .get(0);
        let limit = page.limit();
        let offset = page.offset();
        let rows = client
            .query(
                "SELECT id, vm_id, name, description, state, parent_id, size_bytes, \
             disk_refs, memory, created_by, project_id, created_at \
             FROM snapshots WHERE vm_id = $1 ORDER BY created_at LIMIT $2 OFFSET $3",
                &[&vm_id, &limit, &offset],
            )
            .await?;
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_snapshot).collect(),
            total,
            page,
        ))
    }

    /// Update snapshot state.
    pub async fn update_snapshot_state(&self, id: &str, state: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE snapshots SET state = $1 WHERE id = $2",
                &[&state, &id],
            )
            .await?;
        Ok(())
    }

    /// Update snapshot size (set after creation completes).
    pub async fn update_snapshot_size(&self, id: &str, size_bytes: i64) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE snapshots SET size_bytes = $1 WHERE id = $2",
                &[&size_bytes, &id],
            )
            .await?;
        Ok(())
    }

    /// Delete a snapshot. Returns true if a row was deleted.
    /// Also re-parents any children to this snapshot's parent (unlink from chain).
    pub async fn delete_snapshot(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;

        // Get this snapshot's parent before deleting
        let parent_id: Option<String> = client
            .query_opt("SELECT parent_id FROM snapshots WHERE id = $1", &[&id])
            .await?
            .and_then(|row| row.get(0));

        // Re-parent children to point to this snapshot's parent
        client
            .execute(
                "UPDATE snapshots SET parent_id = $1 WHERE parent_id = $2",
                &[
                    &parent_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &id,
                ],
            )
            .await?;

        let rows = client
            .execute("DELETE FROM snapshots WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// Delete all snapshots for a VM. Returns count deleted.
    pub async fn delete_vm_snapshots(&self, vm_id: &str) -> Result<u64> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM snapshots WHERE vm_id = $1", &[&vm_id])
            .await?;
        Ok(rows)
    }

    /// Count snapshots for a VM.
    pub async fn count_vm_snapshots(&self, vm_id: &str) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM snapshots WHERE vm_id = $1", &[&vm_id])
            .await?;
        Ok(row.get(0))
    }

    /// Get the latest (most recent) snapshot for a VM.
    pub async fn get_latest_snapshot(&self, vm_id: &str) -> Result<Option<Snapshot>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, vm_id, name, description, state, parent_id, size_bytes, \
             disk_refs, memory, created_by, project_id, created_at \
             FROM snapshots WHERE vm_id = $1 AND state = 'ready' \
             ORDER BY created_at DESC LIMIT 1",
                &[&vm_id],
            )
            .await?;
        Ok(row.as_ref().map(map_snapshot))
    }

    /// Build a snapshot tree for a VM (root nodes + recursive children).
    pub async fn get_snapshot_tree(&self, vm_id: &str) -> Result<Vec<SnapshotTreeNode>> {
        let all = self.list_vm_snapshots(vm_id).await?;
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
    pub async fn get_vm_snapshot_size(&self, vm_id: &str) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT FROM snapshots WHERE vm_id = $1",
                &[&vm_id],
            )
            .await?;
        Ok(row.get(0))
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// Get disk IDs attached to a VM.
    async fn get_vm_disk_ids(&self, vm_id: &str) -> Result<Vec<String>> {
        let client = self.pool.get().await?;
        let rows = client
            .query("SELECT id FROM disks WHERE vm_id = $1", &[&vm_id])
            .await?;
        Ok(rows.iter().map(|row| row.get(0)).collect())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_db() -> Database {
        let db = Database::connect_test().await.unwrap();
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
        .await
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
        .await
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
        .await
        .unwrap();
        // Create test VM
        use crate::db::vms::CreateVm;
        db.insert_vm(
            "vm-1",
            Some("host-1"),
            &CreateVm {
                name: "test-vm".to_string(),
                vcpus: 2,
                memory_mb: 4096,
                pqc_enabled: true,
                host_id: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        db
    }

    #[tokio::test]
    async fn test_create_and_get_snapshot() {
        let db = test_db().await;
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
            .await
            .unwrap();

        assert_eq!(snap.id, "snap-1");
        assert_eq!(snap.vm_id, "vm-1");
        assert_eq!(snap.name, "initial");
        assert_eq!(snap.state, "creating");
        assert!(!snap.memory);
        assert!(snap.parent_id.is_none());
        assert_eq!(snap.created_by, Some("user-1".to_string()));
        assert_eq!(snap.project_id, Some("proj-1".to_string()));

        let fetched = db.get_snapshot("snap-1").await.unwrap();
        assert_eq!(fetched.name, "initial");
    }

    #[tokio::test]
    async fn test_list_vm_snapshots() {
        let db = test_db().await;
        db.insert_snapshot(
            "snap-1",
            "vm-1",
            &CreateSnapshot {
                name: "s1".to_string(),
                description: "".to_string(),
                memory: false,
            },
            None,
            Some("user-1"),
            None,
        )
        .await
        .unwrap();
        db.insert_snapshot(
            "snap-2",
            "vm-1",
            &CreateSnapshot {
                name: "s2".to_string(),
                description: "".to_string(),
                memory: true,
            },
            Some("snap-1"),
            Some("user-1"),
            None,
        )
        .await
        .unwrap();

        let snaps = db.list_vm_snapshots("vm-1").await.unwrap();
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].name, "s1");
        assert_eq!(snaps[1].name, "s2");
        assert_eq!(snaps[1].parent_id, Some("snap-1".to_string()));
    }

    #[tokio::test]
    async fn test_update_snapshot_state() {
        let db = test_db().await;
        db.insert_snapshot(
            "snap-1",
            "vm-1",
            &CreateSnapshot {
                name: "s1".to_string(),
                description: "".to_string(),
                memory: false,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();

        db.update_snapshot_state("snap-1", "ready").await.unwrap();
        let snap = db.get_snapshot("snap-1").await.unwrap();
        assert_eq!(snap.state, "ready");

        db.update_snapshot_state("snap-1", "error").await.unwrap();
        let snap = db.get_snapshot("snap-1").await.unwrap();
        assert_eq!(snap.state, "error");
    }

    #[tokio::test]
    async fn test_update_snapshot_size() {
        let db = test_db().await;
        db.insert_snapshot(
            "snap-1",
            "vm-1",
            &CreateSnapshot {
                name: "s1".to_string(),
                description: "".to_string(),
                memory: false,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();

        db.update_snapshot_size("snap-1", 1_073_741_824)
            .await
            .unwrap(); // 1 GB
        let snap = db.get_snapshot("snap-1").await.unwrap();
        assert_eq!(snap.size_bytes, 1_073_741_824);
    }

    #[tokio::test]
    async fn test_delete_snapshot_reparents_children() {
        let db = test_db().await;
        // Create chain: snap-1 -> snap-2 -> snap-3
        db.insert_snapshot(
            "snap-1",
            "vm-1",
            &CreateSnapshot {
                name: "root".to_string(),
                description: "".to_string(),
                memory: false,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();
        db.insert_snapshot(
            "snap-2",
            "vm-1",
            &CreateSnapshot {
                name: "middle".to_string(),
                description: "".to_string(),
                memory: false,
            },
            Some("snap-1"),
            None,
            None,
        )
        .await
        .unwrap();
        db.insert_snapshot(
            "snap-3",
            "vm-1",
            &CreateSnapshot {
                name: "leaf".to_string(),
                description: "".to_string(),
                memory: false,
            },
            Some("snap-2"),
            None,
            None,
        )
        .await
        .unwrap();

        // Delete middle -> snap-3 should be re-parented to snap-1
        assert!(db.delete_snapshot("snap-2").await.unwrap());
        let snap3 = db.get_snapshot("snap-3").await.unwrap();
        assert_eq!(snap3.parent_id, Some("snap-1".to_string()));
    }

    #[tokio::test]
    async fn test_delete_all_vm_snapshots() {
        let db = test_db().await;
        db.insert_snapshot(
            "snap-1",
            "vm-1",
            &CreateSnapshot {
                name: "s1".to_string(),
                description: "".to_string(),
                memory: false,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();
        db.insert_snapshot(
            "snap-2",
            "vm-1",
            &CreateSnapshot {
                name: "s2".to_string(),
                description: "".to_string(),
                memory: false,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let deleted = db.delete_vm_snapshots("vm-1").await.unwrap();
        assert_eq!(deleted, 2);
        assert_eq!(db.count_vm_snapshots("vm-1").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_count_vm_snapshots() {
        let db = test_db().await;
        assert_eq!(db.count_vm_snapshots("vm-1").await.unwrap(), 0);

        db.insert_snapshot(
            "snap-1",
            "vm-1",
            &CreateSnapshot {
                name: "s1".to_string(),
                description: "".to_string(),
                memory: false,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(db.count_vm_snapshots("vm-1").await.unwrap(), 1);
    }

    #[tokio::test]
    async fn test_get_latest_snapshot() {
        let db = test_db().await;

        // No snapshots
        assert!(db.get_latest_snapshot("vm-1").await.unwrap().is_none());

        db.insert_snapshot(
            "snap-1",
            "vm-1",
            &CreateSnapshot {
                name: "older".to_string(),
                description: "".to_string(),
                memory: false,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();
        db.update_snapshot_state("snap-1", "ready").await.unwrap();

        db.insert_snapshot(
            "snap-2",
            "vm-1",
            &CreateSnapshot {
                name: "newer".to_string(),
                description: "".to_string(),
                memory: false,
            },
            Some("snap-1"),
            None,
            None,
        )
        .await
        .unwrap();
        db.update_snapshot_state("snap-2", "ready").await.unwrap();

        let latest = db.get_latest_snapshot("vm-1").await.unwrap().unwrap();
        assert_eq!(latest.name, "newer");
    }

    #[tokio::test]
    async fn test_snapshot_tree() {
        let db = test_db().await;
        // root -> child1
        //      -> child2 -> grandchild
        db.insert_snapshot(
            "snap-root",
            "vm-1",
            &CreateSnapshot {
                name: "root".to_string(),
                description: "".to_string(),
                memory: false,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();
        db.insert_snapshot(
            "snap-child1",
            "vm-1",
            &CreateSnapshot {
                name: "child1".to_string(),
                description: "".to_string(),
                memory: false,
            },
            Some("snap-root"),
            None,
            None,
        )
        .await
        .unwrap();
        db.insert_snapshot(
            "snap-child2",
            "vm-1",
            &CreateSnapshot {
                name: "child2".to_string(),
                description: "".to_string(),
                memory: false,
            },
            Some("snap-root"),
            None,
            None,
        )
        .await
        .unwrap();
        db.insert_snapshot(
            "snap-grandchild",
            "vm-1",
            &CreateSnapshot {
                name: "grandchild".to_string(),
                description: "".to_string(),
                memory: false,
            },
            Some("snap-child2"),
            None,
            None,
        )
        .await
        .unwrap();

        let tree = db.get_snapshot_tree("vm-1").await.unwrap();
        assert_eq!(tree.len(), 1); // one root
        assert_eq!(tree[0].snapshot.name, "root");
        assert_eq!(tree[0].children.len(), 2); // two children
                                               // Find child2 and check grandchild
        let child2 = tree[0]
            .children
            .iter()
            .find(|n| n.snapshot.name == "child2")
            .unwrap();
        assert_eq!(child2.children.len(), 1);
        assert_eq!(child2.children[0].snapshot.name, "grandchild");
    }

    #[tokio::test]
    async fn test_vm_snapshot_total_size() {
        let db = test_db().await;
        db.insert_snapshot(
            "snap-1",
            "vm-1",
            &CreateSnapshot {
                name: "s1".to_string(),
                description: "".to_string(),
                memory: false,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();
        db.update_snapshot_size("snap-1", 500_000_000)
            .await
            .unwrap();

        db.insert_snapshot(
            "snap-2",
            "vm-1",
            &CreateSnapshot {
                name: "s2".to_string(),
                description: "".to_string(),
                memory: true,
            },
            Some("snap-1"),
            None,
            None,
        )
        .await
        .unwrap();
        db.update_snapshot_size("snap-2", 300_000_000)
            .await
            .unwrap();

        let total = db.get_vm_snapshot_size("vm-1").await.unwrap();
        assert_eq!(total, 800_000_000);
    }

    #[tokio::test]
    async fn test_snapshot_disk_refs() {
        let db = test_db().await;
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
        )
        .await
        .unwrap();
        db.attach_disk("disk-1", "vm-1").await.unwrap();

        let snap = db
            .insert_snapshot(
                "snap-1",
                "vm-1",
                &CreateSnapshot {
                    name: "with-disk".to_string(),
                    description: "".to_string(),
                    memory: false,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let refs: Vec<String> = serde_json::from_str(&snap.disk_refs).unwrap();
        assert_eq!(refs, vec!["disk-1".to_string()]);
    }

    #[tokio::test]
    async fn test_snapshot_states_constant() {
        assert!(SNAPSHOT_STATES.contains(&"creating"));
        assert!(SNAPSHOT_STATES.contains(&"ready"));
        assert!(SNAPSHOT_STATES.contains(&"reverting"));
        assert!(SNAPSHOT_STATES.contains(&"error"));
        assert_eq!(SNAPSHOT_STATES.len(), 4);
    }
}
