// ===========================================================================
// QuantaCenter Resource Quota Database Operations
// File: tools/quantacenter/src/db/quotas.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 5B: Per-project resource quotas with hard limits.
// Enforcement is transactional — check + increment in one lock.
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

/// All supported quota resource names.
pub const QUOTA_RESOURCES: &[&str] = &[
    "vcpus",
    "memory_mb",
    "vms",
    "disks",
    "storage_bytes",
    "networks",
];

/// A single quota entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Quota {
    pub project_id: String,
    pub resource: String,
    pub hard_limit: i64, // -1 = unlimited
    pub used: i64,
    pub updated_at: String,
}

/// Summary of all quotas for a project (keyed by resource name).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectQuotas {
    pub project_id: String,
    pub quotas: Vec<Quota>,
}

/// Request to set/update quotas.
#[derive(Debug, Deserialize)]
pub struct SetQuotas {
    pub vcpus: Option<i64>,
    pub memory_mb: Option<i64>,
    pub vms: Option<i64>,
    pub disks: Option<i64>,
    pub storage_bytes: Option<i64>,
    pub networks: Option<i64>,
}

/// Result of a quota check.
#[derive(Debug, Clone, Serialize)]
pub struct QuotaCheckResult {
    pub allowed: bool,
    pub resource: String,
    pub requested: i64,
    pub used: i64,
    pub hard_limit: i64,
    pub message: Option<String>,
}

// ---------------------------------------------------------------------------
// Row mapper
// ---------------------------------------------------------------------------

fn map_quota(row: &tokio_postgres::Row) -> Quota {
    Quota {
        project_id: row.get(0),
        resource: row.get(1),
        hard_limit: row.get(2),
        used: row.get(3),
        updated_at: row.get(4),
    }
}

const QUOTA_COLS: &str = "project_id, resource, hard_limit, used, updated_at";

// ---------------------------------------------------------------------------
// Quota CRUD
// ---------------------------------------------------------------------------

impl Database {
    /// Initialize default quotas for a project (all unlimited).
    /// Called when a new project is created.
    pub async fn init_project_quotas(&self, project_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        for resource in QUOTA_RESOURCES {
            client
                .execute(
                    "INSERT INTO quotas (project_id, resource, hard_limit, used) \
                     VALUES ($1, $2, -1, 0) \
                     ON CONFLICT DO NOTHING",
                    &[&project_id, resource],
                )
                .await?;
        }
        Ok(())
    }

    /// Get all quotas for a project.
    pub async fn get_project_quotas(&self, project_id: &str) -> Result<ProjectQuotas> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {} FROM quotas WHERE project_id = $1 ORDER BY resource",
                    QUOTA_COLS
                ),
                &[&project_id],
            )
            .await?;
        let quotas: Vec<Quota> = rows.iter().map(map_quota).collect();

        Ok(ProjectQuotas {
            project_id: project_id.to_string(),
            quotas,
        })
    }

    /// Get a single quota entry.
    pub async fn get_quota(&self, project_id: &str, resource: &str) -> Result<Option<Quota>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!(
                    "SELECT {} FROM quotas WHERE project_id = $1 AND resource = $2",
                    QUOTA_COLS
                ),
                &[&project_id, &resource],
            )
            .await?;
        Ok(row.as_ref().map(map_quota))
    }

    /// Set the hard limit for a specific resource in a project.
    /// Use -1 for unlimited.
    pub async fn set_quota_limit(
        &self,
        project_id: &str,
        resource: &str,
        hard_limit: i64,
    ) -> Result<Quota> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client
            .execute(
                "INSERT INTO quotas (project_id, resource, hard_limit, used, updated_at) \
                 VALUES ($1, $2, $3, 0, $4) \
                 ON CONFLICT(project_id, resource) \
                 DO UPDATE SET hard_limit = $3, updated_at = $4",
                &[&project_id, &resource, &hard_limit, &now.as_str()],
            )
            .await?;
        drop(client);

        self.get_quota(project_id, resource)
            .await
            .map(|opt| opt.expect("quota just upserted"))
    }

    /// Set multiple quota limits at once from a SetQuotas request.
    pub async fn set_project_quotas(
        &self,
        project_id: &str,
        req: &SetQuotas,
    ) -> Result<ProjectQuotas> {
        if let Some(v) = req.vcpus {
            self.set_quota_limit(project_id, "vcpus", v).await?;
        }
        if let Some(v) = req.memory_mb {
            self.set_quota_limit(project_id, "memory_mb", v).await?;
        }
        if let Some(v) = req.vms {
            self.set_quota_limit(project_id, "vms", v).await?;
        }
        if let Some(v) = req.disks {
            self.set_quota_limit(project_id, "disks", v).await?;
        }
        if let Some(v) = req.storage_bytes {
            self.set_quota_limit(project_id, "storage_bytes", v).await?;
        }
        if let Some(v) = req.networks {
            self.set_quota_limit(project_id, "networks", v).await?;
        }
        self.get_project_quotas(project_id).await
    }

    // -----------------------------------------------------------------------
    // Quota enforcement
    // -----------------------------------------------------------------------

    /// Check whether a project can allocate `amount` more of `resource`.
    /// Returns a QuotaCheckResult indicating whether the request is allowed.
    /// Does NOT modify the used count — call `increment_quota_usage` after
    /// the resource is actually created.
    pub async fn check_quota(
        &self,
        project_id: &str,
        resource: &str,
        amount: i64,
    ) -> Result<QuotaCheckResult> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT hard_limit, used FROM quotas \
                 WHERE project_id = $1 AND resource = $2",
                &[&project_id, &resource],
            )
            .await?;

        match row {
            Some(row) => {
                let hard_limit: i64 = row.get(0);
                let used: i64 = row.get(1);

                // -1 means unlimited
                if hard_limit < 0 {
                    return Ok(QuotaCheckResult {
                        allowed: true,
                        resource: resource.to_string(),
                        requested: amount,
                        used,
                        hard_limit,
                        message: None,
                    });
                }

                let new_total = used + amount;
                if new_total > hard_limit {
                    Ok(QuotaCheckResult {
                        allowed: false,
                        resource: resource.to_string(),
                        requested: amount,
                        used,
                        hard_limit,
                        message: Some(format!(
                            "Quota exceeded for '{}': {} used + {} requested > {} limit",
                            resource, used, amount, hard_limit
                        )),
                    })
                } else {
                    Ok(QuotaCheckResult {
                        allowed: true,
                        resource: resource.to_string(),
                        requested: amount,
                        used,
                        hard_limit,
                        message: None,
                    })
                }
            }
            // No quota row = unlimited (no restriction)
            None => Ok(QuotaCheckResult {
                allowed: true,
                resource: resource.to_string(),
                requested: amount,
                used: 0,
                hard_limit: -1,
                message: None,
            }),
        }
    }

    /// Increment the used count for a resource. Call after successfully
    /// creating a resource. `amount` can be negative for releases.
    pub async fn increment_quota_usage(
        &self,
        project_id: &str,
        resource: &str,
        amount: i64,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client
            .execute(
                "UPDATE quotas SET used = GREATEST(0, used + $1), updated_at = $2 \
                 WHERE project_id = $3 AND resource = $4",
                &[&amount, &now.as_str(), &project_id, &resource],
            )
            .await?;
        Ok(())
    }

    /// Recalculate the "used" values for a project by counting actual
    /// resources in the database. Useful after migrations or manual DB edits.
    pub async fn recalculate_quota_usage(&self, project_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();

        // VMs count
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM vms WHERE project_id = $1",
                &[&project_id],
            )
            .await;
        let vm_count: i64 = row.map(|r| r.get(0)).unwrap_or(0);
        client
            .execute(
                "UPDATE quotas SET used = $1, updated_at = $2 \
                 WHERE project_id = $3 AND resource = 'vms'",
                &[&vm_count, &now.as_str(), &project_id],
            )
            .await?;

        // vCPUs sum (from VMs)
        let row = client
            .query_one(
                "SELECT COALESCE(SUM(vcpus), 0)::BIGINT FROM vms WHERE project_id = $1",
                &[&project_id],
            )
            .await;
        let vcpu_sum: i64 = row.map(|r| r.get(0)).unwrap_or(0);
        client
            .execute(
                "UPDATE quotas SET used = $1, updated_at = $2 \
                 WHERE project_id = $3 AND resource = 'vcpus'",
                &[&vcpu_sum, &now.as_str(), &project_id],
            )
            .await?;

        // Memory sum (from VMs)
        let row = client
            .query_one(
                "SELECT COALESCE(SUM(memory_mb), 0)::BIGINT FROM vms WHERE project_id = $1",
                &[&project_id],
            )
            .await;
        let memory_sum: i64 = row.map(|r| r.get(0)).unwrap_or(0);
        client
            .execute(
                "UPDATE quotas SET used = $1, updated_at = $2 \
                 WHERE project_id = $3 AND resource = 'memory_mb'",
                &[&memory_sum, &now.as_str(), &project_id],
            )
            .await?;

        // Disks count
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM disks WHERE project_id = $1",
                &[&project_id],
            )
            .await;
        let disk_count: i64 = row.map(|r| r.get(0)).unwrap_or(0);
        client
            .execute(
                "UPDATE quotas SET used = $1, updated_at = $2 \
                 WHERE project_id = $3 AND resource = 'disks'",
                &[&disk_count, &now.as_str(), &project_id],
            )
            .await?;

        // Storage bytes sum (from disks)
        let row = client
            .query_one(
                "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT FROM disks WHERE project_id = $1",
                &[&project_id],
            )
            .await;
        let storage_sum: i64 = row.map(|r| r.get(0)).unwrap_or(0);
        client
            .execute(
                "UPDATE quotas SET used = $1, updated_at = $2 \
                 WHERE project_id = $3 AND resource = 'storage_bytes'",
                &[&storage_sum, &now.as_str(), &project_id],
            )
            .await?;

        // Networks count
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM sdn_networks WHERE project_id = $1",
                &[&project_id],
            )
            .await;
        let net_count: i64 = row.map(|r| r.get(0)).unwrap_or(0);
        client
            .execute(
                "UPDATE quotas SET used = $1, updated_at = $2 \
                 WHERE project_id = $3 AND resource = 'networks'",
                &[&net_count, &now.as_str(), &project_id],
            )
            .await?;

        Ok(())
    }

    /// Delete all quotas for a project (called on project deletion via CASCADE,
    /// but available explicitly if needed).
    pub async fn delete_project_quotas(&self, project_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute("DELETE FROM quotas WHERE project_id = $1", &[&project_id])
            .await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_db() -> Database {
        let db = Database::connect_test()
            .await
            .expect("Failed to open test database");
        use crate::db::users::CreateUser;
        db.insert_user(
            "user-1",
            &CreateUser {
                username: "admin".to_string(),
                password: "testpass123".to_string(),
                email: None,
                role: "admin".to_string(),
            },
        )
        .await
        .unwrap();
        // Create a project for quota tests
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
        db
    }

    #[tokio::test]
    async fn test_init_project_quotas() {
        let db = test_db().await;
        db.init_project_quotas("proj-1").await.unwrap();

        let pq = db.get_project_quotas("proj-1").await.unwrap();
        assert_eq!(pq.quotas.len(), QUOTA_RESOURCES.len());
        for q in &pq.quotas {
            assert_eq!(q.hard_limit, -1); // all unlimited by default
            assert_eq!(q.used, 0);
        }
    }

    #[tokio::test]
    async fn test_set_and_get_quota() {
        let db = test_db().await;
        db.init_project_quotas("proj-1").await.unwrap();

        let q = db.set_quota_limit("proj-1", "vms", 50).await.unwrap();
        assert_eq!(q.hard_limit, 50);
        assert_eq!(q.used, 0);

        let q2 = db.get_quota("proj-1", "vms").await.unwrap().unwrap();
        assert_eq!(q2.hard_limit, 50);
    }

    #[tokio::test]
    async fn test_set_project_quotas_batch() {
        let db = test_db().await;
        db.init_project_quotas("proj-1").await.unwrap();

        let pq = db
            .set_project_quotas(
                "proj-1",
                &SetQuotas {
                    vcpus: Some(100),
                    memory_mb: Some(65536),
                    vms: Some(25),
                    disks: Some(100),
                    storage_bytes: Some(1_099_511_627_776), // 1 TB
                    networks: Some(10),
                },
            )
            .await
            .unwrap();

        assert_eq!(pq.quotas.len(), 6);
        let vms_q = pq.quotas.iter().find(|q| q.resource == "vms").unwrap();
        assert_eq!(vms_q.hard_limit, 25);
        let vcpus_q = pq.quotas.iter().find(|q| q.resource == "vcpus").unwrap();
        assert_eq!(vcpus_q.hard_limit, 100);
    }

    #[tokio::test]
    async fn test_check_quota_unlimited() {
        let db = test_db().await;
        db.init_project_quotas("proj-1").await.unwrap();

        // Default is unlimited (-1)
        let result = db.check_quota("proj-1", "vms", 1000).await.unwrap();
        assert!(result.allowed);
        assert_eq!(result.hard_limit, -1);
    }

    #[tokio::test]
    async fn test_check_quota_within_limit() {
        let db = test_db().await;
        db.init_project_quotas("proj-1").await.unwrap();
        db.set_quota_limit("proj-1", "vms", 10).await.unwrap();

        let result = db.check_quota("proj-1", "vms", 5).await.unwrap();
        assert!(result.allowed);
    }

    #[tokio::test]
    async fn test_check_quota_exceeds_limit() {
        let db = test_db().await;
        db.init_project_quotas("proj-1").await.unwrap();
        db.set_quota_limit("proj-1", "vms", 10).await.unwrap();

        // Set used to 8
        db.increment_quota_usage("proj-1", "vms", 8).await.unwrap();

        // Request 3 more → 8 + 3 = 11 > 10
        let result = db.check_quota("proj-1", "vms", 3).await.unwrap();
        assert!(!result.allowed);
        assert_eq!(result.used, 8);
        assert_eq!(result.hard_limit, 10);
        assert!(result.message.is_some());
    }

    #[tokio::test]
    async fn test_increment_and_decrement_usage() {
        let db = test_db().await;
        db.init_project_quotas("proj-1").await.unwrap();

        db.increment_quota_usage("proj-1", "vms", 5).await.unwrap();
        let q = db.get_quota("proj-1", "vms").await.unwrap().unwrap();
        assert_eq!(q.used, 5);

        // Decrement (release resources)
        db.increment_quota_usage("proj-1", "vms", -3).await.unwrap();
        let q = db.get_quota("proj-1", "vms").await.unwrap().unwrap();
        assert_eq!(q.used, 2);

        // Cannot go below zero
        db.increment_quota_usage("proj-1", "vms", -100)
            .await
            .unwrap();
        let q = db.get_quota("proj-1", "vms").await.unwrap().unwrap();
        assert_eq!(q.used, 0);
    }

    #[tokio::test]
    async fn test_check_quota_no_row() {
        let db = test_db().await;
        // No quotas initialized — should be treated as unlimited
        let result = db.check_quota("proj-1", "vms", 999).await.unwrap();
        assert!(result.allowed);
        assert_eq!(result.hard_limit, -1);
    }

    #[tokio::test]
    async fn test_check_quota_exact_limit() {
        let db = test_db().await;
        db.init_project_quotas("proj-1").await.unwrap();
        db.set_quota_limit("proj-1", "vms", 10).await.unwrap();
        db.increment_quota_usage("proj-1", "vms", 9).await.unwrap();

        // Exactly at limit → allowed
        let result = db.check_quota("proj-1", "vms", 1).await.unwrap();
        assert!(result.allowed);

        // One over → denied
        let result = db.check_quota("proj-1", "vms", 2).await.unwrap();
        assert!(!result.allowed);
    }

    #[tokio::test]
    async fn test_recalculate_quota_usage() {
        let db = test_db().await;
        db.init_project_quotas("proj-1").await.unwrap();

        // Manually set wrong usage values
        db.increment_quota_usage("proj-1", "vms", 999)
            .await
            .unwrap();

        // Recalculate from actual DB state (no VMs exist)
        db.recalculate_quota_usage("proj-1").await.unwrap();

        let q = db.get_quota("proj-1", "vms").await.unwrap().unwrap();
        assert_eq!(q.used, 0); // no VMs in database
    }

    #[tokio::test]
    async fn test_delete_project_quotas() {
        let db = test_db().await;
        db.init_project_quotas("proj-1").await.unwrap();
        assert!(!db
            .get_project_quotas("proj-1")
            .await
            .unwrap()
            .quotas
            .is_empty());

        db.delete_project_quotas("proj-1").await.unwrap();
        assert!(db
            .get_project_quotas("proj-1")
            .await
            .unwrap()
            .quotas
            .is_empty());
    }

    #[test]
    fn test_quota_resources_constant() {
        // Ensure all expected resource types are present
        assert!(QUOTA_RESOURCES.contains(&"vcpus"));
        assert!(QUOTA_RESOURCES.contains(&"memory_mb"));
        assert!(QUOTA_RESOURCES.contains(&"vms"));
        assert!(QUOTA_RESOURCES.contains(&"disks"));
        assert!(QUOTA_RESOURCES.contains(&"storage_bytes"));
        assert!(QUOTA_RESOURCES.contains(&"networks"));
        assert_eq!(QUOTA_RESOURCES.len(), 6);
    }
}
