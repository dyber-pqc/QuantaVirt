// ===========================================================================
// QuantaCenter VM Template & Clone Database Operations
// File: tools/quantacenter/src/db/templates.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 6B: VM templates (reusable blueprints) and VM cloning.
// Templates capture CPU, memory, disk, network, PQC, and cloud-init
// configuration for rapid VM deployment.
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmTemplate {
    pub id: String,
    pub name: String,
    pub description: String,
    pub source_vm_id: Option<String>,
    pub source_image_id: Option<String>,
    pub vcpus: i64,
    pub memory_mb: i64,
    pub disk_size_bytes: i64,
    pub pqc_enabled: bool,
    pub cloud_init: String,
    pub network_ids: String, // JSON array
    pub tags: String,        // JSON array
    pub project_id: Option<String>,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateTemplate {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Source VM to base template on (captures its config).
    pub source_vm_id: Option<String>,
    /// Source image to reference.
    pub source_image_id: Option<String>,
    /// Explicit config (used if no source_vm_id).
    pub vcpus: Option<i64>,
    pub memory_mb: Option<i64>,
    pub disk_size_bytes: Option<i64>,
    #[serde(default = "default_pqc")]
    pub pqc_enabled: bool,
    #[serde(default)]
    pub cloud_init: String,
    #[serde(default = "default_json_array")]
    pub network_ids: String,
    #[serde(default = "default_json_array")]
    pub tags: String,
}

fn default_pqc() -> bool {
    true
}
fn default_json_array() -> String {
    "[]".to_string()
}

#[derive(Debug, Deserialize)]
pub struct DeployTemplate {
    /// Name for the new VM.
    pub name: String,
    /// Optional host placement.
    pub host_id: Option<String>,
    /// Override vCPU count from template.
    pub vcpus: Option<i64>,
    /// Override memory from template.
    pub memory_mb: Option<i64>,
    /// Override PQC setting from template.
    pub pqc_enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct CloneVm {
    /// Name for the cloned VM.
    pub name: String,
    /// Optional host placement. If omitted, same host as source.
    pub host_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Template CRUD
// ---------------------------------------------------------------------------

impl Database {
    /// Create a new VM template.
    /// If `source_vm_id` is provided, copies config from the source VM.
    pub fn insert_template(
        &self,
        id: &str,
        req: &CreateTemplate,
        created_by: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<VmTemplate> {
        // If creating from a source VM, read its config
        let (vcpus, memory_mb, disk_size, pqc) = if let Some(ref vm_id) = req.source_vm_id {
            let vm = self.get_vm(vm_id)?;
            (
                vm.vcpus,
                vm.memory_mb,
                req.disk_size_bytes.unwrap_or(10_737_418_240),
                vm.pqc_enabled,
            )
        } else {
            (
                req.vcpus.unwrap_or(2),
                req.memory_mb.unwrap_or(2048),
                req.disk_size_bytes.unwrap_or(10_737_418_240),
                req.pqc_enabled,
            )
        };

        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO vm_templates \
                 (id, name, description, source_vm_id, source_image_id, \
                  vcpus, memory_mb, disk_size_bytes, pqc_enabled, \
                  cloud_init, network_ids, tags, project_id, created_by) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                rusqlite::params![
                    id,
                    req.name,
                    req.description,
                    req.source_vm_id,
                    req.source_image_id,
                    vcpus,
                    memory_mb,
                    disk_size,
                    pqc as i64,
                    req.cloud_init,
                    req.network_ids,
                    req.tags,
                    project_id,
                    created_by,
                ],
            )?;
        }
        self.get_template(id)
    }

    /// Get a template by ID.
    pub fn get_template(&self, id: &str) -> Result<VmTemplate> {
        let conn = self.conn();
        let tpl = conn.query_row(
            "SELECT id, name, description, source_vm_id, source_image_id, \
             vcpus, memory_mb, disk_size_bytes, pqc_enabled, cloud_init, \
             network_ids, tags, project_id, created_by, created_at, updated_at \
             FROM vm_templates WHERE id = ?1",
            [id],
            Self::map_template_row,
        )?;
        Ok(tpl)
    }

    /// Get a template by name (unique).
    pub fn get_template_by_name(&self, name: &str) -> Result<Option<VmTemplate>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, description, source_vm_id, source_image_id, \
             vcpus, memory_mb, disk_size_bytes, pqc_enabled, cloud_init, \
             network_ids, tags, project_id, created_by, created_at, updated_at \
             FROM vm_templates WHERE name = ?1",
        )?;
        let mut rows = stmt.query([name])?;
        match rows.next()? {
            Some(row) => Ok(Some(Self::map_template_row(row)?)),
            None => Ok(None),
        }
    }

    /// List all templates, optionally filtered by project.
    pub fn list_templates(&self, project_id: Option<&str>) -> Result<Vec<VmTemplate>> {
        let conn = self.conn();
        let (sql, params): (&str, Vec<Box<dyn rusqlite::types::ToSql>>) = match project_id {
            Some(pid) => (
                "SELECT id, name, description, source_vm_id, source_image_id, \
                 vcpus, memory_mb, disk_size_bytes, pqc_enabled, cloud_init, \
                 network_ids, tags, project_id, created_by, created_at, updated_at \
                 FROM vm_templates WHERE project_id = ?1 ORDER BY name",
                vec![Box::new(pid.to_string())],
            ),
            None => (
                "SELECT id, name, description, source_vm_id, source_image_id, \
                 vcpus, memory_mb, disk_size_bytes, pqc_enabled, cloud_init, \
                 network_ids, tags, project_id, created_by, created_at, updated_at \
                 FROM vm_templates ORDER BY name",
                vec![],
            ),
        };
        let mut stmt = conn.prepare(sql)?;
        let params_refs: Vec<&dyn rusqlite::types::ToSql> =
            params.iter().map(|p| p.as_ref()).collect();
        let templates = stmt
            .query_map(params_refs.as_slice(), Self::map_template_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(templates)
    }

    /// Delete a template. Returns true if a row was deleted.
    pub fn delete_template(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM vm_templates WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    /// Count templates.
    pub fn count_templates(&self) -> Result<i64> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM vm_templates",
            [],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    // -----------------------------------------------------------------------
    // VM Cloning
    // -----------------------------------------------------------------------

    /// Clone a VM: creates a new VM with the same configuration.
    /// The cloned VM starts in 'stopped' state. Disks are cloned as new
    /// entries referencing the same host.
    /// Returns (new_vm_id, new_disk_ids).
    pub fn clone_vm(
        &self,
        source_vm_id: &str,
        new_vm_id: &str,
        req: &CloneVm,
        created_by: Option<&str>,
    ) -> Result<(crate::db::vms::Vm, Vec<String>)> {
        let source = self.get_vm(source_vm_id)?;
        let host_id = req
            .host_id
            .as_deref()
            .unwrap_or(source.host_id.as_deref().unwrap_or(""));

        // Get project_id from source VM
        let project_id: Option<String> = {
            let conn = self.conn();
            conn.query_row(
                "SELECT project_id FROM vms WHERE id = ?1",
                [source_vm_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .unwrap_or(None)
        };

        // Create the new VM
        use crate::db::vms::CreateVm;
        let new_vm = self.insert_vm(
            new_vm_id,
            host_id,
            &CreateVm {
                name: req.name.clone(),
                vcpus: source.vcpus,
                memory_mb: source.memory_mb,
                pqc_enabled: source.pqc_enabled,
                host_id: Some(host_id.to_string()),
            },
        )?;

        // Copy project_id to new VM
        if let Some(ref pid) = project_id {
            let conn = self.conn();
            let _ = conn.execute(
                "UPDATE vms SET project_id = ?1 WHERE id = ?2",
                rusqlite::params![pid, new_vm_id],
            );
        }

        // Clone attached disks
        let source_disks = self.get_vm_disk_ids_for_clone(source_vm_id)?;
        let mut new_disk_ids = Vec::new();
        for (disk_id, disk_name, disk_size, disk_format) in &source_disks {
            let new_disk_id = uuid::Uuid::new_v4().to_string();
            use crate::db::storage::CreateDisk;
            self.insert_disk(
                &new_disk_id,
                &CreateDisk {
                    name: format!("{}-clone-{}", disk_name, &new_vm_id[..8]),
                    format: Some(disk_format.clone()),
                    size_bytes: *disk_size,
                    host_id: Some(host_id.to_string()),
                },
            )?;
            self.attach_disk(&new_disk_id, new_vm_id)?;
            new_disk_ids.push(new_disk_id);

            // Record clone relationship (for auditing)
            let _ = self.insert_event(
                "disk",
                &new_disk_ids.last().unwrap(),
                "cloned",
                Some(&format!("source_disk={}", disk_id)),
            );
        }

        // If source had created_by, record it for audit
        if let Some(user) = created_by {
            let _ = self.insert_event(
                "vm",
                new_vm_id,
                "cloned",
                Some(&format!("source={}, by={}", source_vm_id, user)),
            );
        }

        Ok((new_vm, new_disk_ids))
    }

    /// Get disk details for cloning: (id, name, size_bytes, format).
    fn get_vm_disk_ids_for_clone(
        &self,
        vm_id: &str,
    ) -> Result<Vec<(String, String, i64, String)>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, size_bytes, format FROM disks WHERE vm_id = ?1",
        )?;
        let disks = stmt
            .query_map([vm_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(disks)
    }

    // -----------------------------------------------------------------------
    // Deploy from template
    // -----------------------------------------------------------------------

    /// Deploy a new VM from a template.
    /// Creates the VM and a boot disk sized per template config.
    /// Returns (new_vm, boot_disk_id).
    pub fn deploy_template(
        &self,
        template_id: &str,
        new_vm_id: &str,
        host_id: &str,
        req: &DeployTemplate,
        created_by: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<(crate::db::vms::Vm, String)> {
        let tpl = self.get_template(template_id)?;

        // Apply overrides from deploy request
        let vcpus = req.vcpus.unwrap_or(tpl.vcpus);
        let memory_mb = req.memory_mb.unwrap_or(tpl.memory_mb);
        let pqc_enabled = req.pqc_enabled.unwrap_or(tpl.pqc_enabled);

        // Create the VM
        use crate::db::vms::CreateVm;
        let vm = self.insert_vm(
            new_vm_id,
            host_id,
            &CreateVm {
                name: req.name.clone(),
                vcpus,
                memory_mb,
                pqc_enabled,
                host_id: Some(host_id.to_string()),
            },
        )?;

        // Set project_id on the new VM
        if let Some(pid) = project_id {
            let conn = self.conn();
            let _ = conn.execute(
                "UPDATE vms SET project_id = ?1 WHERE id = ?2",
                rusqlite::params![pid, new_vm_id],
            );
        }

        // Create boot disk from template spec
        let boot_disk_id = uuid::Uuid::new_v4().to_string();
        use crate::db::storage::CreateDisk;
        self.insert_disk(
            &boot_disk_id,
            &CreateDisk {
                name: format!("{}-boot", req.name),
                format: Some("qcow2".to_string()),
                size_bytes: tpl.disk_size_bytes,
                host_id: Some(host_id.to_string()),
            },
        )?;
        self.attach_disk(&boot_disk_id, new_vm_id)?;

        if let Some(user) = created_by {
            let _ = self.insert_event(
                "vm",
                new_vm_id,
                "deployed",
                Some(&format!(
                    "template={}, template_name={}, by={}",
                    template_id, tpl.name, user
                )),
            );
        }

        Ok((vm, boot_disk_id))
    }

    // -----------------------------------------------------------------------
    // Row mapper
    // -----------------------------------------------------------------------

    fn map_template_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<VmTemplate> {
        Ok(VmTemplate {
            id: row.get(0)?,
            name: row.get(1)?,
            description: row.get(2)?,
            source_vm_id: row.get(3)?,
            source_image_id: row.get(4)?,
            vcpus: row.get(5)?,
            memory_mb: row.get(6)?,
            disk_size_bytes: row.get(7)?,
            pqc_enabled: row.get::<_, i64>(8)? != 0,
            cloud_init: row.get(9)?,
            network_ids: row.get(10)?,
            tags: row.get(11)?,
            project_id: row.get(12)?,
            created_by: row.get(13)?,
            created_at: row.get(14)?,
            updated_at: row.get(15)?,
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
                vcpus: 4,
                memory_mb: 8192,
                pqc_enabled: true,
                host_id: None,
            },
        )
        .unwrap();
        db
    }

    #[test]
    fn test_create_and_get_template() {
        let db = test_db();
        let tpl = db
            .insert_template(
                "tpl-1",
                &CreateTemplate {
                    name: "ubuntu-base".to_string(),
                    description: "Ubuntu 24.04 base template".to_string(),
                    source_vm_id: None,
                    source_image_id: None,
                    vcpus: Some(2),
                    memory_mb: Some(4096),
                    disk_size_bytes: Some(21_474_836_480),
                    pqc_enabled: true,
                    cloud_init: "".to_string(),
                    network_ids: "[]".to_string(),
                    tags: "[\"ubuntu\",\"base\"]".to_string(),
                },
                Some("user-1"),
                Some("proj-1"),
            )
            .unwrap();

        assert_eq!(tpl.id, "tpl-1");
        assert_eq!(tpl.name, "ubuntu-base");
        assert_eq!(tpl.vcpus, 2);
        assert_eq!(tpl.memory_mb, 4096);
        assert_eq!(tpl.disk_size_bytes, 21_474_836_480);
        assert!(tpl.pqc_enabled);
        assert_eq!(tpl.created_by, Some("user-1".to_string()));
        assert_eq!(tpl.project_id, Some("proj-1".to_string()));

        let fetched = db.get_template("tpl-1").unwrap();
        assert_eq!(fetched.name, "ubuntu-base");
    }

    #[test]
    fn test_create_template_from_vm() {
        let db = test_db();
        let tpl = db
            .insert_template(
                "tpl-from-vm",
                &CreateTemplate {
                    name: "from-test-vm".to_string(),
                    description: "Template from test VM".to_string(),
                    source_vm_id: Some("vm-1".to_string()),
                    source_image_id: None,
                    vcpus: None,     // should inherit from VM
                    memory_mb: None, // should inherit from VM
                    disk_size_bytes: None,
                    pqc_enabled: false, // ignored when source_vm_id present
                    cloud_init: "".to_string(),
                    network_ids: "[]".to_string(),
                    tags: "[]".to_string(),
                },
                Some("user-1"),
                None,
            )
            .unwrap();

        // Should have inherited VM config: 4 vCPUs, 8192 MB, PQC enabled
        assert_eq!(tpl.vcpus, 4);
        assert_eq!(tpl.memory_mb, 8192);
        assert!(tpl.pqc_enabled);
        assert_eq!(tpl.source_vm_id, Some("vm-1".to_string()));
    }

    #[test]
    fn test_get_template_by_name() {
        let db = test_db();
        db.insert_template(
            "tpl-1",
            &CreateTemplate {
                name: "unique-name".to_string(),
                description: "".to_string(),
                source_vm_id: None,
                source_image_id: None,
                vcpus: Some(1),
                memory_mb: Some(512),
                disk_size_bytes: None,
                pqc_enabled: true,
                cloud_init: "".to_string(),
                network_ids: "[]".to_string(),
                tags: "[]".to_string(),
            },
            None,
            None,
        )
        .unwrap();

        let found = db.get_template_by_name("unique-name").unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, "tpl-1");

        let missing = db.get_template_by_name("nonexistent").unwrap();
        assert!(missing.is_none());
    }

    #[test]
    fn test_list_templates() {
        let db = test_db();
        db.insert_template(
            "tpl-1",
            &CreateTemplate {
                name: "alpha".to_string(),
                description: "".to_string(),
                source_vm_id: None,
                source_image_id: None,
                vcpus: Some(1),
                memory_mb: Some(512),
                disk_size_bytes: None,
                pqc_enabled: true,
                cloud_init: "".to_string(),
                network_ids: "[]".to_string(),
                tags: "[]".to_string(),
            },
            None,
            Some("proj-1"),
        )
        .unwrap();
        db.insert_template(
            "tpl-2",
            &CreateTemplate {
                name: "beta".to_string(),
                description: "".to_string(),
                source_vm_id: None,
                source_image_id: None,
                vcpus: Some(2),
                memory_mb: Some(1024),
                disk_size_bytes: None,
                pqc_enabled: false,
                cloud_init: "".to_string(),
                network_ids: "[]".to_string(),
                tags: "[]".to_string(),
            },
            None,
            Some("proj-1"),
        )
        .unwrap();

        // List all
        let all = db.list_templates(None).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].name, "alpha"); // sorted by name
        assert_eq!(all[1].name, "beta");

        // List by project
        let proj = db.list_templates(Some("proj-1")).unwrap();
        assert_eq!(proj.len(), 2);

        let empty = db.list_templates(Some("nonexistent")).unwrap();
        assert_eq!(empty.len(), 0);
    }

    #[test]
    fn test_delete_template() {
        let db = test_db();
        db.insert_template(
            "tpl-del",
            &CreateTemplate {
                name: "to-delete".to_string(),
                description: "".to_string(),
                source_vm_id: None,
                source_image_id: None,
                vcpus: Some(1),
                memory_mb: Some(512),
                disk_size_bytes: None,
                pqc_enabled: true,
                cloud_init: "".to_string(),
                network_ids: "[]".to_string(),
                tags: "[]".to_string(),
            },
            None,
            None,
        )
        .unwrap();

        assert!(db.delete_template("tpl-del").unwrap());
        assert!(!db.delete_template("tpl-del").unwrap()); // already deleted
        assert_eq!(db.count_templates().unwrap(), 0);
    }

    #[test]
    fn test_clone_vm() {
        let db = test_db();
        // Attach a disk to the source VM
        use crate::db::storage::CreateDisk;
        db.insert_disk(
            "disk-1",
            &CreateDisk {
                name: "root-disk".to_string(),
                size_bytes: 10_737_418_240,
                format: Some("qcow2".to_string()),
                host_id: Some("host-1".to_string()),
            },
        )
        .unwrap();
        db.attach_disk("disk-1", "vm-1").unwrap();

        let (cloned_vm, new_disk_ids) = db
            .clone_vm(
                "vm-1",
                "vm-clone-1",
                &CloneVm {
                    name: "test-vm-clone".to_string(),
                    host_id: None, // same host
                },
                Some("user-1"),
            )
            .unwrap();

        assert_eq!(cloned_vm.name, "test-vm-clone");
        assert_eq!(cloned_vm.vcpus, 4);
        assert_eq!(cloned_vm.memory_mb, 8192);
        assert!(cloned_vm.pqc_enabled);
        assert_eq!(cloned_vm.state, "stopped");
        assert_eq!(cloned_vm.host_id, Some("host-1".to_string()));

        // Should have cloned the disk
        assert_eq!(new_disk_ids.len(), 1);
        let cloned_disk = db.get_disk(&new_disk_ids[0]).unwrap();
        assert_eq!(cloned_disk.size_bytes, 10_737_418_240);
        assert_eq!(cloned_disk.format, "qcow2");
        assert_eq!(cloned_disk.vm_id, Some("vm-clone-1".to_string()));
    }

    #[test]
    fn test_clone_vm_different_host() {
        let db = test_db();
        // Create second host
        use crate::db::hosts::CreateHost;
        db.insert_host(
            "host-2",
            &CreateHost {
                name: "other-host".to_string(),
                address: "192.168.1.2".to_string(),
                vcpus_total: Some(8),
                memory_mb: Some(16384),
                pqc_capable: Some(false),
            },
        )
        .unwrap();

        let (cloned_vm, _) = db
            .clone_vm(
                "vm-1",
                "vm-clone-2",
                &CloneVm {
                    name: "test-vm-clone-2".to_string(),
                    host_id: Some("host-2".to_string()),
                },
                None,
            )
            .unwrap();

        assert_eq!(cloned_vm.host_id, Some("host-2".to_string()));
    }

    #[test]
    fn test_deploy_template() {
        let db = test_db();
        // Create a template
        db.insert_template(
            "tpl-deploy",
            &CreateTemplate {
                name: "deploy-me".to_string(),
                description: "".to_string(),
                source_vm_id: None,
                source_image_id: None,
                vcpus: Some(4),
                memory_mb: Some(8192),
                disk_size_bytes: Some(53_687_091_200), // 50 GB
                pqc_enabled: true,
                cloud_init: "".to_string(),
                network_ids: "[]".to_string(),
                tags: "[]".to_string(),
            },
            Some("user-1"),
            Some("proj-1"),
        )
        .unwrap();

        let (vm, boot_disk_id) = db
            .deploy_template(
                "tpl-deploy",
                "vm-deployed-1",
                "host-1",
                &DeployTemplate {
                    name: "my-deployed-vm".to_string(),
                    host_id: None,
                    vcpus: None,
                    memory_mb: Some(16384), // override memory
                    pqc_enabled: None,
                },
                Some("user-1"),
                Some("proj-1"),
            )
            .unwrap();

        assert_eq!(vm.name, "my-deployed-vm");
        assert_eq!(vm.vcpus, 4);        // from template
        assert_eq!(vm.memory_mb, 16384); // overridden
        assert!(vm.pqc_enabled);         // from template
        assert_eq!(vm.state, "stopped");

        // Check boot disk
        let disk = db.get_disk(&boot_disk_id).unwrap();
        assert_eq!(disk.size_bytes, 53_687_091_200);
        assert_eq!(disk.vm_id, Some("vm-deployed-1".to_string()));
        assert!(disk.name.contains("my-deployed-vm"));
    }

    #[test]
    fn test_count_templates() {
        let db = test_db();
        assert_eq!(db.count_templates().unwrap(), 0);

        db.insert_template(
            "tpl-1",
            &CreateTemplate {
                name: "t1".to_string(),
                description: "".to_string(),
                source_vm_id: None,
                source_image_id: None,
                vcpus: Some(1),
                memory_mb: Some(512),
                disk_size_bytes: None,
                pqc_enabled: true,
                cloud_init: "".to_string(),
                network_ids: "[]".to_string(),
                tags: "[]".to_string(),
            },
            None,
            None,
        )
        .unwrap();

        assert_eq!(db.count_templates().unwrap(), 1);
    }

    #[test]
    fn test_duplicate_template_name_rejected() {
        let db = test_db();
        let make = |id: &str| {
            db.insert_template(
                id,
                &CreateTemplate {
                    name: "same-name".to_string(),
                    description: "".to_string(),
                    source_vm_id: None,
                    source_image_id: None,
                    vcpus: Some(1),
                    memory_mb: Some(512),
                    disk_size_bytes: None,
                    pqc_enabled: true,
                    cloud_init: "".to_string(),
                    network_ids: "[]".to_string(),
                    tags: "[]".to_string(),
                },
                None,
                None,
            )
        };

        assert!(make("tpl-1").is_ok());
        assert!(make("tpl-2").is_err()); // duplicate name
    }
}
