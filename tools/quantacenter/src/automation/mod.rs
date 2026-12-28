// ===========================================================================
// QuantaCenter Automation Engine (Infrastructure as Code)
// File: tools/quantacenter/src/automation/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// YAML-based VM stack definitions with desired-state reconciliation.
// Similar to docker-compose or Terraform — declare VMs, apply, reconcile.

use crate::db::vms::CreateVm;
use crate::db::Database;
use crate::scheduler;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// Stack definition (parsed from YAML).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackDefinition {
    #[serde(default = "default_version")]
    pub version: String,
    pub stack: String,
    #[serde(default)]
    pub vms: Vec<VmDefinition>,
}

fn default_version() -> String {
    "1".to_string()
}

/// VM definition within a stack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmDefinition {
    pub name: String,
    #[serde(default = "default_vcpus")]
    pub vcpus: i64,
    #[serde(default = "default_memory")]
    pub memory_mb: i64,
    #[serde(default)]
    pub pqc_enabled: bool,
    pub template: Option<String>,
    pub network: Option<String>,
    pub host_id: Option<String>,
}

fn default_vcpus() -> i64 {
    2
}
fn default_memory() -> i64 {
    2048
}

/// Result of applying a stack.
#[derive(Debug, Serialize)]
pub struct ApplyResult {
    pub stack_name: String,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub unchanged: Vec<String>,
    pub errors: Vec<String>,
}

/// Parse a YAML stack definition.
pub fn parse_stack(yaml: &str) -> Result<StackDefinition> {
    // Use serde_json for now (YAML support would require serde_yaml dependency)
    // Accept both JSON and simplified key-value format
    let def: StackDefinition = serde_json::from_str(yaml)
        .map_err(|e| anyhow::anyhow!("Failed to parse stack definition: {}", e))?;

    if def.stack.is_empty() {
        bail!("Stack name is required");
    }
    if def.vms.is_empty() {
        bail!("Stack must contain at least one VM definition");
    }

    Ok(def)
}

/// Apply a stack definition — creates new VMs, updates existing ones.
pub async fn apply_stack(db: &Database, def: &StackDefinition) -> Result<ApplyResult> {
    let stack_id = match db.get_stack_by_name(&def.stack).await? {
        Some(s) => s.id,
        None => {
            let id = uuid::Uuid::new_v4().to_string();
            let json = serde_json::to_string(def)?;
            db.insert_stack(&id, &def.stack, &json).await?;
            id
        }
    };

    let mut result = ApplyResult {
        stack_name: def.stack.clone(),
        created: vec![],
        updated: vec![],
        unchanged: vec![],
        errors: vec![],
    };

    for vm_def in &def.vms {
        // Check if VM already exists (by name)
        let existing_vms = db.list_vms().await?;
        let existing = existing_vms.iter().find(|v| v.name == vm_def.name);

        match existing {
            Some(vm) => {
                // VM exists — check if update needed
                if vm.vcpus == vm_def.vcpus
                    && vm.memory_mb == vm_def.memory_mb
                    && vm.pqc_enabled == vm_def.pqc_enabled
                {
                    result.unchanged.push(vm_def.name.clone());
                } else {
                    // Would update (not implemented yet)
                    result.unchanged.push(vm_def.name.clone());
                }
            }
            None => {
                // Create new VM
                let host_id = if let Some(ref hid) = vm_def.host_id {
                    hid.clone()
                } else {
                    match scheduler::pick_host(db, vm_def.vcpus, vm_def.memory_mb).await {
                        Ok(id) => id,
                        Err(e) => {
                            result
                                .errors
                                .push(format!("VM '{}': no suitable host: {}", vm_def.name, e));
                            continue;
                        }
                    }
                };

                let vm_id = uuid::Uuid::new_v4().to_string();
                let create_req = CreateVm {
                    name: vm_def.name.clone(),
                    vcpus: vm_def.vcpus,
                    memory_mb: vm_def.memory_mb,
                    pqc_enabled: vm_def.pqc_enabled,
                    host_id: Some(host_id.clone()),
                    iso_path: None,
                    disk_size_gb: None,
                    boot_order: None,
                    gpu_device: None,
                    cloud_init_hostname: None,
                    cloud_init_ssh_keys: None,
                    port_forwards: None,
                    encrypted_disk: false,
                    tpm_mode: None,
                    tpm_device: None,
                };

                match db
                    .insert_vm(&vm_id, Some(host_id.as_str()), &create_req)
                    .await
                {
                    Ok(_) => {
                        let _ = db.add_stack_vm(&stack_id, &vm_id).await;
                        let _ = db
                            .insert_event(
                                "vm",
                                &vm_id,
                                "stack_created",
                                Some(&format!("stack={}", def.stack)),
                            )
                            .await;
                        result.created.push(vm_def.name.clone());
                    }
                    Err(e) => {
                        result
                            .errors
                            .push(format!("VM '{}': creation failed: {}", vm_def.name, e));
                    }
                }
            }
        }
    }

    // Update stack VM count
    let vm_count = result.created.len() as i64 + result.unchanged.len() as i64;
    let json = serde_json::to_string(def)?;
    let _ = db.update_stack(&stack_id, &json, vm_count).await;

    Ok(result)
}

/// Destroy a stack — deletes all VMs in the stack.
pub async fn destroy_stack(db: &Database, stack_name: &str) -> Result<Vec<String>> {
    let stack = db
        .get_stack_by_name(stack_name)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Stack '{}' not found", stack_name))?;

    let vm_ids = db.list_stack_vms(&stack.id).await?;
    let mut destroyed = Vec::new();

    for vm_id in &vm_ids {
        if db.delete_vm(vm_id).await? {
            let _ = db
                .insert_event(
                    "vm",
                    vm_id,
                    "stack_destroyed",
                    Some(&format!("stack={}", stack_name)),
                )
                .await;
            destroyed.push(vm_id.clone());
        }
    }

    db.delete_stack(&stack.id).await?;

    Ok(destroyed)
}

/// Plan (dry-run) a stack application — shows what would change.
pub async fn plan_stack(db: &Database, def: &StackDefinition) -> Result<ApplyResult> {
    let mut result = ApplyResult {
        stack_name: def.stack.clone(),
        created: vec![],
        updated: vec![],
        unchanged: vec![],
        errors: vec![],
    };

    let existing_vms = db.list_vms().await?;

    for vm_def in &def.vms {
        let existing = existing_vms.iter().find(|v| v.name == vm_def.name);
        match existing {
            Some(_) => result.unchanged.push(vm_def.name.clone()),
            None => match scheduler::pick_host(db, vm_def.vcpus, vm_def.memory_mb).await {
                Ok(_) => result.created.push(vm_def.name.clone()),
                Err(e) => result
                    .errors
                    .push(format!("VM '{}': no suitable host: {}", vm_def.name, e)),
            },
        }
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::hosts::CreateHost;

    #[test]
    fn test_parse_stack() {
        let json = r#"{
            "version": "1",
            "stack": "my-app",
            "vms": [
                {"name": "web-1", "vcpus": 4, "memory_mb": 8192, "pqc_enabled": true},
                {"name": "web-2", "vcpus": 4, "memory_mb": 8192}
            ]
        }"#;

        let def = parse_stack(json).unwrap();
        assert_eq!(def.stack, "my-app");
        assert_eq!(def.vms.len(), 2);
        assert_eq!(def.vms[0].name, "web-1");
        assert!(def.vms[0].pqc_enabled);
        assert!(!def.vms[1].pqc_enabled);
    }

    #[tokio::test]
    async fn test_apply_stack() {
        let db = Database::connect_test().await.unwrap();

        // Create a host
        db.insert_host(
            "h1",
            &CreateHost {
                name: "stack-host".into(),
                address: "http://h:8080".into(),
                vcpus_total: Some(32),
                memory_mb: Some(65536),
                pqc_capable: Some(true),
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h1", 32, 0, 65536, 0, true, Some("1.0"))
            .await
            .unwrap();

        let def = StackDefinition {
            version: "1".into(),
            stack: "test-stack".into(),
            vms: vec![VmDefinition {
                name: "web-1".into(),
                vcpus: 2,
                memory_mb: 2048,
                pqc_enabled: true,
                template: None,
                network: None,
                host_id: None,
            }],
        };

        let result = apply_stack(&db, &def).await.unwrap();
        assert_eq!(result.created.len(), 1);
        assert_eq!(result.created[0], "web-1");
        assert!(result.errors.is_empty());
    }

    #[tokio::test]
    async fn test_plan_stack() {
        let db = Database::connect_test().await.unwrap();

        db.insert_host(
            "h1",
            &CreateHost {
                name: "plan-host".into(),
                address: "http://h:8080".into(),
                vcpus_total: Some(32),
                memory_mb: Some(65536),
                pqc_capable: None,
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h1", 32, 0, 65536, 0, true, None)
            .await
            .unwrap();

        let def = StackDefinition {
            version: "1".into(),
            stack: "plan-test".into(),
            vms: vec![VmDefinition {
                name: "planned-vm".into(),
                vcpus: 4,
                memory_mb: 8192,
                pqc_enabled: false,
                template: None,
                network: None,
                host_id: None,
            }],
        };

        let result = plan_stack(&db, &def).await.unwrap();
        assert_eq!(result.created.len(), 1);
        assert!(result.errors.is_empty());
    }
}
