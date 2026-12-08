// ===========================================================================
// QuantaCenter HA Recovery Planner & Executor
// File: tools/quantacenter/src/ha/recovery.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// When a host is faulted, the recovery module:
// 1. Fences the host (ensures it's truly isolated)
// 2. Identifies HA-protected VMs on the faulted host
// 3. Plans VM placement on surviving hosts
// 4. Restarts VMs on their new hosts

use super::{fence, HaConfig};
use crate::db::Database;
use crate::scheduler;
use anyhow::Result;
use serde::Serialize;

/// Recovery plan for a single VM.
#[derive(Debug, Serialize)]
pub struct VmRecoveryPlan {
    pub vm_id: String,
    pub vm_name: String,
    pub source_host_id: String,
    pub target_host_id: Option<String>,
    pub status: String,
    pub error: Option<String>,
}

/// Recovery summary for a host failure event.
#[derive(Debug, Serialize)]
pub struct RecoverySummary {
    pub host_id: String,
    pub host_name: String,
    pub vms_recovered: usize,
    pub vms_failed: usize,
    pub plans: Vec<VmRecoveryPlan>,
}

/// Process all faulted hosts and attempt VM recovery.
pub async fn recover_faulted_hosts(
    db: &Database,
    config: &HaConfig,
) -> Result<Vec<RecoverySummary>> {
    let hosts = db.list_hosts().await?;
    let mut summaries = Vec::new();

    for host in &hosts {
        if host.state == "faulted" {
            // Step 1: Fence the host
            tracing::info!("HA Recovery: Fencing faulted host {}", host.name);
            match fence::fence_host(db, &host.id).await {
                Ok(result) => {
                    if !result.success {
                        tracing::error!(
                            "HA Recovery: Failed to fence host {}, skipping recovery",
                            host.name
                        );
                        continue;
                    }
                }
                Err(e) => {
                    tracing::error!("HA Recovery: Fence error for host {}: {}", host.name, e);
                    continue;
                }
            }

            // Step 2: Recover VMs
            match recover_host_vms(db, &host.id, &host.name, config).await {
                Ok(summary) => {
                    summaries.push(summary);
                }
                Err(e) => {
                    tracing::error!(
                        "HA Recovery: Failed to recover VMs from host {}: {}",
                        host.name,
                        e
                    );
                }
            }
        }
    }

    Ok(summaries)
}

/// Recover VMs from a fenced host.
async fn recover_host_vms(
    db: &Database,
    host_id: &str,
    host_name: &str,
    config: &HaConfig,
) -> Result<RecoverySummary> {
    // Mark host as recovering
    db.update_host_state(host_id, "recovering").await?;

    // Get VMs on the faulted host
    let vms = db.list_vms_on_host(host_id).await?;
    let mut plans = Vec::new();
    let mut recovered = 0;
    let mut failed = 0;

    for (i, vm) in vms.iter().enumerate() {
        if i >= config.max_recoveries_per_cycle {
            tracing::warn!(
                "HA Recovery: Hit max recoveries per cycle ({}), deferring remaining VMs",
                config.max_recoveries_per_cycle
            );
            break;
        }

        // Check if VM has HA enabled
        let ha_enabled = db.is_vm_ha_enabled(&vm.id).await.unwrap_or(false);
        if !ha_enabled {
            tracing::info!(
                "HA Recovery: VM {} ({}) has HA disabled, skipping",
                vm.name,
                vm.id
            );
            plans.push(VmRecoveryPlan {
                vm_id: vm.id.clone(),
                vm_name: vm.name.clone(),
                source_host_id: host_id.to_string(),
                target_host_id: None,
                status: "skipped".to_string(),
                error: Some("HA not enabled for this VM".to_string()),
            });
            continue;
        }

        // Find a target host using the scheduler
        match scheduler::pick_host(db, vm.vcpus, vm.memory_mb).await {
            Ok(target_id) => {
                // Move VM to new host
                let _ = db.update_vm_host(&vm.id, &target_id).await;
                let _ = db.update_vm_state(&vm.id, "running").await;
                let _ = db
                    .insert_event(
                        "vm",
                        &vm.id,
                        "ha_recovered",
                        Some(&format!(
                            "Relocated from {} to {} (host {} faulted)",
                            host_id, target_id, host_name
                        )),
                    )
                    .await;
                let _ = db
                    .insert_ha_event(
                        "vm_recovered",
                        &vm.id,
                        &format!(
                            "VM {} relocated from host {} to {}",
                            vm.name, host_name, target_id
                        ),
                    )
                    .await;

                tracing::info!(
                    "HA Recovery: VM {} ({}) relocated to host {}",
                    vm.name,
                    vm.id,
                    target_id
                );

                plans.push(VmRecoveryPlan {
                    vm_id: vm.id.clone(),
                    vm_name: vm.name.clone(),
                    source_host_id: host_id.to_string(),
                    target_host_id: Some(target_id),
                    status: "recovered".to_string(),
                    error: None,
                });
                recovered += 1;
            }
            Err(e) => {
                tracing::error!(
                    "HA Recovery: No suitable host for VM {} ({}): {}",
                    vm.name,
                    vm.id,
                    e
                );
                let _ = db.update_vm_state(&vm.id, "ha_failed").await;
                let _ = db
                    .insert_event(
                        "vm",
                        &vm.id,
                        "ha_failed",
                        Some(&format!("No capacity on surviving hosts: {}", e)),
                    )
                    .await;

                plans.push(VmRecoveryPlan {
                    vm_id: vm.id.clone(),
                    vm_name: vm.name.clone(),
                    source_host_id: host_id.to_string(),
                    target_host_id: None,
                    status: "failed".to_string(),
                    error: Some(format!("No suitable host: {}", e)),
                });
                failed += 1;
            }
        }
    }

    // Mark host as recovered
    db.update_host_state(host_id, "recovered").await?;
    let _ = db
        .insert_event(
            "host",
            host_id,
            "ha_recovered",
            Some(&format!("{} VMs recovered, {} failed", recovered, failed)),
        )
        .await;

    Ok(RecoverySummary {
        host_id: host_id.to_string(),
        host_name: host_name.to_string(),
        vms_recovered: recovered,
        vms_failed: failed,
        plans,
    })
}

/// Simulate an HA failover (dry run) — does not modify state.
pub async fn simulate_failover(db: &Database, host_id: &str) -> Result<RecoverySummary> {
    let host = db.get_host(host_id).await?;
    let vms = db.list_vms_on_host(host_id).await?;
    let mut plans = Vec::new();
    let mut recovered = 0;
    let mut failed = 0;

    for vm in &vms {
        let ha_enabled = db.is_vm_ha_enabled(&vm.id).await.unwrap_or(false);
        if !ha_enabled {
            plans.push(VmRecoveryPlan {
                vm_id: vm.id.clone(),
                vm_name: vm.name.clone(),
                source_host_id: host_id.to_string(),
                target_host_id: None,
                status: "would_skip".to_string(),
                error: Some("HA not enabled".to_string()),
            });
            continue;
        }

        match scheduler::pick_host(db, vm.vcpus, vm.memory_mb).await {
            Ok(target_id) => {
                plans.push(VmRecoveryPlan {
                    vm_id: vm.id.clone(),
                    vm_name: vm.name.clone(),
                    source_host_id: host_id.to_string(),
                    target_host_id: Some(target_id),
                    status: "would_recover".to_string(),
                    error: None,
                });
                recovered += 1;
            }
            Err(e) => {
                plans.push(VmRecoveryPlan {
                    vm_id: vm.id.clone(),
                    vm_name: vm.name.clone(),
                    source_host_id: host_id.to_string(),
                    target_host_id: None,
                    status: "would_fail".to_string(),
                    error: Some(format!("{}", e)),
                });
                failed += 1;
            }
        }
    }

    Ok(RecoverySummary {
        host_id: host_id.to_string(),
        host_name: host.name,
        vms_recovered: recovered,
        vms_failed: failed,
        plans,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::hosts::CreateHost;
    use crate::db::vms::CreateVm;

    #[tokio::test]
    async fn test_simulate_failover() {
        let db = Database::connect_test().await.unwrap();

        // Create two hosts
        db.insert_host(
            "h1",
            &CreateHost {
                name: "host-a".into(),
                address: "http://a:8080".into(),
                vcpus_total: Some(16),
                memory_mb: Some(32768),
                pqc_capable: Some(true),
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h1", 16, 4, 32768, 8192, true, Some("1.0"))
            .await
            .unwrap();

        db.insert_host(
            "h2",
            &CreateHost {
                name: "host-b".into(),
                address: "http://b:8080".into(),
                vcpus_total: Some(32),
                memory_mb: Some(65536),
                pqc_capable: Some(true),
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h2", 32, 2, 65536, 4096, true, Some("1.0"))
            .await
            .unwrap();

        // Create a VM on host-a with HA enabled
        db.insert_vm(
            "vm1",
            Some("h1"),
            &CreateVm {
                name: "web-1".into(),
                vcpus: 2,
                memory_mb: 2048,
                pqc_enabled: true,
                host_id: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        db.set_vm_ha_enabled("vm1", true, 1).await.unwrap();

        // Simulate failover of host-a
        let summary = simulate_failover(&db, "h1").await.unwrap();
        assert_eq!(summary.vms_recovered, 1);
        assert_eq!(summary.vms_failed, 0);
        assert_eq!(summary.plans.len(), 1);
        assert_eq!(summary.plans[0].status, "would_recover");
        assert_eq!(summary.plans[0].target_host_id.as_deref(), Some("h2"));
    }

    #[tokio::test]
    async fn test_recovery_skips_non_ha_vms() {
        let db = Database::connect_test().await.unwrap();

        db.insert_host(
            "h1",
            &CreateHost {
                name: "host-a".into(),
                address: "http://a:8080".into(),
                vcpus_total: Some(16),
                memory_mb: Some(32768),
                pqc_capable: Some(true),
            },
        )
        .await
        .unwrap();

        db.insert_host(
            "h2",
            &CreateHost {
                name: "host-b".into(),
                address: "http://b:8080".into(),
                vcpus_total: Some(32),
                memory_mb: Some(65536),
                pqc_capable: Some(true),
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h2", 32, 0, 65536, 0, true, Some("1.0"))
            .await
            .unwrap();

        // VM without HA
        db.insert_vm(
            "vm-noha",
            Some("h1"),
            &CreateVm {
                name: "test-vm".into(),
                vcpus: 2,
                memory_mb: 2048,
                pqc_enabled: false,
                host_id: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // Don't enable HA

        let summary = simulate_failover(&db, "h1").await.unwrap();
        assert_eq!(summary.vms_recovered, 0);
        assert_eq!(summary.plans[0].status, "would_skip");
    }
}
