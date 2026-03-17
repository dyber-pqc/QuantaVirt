// ===========================================================================
// QuantaCenter Compliance Scanner
// File: tools/quantacenter/src/compliance/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Phase 8B: Background compliance scanner that periodically evaluates all
// resources against active compliance policies. Records violations and
// scan history for audit reporting.

use crate::db::Database;
use tokio::sync::watch;

/// Default scan interval: 5 minutes.
const DEFAULT_SCAN_INTERVAL_SECS: u64 = 300;

/// Start the compliance scanner background task.
pub fn start_compliance_scanner(
    db: Database,
    interval_secs: Option<u64>,
    shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let interval = interval_secs.unwrap_or(DEFAULT_SCAN_INTERVAL_SECS);
    tokio::spawn(async move {
        compliance_loop(db, interval, shutdown).await;
    })
}

async fn compliance_loop(db: Database, interval_secs: u64, mut shutdown: watch::Receiver<bool>) {
    let interval = std::time::Duration::from_secs(interval_secs);

    // Initial delay — let the system settle before first scan
    tokio::time::sleep(std::time::Duration::from_secs(30)).await;

    loop {
        tokio::select! {
            _ = tokio::time::sleep(interval) => {
                if let Err(e) = run_compliance_scan(&db, "scheduled").await {
                    tracing::error!("Compliance scan failed: {}", e);
                }
            }
            _ = shutdown.changed() => {
                tracing::info!("Compliance scanner shutting down");
                break;
            }
        }
    }
}

/// Run a full compliance scan across all resource types.
/// Called by the background loop (scan_type="scheduled") or API (scan_type="manual").
pub async fn run_compliance_scan(
    db: &Database,
    scan_type: &str,
) -> anyhow::Result<crate::db::policies::ComplianceScan> {
    let scan_id = uuid::Uuid::new_v4().to_string();
    let start = std::time::Instant::now();

    // Create scan record
    db.insert_compliance_scan(&scan_id, scan_type).await?;

    let mut total_resources: i64 = 0;
    let mut total_violations: i64 = 0;

    // Count active compliance policies
    let compliance_policies = db
        .list_policies(Some("compliance"), None, None, Some(true))
        .await?;
    let total_policies = compliance_policies.len() as i64;

    if total_policies == 0 {
        // No compliance policies — scan completes immediately
        let duration_ms = start.elapsed().as_millis() as i64;
        db.complete_compliance_scan(&scan_id, 0, 0, 0, 0, duration_ms)
            .await?;
        tracing::debug!(
            "Compliance scan {}: no active compliance policies, skipped",
            &scan_id[..8]
        );
        return db.get_compliance_scan(&scan_id).await;
    }

    // Scan VMs
    let vms = db.list_vms().await.unwrap_or_default();
    for vm in &vms {
        total_resources += 1;
        let resource = serde_json::to_value(vm).unwrap_or_default();
        let result = db
            .evaluate_policies("vm", &resource, None, None, false)
            .await?;
        if !result.violations.is_empty() {
            total_violations += result.violations.len() as i64;
        }
    }

    // Scan hosts
    let hosts = db.list_hosts().await.unwrap_or_default();
    for host in &hosts {
        total_resources += 1;
        let resource = serde_json::to_value(host).unwrap_or_default();
        let result = db
            .evaluate_policies("host", &resource, None, None, false)
            .await?;
        if !result.violations.is_empty() {
            total_violations += result.violations.len() as i64;
        }
    }

    // Scan disks
    let disks = db.list_disks().await.unwrap_or_default();
    for disk in &disks {
        total_resources += 1;
        let resource = serde_json::to_value(disk).unwrap_or_default();
        let result = db
            .evaluate_policies("disk", &resource, None, None, false)
            .await?;
        if !result.violations.is_empty() {
            total_violations += result.violations.len() as i64;
        }
    }

    // Scan images
    let images = db.list_images(None).await.unwrap_or_default();
    for image in &images {
        total_resources += 1;
        let resource = serde_json::to_value(image).unwrap_or_default();
        let result = db
            .evaluate_policies("image", &resource, None, None, false)
            .await?;
        if !result.violations.is_empty() {
            total_violations += result.violations.len() as i64;
        }
    }

    // Scan stacks
    let stacks = db.list_stacks().await.unwrap_or_default();
    for stack in &stacks {
        total_resources += 1;
        let resource = serde_json::to_value(stack).unwrap_or_default();
        let result = db
            .evaluate_policies("stack", &resource, None, None, false)
            .await?;
        if !result.violations.is_empty() {
            total_violations += result.violations.len() as i64;
        }
    }

    let resources_clean = total_resources - total_violations.min(total_resources);
    let duration_ms = start.elapsed().as_millis() as i64;

    db.complete_compliance_scan(
        &scan_id,
        total_resources,
        total_policies,
        total_violations,
        resources_clean,
        duration_ms,
    )
    .await?;

    tracing::info!(
        "Compliance scan {}: {} resources, {} policies, {} violations, {}ms",
        &scan_id[..8],
        total_resources,
        total_policies,
        total_violations,
        duration_ms,
    );

    db.get_compliance_scan(&scan_id).await
}
