// ===========================================================================
// QuantaCenter Prometheus Metrics Exporter
// File: tools/quantacenter/src/api/prometheus.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Exposes /metrics endpoint in Prometheus text exposition format.
// No authentication required — standard for metrics scraping.
// ===========================================================================

use super::AppState;
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use std::fmt::Write;
use std::sync::Arc;

/// GET /metrics — Prometheus text exposition format.
pub async fn metrics_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut output = String::with_capacity(4096);

    // --- Cluster info ---
    let _ = writeln!(
        output,
        "# HELP quantacenter_info QuantaCenter build info.\n\
         # TYPE quantacenter_info gauge\n\
         quantacenter_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );

    // --- Hosts ---
    let hosts = state.db.list_hosts().await.unwrap_or_default();
    let hosts_total = hosts.len() as i64;
    let hosts_online = hosts.iter().filter(|h| h.state == "online").count() as i64;
    let hosts_offline = hosts_total - hosts_online;
    let vcpus_total: i64 = hosts.iter().map(|h| h.vcpus_total).sum();
    let vcpus_used: i64 = hosts.iter().map(|h| h.vcpus_used).sum();
    let memory_total_mb: i64 = hosts.iter().map(|h| h.memory_mb).sum();
    let memory_used_mb: i64 = hosts.iter().map(|h| h.memory_used).sum();
    let pqc_hosts = hosts.iter().filter(|h| h.pqc_capable).count() as i64;

    let _ = write!(
        output,
        "\n# HELP quantacenter_hosts_total Total number of registered hosts.\n\
         # TYPE quantacenter_hosts_total gauge\n\
         quantacenter_hosts_total {hosts_total}\n\
         \n# HELP quantacenter_hosts_online Number of online hosts.\n\
         # TYPE quantacenter_hosts_online gauge\n\
         quantacenter_hosts_online {hosts_online}\n\
         \n# HELP quantacenter_hosts_offline Number of offline hosts.\n\
         # TYPE quantacenter_hosts_offline gauge\n\
         quantacenter_hosts_offline {hosts_offline}\n\
         \n# HELP quantacenter_hosts_pqc_capable Number of PQC-capable hosts.\n\
         # TYPE quantacenter_hosts_pqc_capable gauge\n\
         quantacenter_hosts_pqc_capable {pqc_hosts}\n"
    );

    // --- vCPUs ---
    let _ = write!(
        output,
        "\n# HELP quantacenter_vcpus_total Total vCPUs across all hosts.\n\
         # TYPE quantacenter_vcpus_total gauge\n\
         quantacenter_vcpus_total {vcpus_total}\n\
         \n# HELP quantacenter_vcpus_used Allocated vCPUs.\n\
         # TYPE quantacenter_vcpus_used gauge\n\
         quantacenter_vcpus_used {vcpus_used}\n"
    );

    // --- Memory ---
    let _ = write!(
        output,
        "\n# HELP quantacenter_memory_total_mb Total memory across all hosts (MB).\n\
         # TYPE quantacenter_memory_total_mb gauge\n\
         quantacenter_memory_total_mb {memory_total_mb}\n\
         \n# HELP quantacenter_memory_used_mb Allocated memory (MB).\n\
         # TYPE quantacenter_memory_used_mb gauge\n\
         quantacenter_memory_used_mb {memory_used_mb}\n"
    );

    // --- VMs ---
    let vms_total = state.db.count_vms().await.unwrap_or(0);
    let vms_running = state.db.count_vms_by_state("running").await.unwrap_or(0);
    let vms_stopped = state.db.count_vms_by_state("stopped").await.unwrap_or(0);

    let _ = write!(
        output,
        "\n# HELP quantacenter_vms_total Total number of VMs.\n\
         # TYPE quantacenter_vms_total gauge\n\
         quantacenter_vms_total {vms_total}\n\
         \n# HELP quantacenter_vms_running Number of running VMs.\n\
         # TYPE quantacenter_vms_running gauge\n\
         quantacenter_vms_running {vms_running}\n\
         \n# HELP quantacenter_vms_stopped Number of stopped VMs.\n\
         # TYPE quantacenter_vms_stopped gauge\n\
         quantacenter_vms_stopped {vms_stopped}\n"
    );

    // --- Disks ---
    let disks_total = state.db.count_disks().await.unwrap_or(0);
    // Note: storage_bytes requires summing across all disks — still fetched for now
    let disks = state.db.list_disks().await.unwrap_or_default();
    let storage_bytes: i64 = disks.iter().map(|d| d.size_bytes).sum();

    let _ = write!(
        output,
        "\n# HELP quantacenter_disks_total Total number of disks.\n\
         # TYPE quantacenter_disks_total gauge\n\
         quantacenter_disks_total {disks_total}\n\
         \n# HELP quantacenter_storage_bytes Total disk storage (bytes).\n\
         # TYPE quantacenter_storage_bytes gauge\n\
         quantacenter_storage_bytes {storage_bytes}\n"
    );

    // --- Images ---
    let images_total = state.db.count_images().await.unwrap_or(0);
    let _ = write!(
        output,
        "\n# HELP quantacenter_images_total Total number of images.\n\
         # TYPE quantacenter_images_total gauge\n\
         quantacenter_images_total {images_total}\n"
    );

    // --- Policy engine ---
    let policies_active = state.db.count_policies().await.unwrap_or(0);
    let violations = state.db.count_violations().await.unwrap_or(0);

    let _ = write!(
        output,
        "\n# HELP quantacenter_policies_active Number of active policies.\n\
         # TYPE quantacenter_policies_active gauge\n\
         quantacenter_policies_active {policies_active}\n\
         \n# HELP quantacenter_policy_violations_total Total recorded policy violations.\n\
         # TYPE quantacenter_policy_violations_total counter\n\
         quantacenter_policy_violations_total {violations}\n"
    );

    // --- Background services ---
    let services = state.service_registry.check_all();
    let _ = write!(
        output,
        "\n# HELP quantacenter_service_up Whether a background service is alive (1=up, 0=down).\n\
         # TYPE quantacenter_service_up gauge\n"
    );
    for (name, alive) in &services {
        let _ = writeln!(
            output,
            "quantacenter_service_up{{service=\"{}\"}} {}",
            name,
            if *alive { 1 } else { 0 }
        );
    }

    // Return with correct content type
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        output,
    )
}
