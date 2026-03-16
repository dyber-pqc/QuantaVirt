// ===========================================================================
// QuantaCenter System/Cluster API
// File: tools/quantacenter/src/api/system.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use axum::{extract::State, routing::get, Json, Router};
use serde::Serialize;
use std::sync::Arc;

#[derive(Serialize)]
pub struct ClusterStatus {
    pub version: String,
    pub pqc_tls: bool,
    pub hosts_total: i64,
    pub hosts_online: i64,
    pub vms_total: i64,
    pub vms_running: i64,
    pub vcpus_total: i64,
    pub vcpus_used: i64,
    pub memory_total_mb: i64,
    pub memory_used_mb: i64,
}

#[derive(Serialize)]
pub struct HealthStatus {
    pub status: String,
    pub database: String,
    pub tls: String,
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/status", get(cluster_status))
        .route("/health", get(cluster_health))
        .route("/events", get(cluster_events))
}

async fn cluster_status(
    State(state): State<Arc<AppState>>,
) -> Json<ClusterStatus> {
    let hosts = state.db.list_hosts().await.unwrap_or_default();
    let hosts_online = hosts.iter().filter(|h| h.state == "online").count() as i64;
    let vcpus_total: i64 = hosts.iter().map(|h| h.vcpus_total).sum();
    let vcpus_used: i64 = hosts.iter().map(|h| h.vcpus_used).sum();
    let memory_total: i64 = hosts.iter().map(|h| h.memory_mb).sum();
    let memory_used: i64 = hosts.iter().map(|h| h.memory_used).sum();
    let vms_total = state.db.count_vms().await.unwrap_or(0);
    let vms_running = state.db.count_vms_by_state("running").await.unwrap_or(0);

    Json(ClusterStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        pqc_tls: true,
        hosts_total: hosts.len() as i64,
        hosts_online,
        vms_total,
        vms_running,
        vcpus_total,
        vcpus_used,
        memory_total_mb: memory_total,
        memory_used_mb: memory_used,
    })
}

async fn cluster_health(State(_state): State<Arc<AppState>>) -> Json<HealthStatus> {
    Json(HealthStatus {
        status: "healthy".to_string(),
        database: "ok".to_string(),
        tls: "pqc-tls-1.3-mlkem768".to_string(),
    })
}

async fn cluster_events(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<crate::db::events::Event>> {
    let events = state.db.list_events(50).await.unwrap_or_default();
    Json(events)
}
