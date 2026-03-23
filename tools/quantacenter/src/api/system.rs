// ===========================================================================
// QuantaCenter System/Cluster API
// File: tools/quantacenter/src/api/system.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{routing::get, Json, Router};
use serde::Serialize;
use std::collections::HashMap;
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
    /// Whether PQC-hybrid key exchange is active for this server.
    pub pqc_tls: bool,
    /// TLS key exchange algorithm in use (e.g. "x25519_mlkem768").
    pub tls_kex: String,
    /// Background service health: service name → alive.
    pub services: HashMap<String, bool>,
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/status", get(cluster_status))
        .route("/health", get(cluster_health))
        .route("/events", get(cluster_events))
}

async fn cluster_status(State(state): State<Arc<AppState>>) -> Json<ClusterStatus> {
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
        pqc_tls: state.pqc_tls_available,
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

async fn cluster_health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // 1. Test database connectivity
    let db_status = match state.db.client().await {
        Ok(client) => match client.simple_query("SELECT 1").await {
            Ok(_) => "ok".to_string(),
            Err(e) => format!("query_failed: {}", e),
        },
        Err(e) => format!("connection_failed: {}", e),
    };
    let db_ok = db_status == "ok";

    // 2. TLS status
    let tls = if state.tls_enabled {
        if state.pqc_tls_available {
            format!("pqc-tls-1.3-{}", state.tls_kex_algorithm)
        } else {
            "tls-1.3-standard".to_string()
        }
    } else {
        "disabled".to_string()
    };

    // 3. Background service health
    let services = state.service_registry.check_all();
    let services_ok = services.values().all(|&alive| alive);

    // Overall status
    let status = if db_ok && services_ok {
        "healthy"
    } else {
        "degraded"
    };

    let http_status = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        http_status,
        Json(HealthStatus {
            status: status.to_string(),
            database: db_status,
            tls,
            pqc_tls: state.pqc_tls_available,
            tls_kex: state.tls_kex_algorithm.clone(),
            services,
        }),
    )
}

async fn cluster_events(
    State(state): State<Arc<AppState>>,
    Query(page): Query<crate::db::pagination::PaginationParams>,
) -> Json<crate::db::pagination::PaginatedResponse<crate::db::events::Event>> {
    match state.db.list_events_paged(&page).await {
        Ok(result) => Json(result),
        Err(_) => Json(crate::db::pagination::PaginatedResponse::new(
            vec![],
            0,
            &page,
        )),
    }
}
