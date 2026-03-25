// ===========================================================================
// QuantaVirt Host Agent — API Router
// File: tools/quantavirt-agent/src/api.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Sets up the axum router with all agent endpoints.
// The agent serves:
//   GET /health                    — liveness probe
//   GET /api/v1/system/health      — resource report (consumed by QuantaCenter poller)
//   GET /api/v1/metrics            — detailed metrics snapshot (for 3B.4 observability)

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use crate::controller::{RegisterVmRequest, ResourceSummary, VmRecord};
use crate::health;
use crate::metrics;
use crate::state::AgentState;

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

/// GET /api/v1/metrics — Detailed metrics snapshot.
async fn metrics_endpoint(State(state): State<Arc<AgentState>>) -> Json<metrics::MetricsSnapshot> {
    Json(metrics::snapshot(&state.config.system))
}

/// GET /api/v1/vms — List all VMs on this host.
async fn list_vms(State(state): State<Arc<AgentState>>) -> Json<Vec<VmRecord>> {
    Json(state.vm_controller.list_vms())
}

/// POST /api/v1/vms — Register a new VM with this host's controller.
async fn register_vm(
    State(state): State<Arc<AgentState>>,
    Json(req): Json<RegisterVmRequest>,
) -> Result<(StatusCode, Json<VmRecord>), (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.register_vm(&req) {
        Ok(vm) => Ok((StatusCode::CREATED, Json(vm))),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse { error: e }),
        )),
    }
}

/// GET /api/v1/vms/:id — Get a single VM's state.
async fn get_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<Json<VmRecord>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.get_vm(&id) {
        Ok(vm) => Ok(Json(vm)),
        Err(e) => Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: e }))),
    }
}

/// POST /api/v1/vms/:id/start — Start a VM.
async fn start_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<Json<VmRecord>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.start_vm(&id).await {
        Ok(vm) => Ok(Json(vm)),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// POST /api/v1/vms/:id/stop — Stop a VM.
async fn stop_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<Json<VmRecord>, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.stop_vm(&id).await {
        Ok(vm) => Ok(Json(vm)),
        Err(e) => Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: e }))),
    }
}

/// DELETE /api/v1/vms/:id — Unregister a VM.
async fn unregister_vm(
    State(state): State<Arc<AgentState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.vm_controller.unregister_vm(&id) {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(e) => Err((StatusCode::NOT_FOUND, Json(ErrorResponse { error: e }))),
    }
}

/// GET /api/v1/vms/summary — Resource allocation summary.
async fn vm_summary(State(state): State<Arc<AgentState>>) -> Json<ResourceSummary> {
    Json(state.vm_controller.resource_summary())
}

/// Build the complete axum router.
pub fn router(state: Arc<AgentState>) -> Router {
    let vm_routes = Router::new()
        .route("/", get(list_vms).post(register_vm))
        .route("/summary", get(vm_summary))
        .route("/:id", get(get_vm).delete(unregister_vm))
        .route("/:id/status", get(get_vm))
        .route("/:id/start", post(start_vm))
        .route("/:id/stop", post(stop_vm));

    // Guest agent routes use their own state (Arc<GuestBridge>)
    let guest_routes = crate::guest::api::routes().with_state(state.guest_bridge.clone());

    let api = Router::new()
        .route("/system/health", get(health::system_health))
        .route("/metrics", get(metrics_endpoint))
        .nest("/vms", vm_routes)
        .nest("/guest", guest_routes);

    Router::new()
        .route("/health", get(health::health_check))
        .nest("/api/v1", api)
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn test_router_builds() {
        let config = Config::default_config();
        let state = Arc::new(AgentState::new(
            config,
            "test-node".to_string(),
            "https://localhost:8080".to_string(),
        ));
        let _router = router(state);
        // If it doesn't panic, the router is valid
    }
}
