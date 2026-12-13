// ===========================================================================
// QuantaCenter HA API
// File: tools/quantacenter/src/api/ha.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/status", get(ha_status))
        .route("/events", get(ha_events))
        .route("/simulate/:host_id", post(simulate_failover))
        .route("/hosts/:host_id/confirm-fenced", post(confirm_fenced))
        .route("/vms/:vm_id", put(set_vm_ha).get(get_vm_ha))
}

type ApiError = (StatusCode, Json<ErrorResponse>);

fn err(code: StatusCode, msg: impl Into<String>) -> ApiError {
    (code, Json(ErrorResponse { error: msg.into() }))
}

#[derive(Serialize)]
struct HaStatusResponse {
    enabled: bool,
    hosts_protected: i64,
    vms_protected: i64,
    hosts_faulted: i64,
    hosts_fenced: i64,
    /// Quorum, membership and fencing as the HA monitor last saw them.
    cluster: crate::ha::HaView,
    lease_ttl_secs: u64,
    fence_command: bool,
}

async fn ha_status(State(state): State<Arc<AppState>>) -> Json<HaStatusResponse> {
    let hosts = state.db.list_hosts().await.unwrap_or_default();
    let hosts_protected = hosts.iter().filter(|h| h.state == "online").count() as i64;
    let hosts_faulted = hosts
        .iter()
        .filter(|h| h.state == "faulted" || h.state == "fencing")
        .count() as i64;
    let hosts_fenced = hosts.iter().filter(|h| h.state == "fenced").count() as i64;
    let vms_protected = state.db.count_ha_vms().await.unwrap_or(0);
    let mut cluster = state
        .ha_view
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    cluster.enabled = state.ha.enabled;

    Json(HaStatusResponse {
        enabled: state.ha.enabled,
        hosts_protected,
        vms_protected,
        hosts_faulted,
        hosts_fenced,
        cluster,
        lease_ttl_secs: state.ha.lease_ttl_secs,
        fence_command: state.ha.fence_command.is_some(),
    })
}

async fn ha_events(State(state): State<Arc<AppState>>) -> Json<Vec<crate::db::ha::HaEvent>> {
    let events = state.db.list_ha_events(50).await.unwrap_or_default();
    Json(events)
}

#[derive(Deserialize)]
struct SetHaRequest {
    enabled: bool,
    #[serde(default)]
    priority: i64,
    /// HA VMs in the same group are never placed on one host by HA restart
    /// or evacuation. Absent: unchanged; empty string: no group.
    #[serde(default)]
    anti_affinity_group: Option<String>,
}

fn valid_group(g: &str) -> bool {
    !g.is_empty()
        && g.len() <= 64
        && g.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

async fn set_vm_ha(
    State(state): State<Arc<AppState>>,
    Path(vm_id): Path<String>,
    Json(req): Json<SetHaRequest>,
) -> Result<Json<crate::db::ha::HaPolicy>, ApiError> {
    state
        .db
        .get_vm(&vm_id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, format!("VM '{}' not found", vm_id)))?;
    if let Some(g) = req.anti_affinity_group.as_deref() {
        if !g.is_empty() && !valid_group(g) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "anti_affinity_group: 1-64 characters of A-Z a-z 0-9 - _ .",
            ));
        }
    }

    state
        .db
        .set_vm_ha_enabled(&vm_id, req.enabled, req.priority)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to set HA: {}", e),
            )
        })?;
    if let Some(g) = req.anti_affinity_group.as_deref() {
        state
            .db
            .set_vm_anti_affinity(&vm_id, (!g.is_empty()).then_some(g))
            .await
            .map_err(|e| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to set anti-affinity group: {}", e),
                )
            })?;
    }

    let policy = state
        .db
        .get_vm_ha_policy(&vm_id)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to get HA policy: {}", e),
            )
        })?
        .unwrap_or(crate::db::ha::HaPolicy {
            vm_id: vm_id.clone(),
            enabled: req.enabled,
            priority: req.priority,
            restart_order: 0,
            anti_affinity_group: None,
        });

    let _ = state
        .db
        .insert_event(
            "vm",
            &vm_id,
            if req.enabled {
                "ha_enabled"
            } else {
                "ha_disabled"
            },
            Some(&format!(
                "priority={} anti_affinity_group={}",
                policy.priority,
                policy.anti_affinity_group.as_deref().unwrap_or("-")
            )),
        )
        .await;
    // The VM's host must learn at once that it guards it.
    state.ha_kick.notify_one();

    Ok(Json(policy))
}

async fn get_vm_ha(
    State(state): State<Arc<AppState>>,
    Path(vm_id): Path<String>,
) -> Result<Json<crate::db::ha::HaPolicy>, ApiError> {
    let policy = state
        .db
        .get_vm_ha_policy(&vm_id)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)))?
        .unwrap_or(crate::db::ha::HaPolicy {
            vm_id: vm_id.clone(),
            enabled: false,
            priority: 0,
            restart_order: 0,
            anti_affinity_group: None,
        });

    Ok(Json(policy))
}

async fn simulate_failover(
    State(state): State<Arc<AppState>>,
    Path(host_id): Path<String>,
) -> Result<Json<crate::ha::recovery::RecoverySummary>, ApiError> {
    crate::ha::recovery::simulate_failover(&state.db, &host_id)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Simulation failed: {}", e),
            )
        })
        .map(Json)
}

/// POST /api/v1/ha/hosts/:host_id/confirm-fenced — an admin states that a
/// faulted host is powered off, so its HA VMs may restart elsewhere.
async fn confirm_fenced(
    State(state): State<Arc<AppState>>,
    Path(host_id): Path<String>,
) -> Result<Json<crate::db::hosts::Host>, ApiError> {
    state.db.get_host(&host_id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            format!("Host '{}' not found", host_id),
        )
    })?;
    crate::ha::fence::manual_fence_confirm(&state, &host_id)
        .await
        .map(Json)
        .map_err(|e| err(StatusCode::CONFLICT, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_affinity_group_names() {
        assert!(valid_group("db"));
        assert!(valid_group("web-tier_2.prod"));
        assert!(!valid_group(""));
        assert!(!valid_group("has space"));
        assert!(!valid_group(&"x".repeat(65)));
    }
}
