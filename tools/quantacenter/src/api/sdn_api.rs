// ===========================================================================
// QuantaCenter SDN API
// File: tools/quantacenter/src/api/sdn_api.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::hosts::ErrorResponse;
use crate::db::pagination::PaginationParams;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{delete, get},
    Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // Network management
        .route("/networks", get(list_networks).post(create_network))
        .route("/networks/:id", get(get_network).delete(delete_network))
        .route("/networks/:id/ips", get(get_used_ips))
        // Port management
        .route("/ports", get(list_ports).post(create_port))
        .route("/ports/:id", get(get_port).delete(delete_port))
        .route("/ports/network/:network_id", get(list_ports_for_network))
        // Security groups
        .route(
            "/security-groups",
            get(list_security_groups).post(create_security_group),
        )
        .route(
            "/security-groups/:id",
            get(get_security_group).delete(delete_security_group),
        )
        .route(
            "/security-groups/:id/rules",
            get(list_rules).post(create_rule),
        )
        // Rules (direct delete)
        .route("/rules/:id", delete(delete_rule))
        // Status
        .route("/status", get(sdn_status))
}

// --- Request types ---

#[derive(Deserialize)]
struct CreateNetworkRequest {
    name: String,
    vni: i64,
    subnet: String,
    gateway: Option<String>,
    dhcp_start: Option<String>,
    dhcp_end: Option<String>,
}

#[derive(Deserialize)]
struct CreatePortRequest {
    network_id: String,
    vm_id: String,
    mac: String,
    ip: Option<String>,
    host_id: String,
}

#[derive(Deserialize)]
struct CreateSecurityGroupRequest {
    name: String,
    network_id: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
struct CreateRuleRequest {
    direction: String,
    protocol: Option<String>,
    port_min: Option<i64>,
    port_max: Option<i64>,
    action: String,
    #[serde(default = "default_priority")]
    priority: i64,
}

fn default_priority() -> i64 {
    500
}

// --- Network handlers ---

async fn list_networks(
    State(state): State<Arc<AppState>>,
    Query(page): Query<PaginationParams>,
) -> Result<
    Json<crate::db::pagination::PaginatedResponse<crate::sdn::network_manager::SdnNetwork>>,
    (StatusCode, Json<ErrorResponse>),
> {
    state
        .db
        .list_sdn_networks_paged(&page)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to list networks: {}", e),
                }),
            )
        })
}

async fn create_network(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateNetworkRequest>,
) -> Result<
    (StatusCode, Json<crate::sdn::network_manager::SdnNetwork>),
    (StatusCode, Json<ErrorResponse>),
> {
    let net = state
        .db
        .insert_sdn_network(
            &req.name,
            req.vni,
            &req.subnet,
            req.gateway.as_deref(),
            req.dhcp_start.as_deref(),
            req.dhcp_end.as_deref(),
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to create network: {}", e),
                }),
            )
        })?;

    let _ = state
        .db
        .insert_event("sdn", &net.id, "network_created", Some(&req.name))
        .await;
    Ok((StatusCode::CREATED, Json(net)))
}

async fn get_network(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::sdn::network_manager::SdnNetwork>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_sdn_network(&id).await.map(Json).map_err(|e| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Network not found: {}", e),
            }),
        )
    })
}

async fn delete_network(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let deleted = state.db.delete_sdn_network(&id).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to delete network: {}", e),
            }),
        )
    })?;

    if deleted {
        let _ = state
            .db
            .insert_event("sdn", &id, "network_deleted", None)
            .await;
        Ok(Json(serde_json::json!({"deleted": true})))
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Network not found".into(),
            }),
        ))
    }
}

async fn get_used_ips(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Vec<String>>, (StatusCode, Json<ErrorResponse>)> {
    state
        .db
        .get_used_ips_for_network(&id)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to get IPs: {}", e),
                }),
            )
        })
}

// --- Port handlers ---

async fn list_ports(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::sdn::network_manager::SdnPort>>, (StatusCode, Json<ErrorResponse>)> {
    state.db.list_sdn_ports().await.map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to list ports: {}", e),
            }),
        )
    })
}

async fn create_port(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreatePortRequest>,
) -> Result<
    (StatusCode, Json<crate::sdn::network_manager::SdnPort>),
    (StatusCode, Json<ErrorResponse>),
> {
    let port = state
        .db
        .insert_sdn_port(
            &req.network_id,
            &req.vm_id,
            &req.mac,
            req.ip.as_deref(),
            &req.host_id,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to create port: {}", e),
                }),
            )
        })?;

    let _ = state
        .db
        .insert_event("sdn", &port.id, "port_created", Some(&req.vm_id))
        .await;
    Ok((StatusCode::CREATED, Json(port)))
}

async fn get_port(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::sdn::network_manager::SdnPort>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_sdn_port(&id).await.map(Json).map_err(|e| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Port not found: {}", e),
            }),
        )
    })
}

async fn delete_port(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let deleted = state.db.delete_sdn_port(&id).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to delete port: {}", e),
            }),
        )
    })?;

    if deleted {
        let _ = state
            .db
            .insert_event("sdn", &id, "port_deleted", None)
            .await;
        Ok(Json(serde_json::json!({"deleted": true})))
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Port not found".into(),
            }),
        ))
    }
}

async fn list_ports_for_network(
    State(state): State<Arc<AppState>>,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<crate::sdn::network_manager::SdnPort>>, (StatusCode, Json<ErrorResponse>)> {
    state
        .db
        .list_sdn_ports_for_network(&network_id)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to list ports: {}", e),
                }),
            )
        })
}

// --- Security Group handlers ---

async fn list_security_groups(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<crate::sdn::network_manager::SecurityGroup>>, (StatusCode, Json<ErrorResponse>)>
{
    state
        .db
        .list_security_groups()
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to list security groups: {}", e),
                }),
            )
        })
}

async fn create_security_group(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateSecurityGroupRequest>,
) -> Result<
    (StatusCode, Json<crate::sdn::network_manager::SecurityGroup>),
    (StatusCode, Json<ErrorResponse>),
> {
    let sg = state
        .db
        .insert_security_group(&req.name, &req.network_id, &req.description)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to create security group: {}", e),
                }),
            )
        })?;

    let _ = state
        .db
        .insert_event("sdn", &sg.id, "sg_created", Some(&req.name))
        .await;
    Ok((StatusCode::CREATED, Json(sg)))
}

async fn get_security_group(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::sdn::network_manager::SecurityGroup>, (StatusCode, Json<ErrorResponse>)> {
    state
        .db
        .get_security_group(&id)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: format!("Security group not found: {}", e),
                }),
            )
        })
}

async fn delete_security_group(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let deleted = state.db.delete_security_group(&id).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to delete security group: {}", e),
            }),
        )
    })?;

    if deleted {
        let _ = state.db.insert_event("sdn", &id, "sg_deleted", None).await;
        Ok(Json(serde_json::json!({"deleted": true})))
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Security group not found".into(),
            }),
        ))
    }
}

// --- Rule handlers ---

async fn list_rules(
    State(state): State<Arc<AppState>>,
    Path(sg_id): Path<String>,
) -> Result<Json<Vec<crate::sdn::network_manager::FirewallRule>>, (StatusCode, Json<ErrorResponse>)>
{
    state
        .db
        .list_firewall_rules_for_sg(&sg_id)
        .await
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to list rules: {}", e),
                }),
            )
        })
}

async fn create_rule(
    State(state): State<Arc<AppState>>,
    Path(sg_id): Path<String>,
    Json(req): Json<CreateRuleRequest>,
) -> Result<
    (StatusCode, Json<crate::sdn::network_manager::FirewallRule>),
    (StatusCode, Json<ErrorResponse>),
> {
    let rule = state
        .db
        .insert_firewall_rule(
            &sg_id,
            &req.direction,
            req.protocol.as_deref(),
            req.port_min,
            req.port_max,
            &req.action,
            req.priority,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: format!("Failed to create rule: {}", e),
                }),
            )
        })?;

    let _ = state
        .db
        .insert_event("sdn", &rule.id, "rule_created", Some(&sg_id))
        .await;
    Ok((StatusCode::CREATED, Json(rule)))
}

async fn delete_rule(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let deleted = state.db.delete_firewall_rule(&id).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to delete rule: {}", e),
            }),
        )
    })?;

    if deleted {
        Ok(Json(serde_json::json!({"deleted": true})))
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Rule not found".into(),
            }),
        ))
    }
}

// --- Status ---

async fn sdn_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::sdn::SdnStatus>, (StatusCode, Json<ErrorResponse>)> {
    state.db.get_sdn_status().await.map(Json).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to get SDN status: {}", e),
            }),
        )
    })
}
