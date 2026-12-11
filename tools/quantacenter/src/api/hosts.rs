// ===========================================================================
// QuantaCenter Host API
// File: tools/quantacenter/src/api/hosts.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::AppState;
use crate::api::auth::{require_role, Claims};
use crate::db::hosts::CreateHost;
use crate::db::pagination::PaginationParams;
use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", post(register_host).get(list_hosts))
        .route("/:id", get(get_host).delete(deregister_host))
        .route("/:id/maintenance", put(toggle_maintenance))
        .route("/:id/address", put(change_host_address))
}

/// Agent addresses as compared on heartbeats: trailing slashes ignored.
fn same_agent_address(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// Whether a heartbeat for an already registered host may be accepted.
/// Its address must be the registered one: every agent holds the shared
/// agent token, so a heartbeat is no proof of *which* host sent it, and
/// moving a host's address would send that host's VM operations, and its
/// VMs' disk passphrases sealed to whatever key the new address reports, to
/// whoever answers there. An admin moves a host with
/// PUT /api/v1/hosts/{id}/address.
fn heartbeat_address_allowed(registered: &str, reported: &str) -> bool {
    same_agent_address(registered, reported)
}

#[derive(Debug, Deserialize)]
pub struct ChangeAddressRequest {
    pub address: String,
}

/// PUT /api/v1/hosts/:id/address — move a registered host to a new agent
/// address (admin only).
async fn change_host_address(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
    Json(req): Json<ChangeAddressRequest>,
) -> Result<Json<crate::db::hosts::Host>, (StatusCode, Json<ErrorResponse>)> {
    let fail = |code: StatusCode, msg: String| (code, Json(ErrorResponse { error: msg }));
    require_role(&claims, "admin").map_err(|(code, _)| {
        fail(
            code,
            "Changing a host's address requires the admin role".into(),
        )
    })?;
    let address = req.address.trim().trim_end_matches('/').to_string();
    if !address.starts_with("https://") || address.len() <= "https://".len() {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "address must be the agent's https:// URL".into(),
        ));
    }
    let host = state
        .db
        .get_host(&id)
        .await
        .map_err(|_| fail(StatusCode::NOT_FOUND, format!("Host '{}' not found", id)))?;
    state
        .db
        .update_host_address(&id, &address)
        .await
        .map_err(|e| {
            fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("DB error: {}", e),
            )
        })?;
    let _ = state
        .db
        .insert_event(
            "host",
            &id,
            "address_changed",
            Some(&format!(
                "{} -> {} by {}",
                host.address, address, claims.username
            )),
        )
        .await;
    tracing::warn!(
        "Host {} ({}) moved from {} to {} by {}",
        host.name,
        id,
        host.address,
        address,
        claims.username
    );
    state.db.get_host(&id).await.map(Json).map_err(|e| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("DB error: {}", e),
        )
    })
}

async fn register_host(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateHost>,
) -> Result<(StatusCode, Json<crate::db::hosts::Host>), (StatusCode, Json<ErrorResponse>)> {
    // Check for duplicate name
    if let Ok(Some(_)) = state.db.get_host_by_name(&req.name).await {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: format!("Host '{}' already registered", req.name),
            }),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    match state.db.insert_host(&id, &req).await {
        Ok(host) => {
            let _ = state
                .db
                .insert_event("host", &id, "registered", Some(&req.address))
                .await;
            tracing::info!("Host registered: {} ({})", req.name, req.address);
            Ok((StatusCode::CREATED, Json(host)))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to register host: {}", e),
            }),
        )),
    }
}

async fn list_hosts(
    State(state): State<Arc<AppState>>,
    Query(page): Query<PaginationParams>,
) -> Json<crate::db::pagination::PaginatedResponse<crate::db::hosts::Host>> {
    match state.db.list_hosts_paged(&page).await {
        Ok(result) => Json(result),
        Err(_) => Json(crate::db::pagination::PaginatedResponse::new(
            vec![],
            0,
            &page,
        )),
    }
}

async fn get_host(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::hosts::Host>, (StatusCode, Json<ErrorResponse>)> {
    match state.db.get_host(&id).await {
        Ok(host) => Ok(Json(host)),
        Err(_) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Host '{}' not found", id),
            }),
        )),
    }
}

async fn deregister_host(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    match state.db.delete_host(&id).await {
        Ok(true) => {
            let _ = state
                .db
                .insert_event("host", &id, "deregistered", None)
                .await;
            tracing::info!("Host deregistered: {}", id);
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Host '{}' not found", id),
            }),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to deregister: {}", e),
            }),
        )),
    }
}

/// Heartbeat payload from Host Agent (POST /api/v1/hosts/heartbeat).
/// Auto-registers the host if not already known, or updates resources.
#[derive(Debug, Deserialize)]
pub struct HeartbeatRequest {
    pub node_name: String,
    pub address: String,
    #[serde(default)]
    pub vcpus_total: i64,
    #[serde(default)]
    pub vcpus_used: i64,
    #[serde(default)]
    pub memory_mb: i64,
    #[serde(default)]
    pub memory_used: i64,
    #[serde(default)]
    pub pqc_capable: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub vms_running: i64,
    #[serde(default)]
    pub uptime_secs: u64,
}

#[derive(Serialize)]
pub struct HeartbeatResponse {
    pub status: String,
    pub host_id: String,
}

/// Public heartbeat endpoint (no auth required — machine-to-machine).
pub async fn receive_heartbeat_public(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    body: Json<HeartbeatRequest>,
) -> Result<Json<HeartbeatResponse>, (StatusCode, Json<ErrorResponse>)> {
    // SECURITY: authenticate the agent with the shared token before accepting a
    // heartbeat. Heartbeats can auto-register a host and change its stored
    // address, so an unauthenticated one is an SSRF / host-hijack vector.
    let expected = match &state.agent_token {
        Some(t) => t.as_bytes(),
        None => {
            tracing::error!("agent token not configured; rejecting heartbeat");
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "server not configured for agent authentication".to_string(),
                }),
            ));
        }
    };
    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.as_bytes())
        .unwrap_or(&[]);
    // Constant-time comparison.
    let authed = provided.len() == expected.len()
        && provided
            .iter()
            .zip(expected.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    if !authed {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "unauthorized".to_string(),
            }),
        ));
    }
    receive_heartbeat(state, body).await
}

async fn receive_heartbeat(
    State(state): State<Arc<AppState>>,
    Json(req): Json<HeartbeatRequest>,
) -> Result<Json<HeartbeatResponse>, (StatusCode, Json<ErrorResponse>)> {
    // Check if host already exists by name
    let host_id = match state.db.get_host_by_name(&req.node_name).await {
        Ok(Some(host)) => {
            if !heartbeat_address_allowed(&host.address, &req.address) {
                tracing::warn!(
                    "Refused heartbeat for host {} ({}): it reports address {}, registered at {}",
                    req.node_name,
                    host.id,
                    req.address,
                    host.address
                );
                let _ = state
                    .db
                    .insert_event(
                        "host",
                        &host.id,
                        "heartbeat_refused",
                        Some(&format!(
                            "reported address {} differs from registered {}",
                            req.address, host.address
                        )),
                    )
                    .await;
                return Err((
                    StatusCode::CONFLICT,
                    Json(ErrorResponse {
                        error: format!(
                            "host '{}' is registered at {}; an admin must change its address \
                             (PUT /api/v1/hosts/{}/address)",
                            req.node_name, host.address, host.id
                        ),
                    }),
                ));
            }
            // Update existing host resources
            let _ = state
                .db
                .update_host_resources(
                    &host.id,
                    req.vcpus_total,
                    req.vcpus_used,
                    req.memory_mb,
                    req.memory_used,
                    req.pqc_capable,
                    req.version.as_deref(),
                )
                .await;
            tracing::debug!("Heartbeat from {} ({})", req.node_name, host.id);
            host.id
        }
        _ => {
            // Auto-register new host from heartbeat
            let id = uuid::Uuid::new_v4().to_string();
            let create_req = CreateHost {
                name: req.node_name.clone(),
                address: req.address.clone(),
                vcpus_total: Some(req.vcpus_total),
                memory_mb: Some(req.memory_mb),
                pqc_capable: Some(req.pqc_capable),
            };
            match state.db.insert_host(&id, &create_req).await {
                Ok(_host) => {
                    // Immediately update full resource info
                    let _ = state
                        .db
                        .update_host_resources(
                            &id,
                            req.vcpus_total,
                            req.vcpus_used,
                            req.memory_mb,
                            req.memory_used,
                            req.pqc_capable,
                            req.version.as_deref(),
                        )
                        .await;
                    let _ = state
                        .db
                        .insert_event(
                            "host",
                            &id,
                            "auto_registered",
                            Some(&format!("via heartbeat from {}", req.address)),
                        )
                        .await;
                    tracing::info!(
                        "Host auto-registered via heartbeat: {} ({})",
                        req.node_name,
                        id
                    );
                    id
                }
                Err(e) => {
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: format!("Failed to auto-register host: {}", e),
                        }),
                    ));
                }
            }
        }
    };

    Ok(Json(HeartbeatResponse {
        status: "ok".to_string(),
        host_id,
    }))
}

#[derive(Deserialize)]
pub struct MaintenanceRequest {
    pub enable: bool,
}

async fn toggle_maintenance(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<MaintenanceRequest>,
) -> Result<Json<crate::db::hosts::Host>, (StatusCode, Json<ErrorResponse>)> {
    let new_state = if req.enable { "maintenance" } else { "online" };
    match state.db.update_host_state(&id, new_state).await {
        Ok(()) => {
            let action = if req.enable {
                "entered_maintenance"
            } else {
                "exited_maintenance"
            };
            let _ = state.db.insert_event("host", &id, action, None).await;
            match state.db.get_host(&id).await {
                Ok(host) => Ok(Json(host)),
                Err(_) => Err((
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: format!("Host '{}' not found", id),
                    }),
                )),
            }
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to update state: {}", e),
            }),
        )),
    }
}

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    #[test]
    fn heartbeat_address_must_match() {
        assert!(heartbeat_address_allowed(
            "https://h1:8443",
            "https://h1:8443/"
        ));
        assert!(!heartbeat_address_allowed(
            "https://h1:8443",
            "https://evil:8443"
        ));
        assert!(!heartbeat_address_allowed(
            "https://h1:8443",
            "https://h1:8444"
        ));
    }

    fn claims(role: &str) -> Claims {
        Claims {
            sub: "u".into(),
            username: format!("test-{role}"),
            role: role.into(),
            exp: usize::MAX,
            iat: 0,
        }
    }

    fn beat(address: &str) -> HeartbeatRequest {
        HeartbeatRequest {
            node_name: "node-1".into(),
            address: address.into(),
            vcpus_total: 8,
            vcpus_used: 0,
            memory_mb: 1024,
            memory_used: 0,
            pqc_capable: true,
            version: None,
            vms_running: 0,
            uptime_secs: 0,
        }
    }

    #[tokio::test]
    async fn heartbeat_cannot_move_a_host_but_an_admin_can() {
        let db = Database::connect_test().await.unwrap();
        let state = Arc::new(AppState {
            db: db.clone(),
            auth_config: Default::default(),
            rate_limit_config: Default::default(),
            rate_limiter: crate::api::rate_limit::RateLimiter::new(Default::default()),
            vault_key: None,
            tls_enabled: false,
            pqc_tls_available: false,
            tls_kex_algorithm: String::new(),
            service_registry: Arc::new(crate::services::ServiceRegistry::new()),
            agent_http: crate::agent::client::AgentHttp::new(&Default::default()).unwrap(),
            agent_token: Some("t".into()),
        });

        // First heartbeat registers the host.
        let id = receive_heartbeat(State(state.clone()), Json(beat("https://node-1:8443")))
            .await
            .unwrap()
            .0
            .host_id;
        // Same address (trailing slash aside): accepted.
        assert!(
            receive_heartbeat(State(state.clone()), Json(beat("https://node-1:8443/")))
                .await
                .is_ok()
        );

        // Another holder of the shared token claims node-1 from elsewhere.
        let (code, _) = receive_heartbeat(State(state.clone()), Json(beat("https://evil:8443")))
            .await
            .err()
            .unwrap();
        assert_eq!(code, StatusCode::CONFLICT);
        assert_eq!(
            db.get_host(&id).await.unwrap().address,
            "https://node-1:8443"
        );

        // Operators cannot move it; admins can, and only to an https URL.
        let req = |a: &str| Json(ChangeAddressRequest { address: a.into() });
        let (code, _) = change_host_address(
            State(state.clone()),
            Extension(claims("operator")),
            Path(id.clone()),
            req("https://node-1b:8443"),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(code, StatusCode::FORBIDDEN);
        let (code, _) = change_host_address(
            State(state.clone()),
            Extension(claims("admin")),
            Path(id.clone()),
            req("http://node-1b:8443"),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let moved = change_host_address(
            State(state.clone()),
            Extension(claims("admin")),
            Path(id.clone()),
            req("https://node-1b:8443/"),
        )
        .await
        .unwrap();
        assert_eq!(moved.0.address, "https://node-1b:8443");

        // Now the new address is the accepted one.
        assert!(
            receive_heartbeat(State(state.clone()), Json(beat("https://node-1b:8443")))
                .await
                .is_ok()
        );
        assert!(
            receive_heartbeat(State(state.clone()), Json(beat("https://node-1:8443")))
                .await
                .is_err()
        );
    }
}
