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
        .route("/:id/evacuate", post(evacuate_host))
        .route("/:id/address", put(change_host_address))
        .route(
            "/:id/agent-credentials",
            get(get_agent_credentials).put(set_agent_credentials),
        )
}

/// Shortest per-host agent token accepted.
const MIN_AGENT_TOKEN_LEN: usize = 32;

#[derive(Debug, Deserialize)]
pub struct AgentCredentialsRequest {
    /// This host's own agent token (its agent's `[auth] token`). Absent or
    /// null: none, so the shared `[agent] token` is used.
    #[serde(default)]
    pub agent_token: Option<String>,
    /// SHA-256 fingerprint of the agent's TLS certificate (the agent logs
    /// it at startup). Absent or null: verify with `[agent] ca_cert`.
    #[serde(default)]
    pub tls_pin: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AgentCredentialsStatus {
    pub host_id: String,
    pub has_agent_token: bool,
    pub tls_pin: Option<String>,
}

/// GET /api/v1/hosts/:id/agent-credentials — whether the host has its own
/// agent token (never the token itself) and its TLS pin (admin only).
async fn get_agent_credentials(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<AgentCredentialsStatus>, (StatusCode, Json<ErrorResponse>)> {
    let fail = |code: StatusCode, msg: String| (code, Json(ErrorResponse { error: msg }));
    require_role(&claims, "admin")
        .map_err(|(code, _)| fail(code, "Host agent credentials require the admin role".into()))?;
    match state.db.get_host_agent_credentials(&id).await {
        Ok(Some(c)) => Ok(Json(AgentCredentialsStatus {
            host_id: id,
            has_agent_token: c.agent_token.is_some(),
            tls_pin: c.tls_pin,
        })),
        Ok(None) => Err(fail(
            StatusCode::NOT_FOUND,
            format!("Host '{}' not found", id),
        )),
        Err(e) => Err(fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("DB error: {}", e),
        )),
    }
}

/// PUT /api/v1/hosts/:id/agent-credentials — set this host's own agent token
/// and TLS certificate pin (admin only). Both are replaced: omit one to
/// clear it.
async fn set_agent_credentials(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
    Json(req): Json<AgentCredentialsRequest>,
) -> Result<Json<AgentCredentialsStatus>, (StatusCode, Json<ErrorResponse>)> {
    let fail = |code: StatusCode, msg: String| (code, Json(ErrorResponse { error: msg }));
    require_role(&claims, "admin")
        .map_err(|(code, _)| fail(code, "Host agent credentials require the admin role".into()))?;
    let token = match req.agent_token.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(t) if t.len() < MIN_AGENT_TOKEN_LEN || t.chars().any(char::is_whitespace) => {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                format!(
                    "agent_token must be at least {MIN_AGENT_TOKEN_LEN} characters with no spaces \
                     (e.g. openssl rand -hex 32)"
                ),
            ))
        }
        Some(t) => Some(t.to_string()),
    };
    let pin = match req.tls_pin.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(p) => Some(quantavirt_tls::format_fingerprint(
            &quantavirt_tls::parse_fingerprint(p).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?,
        )),
    };
    match state
        .db
        .set_host_agent_credentials(&id, token.as_deref(), pin.as_deref())
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return Err(fail(
                StatusCode::NOT_FOUND,
                format!("Host '{}' not found", id),
            ))
        }
        Err(e) => {
            return Err(fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("DB error: {}", e),
            ))
        }
    }
    state.agent_http.refresh_hosts(&state.db).await;
    let _ = state
        .db
        .insert_event(
            "host",
            &id,
            "agent_credentials_changed",
            Some(&format!(
                "own token: {}, TLS pin: {}, by {}",
                if token.is_some() { "set" } else { "none" },
                pin.as_deref().unwrap_or("none"),
                claims.username
            )),
        )
        .await;
    tracing::warn!(
        "Agent credentials of host {} changed by {} (own token: {}, pin: {})",
        id,
        claims.username,
        token.is_some(),
        pin.as_deref().unwrap_or("none")
    );
    Ok(Json(AgentCredentialsStatus {
        host_id: id,
        has_agent_token: token.is_some(),
        tls_pin: pin,
    }))
}

/// Constant-time equality for tokens.
fn token_matches(provided: &[u8], expected: &[u8]) -> bool {
    provided.len() == expected.len()
        && provided
            .iter()
            .zip(expected.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// Agent addresses as compared on heartbeats: trailing slashes ignored.
fn same_agent_address(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// A host agent address as stored: an https:// URL with a host part,
/// without a trailing slash. QuantaCenter sends the agent token to this
/// address, so plain http (token in cleartext) is refused.
fn agent_address(raw: &str) -> Option<String> {
    let address = raw.trim().trim_end_matches('/');
    let rest = address.strip_prefix("https://")?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains(char::is_whitespace) || authority.contains('@') {
        return None;
    }
    Some(address.to_string())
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
    let address = agent_address(&req.address).ok_or_else(|| {
        fail(
            StatusCode::BAD_REQUEST,
            "address must be the agent's https:// URL".into(),
        )
    })?;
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
    // Per-host credentials follow the host to its new address.
    state.agent_http.refresh_hosts(&state.db).await;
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

/// POST /api/v1/hosts — add a host (admin only). QuantaCenter sends the
/// agent token, VM operations and disk passphrases to the address given,
/// so adding a host is as sensitive as moving one.
async fn register_host(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(mut req): Json<CreateHost>,
) -> Result<(StatusCode, Json<crate::db::hosts::Host>), (StatusCode, Json<ErrorResponse>)> {
    let fail = |code: StatusCode, msg: String| (code, Json(ErrorResponse { error: msg }));
    require_role(&claims, "admin")
        .map_err(|(code, _)| fail(code, "Adding a host requires the admin role".into()))?;
    req.name = req.name.trim().to_string();
    if req.name.is_empty() {
        return Err(fail(StatusCode::BAD_REQUEST, "name is required".into()));
    }
    req.address = agent_address(&req.address).ok_or_else(|| {
        fail(
            StatusCode::BAD_REQUEST,
            "address must be the agent's https:// URL".into(),
        )
    })?;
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
    // SECURITY: authenticate the agent before accepting a heartbeat.
    // Heartbeats can auto-register a host, so an unauthenticated one is an
    // SSRF / host-hijack vector. A host with its own agent token
    // (hosts.agent_token) is only accepted with that token; other hosts, and
    // new ones registering, with the shared [agent] token.
    let own = match state.db.get_host_agent_token_by_name(&body.node_name).await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("heartbeat: cannot look up host credentials: {e:#}");
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "cannot verify the agent right now".to_string(),
                }),
            ));
        }
    };
    let expected = match (own.as_deref(), state.agent_token.as_deref()) {
        (Some(t), _) | (None, Some(t)) => t.as_bytes(),
        (None, None) => {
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
    if !token_matches(provided, expected) {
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
        Err(e) => {
            tracing::error!("heartbeat: cannot look up host {}: {e:#}", req.node_name);
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "cannot look up the host right now".to_string(),
                }),
            ));
        }
        Ok(None) if !state.agent_auto_register => {
            // The shared token must not be enough to add a host: QuantaCenter
            // would send it VMs, disk passphrases and that token.
            tracing::warn!(
                "Refused heartbeat from unregistered host {} ({}): auto-registration is off; \
                 an admin adds hosts with POST /api/v1/hosts",
                req.node_name,
                req.address
            );
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: format!(
                        "host '{}' is not registered; an admin must add it \
                         (POST /api/v1/hosts)",
                        req.node_name
                    ),
                }),
            ));
        }
        Ok(None) => {
            // Auto-register new host from heartbeat ([agent] auto_register).
            let Some(address) = agent_address(&req.address) else {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: "address must be the agent's https:// URL".to_string(),
                    }),
                ));
            };
            let id = uuid::Uuid::new_v4().to_string();
            let create_req = CreateHost {
                name: req.node_name.clone(),
                address,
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
    let host = state.db.get_host(&id).await.map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Host '{}' not found", id),
            }),
        )
    })?;
    // Maintenance never ends a failure: a faulted, fencing or fenced host
    // stays so until HA is done with it.
    let (from, to): (&[&str], &str) = if req.enable {
        (MAINTENANCE_FROM, "maintenance")
    } else {
        (&["maintenance"], "online")
    };
    let changed = state.db.cas_host_state(&id, from, to).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Failed to update state: {}", e),
            }),
        )
    })?;
    if !changed && host.state != to {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: format!("Host '{}' is {}; cannot set it {}", id, host.state, to),
            }),
        ));
    }
    if changed {
        let action = if req.enable {
            "entered_maintenance"
        } else {
            "exited_maintenance"
        };
        let _ = state.db.insert_event("host", &id, action, None).await;
    }
    state.db.get_host(&id).await.map(Json).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("Host '{}' not found", id),
            }),
        )
    })
}

/// Host states from which a host may enter maintenance (or be evacuated).
const MAINTENANCE_FROM: &[&str] = &["online", "suspect", "offline", "registering", "maintenance"];

#[derive(Debug, Default, Deserialize)]
pub struct EvacuateRequest {
    /// Migration settings for the VMs moved (unset: [migration]).
    #[serde(flatten)]
    pub options: crate::migration::MigrateOptions,
}

#[derive(Debug, Serialize)]
pub struct Unplaced {
    pub vm_id: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct EvacuateResponse {
    pub host_id: String,
    pub state: String,
    /// Live migrations of the running VMs (queued; follow them under
    /// /api/v1/migrations/:id).
    pub migrations: Vec<crate::db::events::MigrationRecord>,
    /// Stopped VMs reassigned to another host.
    pub reassigned: Vec<Unplaced>,
    /// VMs left on the host, and why.
    pub unplaced: Vec<Unplaced>,
}

/// POST /api/v1/hosts/:id/evacuate — put the host in maintenance and move
/// its VMs away: running VMs by live migration (concurrency and bandwidth
/// per [migration]), stopped VMs by reassignment. Placement honours
/// capacity and HA anti-affinity groups.
async fn evacuate_host(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<EvacuateRequest>>,
) -> Result<Json<EvacuateResponse>, (StatusCode, Json<ErrorResponse>)> {
    let fail = |code: StatusCode, msg: String| (code, Json(ErrorResponse { error: msg }));
    let options = body.map(|b| b.0.options).unwrap_or_default();
    options
        .validate()
        .map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    let host = state
        .db
        .get_host(&id)
        .await
        .map_err(|_| fail(StatusCode::NOT_FOUND, format!("Host '{}' not found", id)))?;
    let ok = state
        .db
        .cas_host_state(&id, MAINTENANCE_FROM, "maintenance")
        .await
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !ok {
        return Err(fail(
            StatusCode::CONFLICT,
            format!(
                "Host '{}' is {}; HA handles its VMs, it cannot be evacuated",
                id, host.state
            ),
        ));
    }
    let internal = |e: anyhow::Error| fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    let hosts = state.db.list_hosts().await.map_err(internal)?;
    let vms = state.db.list_vms().await.map_err(internal)?;
    let policies = state.db.list_ha_policies().await.map_err(internal)?;
    let migrating: std::collections::HashSet<String> = state
        .db
        .list_active_migrations()
        .await
        .map_err(internal)?
        .into_iter()
        .map(|m| m.vm_id)
        .collect();

    let mut unplaced = Vec::new();
    let (mut running, mut stopped) = (Vec::new(), Vec::new());
    for vm in vms
        .iter()
        .filter(|v| v.host_id.as_deref() == Some(id.as_str()))
    {
        if migrating.contains(&vm.id) {
            unplaced.push(Unplaced {
                vm_id: vm.id.clone(),
                reason: "a migration of this VM is already under way".into(),
            });
        } else if let Some(why) = vm.bound_to_host() {
            unplaced.push(Unplaced {
                vm_id: vm.id.clone(),
                reason: why.into(),
            });
        } else if vm.state == "running" {
            running.push(vm);
        } else if vm.state == "stopped" {
            stopped.push(vm);
        } else {
            unplaced.push(Unplaced {
                vm_id: vm.id.clone(),
                reason: format!("VM is {}", vm.state),
            });
        }
    }

    use crate::ha::recovery::{capacities, demand};
    use crate::scheduler::placement::plan;
    let caps = capacities(&hosts, &vms, &policies, |h| {
        h.state == "online" && h.id != id
    });
    let find_host = |hid: &str| hosts.iter().find(|h| h.id == hid).cloned();

    let mut migrations = Vec::new();
    let demands: Vec<_> = running.iter().map(|v| demand(v, &policies)).collect();
    for p in plan(&caps, &demands) {
        let vm = running.iter().find(|v| v.id == p.vm_id).copied();
        match (vm, p.host_id.as_deref().and_then(find_host)) {
            (Some(vm), Some(dst)) => match state
                .migrations
                .submit(
                    state.clone(),
                    vm.clone(),
                    host.clone(),
                    dst,
                    options.clone(),
                    "evacuation",
                )
                .await
            {
                Ok(rec) => migrations.push(rec),
                Err(e) => unplaced.push(Unplaced {
                    vm_id: p.vm_id,
                    reason: format!("migration not queued: {e}"),
                }),
            },
            _ => unplaced.push(Unplaced {
                vm_id: p.vm_id,
                reason: p.reason.unwrap_or_else(|| "no host can take it".into()),
            }),
        }
    }

    // Stopped VMs use no resources; place them as if all ran.
    let mut reassigned = Vec::new();
    let demands: Vec<_> = stopped.iter().map(|v| demand(v, &policies)).collect();
    for p in plan(&caps, &demands) {
        let Some(dst) = p.host_id.clone() else {
            unplaced.push(Unplaced {
                vm_id: p.vm_id,
                reason: p.reason.unwrap_or_else(|| "no host can take it".into()),
            });
            continue;
        };
        if state
            .db
            .cas_vm_host(&p.vm_id, &id, "stopped", &dst)
            .await
            .unwrap_or(false)
        {
            let _ = state
                .agent_http
                .delete(format!("{}/api/v1/vms/{}", host.address, p.vm_id))
                .send()
                .await;
            let _ = state
                .db
                .insert_event(
                    "vm",
                    &p.vm_id,
                    "reassigned",
                    Some(&format!("{} -> {} (evacuation)", id, dst)),
                )
                .await;
            reassigned.push(Unplaced {
                vm_id: p.vm_id,
                reason: dst,
            });
        }
    }

    let msg = format!(
        "evacuating host {}: {} migrations, {} stopped VMs reassigned, {} left",
        host.name,
        migrations.len(),
        reassigned.len(),
        unplaced.len()
    );
    tracing::info!("{msg}");
    let _ = state
        .db
        .insert_event("host", &id, "evacuation_started", Some(&msg))
        .await;
    state.ha_kick.notify_one();
    Ok(Json(EvacuateResponse {
        host_id: id,
        state: "maintenance".into(),
        migrations,
        reassigned,
        unplaced,
    }))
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

    fn test_state(db: &Database, token: &str, auto_register: bool) -> Arc<AppState> {
        Arc::new(AppState {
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
            agent_token: Some(token.into()),
            agent_auto_register: auto_register,
            restore_jobs: Default::default(),
            migrations: Arc::new(crate::migration::MigrationManager::new(Default::default())),
            ha: Default::default(),
            ha_kick: Default::default(),
            ha_view: Default::default(),
        })
    }

    fn new_host(name: &str, address: &str) -> Json<CreateHost> {
        Json(CreateHost {
            name: name.into(),
            address: address.into(),
            vcpus_total: Some(8),
            memory_mb: Some(1024),
            pqc_capable: Some(true),
        })
    }

    #[test]
    fn agent_address_is_https_only() {
        assert_eq!(
            agent_address(" https://h1:8443/ ").as_deref(),
            Some("https://h1:8443")
        );
        for bad in [
            "http://h1:8443",
            "https://",
            "https:///x",
            "https://u:p@h1:8443",
            "h1:8443",
            "ftp://h1",
        ] {
            assert_eq!(agent_address(bad), None, "{bad}");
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
        let state = test_state(&db, "t", true);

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

    #[tokio::test]
    async fn host_with_own_token_rejects_the_shared_one() {
        let db = Database::connect_test().await.unwrap();
        let state = test_state(&db, "shared-token", false);
        let bearer = |t: &str| {
            let mut h = HeaderMap::new();
            h.insert(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {t}").parse().unwrap(),
            );
            h
        };
        let send = |t: &'static str| {
            let state = state.clone();
            async move {
                receive_heartbeat_public(State(state), bearer(t), Json(beat("https://node-1:8443")))
                    .await
            }
        };

        // An admin adds node-1; its agent then heartbeats with the shared token.
        let id = register_host(
            State(state.clone()),
            Extension(claims("admin")),
            new_host("node-1", "https://node-1:8443"),
        )
        .await
        .unwrap()
        .1
         .0
        .id;
        assert_eq!(send("shared-token").await.unwrap().0.host_id, id);
        assert_eq!(
            send("wrong").await.err().unwrap().0,
            StatusCode::UNAUTHORIZED
        );

        let own = "0123456789abcdef0123456789abcdef-node-1";
        let set = |role: &str, token: Option<&str>, pin: Option<&str>| {
            set_agent_credentials(
                State(state.clone()),
                Extension(claims(role)),
                Path(id.clone()),
                Json(AgentCredentialsRequest {
                    agent_token: token.map(Into::into),
                    tls_pin: pin.map(Into::into),
                }),
            )
        };
        assert_eq!(
            set("operator", Some(own), None).await.err().unwrap().0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            set("admin", Some("short"), None).await.err().unwrap().0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            set("admin", Some(own), Some("nope")).await.err().unwrap().0,
            StatusCode::BAD_REQUEST
        );
        let pin = "ab".repeat(32);
        let status = set("admin", Some(own), Some(&pin)).await.unwrap().0;
        assert!(status.has_agent_token);
        assert_eq!(status.tls_pin.as_deref(), Some(&*["AB"; 32].join(":")));

        // The shared token no longer speaks for node-1; its own token does.
        assert_eq!(
            send("shared-token").await.err().unwrap().0,
            StatusCode::UNAUTHORIZED
        );
        let own_headers = bearer(own);
        assert!(receive_heartbeat_public(
            State(state.clone()),
            own_headers,
            Json(beat("https://node-1:8443"))
        )
        .await
        .is_ok());
        // Auto-registration is off: the shared token cannot add node-2.
        let mut b = beat("https://node-2:8443");
        b.node_name = "node-2".into();
        assert_eq!(
            receive_heartbeat_public(State(state.clone()), bearer("shared-token"), Json(b))
                .await
                .err()
                .unwrap()
                .0,
            StatusCode::FORBIDDEN
        );
        assert!(db.get_host_by_name("node-2").await.unwrap().is_none());

        // GET reports the token's presence, never its value.
        let got = get_agent_credentials(
            State(state.clone()),
            Extension(claims("admin")),
            Path(id.clone()),
        )
        .await
        .unwrap()
        .0;
        assert!(got.has_agent_token);
        assert!(!serde_json::to_string(&got).unwrap().contains(own));

        // Cleared: the shared token works again.
        assert!(!set("admin", None, None).await.unwrap().0.has_agent_token);
        assert!(send("shared-token").await.is_ok());
    }

    #[tokio::test]
    async fn only_admins_add_hosts_and_only_at_https_addresses() {
        let db = Database::connect_test().await.unwrap();
        let state = test_state(&db, "t", true);
        let add = |role: &str, name: &str, address: &str| {
            register_host(
                State(state.clone()),
                Extension(claims(role)),
                new_host(name, address),
            )
        };
        assert_eq!(
            add("operator", "node-1", "https://node-1:8443")
                .await
                .err()
                .unwrap()
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            add("admin", "node-1", "http://node-1:8443")
                .await
                .err()
                .unwrap()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            add("admin", " ", "https://node-1:8443")
                .await
                .err()
                .unwrap()
                .0,
            StatusCode::BAD_REQUEST
        );
        let host = add("admin", "node-1", "https://node-1:8443/")
            .await
            .unwrap()
            .1
             .0;
        assert_eq!(host.address, "https://node-1:8443");
        assert!(db.get_host_by_name("node-1").await.unwrap().is_some());

        // With auto_register on, a heartbeat may add a host, but not at an
        // http address.
        let mut b = beat("http://node-2:8443");
        b.node_name = "node-2".into();
        assert_eq!(
            receive_heartbeat(State(state.clone()), Json(b))
                .await
                .err()
                .unwrap()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert!(db.get_host_by_name("node-2").await.unwrap().is_none());
    }
}
