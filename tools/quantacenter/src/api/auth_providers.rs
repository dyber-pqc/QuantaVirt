// ===========================================================================
// QuantaCenter Auth Provider Management API
// File: tools/quantacenter/src/api/auth_providers.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 7A: Admin endpoints for managing auth providers (local, LDAP, OIDC)
// and their group-to-role mappings. LDAP test/sync endpoints also live here.
//
// Route prefix: /api/v1/auth-providers
// ===========================================================================

use super::AppState;
use crate::api::auth::{require_role, Claims};
use crate::db::auth_providers::{CreateGroupMapping, CreateProvider, UpdateProvider};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post},
    Extension, Json, Router,
};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_providers).post(create_provider))
        .route(
            "/:id",
            get(get_provider)
                .put(update_provider)
                .delete(delete_provider),
        )
        .route("/:id/test", post(test_provider))
        .route("/:id/groups", get(discover_groups))
        .route("/:id/sync", post(sync_provider))
        .route("/:id/mappings", get(list_mappings).post(create_mapping))
        .route("/:id/mappings/:mid", delete(delete_mapping))
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

// ---------------------------------------------------------------------------
// Provider CRUD
// ---------------------------------------------------------------------------

/// GET /api/v1/auth-providers — list all providers
async fn list_providers(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<Vec<crate::db::auth_providers::AuthProvider>>, ApiError> {
    require_role(&claims, "admin")?;

    let providers = state.db.list_auth_providers().await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(providers))
}

/// POST /api/v1/auth-providers — create a new provider
async fn create_provider(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateProvider>,
) -> Result<(StatusCode, Json<crate::db::auth_providers::AuthProvider>), ApiError> {
    require_role(&claims, "admin")?;

    // Validate provider_type
    if !["local", "ldap", "oidc"].contains(&req.provider_type.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "provider_type must be 'local', 'ldap', or 'oidc'",
        ));
    }

    // Check for duplicate name
    if let Ok(Some(_)) = state.db.get_auth_provider_by_name(&req.name).await {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("Auth provider '{}' already exists", req.name),
        ));
    }

    // Validate LDAP config if type is ldap
    if req.provider_type == "ldap" {
        let _: crate::db::auth_providers::LdapConfig =
            serde_json::from_str(&req.config).map_err(|e| {
                err(
                    StatusCode::BAD_REQUEST,
                    &format!("Invalid LDAP config: {}", e),
                )
            })?;
    }

    let id = uuid::Uuid::new_v4().to_string();
    let provider = state
        .db
        .insert_auth_provider(&id, &req)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create provider: {}", e),
            )
        })?;

    let _ = state
        .db
        .insert_event(
            "auth_provider",
            &id,
            "created",
            Some(&format!("name={}, type={}", req.name, req.provider_type)),
        )
        .await;
    tracing::info!(
        "Auth provider created: {} ({}) by {}",
        req.name,
        req.provider_type,
        claims.username
    );

    Ok((StatusCode::CREATED, Json(provider)))
}

/// GET /api/v1/auth-providers/:id — get provider details
async fn get_provider(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<crate::db::auth_providers::AuthProvider>, ApiError> {
    require_role(&claims, "admin")?;

    let provider = state.db.get_auth_provider(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Provider '{}' not found", id),
        )
    })?;
    Ok(Json(provider))
}

/// PUT /api/v1/auth-providers/:id — update provider
async fn update_provider(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
    Json(req): Json<UpdateProvider>,
) -> Result<Json<crate::db::auth_providers::AuthProvider>, ApiError> {
    require_role(&claims, "admin")?;

    // Verify exists
    state.db.get_auth_provider(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Provider '{}' not found", id),
        )
    })?;

    let provider = state
        .db
        .update_auth_provider(&id, &req)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to update provider: {}", e),
            )
        })?;

    let _ = state
        .db
        .insert_event("auth_provider", &id, "updated", None)
        .await;
    tracing::info!(
        "Auth provider updated: {} by {}",
        provider.name,
        claims.username
    );

    Ok(Json(provider))
}

/// DELETE /api/v1/auth-providers/:id — delete provider
async fn delete_provider(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_role(&claims, "admin")?;

    let provider = state.db.get_auth_provider(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Provider '{}' not found", id),
        )
    })?;

    // Don't allow deleting the last local provider
    if provider.provider_type == "local" {
        let providers = state.db.list_auth_providers().await.unwrap_or_default();
        let local_count = providers
            .iter()
            .filter(|p| p.provider_type == "local")
            .count();
        if local_count <= 1 {
            return Err(err(
                StatusCode::CONFLICT,
                "Cannot delete the last local auth provider",
            ));
        }
    }

    let deleted = state.db.delete_auth_provider(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    if !deleted {
        return Err(err(
            StatusCode::NOT_FOUND,
            &format!("Provider '{}' not found", id),
        ));
    }

    let _ = state
        .db
        .insert_event(
            "auth_provider",
            &id,
            "deleted",
            Some(&format!("name={}", provider.name)),
        )
        .await;
    tracing::info!(
        "Auth provider deleted: {} by {}",
        provider.name,
        claims.username
    );

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// LDAP test / group discovery / sync
// ---------------------------------------------------------------------------

/// POST /api/v1/auth-providers/:id/test — test LDAP connection
async fn test_provider(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&claims, "admin")?;

    let provider = state.db.get_auth_provider(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Provider '{}' not found", id),
        )
    })?;

    if provider.provider_type != "ldap" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Connection test is only available for LDAP providers",
        ));
    }

    let _ldap_config: crate::db::auth_providers::LdapConfig =
        serde_json::from_str(&provider.config).map_err(|e| {
            err(
                StatusCode::BAD_REQUEST,
                &format!("Invalid LDAP config: {}", e),
            )
        })?;

    // NOTE: Actual LDAP connection test would use ldap3 crate.
    // For now, return a placeholder response (no ldap3 dependency yet).
    // The config validation above already proves the config is parseable.
    Ok(Json(serde_json::json!({
        "status": "config_valid",
        "message": "LDAP configuration is valid. Live connection test requires ldap3 integration.",
        "provider": provider.name,
    })))
}

/// GET /api/v1/auth-providers/:id/groups — discover LDAP groups
async fn discover_groups(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&claims, "admin")?;

    let provider = state.db.get_auth_provider(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Provider '{}' not found", id),
        )
    })?;

    if provider.provider_type != "ldap" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Group discovery is only available for LDAP providers",
        ));
    }

    // NOTE: Actual LDAP group discovery would use ldap3 crate.
    // Return a placeholder until ldap3 is integrated.
    Ok(Json(serde_json::json!({
        "provider": provider.name,
        "groups": [],
        "message": "LDAP group discovery requires ldap3 integration.",
    })))
}

/// POST /api/v1/auth-providers/:id/sync — trigger group sync
async fn sync_provider(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&claims, "admin")?;

    let provider = state.db.get_auth_provider(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Provider '{}' not found", id),
        )
    })?;

    if provider.provider_type != "ldap" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Group sync is only available for LDAP providers",
        ));
    }

    // Touch sync timestamp
    let _ = state.db.touch_provider_sync(&id).await;

    let _ = state
        .db
        .insert_event(
            "auth_provider",
            &id,
            "sync_triggered",
            Some(&format!("by={}", claims.username)),
        )
        .await;

    Ok(Json(serde_json::json!({
        "provider": provider.name,
        "status": "sync_requested",
        "message": "Group sync triggered. Full LDAP sync requires ldap3 integration.",
    })))
}

// ---------------------------------------------------------------------------
// Group Mapping CRUD
// ---------------------------------------------------------------------------

/// GET /api/v1/auth-providers/:id/mappings — list group mappings
async fn list_mappings(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<Vec<crate::db::auth_providers::GroupMapping>>, ApiError> {
    require_role(&claims, "admin")?;

    // Verify provider exists
    state.db.get_auth_provider(&id).await.map_err(|_| {
        err(
            StatusCode::NOT_FOUND,
            &format!("Provider '{}' not found", id),
        )
    })?;

    let mappings = state.db.list_group_mappings(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(mappings))
}

/// POST /api/v1/auth-providers/:id/mappings — create group mapping
async fn create_mapping(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(provider_id): Path<String>,
    Json(req): Json<CreateGroupMapping>,
) -> Result<(StatusCode, Json<crate::db::auth_providers::GroupMapping>), ApiError> {
    require_role(&claims, "admin")?;

    // Verify provider exists
    state
        .db
        .get_auth_provider(&provider_id)
        .await
        .map_err(|_| {
            err(
                StatusCode::NOT_FOUND,
                &format!("Provider '{}' not found", provider_id),
            )
        })?;

    // Validate role
    if !["admin", "operator", "viewer"].contains(&req.role.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "role must be 'admin', 'operator', or 'viewer'",
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let mapping = state
        .db
        .insert_group_mapping(&id, &provider_id, &req)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create mapping: {}", e),
            )
        })?;

    let _ = state
        .db
        .insert_event(
            "group_mapping",
            &id,
            "created",
            Some(&format!("group={}, role={}", req.external_group, req.role)),
        )
        .await;

    Ok((StatusCode::CREATED, Json(mapping)))
}

/// DELETE /api/v1/auth-providers/:id/mappings/:mid — delete group mapping
async fn delete_mapping(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path((_provider_id, mid)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    require_role(&claims, "admin")?;

    let deleted = state.db.delete_group_mapping(&mid).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    if !deleted {
        return Err(err(
            StatusCode::NOT_FOUND,
            &format!("Mapping '{}' not found", mid),
        ));
    }

    let _ = state
        .db
        .insert_event("group_mapping", &mid, "deleted", None)
        .await;
    Ok(StatusCode::NO_CONTENT)
}
