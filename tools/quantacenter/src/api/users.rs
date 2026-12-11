// ===========================================================================
// QuantaCenter User Management API
// File: tools/quantacenter/src/api/users.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 4A: CRUD endpoints for users, password changes, and API key
// lifecycle. All endpoints require authentication; most require admin role.
// ===========================================================================

use super::AppState;
use crate::api::auth::{require_role, Claims};
use crate::db::pagination::PaginationParams;
use crate::db::users::{CreateUser, UpdateUser};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post, put},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_users).post(create_user))
        .route("/:id", get(get_user).put(update_user).delete(delete_user))
        .route("/:id/password", put(change_password))
        .route("/:id/api-keys", post(create_api_key).get(list_api_keys))
        .route("/api-keys/:key_id", axum::routing::delete(revoke_api_key))
}

// ---------------------------------------------------------------------------
// Error response
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

// ---------------------------------------------------------------------------
// List Users (admin only)
// ---------------------------------------------------------------------------

async fn list_users(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Query(page): Query<PaginationParams>,
) -> Result<Json<crate::db::pagination::PaginatedResponse<crate::db::users::User>>, ApiError> {
    require_role(&claims, "admin")?;

    let result = state.db.list_users_paged(&page).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(result))
}

// ---------------------------------------------------------------------------
// Create User (admin only)
// ---------------------------------------------------------------------------

async fn create_user(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateUser>,
) -> Result<(StatusCode, Json<crate::db::users::User>), ApiError> {
    require_role(&claims, "admin")?;

    // Validate role
    if !["admin", "operator", "viewer"].contains(&req.role.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Invalid role. Must be: admin, operator, or viewer",
        ));
    }

    // Check for duplicate username
    if let Ok(Some(_)) = state.db.get_user_by_username(&req.username).await {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("Username '{}' already exists", req.username),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let user = state.db.insert_user(&id, &req).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to create user: {}", e),
        )
    })?;

    let _ = state
        .db
        .insert_event("user", &id, "created", Some(&req.username))
        .await;
    tracing::info!("User created: {} (role={})", req.username, req.role);

    Ok((StatusCode::CREATED, Json(user)))
}

// ---------------------------------------------------------------------------
// Get User (admin or self)
// ---------------------------------------------------------------------------

async fn get_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<crate::db::users::User>, ApiError> {
    // Admin can view anyone; non-admins can only view themselves
    if claims.role != "admin" && claims.sub != id {
        return Err(err(StatusCode::FORBIDDEN, "Can only view your own profile"));
    }

    let user = state
        .db
        .get_user(&id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, &format!("User '{}' not found", id)))?;
    Ok(Json(user))
}

// ---------------------------------------------------------------------------
// Update User (admin or self for limited fields)
// ---------------------------------------------------------------------------

async fn update_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(mut req): Json<UpdateUser>,
) -> Result<Json<crate::db::users::User>, ApiError> {
    // Non-admins can only update their own email
    if claims.role != "admin" && claims.sub != id {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Can only update your own profile",
        ));
    }

    // Non-admins cannot change role or enabled status
    if claims.role != "admin" {
        req.role = None;
        req.enabled = None;
    }

    // Validate role if provided
    if let Some(ref role) = req.role {
        if !["admin", "operator", "viewer"].contains(&role.as_str()) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Invalid role. Must be: admin, operator, or viewer",
            ));
        }
    }

    let user = state.db.update_user(&id, &req).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Failed to update: {}", e),
        )
    })?;

    let _ = state.db.insert_event("user", &id, "updated", None).await;

    Ok(Json(user))
}

// ---------------------------------------------------------------------------
// Delete User (admin only — soft-disable)
// ---------------------------------------------------------------------------

async fn delete_user(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<StatusCode, ApiError> {
    require_role(&claims, "admin")?;

    // Prevent self-deletion
    if claims.sub == id {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Cannot delete your own account",
        ));
    }

    let disabled = state.db.disable_user(&id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    if !disabled {
        return Err(err(
            StatusCode::NOT_FOUND,
            &format!("User '{}' not found", id),
        ));
    }

    // Invalidate all sessions for the disabled user
    let _ = state.db.delete_sessions_for_user(&id).await;

    let _ = state.db.insert_event("user", &id, "disabled", None).await;
    tracing::info!("User disabled: {}", id);

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Change Password (admin or self)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: Option<String>, // required for self, optional for admin
    pub new_password: String,
}

async fn change_password(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Non-admins can only change their own password
    if claims.role != "admin" && claims.sub != id {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Can only change your own password",
        ));
    }

    // Verify new password length
    if req.new_password.len() < 8 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Password must be at least 8 characters",
        ));
    }

    // Non-admins must verify current password; admins must verify when changing own
    if claims.role != "admin" || claims.sub == id {
        if let Some(ref current) = req.current_password {
            let user = state
                .db
                .get_user(&id)
                .await
                .map_err(|_| err(StatusCode::NOT_FOUND, "User not found"))?;

            let (_, hash) = state
                .db
                .get_user_password_hash(&user.username)
                .await
                .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "DB error"))?
                .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

            let valid = crate::db::users::verify_password(current, &hash)
                .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Verification error"))?;

            if !valid {
                return Err(err(
                    StatusCode::UNAUTHORIZED,
                    "Current password is incorrect",
                ));
            }
        } else if claims.sub == id {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "current_password is required when changing your own password",
            ));
        }
    }

    state
        .db
        .change_password(&id, &req.new_password)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Failed: {}", e)))?;

    let _ = state
        .db
        .insert_event("user", &id, "password_changed", None)
        .await;

    Ok(Json(
        serde_json::json!({"message": "Password changed successfully"}),
    ))
}

// ---------------------------------------------------------------------------
// API Key Management
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateApiKeyRequest {
    pub name: String,
    /// Highest role the key may act with: viewer, operator or admin. At most
    /// the caller's own role; defaults to it. The key never acts above its
    /// owner's current role either.
    #[serde(default)]
    pub role: Option<String>,
    /// Days until the key stops working (1-3650). Omit for no expiry.
    #[serde(default)]
    pub expires_in_days: Option<u32>,
}

/// Maximum lifetime accepted for `expires_in_days`.
const API_KEY_MAX_DAYS: u32 = 3650;

async fn create_api_key(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateApiKeyRequest>,
) -> Result<(StatusCode, Json<crate::db::users::ApiKeyCreated>), ApiError> {
    // Admin can create for anyone; others only for themselves
    if claims.role != "admin" && claims.sub != user_id {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Can only create API keys for your own account",
        ));
    }

    // Cap the key's role. A key cannot be given more than the caller has
    // right now: otherwise a request made with a read-only key could mint an
    // unrestricted one for the same account.
    let role = req.role.clone().unwrap_or_else(|| claims.role.clone());
    if !crate::db::users::API_KEY_ROLES.contains(&role.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "role must be viewer, operator or admin",
        ));
    }
    if crate::api::auth::role_level(&role) > crate::api::auth::role_level(&claims.role) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Cannot create an API key with a higher role than your own",
        ));
    }
    let expires_at = match req.expires_in_days {
        None => None,
        Some(d) if (1..=API_KEY_MAX_DAYS).contains(&d) => {
            Some((chrono::Utc::now() + chrono::Duration::days(i64::from(d))).to_rfc3339())
        }
        Some(_) => {
            return Err(err(
                StatusCode::BAD_REQUEST,
                &format!("expires_in_days must be between 1 and {API_KEY_MAX_DAYS}"),
            ))
        }
    };

    let key_id = uuid::Uuid::new_v4().to_string();
    let created = state
        .db
        .insert_api_key(&key_id, &user_id, &req.name, &role, expires_at.as_deref())
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create API key: {}", e),
            )
        })?;

    let _ = state
        .db
        .insert_event("api_key", &key_id, "created", Some(&req.name))
        .await;

    Ok((StatusCode::CREATED, Json(created)))
}

async fn list_api_keys(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<Vec<crate::db::users::ApiKey>>, ApiError> {
    if claims.role != "admin" && claims.sub != user_id {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Can only view your own API keys",
        ));
    }

    let keys = state.db.list_api_keys(&user_id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;
    Ok(Json(keys))
}

async fn revoke_api_key(
    State(state): State<Arc<AppState>>,
    Path(key_id): Path<String>,
    Extension(claims): Extension<Claims>,
) -> Result<StatusCode, ApiError> {
    // Check ownership (admin can revoke any)
    if claims.role != "admin" {
        let key = state
            .db
            .get_api_key(&key_id)
            .await
            .map_err(|e| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("DB error: {}", e),
                )
            })?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "API key not found"))?;

        if key.user_id != claims.sub {
            return Err(err(
                StatusCode::FORBIDDEN,
                "Can only revoke your own API keys",
            ));
        }
    }

    let deleted = state.db.delete_api_key(&key_id).await.map_err(|e| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("DB error: {}", e),
        )
    })?;

    if !deleted {
        return Err(err(StatusCode::NOT_FOUND, "API key not found"));
    }

    let _ = state
        .db
        .insert_event("api_key", &key_id, "revoked", None)
        .await;
    Ok(StatusCode::NO_CONTENT)
}
