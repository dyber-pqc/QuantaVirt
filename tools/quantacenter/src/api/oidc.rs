// ===========================================================================
// QuantaCenter OIDC SSO API
// File: tools/quantacenter/src/api/oidc.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 7B: OpenID Connect SSO endpoints. Supports two flows:
//   1. Authorization Code + PKCE (browser-based)
//   2. Device Authorization (CLI-based, RFC 8628)
//
// Route prefix: /api/v1/auth/oidc
// ===========================================================================

use super::AppState;
use crate::api::auth::Claims;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Routes (public — no auth middleware, except device/complete)
// ---------------------------------------------------------------------------

/// Public OIDC routes (no auth required for authorize/callback/device).
pub fn public_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/authorize", get(oidc_authorize))
        .route("/callback", get(oidc_callback))
        .route("/device", post(device_request))
        .route("/device/poll", post(device_poll))
}

/// Protected OIDC routes (requires auth — browser user approves device code).
pub fn protected_routes() -> Router<Arc<AppState>> {
    Router::new().route("/device/complete", post(device_complete))
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

// ---------------------------------------------------------------------------
// GET /api/v1/auth/oidc/authorize — initiate OIDC Authorization Code flow
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AuthorizeParams {
    provider: String,
    redirect_uri: Option<String>,
}

async fn oidc_authorize(
    State(state): State<Arc<AppState>>,
    Query(params): Query<AuthorizeParams>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Look up the OIDC provider
    let provider = state
        .db
        .get_auth_provider_by_name(&params.provider)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("DB error: {}", e),
            )
        })?
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                &format!("Provider '{}' not found", params.provider),
            )
        })?;

    if provider.provider_type != "oidc" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            &format!("Provider '{}' is not an OIDC provider", params.provider),
        ));
    }

    if !provider.enabled {
        return Err(err(
            StatusCode::BAD_REQUEST,
            &format!("Provider '{}' is disabled", params.provider),
        ));
    }

    // Parse OIDC config
    let oidc_config: crate::db::oidc::OidcConfig =
        serde_json::from_str(&provider.config).map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Invalid OIDC config: {}", e),
            )
        })?;

    // Generate state, PKCE verifier, and nonce
    let state_param = uuid::Uuid::new_v4().to_string();
    let pkce_verifier = uuid::Uuid::new_v4().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();
    let redirect_uri = params
        .redirect_uri
        .or(oidc_config.redirect_uri.clone())
        .unwrap_or_else(|| "/api/v1/auth/oidc/callback".to_string());

    // Store state for callback validation (10-minute TTL)
    let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10)).to_rfc3339();
    state
        .db
        .insert_oidc_state(
            &state_param,
            &provider.id,
            &pkce_verifier,
            &nonce,
            &redirect_uri,
            &expires_at,
        )
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to store OIDC state: {}", e),
            )
        })?;

    // Build the authorization URL
    // NOTE: With the openidconnect crate, this would discover endpoints from issuer_url.
    // For now, return the components needed for the client to construct the URL.
    let scopes = oidc_config.scopes.join(" ");

    Ok(Json(serde_json::json!({
        "authorization_url": format!(
            "{}/authorize?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}",
            oidc_config.issuer_url, oidc_config.client_id,
            redirect_uri, scopes, state_param, nonce
        ),
        "state": state_param,
        "provider": provider.name,
        "message": "Redirect the user to authorization_url. Full OIDC flow requires openidconnect crate.",
    })))
}

// ---------------------------------------------------------------------------
// GET /api/v1/auth/oidc/callback — IdP callback → QuantaCenter JWT
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CallbackParams {
    code: String,
    state: String,
}

async fn oidc_callback(
    State(state): State<Arc<AppState>>,
    Query(params): Query<CallbackParams>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Consume the OIDC state (one-time use)
    let oidc_state = state
        .db
        .consume_oidc_state(&params.state)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("DB error: {}", e),
            )
        })?
        .ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "Invalid or expired OIDC state parameter",
            )
        })?;

    // Look up the provider
    let provider = state
        .db
        .get_auth_provider(&oidc_state.provider_id)
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Provider not found"))?;

    let _oidc_config: crate::db::oidc::OidcConfig = serde_json::from_str(&provider.config)
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Invalid OIDC config: {}", e),
            )
        })?;

    // NOTE: With the openidconnect crate, this would:
    // 1. Exchange the authorization code for tokens (using PKCE verifier)
    // 2. Validate the ID token (signature, nonce, audience, issuer)
    // 3. Extract user claims (sub, email, groups)
    // 4. JIT provision user if needed
    // 5. Issue a QuantaCenter JWT
    //
    // For now, return a placeholder showing the flow worked up to this point.

    Ok(Json(serde_json::json!({
        "status": "callback_received",
        "code": params.code,
        "state_validated": true,
        "provider": provider.name,
        "pkce_verifier_present": !oidc_state.pkce_verifier.is_empty(),
        "nonce_present": !oidc_state.nonce.is_empty(),
        "message": "Authorization code received. Token exchange requires openidconnect crate integration.",
    })))
}

// ---------------------------------------------------------------------------
// POST /api/v1/auth/oidc/device — CLI requests device code (RFC 8628)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct DeviceRequest {
    provider: String,
}

async fn device_request(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DeviceRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let provider = state
        .db
        .get_auth_provider_by_name(&req.provider)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("DB error: {}", e),
            )
        })?
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                &format!("Provider '{}' not found", req.provider),
            )
        })?;

    if provider.provider_type != "oidc" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Device authorization is only available for OIDC providers",
        ));
    }

    // Generate device_code and user_code
    let device_code = uuid::Uuid::new_v4().to_string();
    let user_code = generate_user_code();
    let verification_uri = "/api/v1/auth/oidc/device/complete".to_string();
    let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10)).to_rfc3339();

    state
        .db
        .insert_device_grant(
            &device_code,
            &user_code,
            &provider.id,
            &verification_uri,
            &expires_at,
        )
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to create device grant: {}", e),
            )
        })?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "expires_in": 600,
            "interval": 5,
        })),
    ))
}

/// Generate a human-readable user code (e.g., "ABCD-1234").
fn generate_user_code() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let letters: String = (0..4)
        .map(|_| (b'A' + rng.gen_range(0..26)) as char)
        .collect();
    let digits: String = (0..4)
        .map(|_| (b'0' + rng.gen_range(0..10)) as char)
        .collect();
    format!("{}-{}", letters, digits)
}

// ---------------------------------------------------------------------------
// POST /api/v1/auth/oidc/device/poll — CLI polls for authorized token
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct DevicePollRequest {
    device_code: String,
}

async fn device_poll(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DevicePollRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Check grant status
    let grant = state
        .db
        .get_device_grant(&req.device_code)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, "Invalid device code"))?;

    match grant.status.as_str() {
        "pending" => {
            // Not yet authorized — tell CLI to keep polling
            Err(err(StatusCode::ACCEPTED, "authorization_pending"))
        }
        "authorized" => {
            // Consume and issue JWT
            let consumed = state
                .db
                .consume_device_grant(&req.device_code)
                .await
                .map_err(|e| {
                    err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("DB error: {}", e),
                    )
                })?
                .ok_or_else(|| err(StatusCode::GONE, "Device grant already consumed"))?;

            let user_id = consumed
                .user_id
                .ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "No user linked to grant"))?;

            let user = state
                .db
                .get_user(&user_id)
                .await
                .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "User not found"))?;

            // Fail closed: never sign with a built-in fallback secret.
            let jwt_secret = match state.auth_config.jwt_secret.as_deref() {
                Some(s) if !s.is_empty() => s,
                _ => {
                    return Err(err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server authentication is not configured",
                    ))
                }
            };
            let expiry_hours = state.auth_config.token_expiry_hours;

            // With a session row, like password logins: the auth middleware
            // refuses tokens without one, and logout can revoke it.
            let token =
                crate::api::auth::issue_session_token(&state, &user, jwt_secret, expiry_hours)
                    .await
                    .map_err(|_| {
                        err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Could not create session",
                        )
                    })?;

            let _ = state
                .db
                .insert_event(
                    "user",
                    &user.id,
                    "login_device",
                    Some(&format!("username={}", user.username)),
                )
                .await;

            Ok(Json(serde_json::json!({
                "token": token,
                "token_type": "Bearer",
                "expires_in": expiry_hours * 3600,
                "user": {
                    "id": user.id,
                    "username": user.username,
                    "role": user.role,
                },
            })))
        }
        "expired" => Err(err(StatusCode::GONE, "Device authorization has expired")),
        "consumed" => Err(err(StatusCode::GONE, "Device authorization already used")),
        _ => Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unknown grant status",
        )),
    }
}

// ---------------------------------------------------------------------------
// POST /api/v1/auth/oidc/device/complete — browser user approves device code
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct DeviceCompleteRequest {
    user_code: String,
}

async fn device_complete(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<DeviceCompleteRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Find the grant by user_code
    let grant = state
        .db
        .get_device_grant_by_user_code(&req.user_code)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("DB error: {}", e),
            )
        })?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Invalid user code"))?;

    if grant.status != "pending" {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("Device grant is already {}", grant.status),
        ));
    }

    // Authorize the grant with the current user's ID
    state
        .db
        .authorize_device_grant(&grant.device_code, &claims.sub)
        .await
        .map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to authorize: {}", e),
            )
        })?;

    let _ = state
        .db
        .insert_event(
            "device_auth",
            &grant.device_code,
            "authorized",
            Some(&format!(
                "by={}, user_code={}",
                claims.username, req.user_code
            )),
        )
        .await;

    Ok(Json(serde_json::json!({
        "status": "authorized",
        "user_code": req.user_code,
        "message": "Device authorized. The CLI will receive a token on next poll.",
    })))
}
