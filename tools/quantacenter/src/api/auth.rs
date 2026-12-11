// ===========================================================================
// QuantaCenter JWT Authentication & Auth Endpoints
// File: tools/quantacenter/src/api/auth.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 4A: Real JWT validation middleware, login/logout/refresh endpoints,
// API key authentication, and RBAC role extraction.
// ===========================================================================

use super::AppState;
use crate::db::users;
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use super::login_throttle::LOGIN_THROTTLE;

type ApiError = (StatusCode, Json<serde_json::Value>);

fn api_error(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({ "error": msg })))
}

// ---------------------------------------------------------------------------
// JWT Claims
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,      // user ID (uuid)
    pub username: String, // display name
    pub role: String,     // admin, operator, viewer
    pub exp: usize,       // expiry (unix timestamp)
    pub iat: usize,       // issued at
}

/// Generate a JWT token.
pub fn generate_token(
    secret: &str,
    user_id: &str,
    username: &str,
    role: &str,
    expiry_hours: u64,
) -> String {
    let now = chrono::Utc::now().timestamp() as usize;
    let claims = Claims {
        sub: user_id.to_string(),
        username: username.to_string(),
        role: role.to_string(),
        iat: now,
        exp: now + (expiry_hours as usize * 3600),
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap_or_default()
}

/// Validate a JWT token and return claims.
pub fn validate_token(secret: &str, token: &str) -> Result<Claims, String> {
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )
    .map(|data| data.claims)
    .map_err(|e| format!("Invalid token: {}", e))
}

/// SHA-256 hash a string (for session token tracking).
fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Argon2 hash of a password nobody has, checked when a login names an
/// unknown user so that it takes as long as one for a real user.
static DUMMY_PASSWORD_HASH: LazyLock<String> =
    LazyLock::new(|| users::hash_password("quantacenter-no-such-user").unwrap_or_default());

/// Sign a token for `user` and record its session. The auth middleware only
/// accepts tokens that have a session row, so a token is never returned if
/// storing the session fails.
pub(crate) async fn issue_session_token(
    state: &AppState,
    user: &users::User,
    jwt_secret: &str,
    expiry_hours: u64,
) -> Result<String, ApiError> {
    let token = generate_token(
        jwt_secret,
        &user.id,
        &user.username,
        &user.role,
        expiry_hours,
    );
    let session_id = uuid::Uuid::new_v4().to_string();
    let expires_at = chrono::Utc::now() + chrono::Duration::hours(expiry_hours as i64);
    state
        .db
        .insert_session(
            &session_id,
            &user.id,
            &sha256_hex(&token),
            None,
            None,
            &expires_at.to_rfc3339(),
        )
        .await
        .map_err(|e| {
            tracing::error!("Could not store session for {}: {}", user.username, e);
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not create session",
            )
        })?;
    Ok(token)
}

// ---------------------------------------------------------------------------
// Auth Middleware — validates JWT or API key on every request
// ---------------------------------------------------------------------------

/// Axum middleware that validates JWT Bearer tokens or API keys.
/// If no jwt_secret is configured in AppState, all requests pass through (dev mode).
pub async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    // SECURITY: fail closed if no signing secret is configured. A missing (or
    // empty) jwt_secret must NEVER be treated as "allow all" — that is a full
    // authentication bypass. The normal startup path (main.rs) always generates
    // a secret, so this branch indicates a misconfiguration and we refuse the
    // request rather than granting access.
    let jwt_secret = match &state.auth_config.jwt_secret {
        Some(secret) if !secret.is_empty() => secret.clone(),
        _ => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "server authentication is not configured"
                })),
            ));
        }
    };

    let auth_header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    match auth_header {
        Some(header_val) if header_val.starts_with("Bearer ") => {
            let token = &header_val[7..];

            // Try JWT first
            match validate_token(&jwt_secret, token) {
                Ok(claims) => {
                    // Every token QuantaCenter issues has a session row
                    // (issue_session_token); logout, refresh and disabling the
                    // user delete it. Fail closed: no row, or no answer from
                    // the database, means the token is not accepted.
                    let token_hash = sha256_hex(token);
                    match state.db.is_session_valid(&token_hash).await {
                        Ok(true) => {}
                        Ok(false) => {
                            return Err((
                                StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({
                                    "error": "Session is no longer valid (logged out or revoked)"
                                })),
                            ));
                        }
                        Err(e) => {
                            tracing::error!("Session check failed: {}", e);
                            return Err((
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({
                                    "error": "Cannot verify the session right now"
                                })),
                            ));
                        }
                    }
                    request.extensions_mut().insert(claims);
                    Ok(next.run(request).await)
                }
                Err(_) => {
                    // Try as API key
                    match state.db.validate_api_key(token).await {
                        Ok(Some((user_id, permissions, user_role))) => {
                            let Some(role) =
                                crate::db::users::api_key_effective_role(&permissions, &user_role)
                            else {
                                tracing::warn!(
                                    "Refusing an API key of user {user_id}: unrecognised permissions {permissions:?}"
                                );
                                return Err((
                                    StatusCode::UNAUTHORIZED,
                                    Json(serde_json::json!({
                                        "error": "Invalid or expired token"
                                    })),
                                ));
                            };
                            let user = state.db.get_user(&user_id).await.ok();
                            let username = user.map(|u| u.username).unwrap_or_default();
                            request.extensions_mut().insert(Claims {
                                sub: user_id,
                                username,
                                role,
                                exp: usize::MAX,
                                iat: 0,
                            });
                            Ok(next.run(request).await)
                        }
                        _ => Err((
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({
                                "error": "Invalid or expired token"
                            })),
                        )),
                    }
                }
            }
        }
        Some(_) => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "Invalid authorization header format. Use: Bearer <token>"
            })),
        )),
        None => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "Authentication required. Provide Bearer token in Authorization header."
            })),
        )),
    }
}

// ---------------------------------------------------------------------------
// RBAC helper — used by route handlers to check minimum role
// ---------------------------------------------------------------------------

/// Role hierarchy: admin > operator > viewer
pub(crate) fn role_level(role: &str) -> u8 {
    match role {
        "admin" => 3,
        "operator" => 2,
        "viewer" => 1,
        _ => 0,
    }
}

/// Check if the request has at least the required role.
pub fn require_role(
    claims: &Claims,
    min_role: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if role_level(&claims.role) >= role_level(min_role) {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!("Insufficient permissions. Required role: {}", min_role)
            })),
        ))
    }
}

// ---------------------------------------------------------------------------
// Auth Endpoints (public — no middleware)
// ---------------------------------------------------------------------------

/// Auth routes (mounted OUTSIDE the auth middleware layer).
pub fn public_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/login", post(login))
        .route("/refresh", post(refresh_token))
}

/// Auth routes requiring authentication.
pub fn protected_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/logout", post(logout))
        .route("/whoami", axum::routing::get(whoami))
}

// ---------------------------------------------------------------------------
// Login
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    /// Optional: target a specific auth provider by name.
    /// If omitted, tries all enabled providers in priority order.
    pub provider: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub user: users::User,
}

/// POST /auth/login, with brute-force protection (api/login_throttle.rs):
/// a locked username or client address gets 429 and a Retry-After header
/// before any password is checked.
async fn login(
    State(state): State<Arc<AppState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, Response> {
    let ip = peer.map(|ConnectInfo(addr)| addr.ip());
    if let Err(wait) = LOGIN_THROTTLE.check(&req.username, ip, Instant::now()) {
        let secs = wait.as_secs().max(1);
        tracing::warn!(
            "Login for '{}' from {:?} refused: too many failed attempts ({}s left)",
            req.username,
            ip,
            secs
        );
        let mut resp = api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed login attempts; try again later",
        )
        .into_response();
        if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return Err(resp);
    }
    match login_inner(&state, &req).await {
        Ok(ok) => {
            LOGIN_THROTTLE.record_success(&req.username);
            Ok(ok)
        }
        Err(e) => {
            if e.0 == StatusCode::UNAUTHORIZED {
                LOGIN_THROTTLE.record_failure(&req.username, ip, Instant::now());
                tracing::warn!("Failed login for '{}' from {:?}", req.username, ip);
            }
            Err(e.into_response())
        }
    }
}

async fn login_inner(
    state: &Arc<AppState>,
    req: &LoginRequest,
) -> Result<Json<LoginResponse>, ApiError> {
    // SECURITY: fail closed — never sign/verify tokens with a hardcoded
    // fallback secret. The normal startup path always configures a secret.
    let jwt_secret = match state.auth_config.jwt_secret.as_deref() {
        Some(s) if !s.is_empty() => s,
        _ => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "server authentication is not configured"})),
            ))
        }
    };
    let expiry_hours = state.auth_config.token_expiry_hours;

    // Phase 7A: Provider chain — try providers in priority order
    let providers = if let Some(ref provider_name) = req.provider {
        // Target a specific provider
        match state.db.get_auth_provider_by_name(provider_name).await {
            Ok(Some(p)) if p.enabled => vec![p],
            Ok(Some(_)) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(
                        serde_json::json!({"error": format!("Auth provider '{}' is disabled", provider_name)}),
                    ),
                ));
            }
            _ => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(
                        serde_json::json!({"error": format!("Auth provider '{}' not found", provider_name)}),
                    ),
                ));
            }
        }
    } else {
        // Try all enabled providers in priority order
        state.db.list_enabled_providers().await.unwrap_or_default()
    };

    // If no providers configured, fall back to direct local auth (backward compat)
    if providers.is_empty() {
        return try_local_login(state, req, jwt_secret, expiry_hours).await;
    }

    // Try each provider in order
    for provider in &providers {
        match provider.provider_type.as_str() {
            "local" => {
                if let Ok(response) = try_local_login(state, req, jwt_secret, expiry_hours).await {
                    return Ok(response);
                }
                // Local auth failed — try next provider
            }
            "ldap" => {
                // LDAP authentication stub (requires ldap3 integration)
                // For now, skip LDAP providers gracefully
                tracing::debug!(
                    "LDAP provider '{}' skipped (ldap3 not yet integrated)",
                    provider.name
                );
            }
            "oidc" => {
                // OIDC providers use redirect-based flow, not password login
                tracing::debug!(
                    "OIDC provider '{}' skipped (use /auth/oidc/authorize instead)",
                    provider.name
                );
            }
            _ => {}
        }
    }

    // All providers failed
    Err((
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"error": "Invalid username or password"})),
    ))
}

/// Try local (database) username/password authentication.
async fn try_local_login(
    state: &Arc<AppState>,
    req: &LoginRequest,
    jwt_secret: &str,
    expiry_hours: u64,
) -> Result<Json<LoginResponse>, (StatusCode, Json<serde_json::Value>)> {
    // Look up user and verify password
    let found = state
        .db
        .get_user_password_hash(&req.username)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "Database error"})),
            )
        })?;
    let Some((user_id, password_hash)) = found else {
        // Spend the same Argon2 time as for a real user, so response time
        // does not tell which usernames exist.
        let _ = users::verify_password(&req.password, &DUMMY_PASSWORD_HASH);
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "Invalid username or password",
        ));
    };

    let valid = users::verify_password(&req.password, &password_hash).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Password verification error"})),
        )
    })?;

    if !valid {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "Invalid username or password"})),
        ));
    }

    // Get full user record
    let user = state.db.get_user(&user_id).await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Failed to load user"})),
        )
    })?;

    let token = issue_session_token(state, &user, jwt_secret, expiry_hours).await?;

    // Update last_login
    let _ = state.db.touch_user_login(&user.id).await;

    // Log event
    let _ = state
        .db
        .insert_event("user", &user.id, "login", Some(&user.username))
        .await;

    Ok(Json(LoginResponse {
        token,
        token_type: "Bearer".to_string(),
        expires_in: expiry_hours * 3600,
        user,
    }))
}

// ---------------------------------------------------------------------------
// Refresh
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RefreshRequest {
    pub token: String,
}

async fn refresh_token(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RefreshRequest>,
) -> Result<Json<LoginResponse>, (StatusCode, Json<serde_json::Value>)> {
    // SECURITY: fail closed — never sign/verify tokens with a hardcoded
    // fallback secret. The normal startup path always configures a secret.
    let jwt_secret = match state.auth_config.jwt_secret.as_deref() {
        Some(s) if !s.is_empty() => s,
        _ => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "server authentication is not configured"})),
            ))
        }
    };
    let expiry_hours = state.auth_config.token_expiry_hours;

    // Validate the old token (allow slightly expired for refresh window)
    let mut validation = Validation::default();
    validation.leeway = 300; // 5-minute grace period
    let claims = decode::<Claims>(
        &req.token,
        &DecodingKey::from_secret(jwt_secret.as_bytes()),
        &validation,
    )
    .map(|data| data.claims)
    .map_err(|e| {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": format!("Invalid token: {}", e)})),
        )
    })?;

    // The old token's session must still exist: a logged-out or revoked
    // token cannot be refreshed. Deleting it here also makes each token
    // refreshable only once.
    let old_hash = sha256_hex(&req.token);
    match state.db.delete_session_by_token_hash(&old_hash).await {
        Ok(true) => {}
        Ok(false) => {
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "Session is no longer valid (logged out or revoked)",
            ))
        }
        Err(e) => {
            tracing::error!("Session lookup failed during refresh: {}", e);
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Cannot verify the session right now",
            ));
        }
    }

    // Get fresh user data
    let user = state.db.get_user(&claims.sub).await.map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "User no longer exists"})),
        )
    })?;

    if !user.enabled {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "User account is disabled"})),
        ));
    }

    // New token with fresh user data (role changes take effect here).
    let new_token = issue_session_token(&state, &user, jwt_secret, expiry_hours).await?;

    Ok(Json(LoginResponse {
        token: new_token,
        token_type: "Bearer".to_string(),
        expires_in: expiry_hours * 3600,
        user,
    }))
}

// ---------------------------------------------------------------------------
// Logout
// ---------------------------------------------------------------------------

async fn logout(
    State(state): State<Arc<AppState>>,
    request: Request,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let auth_header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    if let Some(header_val) = auth_header {
        if let Some(token) = header_val.strip_prefix("Bearer ") {
            let token_hash = sha256_hex(token);
            let _ = state.db.delete_session_by_token_hash(&token_hash).await;
        }
    }

    if let Some(claims) = request.extensions().get::<Claims>() {
        let _ = state
            .db
            .insert_event("user", &claims.sub, "logout", Some(&claims.username))
            .await;
    }

    Ok(Json(
        serde_json::json!({"message": "Logged out successfully"}),
    ))
}

// ---------------------------------------------------------------------------
// Whoami
// ---------------------------------------------------------------------------

async fn whoami(
    request: Request,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let claims = request
        .extensions()
        .get::<Claims>()
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "Not authenticated"})),
            )
        })?;

    Ok(Json(serde_json::json!({
        "user_id": claims.sub,
        "username": claims.username,
        "role": claims.role,
    })))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_validate_token() {
        let secret = "test-secret-key-for-jwt";
        let token = generate_token(secret, "user-123", "admin", "admin", 24);
        assert!(!token.is_empty());

        let claims = validate_token(secret, &token).unwrap();
        assert_eq!(claims.sub, "user-123");
        assert_eq!(claims.username, "admin");
        assert_eq!(claims.role, "admin");
        assert!(claims.exp > claims.iat);
    }

    #[test]
    fn test_invalid_token() {
        let result = validate_token("secret", "invalid.token.here");
        assert!(result.is_err());
    }

    #[test]
    fn test_wrong_secret() {
        let token = generate_token("secret-a", "id", "user", "viewer", 1);
        let result = validate_token("secret-b", &token);
        assert!(result.is_err());
    }

    #[test]
    fn test_expired_token() {
        let secret = "test-secret";
        let now = chrono::Utc::now().timestamp() as usize;
        let claims = Claims {
            sub: "user-id".into(),
            username: "user".into(),
            role: "admin".into(),
            iat: now - 7200,
            exp: now - 3600,
        };
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap();
        let result = validate_token(secret, &token);
        assert!(result.is_err());
    }

    #[test]
    fn test_role_level_hierarchy() {
        assert!(role_level("admin") > role_level("operator"));
        assert!(role_level("operator") > role_level("viewer"));
        assert!(role_level("viewer") > role_level("unknown"));
    }

    #[test]
    fn test_require_role_admin() {
        let claims = Claims {
            sub: "id".into(),
            username: "admin".into(),
            role: "admin".into(),
            exp: usize::MAX,
            iat: 0,
        };
        assert!(require_role(&claims, "admin").is_ok());
        assert!(require_role(&claims, "operator").is_ok());
        assert!(require_role(&claims, "viewer").is_ok());
    }

    #[test]
    fn test_require_role_viewer_denied() {
        let claims = Claims {
            sub: "id".into(),
            username: "viewer".into(),
            role: "viewer".into(),
            exp: usize::MAX,
            iat: 0,
        };
        assert!(require_role(&claims, "admin").is_err());
        assert!(require_role(&claims, "operator").is_err());
        assert!(require_role(&claims, "viewer").is_ok());
    }
}
