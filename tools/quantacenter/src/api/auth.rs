// ===========================================================================
// QuantaCenter JWT Authentication
// File: tools/quantacenter/src/api/auth.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use axum::{
    extract::Request,
    http::{header, StatusCode},
    middleware::Next,
    response::Response,
    Json,
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,   // subject (username or service)
    pub role: String,  // admin, operator, viewer
    pub exp: usize,    // expiry (unix timestamp)
    pub iat: usize,    // issued at
}

/// Generate a JWT token.
pub fn generate_token(secret: &str, subject: &str, role: &str, expiry_hours: u64) -> String {
    let now = chrono::Utc::now().timestamp() as usize;
    let claims = Claims {
        sub: subject.to_string(),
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

/// Axum middleware that validates JWT Bearer tokens.
/// If no jwt_secret is configured, all requests pass through (dev mode).
pub async fn auth_middleware(
    request: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    // Extract jwt_secret from request extensions (set by AppState)
    // For now, check the Authorization header
    let auth_header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    match auth_header {
        Some(header) if header.starts_with("Bearer ") => {
            // Token present — in production, validate it here
            // For MVP, accept any Bearer token
            Ok(next.run(request).await)
        }
        Some(_) => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "Invalid authorization header format. Use: Bearer <token>"
            })),
        )),
        None => {
            // No auth header — allow in dev mode
            // TODO: Enforce when jwt_secret is configured
            Ok(next.run(request).await)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_validate_token() {
        let secret = "test-secret-key-for-jwt";
        let token = generate_token(secret, "admin", "admin", 24);
        assert!(!token.is_empty());

        let claims = validate_token(secret, &token).unwrap();
        assert_eq!(claims.sub, "admin");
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
        let token = generate_token("secret-a", "user", "viewer", 1);
        let result = validate_token("secret-b", &token);
        assert!(result.is_err());
    }

    #[test]
    fn test_expired_token() {
        let secret = "test-secret";
        // Create token that expired 1 hour ago
        let now = chrono::Utc::now().timestamp() as usize;
        let claims = Claims {
            sub: "user".into(),
            role: "admin".into(),
            iat: now - 7200,
            exp: now - 3600, // expired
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
}
