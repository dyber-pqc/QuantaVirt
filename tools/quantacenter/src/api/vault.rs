// ===========================================================================
// QuantaCenter Secrets Vault API
// File: tools/quantacenter/src/api/vault.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 7C: Encrypted secrets storage with AES-256-GCM encryption at rest.
// The master key is derived from a passphrase via Argon2id and held in
// memory. If no passphrase is configured, the vault is "sealed" — metadata
// is visible but values cannot be encrypted or decrypted.
//
// Route prefix: /api/v1/secrets
// ===========================================================================

use super::AppState;
use crate::api::auth::{require_role, Claims};
use crate::db::pagination::PaginationParams;
use crate::db::secrets::{CreateSecret, RotateSecret, UpdateSecret};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Extension, Json, Router,
};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_secrets).post(create_secret))
        .route("/status", get(vault_status))
        .route(
            "/:id",
            get(get_secret).put(update_secret).delete(delete_secret),
        )
        .route("/:id/versions", get(list_versions))
        .route("/:id/versions/:version", get(get_version))
        .route("/:id/rotate", post(rotate_secret))
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiError {
    (status, Json(serde_json::json!({"error": msg})))
}

fn vault_sealed() -> ApiError {
    err(
        StatusCode::SERVICE_UNAVAILABLE,
        "Vault is sealed. Configure vault.master_passphrase or set QUANTACENTER_VAULT_KEY.",
    )
}

// ---------------------------------------------------------------------------
// AES-256-GCM encryption helpers
// ---------------------------------------------------------------------------

/// Encrypt a plaintext value using AES-256-GCM.
/// Returns: nonce(12) || ciphertext || tag(16)
fn encrypt_value(master_key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, ApiError> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};

    let cipher = Aes256Gcm::new_from_slice(master_key).map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to initialize cipher",
        )
    })?;

    // Generate random 96-bit nonce
    let nonce_bytes: [u8; 12] = {
        use rand::RngCore;
        let mut buf = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut buf);
        buf
    };
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Encryption failed"))?;

    // Pack: nonce || ciphertext (includes tag)
    let mut result = Vec::with_capacity(12 + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

/// Decrypt an encrypted blob: nonce(12) || ciphertext || tag(16).
pub(crate) fn decrypt_value(master_key: &[u8; 32], encrypted: &[u8]) -> Result<Vec<u8>, ApiError> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};

    if encrypted.len() < 12 + 16 {
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Corrupt encrypted data: too short",
        ));
    }

    let (nonce_bytes, ciphertext) = encrypted.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(master_key).map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to initialize cipher",
        )
    })?;
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher.decrypt(nonce, ciphertext).map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Decryption failed — wrong master key or corrupt data",
        )
    })
}

// ---------------------------------------------------------------------------
// GET /api/v1/secrets/status — vault seal status
// ---------------------------------------------------------------------------

async fn vault_status(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let count = state.db.count_secrets().await.unwrap_or(0);
    Json(serde_json::json!({
        "sealed": state.vault_key.is_none(),
        "secrets_count": count,
    }))
}

// ---------------------------------------------------------------------------
// GET /api/v1/secrets — list secrets (metadata only)
// ---------------------------------------------------------------------------

async fn list_secrets(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Query(page): Query<PaginationParams>,
) -> Result<Json<crate::db::pagination::PaginatedResponse<crate::db::secrets::Secret>>, ApiError> {
    let mut result = state
        .db
        .list_secrets_paged(None, &page)
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "database error"))?;

    // SECURITY: a non-admin may only see secrets in projects they belong to
    // (plus legacy/unscoped secrets). Previously every project's secret
    // inventory was returned to any viewer.
    if claims.role != "admin" {
        let allowed = crate::api::authz::caller_project_ids(&state.db, &claims).await;
        result.data.retain(|s| {
            s.project_id
                .as_ref()
                .is_none_or(|pid| allowed.contains(pid))
        });
        result.total = result.data.len() as i64;
    }
    Ok(Json(result))
}

// ---------------------------------------------------------------------------
// POST /api/v1/secrets — create secret
// ---------------------------------------------------------------------------

async fn create_secret(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Json(req): Json<CreateSecret>,
) -> Result<(StatusCode, Json<crate::db::secrets::Secret>), ApiError> {
    require_role(&claims, "operator").map_err(|e| (e.0, e.1))?;

    let master_key = state.vault_key.as_ref().ok_or_else(vault_sealed)?;

    // Validate name
    if req.name.is_empty() || req.name.len() > 256 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Secret name must be 1-256 characters",
        ));
    }

    // Validate value is not empty
    if req.value.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Secret value cannot be empty"));
    }

    // SECURITY: only create a secret in a project the caller belongs to.
    if let Some(pid) = req.project_id.as_deref() {
        crate::api::authz::require_project_role(&state.db, &claims, pid, "operator").await?;
    }

    // Check for duplicate name in same project scope
    if let Ok(Some(_)) = state
        .db
        .get_secret_by_name(&req.name, req.project_id.as_deref())
        .await
    {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("Secret '{}' already exists in this project scope", req.name),
        ));
    }

    // Encrypt the value
    let encrypted = encrypt_value(master_key, req.value.as_bytes())?;

    let id = uuid::Uuid::new_v4().to_string();
    let secret = state
        .db
        .insert_secret(
            &id,
            &req.name,
            &req.description,
            req.project_id.as_deref(),
            &encrypted,
            Some(&claims.sub),
        )
        .await
        .map_err(|e| {
            err(StatusCode::INTERNAL_SERVER_ERROR, {
                tracing::warn!("vault create error: {e}");
                "failed to create secret"
            })
        })?;

    let _ = state
        .db
        .insert_event(
            "secret",
            &id,
            "created",
            Some(&format!("name={}", req.name)),
        )
        .await;
    tracing::info!("Secret created: {} (by {})", req.name, claims.username);

    Ok((StatusCode::CREATED, Json(secret)))
}

// ---------------------------------------------------------------------------
// GET /api/v1/secrets/:id — get secret value (decrypted)
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
struct SecretResponse {
    #[serde(flatten)]
    secret: crate::db::secrets::Secret,
    value: String,
}

async fn get_secret(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<SecretResponse>, ApiError> {
    require_role(&claims, "operator").map_err(|e| (e.0, e.1))?;

    let master_key = state.vault_key.as_ref().ok_or_else(vault_sealed)?;

    let secret = state
        .db
        .get_secret(&id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, &format!("Secret '{}' not found", id)))?;

    // SECURITY: enforce tenant isolation — the caller must belong to the
    // secret's project (a global admin bypasses).
    if let Some(pid) = secret.project_id.as_deref() {
        crate::api::authz::require_project_role(&state.db, &claims, pid, "operator").await?;
    }

    let encrypted = state
        .db
        .get_current_version_encrypted(&id)
        .await
        .map_err(|e| {
            err(StatusCode::INTERNAL_SERVER_ERROR, {
                tracing::warn!("vault db error: {e}");
                "database error"
            })
        })?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "No version data found"))?;

    let decrypted = decrypt_value(master_key, &encrypted)?;
    let value = String::from_utf8(decrypted).map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Secret value is not valid UTF-8",
        )
    })?;

    // SECURITY: a secret read MUST be recorded before the value is returned;
    // fail closed if the audit write fails (access logging is a control, not
    // best-effort telemetry).
    state
        .db
        .insert_event(
            "secret",
            &id,
            "read",
            Some(&format!("name={}, by={}", secret.name, claims.username)),
        )
        .await
        .map_err(|_| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "audit logging failed; secret read denied",
            )
        })?;

    Ok(Json(SecretResponse { secret, value }))
}

// ---------------------------------------------------------------------------
// PUT /api/v1/secrets/:id — update description
// ---------------------------------------------------------------------------

async fn update_secret(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
    Json(req): Json<UpdateSecret>,
) -> Result<Json<crate::db::secrets::Secret>, ApiError> {
    require_role(&claims, "operator").map_err(|e| (e.0, e.1))?;

    // Verify exists + enforce tenant isolation.
    let existing = state
        .db
        .get_secret(&id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, &format!("Secret '{}' not found", id)))?;
    if let Some(pid) = existing.project_id.as_deref() {
        crate::api::authz::require_project_role(&state.db, &claims, pid, "operator").await?;
    }

    let secret = state.db.update_secret(&id, &req).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, {
            tracing::warn!("vault update error: {e}");
            "failed to update secret"
        })
    })?;

    let _ = state.db.insert_event("secret", &id, "updated", None).await;
    tracing::info!("Secret updated: {} (by {})", secret.name, claims.username);

    Ok(Json(secret))
}

// ---------------------------------------------------------------------------
// DELETE /api/v1/secrets/:id — delete secret + all versions
// ---------------------------------------------------------------------------

async fn delete_secret(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_role(&claims, "admin").map_err(|e| (e.0, e.1))?;

    let secret = state
        .db
        .get_secret(&id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, &format!("Secret '{}' not found", id)))?;

    let deleted = state.db.delete_secret(&id).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, {
            tracing::warn!("vault db error: {e}");
            "database error"
        })
    })?;

    if !deleted {
        return Err(err(
            StatusCode::NOT_FOUND,
            &format!("Secret '{}' not found", id),
        ));
    }

    let _ = state
        .db
        .insert_event(
            "secret",
            &id,
            "deleted",
            Some(&format!("name={}", secret.name)),
        )
        .await;
    tracing::info!("Secret deleted: {} (by {})", secret.name, claims.username);

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// GET /api/v1/secrets/:id/versions — list version history
// ---------------------------------------------------------------------------

async fn list_versions(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Verify secret exists
    let secret = state
        .db
        .get_secret(&id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, &format!("Secret '{}' not found", id)))?;

    let versions = state.db.list_secret_versions(&id).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, {
            tracing::warn!("vault db error: {e}");
            "database error"
        })
    })?;

    Ok(Json(serde_json::json!({
        "secret_id": id,
        "secret_name": secret.name,
        "current_version": secret.current_version,
        "total_versions": versions.len(),
        "versions": versions,
    })))
}

// ---------------------------------------------------------------------------
// GET /api/v1/secrets/:id/versions/:version — get specific version (decrypted)
// ---------------------------------------------------------------------------

async fn get_version(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path((id, version)): Path<(String, i64)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_role(&claims, "operator").map_err(|e| (e.0, e.1))?;

    let master_key = state.vault_key.as_ref().ok_or_else(vault_sealed)?;

    let secret = state
        .db
        .get_secret(&id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, &format!("Secret '{}' not found", id)))?;

    // SECURITY: enforce tenant isolation before decrypting a version value.
    if let Some(pid) = secret.project_id.as_deref() {
        crate::api::authz::require_project_role(&state.db, &claims, pid, "operator").await?;
    }

    let encrypted = state
        .db
        .get_secret_version_encrypted(&id, version)
        .await
        .map_err(|e| {
            err(StatusCode::INTERNAL_SERVER_ERROR, {
                tracing::warn!("vault db error: {e}");
                "database error"
            })
        })?
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                &format!("Version {} not found for secret '{}'", version, id),
            )
        })?;

    let decrypted = decrypt_value(master_key, &encrypted)?;
    let value = String::from_utf8(decrypted).map_err(|_| {
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Secret value is not valid UTF-8",
        )
    })?;

    // SECURITY: record the version read before returning; fail closed.
    state
        .db
        .insert_event(
            "secret",
            &id,
            "read",
            Some(&format!(
                "name={}, version={}, by={}",
                secret.name, version, claims.username
            )),
        )
        .await
        .map_err(|_| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "audit logging failed; secret read denied",
            )
        })?;

    Ok(Json(serde_json::json!({
        "secret_id": id,
        "secret_name": secret.name,
        "version": version,
        "value": value,
    })))
}

// ---------------------------------------------------------------------------
// POST /api/v1/secrets/:id/rotate — add new version with new value
// ---------------------------------------------------------------------------

async fn rotate_secret(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Path(id): Path<String>,
    Json(req): Json<RotateSecret>,
) -> Result<Json<crate::db::secrets::Secret>, ApiError> {
    require_role(&claims, "operator").map_err(|e| (e.0, e.1))?;

    let master_key = state.vault_key.as_ref().ok_or_else(vault_sealed)?;

    let secret = state
        .db
        .get_secret(&id)
        .await
        .map_err(|_| err(StatusCode::NOT_FOUND, &format!("Secret '{}' not found", id)))?;

    // SECURITY: enforce tenant isolation before rotating (writing) the value.
    if let Some(pid) = secret.project_id.as_deref() {
        crate::api::authz::require_project_role(&state.db, &claims, pid, "operator").await?;
    }

    if req.value.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Secret value cannot be empty"));
    }

    let new_version = secret.current_version + 1;
    let encrypted = encrypt_value(master_key, req.value.as_bytes())?;

    state
        .db
        .insert_secret_version(&id, new_version, &encrypted, Some(&claims.sub))
        .await
        .map_err(|e| {
            err(StatusCode::INTERNAL_SERVER_ERROR, {
                tracing::warn!("vault rotate error: {e}");
                "failed to rotate secret"
            })
        })?;

    let updated = state.db.get_secret(&id).await.map_err(|e| {
        err(StatusCode::INTERNAL_SERVER_ERROR, {
            tracing::warn!("vault db error: {e}");
            "database error"
        })
    })?;

    let _ = state
        .db
        .insert_event(
            "secret",
            &id,
            "rotated",
            Some(&format!(
                "name={}, version={}, by={}",
                updated.name, new_version, claims.username
            )),
        )
        .await;
    tracing::info!(
        "Secret rotated: {} -> v{} (by {})",
        updated.name,
        new_version,
        claims.username
    );

    Ok(Json(updated))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 32];
        let plaintext = b"super-secret-password-123!";
        let encrypted = encrypt_value(&key, plaintext).unwrap();
        // Must be nonce(12) + plaintext.len() + tag(16)
        assert_eq!(encrypted.len(), 12 + plaintext.len() + 16);

        let decrypted = decrypt_value(&key, &encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_wrong_key_fails() {
        let key1 = [0x42u8; 32];
        let key2 = [0x43u8; 32];
        let plaintext = b"secret";
        let encrypted = encrypt_value(&key1, plaintext).unwrap();

        let result = decrypt_value(&key2, &encrypted);
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_plaintext() {
        // Edge case: empty plaintext should still encrypt/decrypt
        let key = [0xAAu8; 32];
        let plaintext = b"";
        let encrypted = encrypt_value(&key, plaintext).unwrap();
        assert_eq!(encrypted.len(), 12 + 0 + 16); // nonce + empty + tag

        let decrypted = decrypt_value(&key, &encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_large_value() {
        let key = [0xBBu8; 32];
        let plaintext: Vec<u8> = (0..65536).map(|i| (i % 256) as u8).collect();
        let encrypted = encrypt_value(&key, &plaintext).unwrap();
        let decrypted = decrypt_value(&key, &encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_corrupt_data_too_short() {
        let key = [0xCCu8; 32];
        let result = decrypt_value(&key, &[0u8; 10]); // Too short
        assert!(result.is_err());
    }

    #[test]
    fn test_each_encryption_unique_nonce() {
        let key = [0xDDu8; 32];
        let plaintext = b"same-data";
        let enc1 = encrypt_value(&key, plaintext).unwrap();
        let enc2 = encrypt_value(&key, plaintext).unwrap();
        // Same plaintext, different nonces → different ciphertexts
        assert_ne!(enc1, enc2);
        // But both decrypt to same value
        assert_eq!(
            decrypt_value(&key, &enc1).unwrap(),
            decrypt_value(&key, &enc2).unwrap()
        );
    }
}
