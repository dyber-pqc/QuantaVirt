// ===========================================================================
// QuantaCenter Secrets Vault API
// File: tools/quantacenter/src/api/vault.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 7C: Encrypted secrets storage with AES-256-GCM encryption at rest.
// The master key is derived from a passphrase via Argon2id (with a random
// per-installation salt) and held in memory; see "Vault cryptography". If no passphrase is configured, the vault is "sealed" — metadata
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

/// The VM whose disk passphrase this secret is (api/disk_keys.rs).
async fn disk_key_vm(state: &AppState, secret_id: &str) -> Result<Option<String>, ApiError> {
    state
        .db
        .vm_with_disk_key_secret(secret_id)
        .await
        .map_err(|e| {
            tracing::warn!("vault db error: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "database error")
        })
}

/// A VM's disk passphrase is read with operator rights on that VM.
async fn require_disk_key_access(
    state: &AppState,
    claims: &Claims,
    secret_id: &str,
) -> Result<(), ApiError> {
    if let Some(vm_id) = disk_key_vm(state, secret_id).await? {
        crate::api::authz::require_vm_role(&state.db, claims, &vm_id, "operator").await?;
    }
    Ok(())
}

/// A VM's disk passphrase never changes or goes while the VM exists: the
/// disk's LUKS header only opens with it.
async fn refuse_disk_key_change(state: &AppState, secret_id: &str) -> Result<(), ApiError> {
    if let Some(vm_id) = disk_key_vm(state, secret_id).await? {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "this secret is the disk passphrase of VM {vm_id}; changing or deleting it \
                 would lock the VM's disk (it goes when the VM is destroyed)"
            ),
        ));
    }
    Ok(())
}

fn vault_sealed() -> ApiError {
    err(
        StatusCode::SERVICE_UNAVAILABLE,
        "Vault is sealed. Configure vault.master_passphrase or set QUANTACENTER_VAULT_KEY.",
    )
}

// ---------------------------------------------------------------------------
// Vault cryptography
// ---------------------------------------------------------------------------
//
// Master key: Argon2id(passphrase, kdf_salt), where kdf_salt is 16 random
// bytes stored once per installation (table vault_meta, migration 022).
//
// Secret version blob ("v2"): "QVv2" || nonce(12) || AES-256-GCM(value) || tag.
// The associated data binds it to its secret ID and version, so a blob
// copied to another secret or version does not decrypt.
//
// Before v2 the salt was the fixed string LEGACY_KDF_SALT on every
// installation and blobs (nonce || ciphertext || tag) had no associated
// data. unseal() re-encrypts such blobs once; nothing else reads them.

const BLOB_MAGIC: &[u8; 4] = b"QVv2";
const LEGACY_KDF_SALT: &[u8] = b"QuantaCenter-Vault-v1";
const KDF_SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// The check value is sealed as this pseudo secret; real IDs are UUIDs.
const VERIFIER_ID: &str = "";
const VERIFIER_PLAINTEXT: &[u8] = b"quantacenter-vault-verifier";

type VaultKey = zeroize::Zeroizing<[u8; 32]>;

fn derive_key(passphrase: &str, salt: &[u8]) -> anyhow::Result<VaultKey> {
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    argon2::Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|e| anyhow::anyhow!("vault key derivation failed: {e}"))?;
    Ok(key)
}

fn blob_aad(secret_id: &str, version: i64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + secret_id.len());
    aad.extend_from_slice(b"quantacenter-vault-v2\0");
    aad.extend_from_slice(secret_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&version.to_be_bytes());
    aad
}

fn is_legacy_blob(blob: &[u8]) -> bool {
    !blob.starts_with(BLOB_MAGIC)
}

/// Encrypt a secret version's value (v2 format).
fn seal(
    key: &[u8; 32],
    secret_id: &str,
    version: i64,
    plaintext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use rand::RngCore;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("bad vault key"))?;
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let aad = blob_aad(secret_id, version);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;

    let mut out = Vec::with_capacity(BLOB_MAGIC.len() + NONCE_LEN + ct.len());
    out.extend_from_slice(BLOB_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a v2 blob; fails for a legacy blob, a wrong key, or a blob that
/// belongs to another secret or version.
fn open(key: &[u8; 32], secret_id: &str, version: i64, blob: &[u8]) -> anyhow::Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    if is_legacy_blob(blob) {
        anyhow::bail!("secret is in the pre-v2 format and was not re-encrypted");
    }
    let body = &blob[BLOB_MAGIC.len()..];
    if body.len() < NONCE_LEN + TAG_LEN {
        anyhow::bail!("corrupt encrypted data: too short");
    }
    let (nonce, ct) = body.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("bad vault key"))?;
    let aad = blob_aad(secret_id, version);
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
        .map_err(|_| {
            anyhow::anyhow!(
                "decryption failed: wrong key, corrupt data, or a value moved from another secret"
            )
        })
}

/// Decrypt a pre-v2 blob (nonce || ciphertext || tag, no associated data).
fn open_legacy(key: &[u8; 32], blob: &[u8]) -> anyhow::Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};

    if blob.len() < NONCE_LEN + TAG_LEN {
        anyhow::bail!("corrupt encrypted data: too short");
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("bad vault key"))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|_| anyhow::anyhow!("decryption failed"))
}

pub(crate) fn encrypt_value(
    key: &[u8; 32],
    secret_id: &str,
    version: i64,
    plaintext: &[u8],
) -> Result<Vec<u8>, ApiError> {
    seal(key, secret_id, version, plaintext)
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Encryption failed"))
}

/// Decrypt a stored secret version (used by the API and the backup scheduler).
pub(crate) fn decrypt_value(
    key: &[u8; 32],
    secret_id: &str,
    version: i64,
    blob: &[u8],
) -> Result<Vec<u8>, ApiError> {
    open(key, secret_id, version, blob).map_err(|e| {
        tracing::warn!("vault: secret {secret_id} version {version}: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed")
    })
}

/// Derive the vault key from the passphrase at startup.
///
/// Creates the installation's random KDF salt on first use, checks the
/// passphrase against the stored check value, and re-encrypts any secret
/// versions still in the pre-v2 format (fixed salt, no associated data).
/// Fails, leaving the vault sealed, when the passphrase is wrong: it does
/// not open the check value, or there are secrets and it opens none.
pub(crate) async fn unseal(db: &crate::db::Database, passphrase: &str) -> anyhow::Result<VaultKey> {
    let mut new_salt = [0u8; KDF_SALT_LEN];
    {
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut new_salt);
    }
    let (salt, verifier) = db.vault_meta_get_or_create(&new_salt).await?;
    if salt.len() < KDF_SALT_LEN {
        anyhow::bail!("stored vault KDF salt is too short ({} bytes)", salt.len());
    }
    let key = derive_key(passphrase, &salt)?;

    let mut proven = false;
    if let Some(v) = &verifier {
        open(&key, VERIFIER_ID, 0, v).map_err(|_| {
            anyhow::anyhow!("the vault passphrase is not the one this vault was set up with")
        })?;
        proven = true;
    }

    let blobs = db.list_secret_version_blobs().await?;
    let (legacy, current): (Vec<_>, Vec<_>) =
        blobs.into_iter().partition(|(_, _, b)| is_legacy_blob(b));

    if !legacy.is_empty() {
        let legacy_key = derive_key(passphrase, LEGACY_KDF_SALT)?;
        let (mut migrated, mut failed) = (0usize, 0usize);
        for (id, version, blob) in &legacy {
            match open_legacy(&legacy_key, blob) {
                Ok(plain) => {
                    let plain = zeroize::Zeroizing::new(plain);
                    let sealed = seal(&key, id, *version, &plain)?;
                    db.update_secret_version_blob(id, *version, &sealed).await?;
                    migrated += 1;
                }
                Err(_) => failed += 1,
            }
        }
        if migrated == 0 && !proven {
            anyhow::bail!(
                "the vault passphrase decrypts none of the {} existing secret version(s)",
                legacy.len()
            );
        }
        proven = proven || migrated > 0;
        tracing::info!(
            "Vault: re-encrypted {migrated} secret version(s) with the installation's \
             salt and per-secret binding"
        );
        if failed > 0 {
            tracing::error!(
                "Vault: {failed} secret version(s) could not be decrypted with this \
                 passphrase and stay unreadable"
            );
        }
    }

    if !proven {
        if let Some((id, version, blob)) = current.first() {
            open(&key, id, *version, blob).map_err(|_| {
                anyhow::anyhow!("the vault passphrase does not decrypt the existing secrets")
            })?;
        }
    }
    if verifier.is_none() {
        db.vault_set_verifier(&seal(&key, VERIFIER_ID, 0, VERIFIER_PLAINTEXT)?)
            .await?;
    }
    Ok(key)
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

    // Encrypt the value, bound to the new secret's ID and version 1
    let id = uuid::Uuid::new_v4().to_string();
    let encrypted = encrypt_value(master_key, &id, 1, req.value.as_bytes())?;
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
    require_disk_key_access(&state, &claims, &id).await?;

    let (version, encrypted) = state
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

    let decrypted = decrypt_value(master_key, &id, version, &encrypted)?;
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
    refuse_disk_key_change(&state, &id).await?;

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
    require_disk_key_access(&state, &claims, &id).await?;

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

    let decrypted = decrypt_value(master_key, &id, version, &encrypted)?;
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
    refuse_disk_key_change(&state, &id).await?;

    // SECURITY: enforce tenant isolation before rotating (writing) the value.
    if let Some(pid) = secret.project_id.as_deref() {
        crate::api::authz::require_project_role(&state.db, &claims, pid, "operator").await?;
    }

    if req.value.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Secret value cannot be empty"));
    }

    let new_version = secret.current_version + 1;
    let encrypted = encrypt_value(master_key, &id, new_version, req.value.as_bytes())?;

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

    const KEY: [u8; 32] = [0x42; 32];

    #[test]
    fn roundtrip() {
        let blob = seal(&KEY, "s1", 1, b"super-secret").unwrap();
        assert!(blob.starts_with(BLOB_MAGIC));
        assert_eq!(blob.len(), 4 + NONCE_LEN + 12 + TAG_LEN);
        assert_eq!(open(&KEY, "s1", 1, &blob).unwrap(), b"super-secret");
    }

    #[test]
    fn wrong_key_fails() {
        let blob = seal(&KEY, "s1", 1, b"secret").unwrap();
        assert!(open(&[0x43; 32], "s1", 1, &blob).is_err());
    }

    #[test]
    fn blob_is_bound_to_secret_and_version() {
        let blob = seal(&KEY, "s1", 2, b"secret").unwrap();
        assert!(
            open(&KEY, "s2", 2, &blob).is_err(),
            "moved to another secret"
        );
        assert!(
            open(&KEY, "s1", 1, &blob).is_err(),
            "moved to another version"
        );
        assert!(open(&KEY, "s1", 2, &blob).is_ok());
    }

    #[test]
    fn empty_and_large_values() {
        let blob = seal(&KEY, "s", 1, b"").unwrap();
        assert_eq!(open(&KEY, "s", 1, &blob).unwrap(), b"");
        let big: Vec<u8> = (0..65536).map(|i| (i % 256) as u8).collect();
        let blob = seal(&KEY, "s", 1, &big).unwrap();
        assert_eq!(open(&KEY, "s", 1, &blob).unwrap(), big);
    }

    #[test]
    fn corrupt_and_legacy_blobs_are_rejected() {
        assert!(open(&KEY, "s", 1, b"QVv2short").is_err());
        assert!(open(&KEY, "s", 1, &[0u8; 40]).is_err());
    }

    #[test]
    fn unique_nonces() {
        let a = seal(&KEY, "s", 1, b"same").unwrap();
        let b = seal(&KEY, "s", 1, b"same").unwrap();
        assert_ne!(a, b);
    }

    /// A pre-v2 blob, as the old code wrote it.
    fn legacy_seal(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::{Aead, KeyInit};
        use aes_gcm::{Aes256Gcm, Nonce};
        let nonce = [7u8; NONCE_LEN];
        let ct = Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .unwrap();
        [nonce.as_slice(), &ct].concat()
    }

    #[test]
    fn legacy_blob_opens_only_through_open_legacy() {
        let blob = legacy_seal(&KEY, b"old");
        assert!(is_legacy_blob(&blob));
        assert_eq!(open_legacy(&KEY, &blob).unwrap(), b"old");
        assert!(open(&KEY, "s", 1, &blob).is_err());
    }

    #[test]
    fn salt_changes_the_key() {
        let a = derive_key("passphrase", &[1u8; 16]).unwrap();
        let b = derive_key("passphrase", &[2u8; 16]).unwrap();
        assert_ne!(*a, *b);
    }

    // Database-backed (PostgreSQL, like the other db tests).

    #[tokio::test]
    async fn unseal_migrates_legacy_secrets_and_checks_the_passphrase() {
        let db = crate::db::Database::connect_test().await.unwrap();
        let legacy_key = derive_key("correct horse", LEGACY_KDF_SALT).unwrap();
        db.insert_secret(
            "s1",
            "old",
            "",
            None,
            &legacy_seal(&legacy_key, b"v1"),
            None,
        )
        .await
        .unwrap();

        // Wrong passphrase: nothing decrypts, the vault stays sealed.
        assert!(unseal(&db, "wrong").await.is_err());

        // Right passphrase: re-encrypted with the installation salt, bound
        // to s1/1, and the check value is stored.
        let key = unseal(&db, "correct horse").await.unwrap();
        let (version, blob) = db
            .get_current_version_encrypted("s1")
            .await
            .unwrap()
            .unwrap();
        assert!(!is_legacy_blob(&blob));
        assert_eq!(open(&key, "s1", version, &blob).unwrap(), b"v1");
        assert_ne!(*key, *legacy_key, "the fixed salt is no longer used");

        // Restart: same key; a wrong passphrase now fails the check value.
        let again = unseal(&db, "correct horse").await.unwrap();
        assert_eq!(*again, *key);
        assert!(unseal(&db, "wrong").await.is_err());
    }

    #[tokio::test]
    async fn unseal_fresh_vault_sets_check_value() {
        let db = crate::db::Database::connect_test().await.unwrap();
        let key = unseal(&db, "first passphrase").await.unwrap();
        let (_, verifier) = db.vault_meta_get_or_create(&[0u8; 16]).await.unwrap();
        let verifier = verifier.expect("check value stored");
        assert_eq!(
            open(&key, VERIFIER_ID, 0, &verifier).unwrap(),
            VERIFIER_PLAINTEXT
        );
        assert!(unseal(&db, "other passphrase").await.is_err());
    }
}
