// ===========================================================================
// QuantaCenter User Database Operations
// File: tools/quantacenter/src/db/users.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 4A: User management, password hashing (argon2id), API key CRUD,
// and session tracking for the identity spine of QuantaCenter.
// ===========================================================================

use super::Database;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub role: String,
    pub enabled: bool,
    pub last_login: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    // NOTE: password_hash and mfa_secret are NEVER serialised to API responses
}

#[derive(Debug, Deserialize)]
pub struct CreateUser {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default = "default_role")]
    pub role: String,
}

fn default_role() -> String {
    "viewer".to_string()
}

#[derive(Debug, Deserialize)]
pub struct UpdateUser {
    pub email: Option<String>,
    pub role: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKey {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub prefix: String,
    pub permissions: String, // JSON array string
    pub expires_at: Option<String>,
    pub last_used: Option<String>,
    pub created_at: String,
}

/// Returned only on creation — the raw key is shown once and never stored.
#[derive(Debug, Serialize)]
pub struct ApiKeyCreated {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub key: String, // full raw key, shown ONCE
    /// Highest role the key acts with (never above its owner's current role).
    pub role: String,
    pub expires_at: Option<String>,
    pub created_at: String,
}

/// Roles an API key can be capped at, lowest first.
pub const API_KEY_ROLES: [&str; 3] = ["viewer", "operator", "admin"];

fn role_rank(role: &str) -> Option<usize> {
    API_KEY_ROLES.iter().position(|r| *r == role)
}

/// The `permissions` value stored for a key capped at `role`.
pub fn api_key_permissions(role: &str) -> Result<String> {
    if role_rank(role).is_none() {
        bail!("unknown role {role:?}");
    }
    Ok(serde_json::to_string(&[format!("role:{role}")])?)
}

/// The role a request made with an API key acts with: the lower of the
/// key's cap and the owner's current role, so demoting the owner also limits
/// their keys. `[]` (keys from before caps existed) means the owner's role.
/// Anything this version does not understand refuses the key (`None`)
/// rather than ignoring a restriction.
pub fn api_key_effective_role(permissions: &str, user_role: &str) -> Option<String> {
    let user_rank = role_rank(user_role)?;
    let entries: Vec<String> = serde_json::from_str(permissions).ok()?;
    let mut rank = user_rank;
    for entry in &entries {
        let cap = role_rank(entry.strip_prefix("role:")?)?;
        rank = rank.min(cap);
    }
    Some(API_KEY_ROLES[rank].to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub user_id: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub expires_at: String,
    pub created_at: String,
}

// ---------------------------------------------------------------------------
// Password hashing helpers
// ---------------------------------------------------------------------------

/// Hash a plaintext password with argon2id.
pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("Failed to hash password: {}", e))?;
    Ok(hash.to_string())
}

/// Verify a plaintext password against an argon2id hash.
pub fn verify_password(password: &str, hash: &str) -> Result<bool> {
    let parsed = PasswordHash::new(hash)
        .map_err(|e| anyhow::anyhow!("Invalid password hash format: {}", e))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// A random 24-character alphanumeric password for the first admin user
/// (about 143 bits, from the thread-local CSPRNG).
pub fn generate_initial_password() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..24)
        .map(|_| {
            let idx = rng.gen_range(0..62u8);
            match idx {
                0..=9 => (b'0' + idx) as char,
                10..=35 => (b'a' + idx - 10) as char,
                _ => (b'A' + idx - 36) as char,
            }
        })
        .collect()
}

/// SHA-256 hash a string and return hex-encoded digest.
fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Generate a random API key: `qvk_<32 hex chars>`.
fn generate_api_key() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let bytes: [u8; 16] = rng.gen();
    format!("qvk_{}", hex::encode(bytes))
}

// ---------------------------------------------------------------------------
// Row mappers
// ---------------------------------------------------------------------------

fn map_user(row: &tokio_postgres::Row) -> User {
    User {
        id: row.get(0),
        username: row.get(1),
        email: row.get(2),
        role: row.get(3),
        enabled: row.get(4),
        last_login: row.get(5),
        created_at: row.get(6),
        updated_at: row.get(7),
    }
}

fn map_api_key(row: &tokio_postgres::Row) -> ApiKey {
    ApiKey {
        id: row.get(0),
        user_id: row.get(1),
        name: row.get(2),
        prefix: row.get(3),
        permissions: row.get(4),
        expires_at: row.get(5),
        last_used: row.get(6),
        created_at: row.get(7),
    }
}

const USER_COLS: &str = "id, username, email, role, enabled, last_login, created_at, updated_at";

const API_KEY_COLS: &str =
    "id, user_id, name, prefix, permissions, expires_at, last_used, created_at";

// ---------------------------------------------------------------------------
// User CRUD
// ---------------------------------------------------------------------------

impl Database {
    /// Create a new user with argon2id-hashed password.
    pub async fn insert_user(&self, id: &str, req: &CreateUser) -> Result<User> {
        let password_hash = hash_password(&req.password)?;
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO users (id, username, email, password_hash, role) \
                 VALUES ($1, $2, $3, $4, $5)",
                &[
                    &id,
                    &req.username.as_str(),
                    &req.email as &(dyn tokio_postgres::types::ToSql + Sync),
                    &password_hash.as_str(),
                    &req.role.as_str(),
                ],
            )
            .await
            .with_context(|| format!("Failed to insert user '{}'", req.username))?;
        drop(client);
        self.get_user(id).await
    }

    /// Get a user by ID (no password_hash exposed).
    pub async fn get_user(&self, id: &str) -> Result<User> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                &format!("SELECT {} FROM users WHERE id = $1", USER_COLS),
                &[&id],
            )
            .await?;
        Ok(map_user(&row))
    }

    /// Get a user by username — used for login.
    pub async fn get_user_by_username(&self, username: &str) -> Result<Option<User>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {} FROM users WHERE username = $1", USER_COLS),
                &[&username],
            )
            .await?;
        Ok(row.as_ref().map(map_user))
    }

    /// Get the password hash for a user (internal use only — login flow).
    pub async fn get_user_password_hash(&self, username: &str) -> Result<Option<(String, String)>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, password_hash FROM users WHERE username = $1 AND enabled = true",
                &[&username],
            )
            .await?;
        Ok(row.map(|r| (r.get::<usize, String>(0), r.get::<usize, String>(1))))
    }

    /// List all users (admin).
    pub async fn list_users(&self) -> Result<Vec<User>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {} FROM users ORDER BY username", USER_COLS),
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_user).collect())
    }

    /// List users with pagination (admin).
    pub async fn list_users_paged(
        &self,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<User>> {
        let client = self.pool.get().await?;
        let total: i64 = client
            .query_one("SELECT COUNT(*) FROM users", &[])
            .await?
            .get(0);
        let limit = page.limit();
        let offset = page.offset();
        let rows = client
            .query(
                &format!(
                    "SELECT {} FROM users ORDER BY username LIMIT $1 OFFSET $2",
                    USER_COLS
                ),
                &[&limit, &offset],
            )
            .await?;
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_user).collect(),
            total,
            page,
        ))
    }

    /// Update user fields (admin or self).
    pub async fn update_user(&self, id: &str, req: &UpdateUser) -> Result<User> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        if let Some(ref email) = req.email {
            client
                .execute(
                    "UPDATE users SET email = $1, updated_at = $2 WHERE id = $3",
                    &[&email.as_str(), &now.as_str(), &id],
                )
                .await?;
        }
        if let Some(ref role) = req.role {
            client
                .execute(
                    "UPDATE users SET role = $1, updated_at = $2 WHERE id = $3",
                    &[&role.as_str(), &now.as_str(), &id],
                )
                .await?;
        }
        if let Some(enabled) = req.enabled {
            client
                .execute(
                    "UPDATE users SET enabled = $1, updated_at = $2 WHERE id = $3",
                    &[&enabled, &now.as_str(), &id],
                )
                .await?;
        }
        drop(client);
        self.get_user(id).await
    }

    /// Change a user's password.
    pub async fn change_password(&self, id: &str, new_password: &str) -> Result<()> {
        let password_hash = hash_password(new_password)?;
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        let rows = client
            .execute(
                "UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3",
                &[&password_hash.as_str(), &now.as_str(), &id],
            )
            .await?;
        if rows == 0 {
            bail!("User '{}' not found", id);
        }
        Ok(())
    }

    /// Soft-delete: disable a user account.
    pub async fn disable_user(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        let rows = client
            .execute(
                "UPDATE users SET enabled = false, updated_at = $1 WHERE id = $2",
                &[&now.as_str(), &id],
            )
            .await?;
        Ok(rows > 0)
    }

    /// Hard-delete a user (cascades to api_keys and sessions via FK).
    pub async fn delete_user(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM users WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// Update last_login timestamp.
    pub async fn touch_user_login(&self, id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client
            .execute(
                "UPDATE users SET last_login = $1 WHERE id = $2",
                &[&now.as_str(), &id],
            )
            .await?;
        Ok(())
    }

    /// Count users (for bootstrap check).
    pub async fn count_users(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client.query_one("SELECT COUNT(*) FROM users", &[]).await?;
        Ok(row.get(0))
    }

    // -----------------------------------------------------------------------
    // API Key CRUD
    // -----------------------------------------------------------------------

    /// Create an API key — returns the raw key only once.
    pub async fn insert_api_key(
        &self,
        id: &str,
        user_id: &str,
        name: &str,
        role: &str,
        expires_at: Option<&str>,
    ) -> Result<ApiKeyCreated> {
        let permissions = api_key_permissions(role)?;
        let raw_key = generate_api_key();
        let key_hash = sha256_hex(&raw_key);
        let prefix = &raw_key[..12]; // "qvk_" + 8 hex chars

        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO api_keys (id, user_id, name, key_hash, prefix, permissions, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[
                    &id,
                    &user_id,
                    &name,
                    &key_hash.as_str(),
                    &prefix,
                    &permissions.as_str(),
                    &expires_at,
                ],
            )
            .await?;

        let row = client
            .query_one("SELECT created_at FROM api_keys WHERE id = $1", &[&id])
            .await?;
        let created_at: String = row.get(0);

        Ok(ApiKeyCreated {
            id: id.to_string(),
            name: name.to_string(),
            prefix: prefix.to_string(),
            key: raw_key,
            role: role.to_string(),
            expires_at: expires_at.map(str::to_string),
            created_at,
        })
    }

    /// List API keys for a user (never exposes key_hash).
    pub async fn list_api_keys(&self, user_id: &str) -> Result<Vec<ApiKey>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {} FROM api_keys WHERE user_id = $1 ORDER BY created_at DESC",
                    API_KEY_COLS
                ),
                &[&user_id],
            )
            .await?;
        Ok(rows.iter().map(map_api_key).collect())
    }

    /// Validate an API key — returns (user_id, permissions, role) if valid.
    pub async fn validate_api_key(
        &self,
        raw_key: &str,
    ) -> Result<Option<(String, String, String)>> {
        let key_hash = sha256_hex(raw_key);
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT ak.user_id, ak.permissions, u.role \
                 FROM api_keys ak \
                 JOIN users u ON u.id = ak.user_id \
                 WHERE ak.key_hash = $1 AND u.enabled = true \
                   AND (ak.expires_at IS NULL OR ak.expires_at::timestamptz > NOW())",
                &[&key_hash.as_str()],
            )
            .await?;

        let result = row.map(|r| {
            (
                r.get::<usize, String>(0),
                r.get::<usize, String>(1),
                r.get::<usize, String>(2),
            )
        });

        // Touch last_used
        if result.is_some() {
            let now = chrono::Utc::now().to_rfc3339();
            let hash = sha256_hex(raw_key);
            let _ = client
                .execute(
                    "UPDATE api_keys SET last_used = $1 WHERE key_hash = $2",
                    &[&now.as_str(), &hash.as_str()],
                )
                .await;
        }

        Ok(result)
    }

    /// Delete (revoke) an API key.
    pub async fn delete_api_key(&self, key_id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM api_keys WHERE id = $1", &[&key_id])
            .await?;
        Ok(rows > 0)
    }

    /// Get an API key by ID (for ownership check before delete).
    pub async fn get_api_key(&self, key_id: &str) -> Result<Option<ApiKey>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {} FROM api_keys WHERE id = $1", API_KEY_COLS),
                &[&key_id],
            )
            .await?;
        Ok(row.as_ref().map(map_api_key))
    }

    // -----------------------------------------------------------------------
    // Session management
    // -----------------------------------------------------------------------

    /// Create a session entry for a JWT (enables explicit logout/revocation).
    pub async fn insert_session(
        &self,
        id: &str,
        user_id: &str,
        token_hash: &str,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
        expires_at: &str,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO sessions (id, user_id, token_hash, ip_address, user_agent, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &id,
                    &user_id,
                    &token_hash,
                    &ip_address as &(dyn tokio_postgres::types::ToSql + Sync),
                    &user_agent as &(dyn tokio_postgres::types::ToSql + Sync),
                    &expires_at,
                ],
            )
            .await?;
        Ok(())
    }

    /// Check if a session (by token hash) is still valid.
    pub async fn is_session_valid(&self, token_hash: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT COUNT(*) FROM sessions \
                 WHERE token_hash = $1",
                &[&token_hash],
            )
            .await?;
        let count: i64 = row.get(0);
        Ok(count > 0)
    }

    /// Invalidate a session (logout).
    pub async fn delete_session_by_token_hash(&self, token_hash: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM sessions WHERE token_hash = $1", &[&token_hash])
            .await?;
        Ok(rows > 0)
    }

    /// Invalidate all sessions for a user (force logout everywhere).
    pub async fn delete_sessions_for_user(&self, user_id: &str) -> Result<u64> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM sessions WHERE user_id = $1", &[&user_id])
            .await?;
        Ok(rows)
    }

    /// Clean up expired sessions (called periodically).
    pub async fn purge_expired_sessions(&self) -> Result<u64> {
        let client = self.pool.get().await?;
        let rows = client
            .execute(
                "DELETE FROM sessions WHERE expires_at::timestamptz <= NOW()",
                &[],
            )
            .await?;
        Ok(rows)
    }

    /// Bootstrap: create the default admin user if no users exist.
    /// Returns the generated password.
    pub async fn bootstrap_admin(&self) -> Result<Option<String>> {
        if self.count_users().await? > 0 {
            return Ok(None);
        }
        let password = generate_initial_password();
        self.create_bootstrap_admin(&password).await?;
        Ok(Some(password))
    }

    /// Create the default `admin` user with the given password.
    pub async fn create_bootstrap_admin(&self, password: &str) -> Result<()> {
        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "admin".to_string(),
            password: password.to_string(),
            email: None,
            role: "admin".to_string(),
        };
        self.insert_user(&id, &req).await?;
        tracing::info!("Bootstrap: created default admin user (id={})", id);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_db() -> Database {
        Database::connect_test()
            .await
            .expect("Failed to open test database")
    }

    #[test]
    fn test_hash_and_verify_password() {
        let hash = hash_password("hunter2").unwrap();
        assert!(hash.starts_with("$argon2"));
        assert!(verify_password("hunter2", &hash).unwrap());
        assert!(!verify_password("wrong", &hash).unwrap());
    }

    #[tokio::test]
    async fn test_create_and_get_user() {
        let db = test_db().await;
        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "alice".into(),
            password: "s3cure!".into(),
            email: Some("alice@example.com".into()),
            role: "operator".into(),
        };
        let user = db.insert_user(&id, &req).await.unwrap();
        assert_eq!(user.username, "alice");
        assert_eq!(user.role, "operator");
        assert_eq!(user.email, Some("alice@example.com".into()));
        assert!(user.enabled);
    }

    #[tokio::test]
    async fn test_duplicate_username_rejected() {
        let db = test_db().await;
        let req = CreateUser {
            username: "bob".into(),
            password: "pw1".into(),
            email: None,
            role: "viewer".into(),
        };
        let id1 = uuid::Uuid::new_v4().to_string();
        db.insert_user(&id1, &req).await.unwrap();

        let id2 = uuid::Uuid::new_v4().to_string();
        let result = db.insert_user(&id2, &req).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_list_users() {
        let db = test_db().await;
        for name in ["alice", "bob", "charlie"] {
            let id = uuid::Uuid::new_v4().to_string();
            let req = CreateUser {
                username: name.into(),
                password: "pw".into(),
                email: None,
                role: "viewer".into(),
            };
            db.insert_user(&id, &req).await.unwrap();
        }
        let users = db.list_users().await.unwrap();
        assert_eq!(users.len(), 3);
    }

    #[tokio::test]
    async fn test_update_user() {
        let db = test_db().await;
        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "dave".into(),
            password: "pw".into(),
            email: None,
            role: "viewer".into(),
        };
        db.insert_user(&id, &req).await.unwrap();

        let update = UpdateUser {
            email: Some("dave@example.com".into()),
            role: Some("operator".into()),
            enabled: None,
        };
        let user = db.update_user(&id, &update).await.unwrap();
        assert_eq!(user.email, Some("dave@example.com".into()));
        assert_eq!(user.role, "operator");
    }

    #[tokio::test]
    async fn test_change_password() {
        let db = test_db().await;
        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "eve".into(),
            password: "old_pw".into(),
            email: None,
            role: "viewer".into(),
        };
        db.insert_user(&id, &req).await.unwrap();

        // Verify old password works
        let (_, hash) = db.get_user_password_hash("eve").await.unwrap().unwrap();
        assert!(verify_password("old_pw", &hash).unwrap());

        // Change password
        db.change_password(&id, "new_pw").await.unwrap();

        // Verify new password works
        let (_, hash) = db.get_user_password_hash("eve").await.unwrap().unwrap();
        assert!(verify_password("new_pw", &hash).unwrap());
        assert!(!verify_password("old_pw", &hash).unwrap());
    }

    #[tokio::test]
    async fn test_disable_user() {
        let db = test_db().await;
        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "frank".into(),
            password: "pw".into(),
            email: None,
            role: "viewer".into(),
        };
        db.insert_user(&id, &req).await.unwrap();

        db.disable_user(&id).await.unwrap();
        let user = db.get_user(&id).await.unwrap();
        assert!(!user.enabled);

        // Disabled user can't authenticate
        let result = db.get_user_password_hash("frank").await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_api_key_lifecycle() {
        let db = test_db().await;
        let user_id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "grace".into(),
            password: "pw".into(),
            email: None,
            role: "admin".into(),
        };
        db.insert_user(&user_id, &req).await.unwrap();

        // Create API key
        let key_id = uuid::Uuid::new_v4().to_string();
        let created = db
            .insert_api_key(&key_id, &user_id, "ci-deploy", "admin", None)
            .await
            .unwrap();
        assert!(created.key.starts_with("qvk_"));
        assert_eq!(created.name, "ci-deploy");
        assert_eq!(created.role, "admin");

        // List keys
        let keys = db.list_api_keys(&user_id).await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "ci-deploy");

        // Validate key
        let result = db.validate_api_key(&created.key).await.unwrap();
        assert!(result.is_some());
        let (uid, perms, role) = result.unwrap();
        assert_eq!(uid, user_id);
        assert_eq!(role, "admin");
        assert_eq!(
            api_key_effective_role(&perms, &role).as_deref(),
            Some("admin")
        );

        // A key capped at viewer acts as viewer for an admin owner.
        let viewer_id = uuid::Uuid::new_v4().to_string();
        let viewer = db
            .insert_api_key(&viewer_id, &user_id, "read-only", "viewer", None)
            .await
            .unwrap();
        let (_, perms, role) = db.validate_api_key(&viewer.key).await.unwrap().unwrap();
        assert_eq!(
            api_key_effective_role(&perms, &role).as_deref(),
            Some("viewer")
        );

        // An expired key is refused.
        let old_id = uuid::Uuid::new_v4().to_string();
        let old = db
            .insert_api_key(
                &old_id,
                &user_id,
                "expired",
                "admin",
                Some("2001-01-01T00:00:00Z"),
            )
            .await
            .unwrap();
        assert!(db.validate_api_key(&old.key).await.unwrap().is_none());

        // Revoke key
        assert!(db.delete_api_key(&key_id).await.unwrap());
        let result = db.validate_api_key(&created.key).await.unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn api_key_effective_role_caps_and_fails_closed() {
        // Legacy keys: the owner's role.
        assert_eq!(
            api_key_effective_role("[]", "operator").as_deref(),
            Some("operator")
        );
        // The lower of cap and owner role.
        assert_eq!(
            api_key_effective_role(r#"["role:viewer"]"#, "admin").as_deref(),
            Some("viewer")
        );
        assert_eq!(
            api_key_effective_role(r#"["role:admin"]"#, "viewer").as_deref(),
            Some("viewer")
        );
        // Unknown scopes, unknown roles and bad JSON refuse the key.
        assert_eq!(api_key_effective_role(r#"["vms:write"]"#, "admin"), None);
        assert_eq!(api_key_effective_role(r#"["role:root"]"#, "admin"), None);
        assert_eq!(api_key_effective_role("not json", "admin"), None);
        assert_eq!(api_key_effective_role("[]", "superuser"), None);
        assert_eq!(api_key_permissions("viewer").unwrap(), r#"["role:viewer"]"#);
        assert!(api_key_permissions("root").is_err());
    }

    #[tokio::test]
    async fn test_session_lifecycle() {
        let db = test_db().await;
        let user_id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "heidi".into(),
            password: "pw".into(),
            email: None,
            role: "viewer".into(),
        };
        db.insert_user(&user_id, &req).await.unwrap();

        let session_id = uuid::Uuid::new_v4().to_string();
        let token_hash = sha256_hex("fake-jwt-token");
        let expires = "2099-12-31T23:59:59Z";

        // Create session
        db.insert_session(
            &session_id,
            &user_id,
            &token_hash,
            Some("127.0.0.1"),
            None,
            expires,
        )
        .await
        .unwrap();

        // Validate session
        assert!(db.is_session_valid(&token_hash).await.unwrap());

        // Logout
        assert!(db.delete_session_by_token_hash(&token_hash).await.unwrap());
        assert!(!db.is_session_valid(&token_hash).await.unwrap());
    }

    #[tokio::test]
    async fn test_bootstrap_admin() {
        let db = test_db().await;

        // First call creates admin
        let password = db.bootstrap_admin().await.unwrap();
        assert!(password.is_some());
        let pw = password.unwrap();
        assert_eq!(pw.len(), 24);

        // Verify admin user exists
        let admin = db.get_user_by_username("admin").await.unwrap().unwrap();
        assert_eq!(admin.role, "admin");

        // Second call is a no-op
        let result = db.bootstrap_admin().await.unwrap();
        assert!(result.is_none());
    }
}
