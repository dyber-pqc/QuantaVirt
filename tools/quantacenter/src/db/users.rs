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
    pub permissions: String,        // JSON array string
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
    pub key: String,                // full raw key, shown ONCE
    pub created_at: String,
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
// User CRUD
// ---------------------------------------------------------------------------

impl Database {
    /// Create a new user with argon2id-hashed password.
    pub fn insert_user(&self, id: &str, req: &CreateUser) -> Result<User> {
        let password_hash = hash_password(&req.password)?;
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO users (id, username, email, password_hash, role) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![id, req.username, req.email, password_hash, req.role],
            )
            .with_context(|| format!("Failed to insert user '{}'", req.username))?;
        } // drop lock before get
        self.get_user(id)
    }

    /// Get a user by ID (no password_hash exposed).
    pub fn get_user(&self, id: &str) -> Result<User> {
        let conn = self.conn();
        let user = conn.query_row(
            "SELECT id, username, email, role, enabled, last_login, created_at, updated_at \
             FROM users WHERE id = ?1",
            [id],
            |row| {
                Ok(User {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    email: row.get(2)?,
                    role: row.get(3)?,
                    enabled: row.get::<_, i64>(4)? != 0,
                    last_login: row.get(5)?,
                    created_at: row.get(6)?,
                    updated_at: row.get(7)?,
                })
            },
        )?;
        Ok(user)
    }

    /// Get a user by username — used for login.
    pub fn get_user_by_username(&self, username: &str) -> Result<Option<User>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, username, email, role, enabled, last_login, created_at, updated_at \
             FROM users WHERE username = ?1",
        )?;
        let user = stmt
            .query_row([username], |row| {
                Ok(User {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    email: row.get(2)?,
                    role: row.get(3)?,
                    enabled: row.get::<_, i64>(4)? != 0,
                    last_login: row.get(5)?,
                    created_at: row.get(6)?,
                    updated_at: row.get(7)?,
                })
            })
            .ok();
        Ok(user)
    }

    /// Get the password hash for a user (internal use only — login flow).
    pub fn get_user_password_hash(&self, username: &str) -> Result<Option<(String, String)>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, password_hash FROM users WHERE username = ?1 AND enabled = 1",
        )?;
        let result = stmt
            .query_row([username], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .ok();
        Ok(result)
    }

    /// List all users (admin).
    pub fn list_users(&self) -> Result<Vec<User>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, username, email, role, enabled, last_login, created_at, updated_at \
             FROM users ORDER BY username",
        )?;
        let users = stmt
            .query_map([], |row| {
                Ok(User {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    email: row.get(2)?,
                    role: row.get(3)?,
                    enabled: row.get::<_, i64>(4)? != 0,
                    last_login: row.get(5)?,
                    created_at: row.get(6)?,
                    updated_at: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(users)
    }

    /// Update user fields (admin or self).
    pub fn update_user(&self, id: &str, req: &UpdateUser) -> Result<User> {
        {
            let conn = self.conn();
            let now = chrono::Utc::now().to_rfc3339();
            if let Some(ref email) = req.email {
                conn.execute(
                    "UPDATE users SET email = ?1, updated_at = ?2 WHERE id = ?3",
                    rusqlite::params![email, now, id],
                )?;
            }
            if let Some(ref role) = req.role {
                conn.execute(
                    "UPDATE users SET role = ?1, updated_at = ?2 WHERE id = ?3",
                    rusqlite::params![role, now, id],
                )?;
            }
            if let Some(enabled) = req.enabled {
                conn.execute(
                    "UPDATE users SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
                    rusqlite::params![enabled as i64, now, id],
                )?;
            }
        }
        self.get_user(id)
    }

    /// Change a user's password.
    pub fn change_password(&self, id: &str, new_password: &str) -> Result<()> {
        let password_hash = hash_password(new_password)?;
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();
        let rows = conn.execute(
            "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3",
            rusqlite::params![password_hash, now, id],
        )?;
        if rows == 0 {
            bail!("User '{}' not found", id);
        }
        Ok(())
    }

    /// Soft-delete: disable a user account.
    pub fn disable_user(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();
        let rows = conn.execute(
            "UPDATE users SET enabled = 0, updated_at = ?1 WHERE id = ?2",
            rusqlite::params![now, id],
        )?;
        Ok(rows > 0)
    }

    /// Hard-delete a user (cascades to api_keys and sessions via FK).
    pub fn delete_user(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM users WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    /// Update last_login timestamp.
    pub fn touch_user_login(&self, id: &str) -> Result<()> {
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE users SET last_login = ?1 WHERE id = ?2",
            rusqlite::params![now, id],
        )?;
        Ok(())
    }

    /// Count users (for bootstrap check).
    pub fn count_users(&self) -> Result<i64> {
        let conn = self.conn();
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        Ok(count)
    }

    // -----------------------------------------------------------------------
    // API Key CRUD
    // -----------------------------------------------------------------------

    /// Create an API key — returns the raw key only once.
    pub fn insert_api_key(&self, id: &str, user_id: &str, name: &str) -> Result<ApiKeyCreated> {
        let raw_key = generate_api_key();
        let key_hash = sha256_hex(&raw_key);
        let prefix = &raw_key[..12]; // "qvk_" + 8 hex chars

        let conn = self.conn();
        conn.execute(
            "INSERT INTO api_keys (id, user_id, name, key_hash, prefix) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![id, user_id, name, key_hash, prefix],
        )?;

        let created_at: String = conn.query_row(
            "SELECT created_at FROM api_keys WHERE id = ?1",
            [id],
            |row| row.get(0),
        )?;

        Ok(ApiKeyCreated {
            id: id.to_string(),
            name: name.to_string(),
            prefix: prefix.to_string(),
            key: raw_key,
            created_at,
        })
    }

    /// List API keys for a user (never exposes key_hash).
    pub fn list_api_keys(&self, user_id: &str) -> Result<Vec<ApiKey>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, user_id, name, prefix, permissions, expires_at, last_used, created_at \
             FROM api_keys WHERE user_id = ?1 ORDER BY created_at DESC",
        )?;
        let keys = stmt
            .query_map([user_id], |row| {
                Ok(ApiKey {
                    id: row.get(0)?,
                    user_id: row.get(1)?,
                    name: row.get(2)?,
                    prefix: row.get(3)?,
                    permissions: row.get(4)?,
                    expires_at: row.get(5)?,
                    last_used: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(keys)
    }

    /// Validate an API key — returns (user_id, permissions) if valid.
    pub fn validate_api_key(&self, raw_key: &str) -> Result<Option<(String, String, String)>> {
        let key_hash = sha256_hex(raw_key);
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT ak.user_id, ak.permissions, u.role \
             FROM api_keys ak \
             JOIN users u ON u.id = ak.user_id \
             WHERE ak.key_hash = ?1 AND u.enabled = 1 \
               AND (ak.expires_at IS NULL OR ak.expires_at > datetime('now'))",
        )?;
        let result = stmt
            .query_row([key_hash.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .ok();

        // Touch last_used
        if result.is_some() {
            let now = chrono::Utc::now().to_rfc3339();
            let hash = sha256_hex(raw_key);
            let _ = conn.execute(
                "UPDATE api_keys SET last_used = ?1 WHERE key_hash = ?2",
                rusqlite::params![now, hash],
            );
        }

        Ok(result)
    }

    /// Delete (revoke) an API key.
    pub fn delete_api_key(&self, key_id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM api_keys WHERE id = ?1", [key_id])?;
        Ok(rows > 0)
    }

    /// Get an API key by ID (for ownership check before delete).
    pub fn get_api_key(&self, key_id: &str) -> Result<Option<ApiKey>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, user_id, name, prefix, permissions, expires_at, last_used, created_at \
             FROM api_keys WHERE id = ?1",
        )?;
        let key = stmt
            .query_row([key_id], |row| {
                Ok(ApiKey {
                    id: row.get(0)?,
                    user_id: row.get(1)?,
                    name: row.get(2)?,
                    prefix: row.get(3)?,
                    permissions: row.get(4)?,
                    expires_at: row.get(5)?,
                    last_used: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })
            .ok();
        Ok(key)
    }

    // -----------------------------------------------------------------------
    // Session management
    // -----------------------------------------------------------------------

    /// Create a session entry for a JWT (enables explicit logout/revocation).
    pub fn insert_session(
        &self,
        id: &str,
        user_id: &str,
        token_hash: &str,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
        expires_at: &str,
    ) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO sessions (id, user_id, token_hash, ip_address, user_agent, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![id, user_id, token_hash, ip_address, user_agent, expires_at],
        )?;
        Ok(())
    }

    /// Check if a session (by token hash) is still valid.
    pub fn is_session_valid(&self, token_hash: &str) -> Result<bool> {
        let conn = self.conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions \
             WHERE token_hash = ?1 AND expires_at > datetime('now')",
            [token_hash],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Invalidate a session (logout).
    pub fn delete_session_by_token_hash(&self, token_hash: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            [token_hash],
        )?;
        Ok(rows > 0)
    }

    /// Invalidate all sessions for a user (force logout everywhere).
    pub fn delete_sessions_for_user(&self, user_id: &str) -> Result<u64> {
        let conn = self.conn();
        let rows = conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1",
            [user_id],
        )?;
        Ok(rows as u64)
    }

    /// Clean up expired sessions (called periodically).
    pub fn purge_expired_sessions(&self) -> Result<u64> {
        let conn = self.conn();
        let rows = conn.execute(
            "DELETE FROM sessions WHERE expires_at <= datetime('now')",
            [],
        )?;
        Ok(rows as u64)
    }

    /// Bootstrap: create the default admin user if no users exist.
    /// Returns the generated password (printed to stdout once).
    pub fn bootstrap_admin(&self) -> Result<Option<String>> {
        if self.count_users()? > 0 {
            return Ok(None);
        }

        // Generate a random password
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let password: String = (0..24)
            .map(|_| {
                let idx = rng.gen_range(0..62);
                let c = match idx {
                    0..=9 => (b'0' + idx) as char,
                    10..=35 => (b'a' + idx - 10) as char,
                    _ => (b'A' + idx - 36) as char,
                };
                c
            })
            .collect();

        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "admin".to_string(),
            password: password.clone(),
            email: None,
            role: "admin".to_string(),
        };

        self.insert_user(&id, &req)?;
        tracing::info!("Bootstrap: created default admin user (id={})", id);

        Ok(Some(password))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> Database {
        Database::open_in_memory().expect("Failed to open test database")
    }

    #[test]
    fn test_hash_and_verify_password() {
        let hash = hash_password("hunter2").unwrap();
        assert!(hash.starts_with("$argon2"));
        assert!(verify_password("hunter2", &hash).unwrap());
        assert!(!verify_password("wrong", &hash).unwrap());
    }

    #[test]
    fn test_create_and_get_user() {
        let db = test_db();
        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "alice".into(),
            password: "s3cure!".into(),
            email: Some("alice@example.com".into()),
            role: "operator".into(),
        };
        let user = db.insert_user(&id, &req).unwrap();
        assert_eq!(user.username, "alice");
        assert_eq!(user.role, "operator");
        assert_eq!(user.email, Some("alice@example.com".into()));
        assert!(user.enabled);
    }

    #[test]
    fn test_duplicate_username_rejected() {
        let db = test_db();
        let req = CreateUser {
            username: "bob".into(),
            password: "pw1".into(),
            email: None,
            role: "viewer".into(),
        };
        let id1 = uuid::Uuid::new_v4().to_string();
        db.insert_user(&id1, &req).unwrap();

        let id2 = uuid::Uuid::new_v4().to_string();
        let result = db.insert_user(&id2, &req);
        assert!(result.is_err());
    }

    #[test]
    fn test_list_users() {
        let db = test_db();
        for name in ["alice", "bob", "charlie"] {
            let id = uuid::Uuid::new_v4().to_string();
            let req = CreateUser {
                username: name.into(),
                password: "pw".into(),
                email: None,
                role: "viewer".into(),
            };
            db.insert_user(&id, &req).unwrap();
        }
        let users = db.list_users().unwrap();
        assert_eq!(users.len(), 3);
    }

    #[test]
    fn test_update_user() {
        let db = test_db();
        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "dave".into(),
            password: "pw".into(),
            email: None,
            role: "viewer".into(),
        };
        db.insert_user(&id, &req).unwrap();

        let update = UpdateUser {
            email: Some("dave@example.com".into()),
            role: Some("operator".into()),
            enabled: None,
        };
        let user = db.update_user(&id, &update).unwrap();
        assert_eq!(user.email, Some("dave@example.com".into()));
        assert_eq!(user.role, "operator");
    }

    #[test]
    fn test_change_password() {
        let db = test_db();
        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "eve".into(),
            password: "old_pw".into(),
            email: None,
            role: "viewer".into(),
        };
        db.insert_user(&id, &req).unwrap();

        // Verify old password works
        let (_, hash) = db.get_user_password_hash("eve").unwrap().unwrap();
        assert!(verify_password("old_pw", &hash).unwrap());

        // Change password
        db.change_password(&id, "new_pw").unwrap();

        // Verify new password works
        let (_, hash) = db.get_user_password_hash("eve").unwrap().unwrap();
        assert!(verify_password("new_pw", &hash).unwrap());
        assert!(!verify_password("old_pw", &hash).unwrap());
    }

    #[test]
    fn test_disable_user() {
        let db = test_db();
        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "frank".into(),
            password: "pw".into(),
            email: None,
            role: "viewer".into(),
        };
        db.insert_user(&id, &req).unwrap();

        db.disable_user(&id).unwrap();
        let user = db.get_user(&id).unwrap();
        assert!(!user.enabled);

        // Disabled user can't authenticate
        let result = db.get_user_password_hash("frank").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_api_key_lifecycle() {
        let db = test_db();
        let user_id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "grace".into(),
            password: "pw".into(),
            email: None,
            role: "admin".into(),
        };
        db.insert_user(&user_id, &req).unwrap();

        // Create API key
        let key_id = uuid::Uuid::new_v4().to_string();
        let created = db.insert_api_key(&key_id, &user_id, "ci-deploy").unwrap();
        assert!(created.key.starts_with("qvk_"));
        assert_eq!(created.name, "ci-deploy");

        // List keys
        let keys = db.list_api_keys(&user_id).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "ci-deploy");

        // Validate key
        let result = db.validate_api_key(&created.key).unwrap();
        assert!(result.is_some());
        let (uid, _perms, role) = result.unwrap();
        assert_eq!(uid, user_id);
        assert_eq!(role, "admin");

        // Revoke key
        assert!(db.delete_api_key(&key_id).unwrap());
        let result = db.validate_api_key(&created.key).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_session_lifecycle() {
        let db = test_db();
        let user_id = uuid::Uuid::new_v4().to_string();
        let req = CreateUser {
            username: "heidi".into(),
            password: "pw".into(),
            email: None,
            role: "viewer".into(),
        };
        db.insert_user(&user_id, &req).unwrap();

        let session_id = uuid::Uuid::new_v4().to_string();
        let token_hash = sha256_hex("fake-jwt-token");
        let expires = "2099-12-31T23:59:59Z";

        // Create session
        db.insert_session(&session_id, &user_id, &token_hash, Some("127.0.0.1"), None, expires)
            .unwrap();

        // Validate session
        assert!(db.is_session_valid(&token_hash).unwrap());

        // Logout
        assert!(db.delete_session_by_token_hash(&token_hash).unwrap());
        assert!(!db.is_session_valid(&token_hash).unwrap());
    }

    #[test]
    fn test_bootstrap_admin() {
        let db = test_db();

        // First call creates admin
        let password = db.bootstrap_admin().unwrap();
        assert!(password.is_some());
        let pw = password.unwrap();
        assert_eq!(pw.len(), 24);

        // Verify admin user exists
        let admin = db.get_user_by_username("admin").unwrap().unwrap();
        assert_eq!(admin.role, "admin");

        // Second call is a no-op
        let result = db.bootstrap_admin().unwrap();
        assert!(result.is_none());
    }
}
