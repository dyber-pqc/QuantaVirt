// ===========================================================================
// QuantaCenter OIDC Database Operations
// File: tools/quantacenter/src/db/oidc.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 7B: OIDC SSO state management. Stores PKCE verifiers for the
// Authorization Code flow and device authorization grants for CLI login.
// All entries are short-lived with automatic expiry.
// ===========================================================================

use super::Database;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcAuthState {
    pub id: String,
    pub provider_id: String,
    pub pkce_verifier: String,
    pub nonce: String,
    pub redirect_uri: String,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuthGrant {
    pub device_code: String,
    pub user_code: String,
    pub provider_id: String,
    pub verification_uri: String,
    pub user_id: Option<String>,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
}

/// OIDC-specific configuration stored in the auth_providers `config` JSON blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcConfig {
    pub issuer_url: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub group_claim: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

fn default_scopes() -> Vec<String> {
    vec![
        "openid".to_string(),
        "profile".to_string(),
        "email".to_string(),
    ]
}

// ---------------------------------------------------------------------------
// Row mapping helpers
// ---------------------------------------------------------------------------

fn map_oidc_auth_state(row: &tokio_postgres::Row) -> OidcAuthState {
    OidcAuthState {
        id: row.get(0),
        provider_id: row.get(1),
        pkce_verifier: row.get(2),
        nonce: row.get(3),
        redirect_uri: row.get(4),
        created_at: row.get(5),
        expires_at: row.get(6),
    }
}

fn map_device_auth_grant(row: &tokio_postgres::Row) -> DeviceAuthGrant {
    DeviceAuthGrant {
        device_code: row.get(0),
        user_code: row.get(1),
        provider_id: row.get(2),
        verification_uri: row.get(3),
        user_id: row.get(4),
        status: row.get(5),
        created_at: row.get(6),
        expires_at: row.get(7),
    }
}

// ---------------------------------------------------------------------------
// Database implementation
// ---------------------------------------------------------------------------

impl Database {
    // -----------------------------------------------------------------------
    // OIDC Auth State (Authorization Code + PKCE flow)
    // -----------------------------------------------------------------------

    /// Insert an OIDC auth state (PKCE verifier + nonce).
    /// The state parameter is the `id` — sent to the IdP and returned in callback.
    pub async fn insert_oidc_state(
        &self,
        id: &str,
        provider_id: &str,
        pkce_verifier: &str,
        nonce: &str,
        redirect_uri: &str,
        expires_at: &str,
    ) -> Result<OidcAuthState> {
        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO oidc_auth_states (id, provider_id, pkce_verifier, nonce, redirect_uri, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
            &[&id, &provider_id, &pkce_verifier, &nonce, &redirect_uri, &expires_at],
        )
        .await
        .context("Failed to insert OIDC auth state")?;
        self.get_oidc_state(id).await
    }

    /// Get an OIDC auth state by ID (the `state` parameter).
    pub async fn get_oidc_state(&self, id: &str) -> Result<OidcAuthState> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, provider_id, pkce_verifier, nonce, redirect_uri, created_at, expires_at
             FROM oidc_auth_states WHERE id = $1",
                &[&id],
            )
            .await
            .context("OIDC auth state not found")?;
        Ok(map_oidc_auth_state(&row))
    }

    /// Consume (delete) an OIDC auth state — one-time use.
    /// Returns the state if it existed and was consumed, None if already consumed or expired.
    pub async fn consume_oidc_state(&self, id: &str) -> Result<Option<OidcAuthState>> {
        let client = self.pool.get().await?;
        // First get (only if not expired)
        let row = client
            .query_opt(
                "SELECT id, provider_id, pkce_verifier, nonce, redirect_uri, created_at, expires_at
             FROM oidc_auth_states WHERE id = $1 AND expires_at::timestamptz > NOW()",
                &[&id],
            )
            .await?;

        let state = match row {
            Some(r) => map_oidc_auth_state(&r),
            None => return Ok(None),
        };

        // Delete (consume)
        client
            .execute("DELETE FROM oidc_auth_states WHERE id = $1", &[&id])
            .await?;
        Ok(Some(state))
    }

    /// Purge expired OIDC auth states.
    pub async fn purge_expired_oidc_states(&self) -> Result<u64> {
        let client = self.pool.get().await?;
        let rows = client
            .execute(
                "DELETE FROM oidc_auth_states WHERE expires_at::timestamptz <= NOW()",
                &[],
            )
            .await?;
        Ok(rows)
    }

    // -----------------------------------------------------------------------
    // Device Authorization Grants (RFC 8628)
    // -----------------------------------------------------------------------

    /// Insert a device authorization grant.
    pub async fn insert_device_grant(
        &self,
        device_code: &str,
        user_code: &str,
        provider_id: &str,
        verification_uri: &str,
        expires_at: &str,
    ) -> Result<DeviceAuthGrant> {
        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO device_auth_grants (device_code, user_code, provider_id, verification_uri, expires_at)
             VALUES ($1, $2, $3, $4, $5)",
            &[&device_code, &user_code, &provider_id, &verification_uri, &expires_at],
        )
        .await
        .context("Failed to insert device grant")?;
        self.get_device_grant(device_code).await
    }

    /// Get a device grant by device_code.
    pub async fn get_device_grant(&self, device_code: &str) -> Result<DeviceAuthGrant> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT device_code, user_code, provider_id, verification_uri,
                    user_id, status, created_at, expires_at
             FROM device_auth_grants WHERE device_code = $1",
                &[&device_code],
            )
            .await
            .context("Device grant not found")?;
        Ok(map_device_auth_grant(&row))
    }

    /// Get a device grant by user_code (for browser-side approval).
    pub async fn get_device_grant_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthGrant>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT device_code, user_code, provider_id, verification_uri,
                    user_id, status, created_at, expires_at
             FROM device_auth_grants WHERE user_code = $1",
                &[&user_code],
            )
            .await?;
        Ok(row.as_ref().map(map_device_auth_grant))
    }

    /// Authorize a device grant (browser user approves the device code).
    pub async fn authorize_device_grant(
        &self,
        device_code: &str,
        user_id: &str,
    ) -> Result<DeviceAuthGrant> {
        let client = self.pool.get().await?;
        let rows = client
            .execute(
                "UPDATE device_auth_grants SET status = 'authorized', user_id = $1
             WHERE device_code = $2 AND status = 'pending' AND expires_at::timestamptz > NOW()",
                &[&user_id, &device_code],
            )
            .await?;
        if rows == 0 {
            anyhow::bail!("Device grant not found, already used, or expired");
        }
        self.get_device_grant(device_code).await
    }

    /// Consume a device grant (CLI polls and gets the token).
    /// Only succeeds if status is 'authorized'.
    pub async fn consume_device_grant(&self, device_code: &str) -> Result<Option<DeviceAuthGrant>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT device_code, user_code, provider_id, verification_uri,
                    user_id, status, created_at, expires_at
             FROM device_auth_grants WHERE device_code = $1 AND status = 'authorized'",
                &[&device_code],
            )
            .await?;

        let grant = match row {
            Some(r) => map_device_auth_grant(&r),
            None => return Ok(None),
        };

        // Mark as consumed
        client
            .execute(
                "UPDATE device_auth_grants SET status = 'consumed' WHERE device_code = $1",
                &[&device_code],
            )
            .await?;
        Ok(Some(grant))
    }

    /// Purge expired device grants.
    pub async fn purge_expired_device_grants(&self) -> Result<u64> {
        let client = self.pool.get().await?;
        let rows = client
            .execute(
                "DELETE FROM device_auth_grants WHERE expires_at::timestamptz <= NOW()",
                &[],
            )
            .await?;
        Ok(rows)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_db() -> Database {
        Database::connect_test().await.unwrap()
    }

    async fn setup_provider(db: &Database) -> String {
        let id = "oidc-prov-1";
        db.insert_auth_provider(
            id,
            &crate::db::auth_providers::CreateProvider {
                name: "okta".to_string(),
                provider_type: "oidc".to_string(),
                config: r#"{"issuer_url":"https://okta.example.com","client_id":"abc123"}"#
                    .to_string(),
                priority: 10,
                jit_provisioning: true,
                default_role: "viewer".to_string(),
                sync_interval_secs: 3600,
            },
        )
        .await
        .unwrap();
        id.to_string()
    }

    #[tokio::test]
    async fn test_oidc_state_insert_and_consume() {
        let db = test_db().await;
        let provider_id = setup_provider(&db).await;

        let state = db
            .insert_oidc_state(
                "state-abc-123",
                &provider_id,
                "pkce-verifier-xyz",
                "nonce-456",
                "https://quantacenter.local/callback",
                "2099-12-31T23:59:59Z",
            )
            .await
            .unwrap();
        assert_eq!(state.id, "state-abc-123");
        assert_eq!(state.pkce_verifier, "pkce-verifier-xyz");
        assert_eq!(state.nonce, "nonce-456");

        // Consume: should return the state
        let consumed = db.consume_oidc_state("state-abc-123").await.unwrap();
        assert!(consumed.is_some());
        assert_eq!(consumed.unwrap().pkce_verifier, "pkce-verifier-xyz");

        // Second consume: should return None (one-time use)
        let consumed2 = db.consume_oidc_state("state-abc-123").await.unwrap();
        assert!(consumed2.is_none());
    }

    #[tokio::test]
    async fn test_oidc_state_expired_not_consumed() {
        let db = test_db().await;
        let provider_id = setup_provider(&db).await;

        // Insert with already-expired timestamp
        db.insert_oidc_state(
            "expired-state",
            &provider_id,
            "verifier",
            "nonce",
            "https://example.com/cb",
            "2000-01-01T00:00:00Z", // already expired
        )
        .await
        .unwrap();

        // Consume should return None (expired)
        let consumed = db.consume_oidc_state("expired-state").await.unwrap();
        assert!(consumed.is_none());
    }

    #[tokio::test]
    async fn test_purge_expired_oidc_states() {
        let db = test_db().await;
        let provider_id = setup_provider(&db).await;

        // Insert one expired and one valid
        db.insert_oidc_state(
            "expired",
            &provider_id,
            "v1",
            "n1",
            "https://cb",
            "2000-01-01T00:00:00Z",
        )
        .await
        .unwrap();
        db.insert_oidc_state(
            "valid",
            &provider_id,
            "v2",
            "n2",
            "https://cb",
            "2099-12-31T23:59:59Z",
        )
        .await
        .unwrap();

        let purged = db.purge_expired_oidc_states().await.unwrap();
        assert_eq!(purged, 1);

        // Valid one should still be consumable
        let consumed = db.consume_oidc_state("valid").await.unwrap();
        assert!(consumed.is_some());
    }

    #[tokio::test]
    async fn test_device_grant_lifecycle() {
        let db = test_db().await;
        let provider_id = setup_provider(&db).await;

        // Create a user for authorization
        let user_id = uuid::Uuid::new_v4().to_string();
        db.insert_user(
            &user_id,
            &crate::db::users::CreateUser {
                username: "testuser".to_string(),
                password: "pw123".to_string(),
                email: None,
                role: "operator".to_string(),
            },
        )
        .await
        .unwrap();

        // Insert device grant
        let grant = db
            .insert_device_grant(
                "device-code-abc",
                "ABCD-1234",
                &provider_id,
                "https://quantacenter.local/device",
                "2099-12-31T23:59:59Z",
            )
            .await
            .unwrap();
        assert_eq!(grant.device_code, "device-code-abc");
        assert_eq!(grant.user_code, "ABCD-1234");
        assert_eq!(grant.status, "pending");

        // CLI polls: not yet authorized
        let polled = db.consume_device_grant("device-code-abc").await.unwrap();
        assert!(polled.is_none());

        // Browser user authorizes
        let authorized = db
            .authorize_device_grant("device-code-abc", &user_id)
            .await
            .unwrap();
        assert_eq!(authorized.status, "authorized");
        assert_eq!(authorized.user_id, Some(user_id.clone()));

        // CLI polls again: now authorized → consumed
        let consumed = db.consume_device_grant("device-code-abc").await.unwrap();
        assert!(consumed.is_some());
        let g = consumed.unwrap();
        assert_eq!(g.user_id, Some(user_id));

        // Third poll: already consumed → None
        let consumed2 = db.consume_device_grant("device-code-abc").await.unwrap();
        assert!(consumed2.is_none());
    }

    #[tokio::test]
    async fn test_device_grant_by_user_code() {
        let db = test_db().await;
        let provider_id = setup_provider(&db).await;

        db.insert_device_grant(
            "dc-1",
            "USER-CODE-XYZ",
            &provider_id,
            "https://verify.local",
            "2099-12-31T23:59:59Z",
        )
        .await
        .unwrap();

        let found = db
            .get_device_grant_by_user_code("USER-CODE-XYZ")
            .await
            .unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().device_code, "dc-1");

        let not_found = db
            .get_device_grant_by_user_code("WRONG-CODE")
            .await
            .unwrap();
        assert!(not_found.is_none());
    }

    #[tokio::test]
    async fn test_purge_expired_device_grants() {
        let db = test_db().await;
        let provider_id = setup_provider(&db).await;

        db.insert_device_grant(
            "dc-expired",
            "UC-1",
            &provider_id,
            "https://verify.local",
            "2000-01-01T00:00:00Z",
        )
        .await
        .unwrap();
        db.insert_device_grant(
            "dc-valid",
            "UC-2",
            &provider_id,
            "https://verify.local",
            "2099-12-31T23:59:59Z",
        )
        .await
        .unwrap();

        let purged = db.purge_expired_device_grants().await.unwrap();
        assert_eq!(purged, 1);

        // Valid one still exists
        let grant = db.get_device_grant("dc-valid").await.unwrap();
        assert_eq!(grant.status, "pending");
    }
}
