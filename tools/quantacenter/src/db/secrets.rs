// ===========================================================================
// QuantaCenter Secrets Vault Database Operations
// File: tools/quantacenter/src/db/secrets.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 7C: Encrypted secrets storage with versioning. Secret values are
// encrypted at rest using AES-256-GCM; only encrypted blobs are persisted.
// The API layer handles encryption/decryption with the in-memory master key.
// ===========================================================================

use super::Database;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub id: String,
    pub name: String,
    pub description: String,
    pub project_id: Option<String>,
    pub created_by: Option<String>,
    pub current_version: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretVersion {
    pub id: i64,
    pub secret_id: String,
    pub version: i64,
    pub created_by: Option<String>,
    pub created_at: String,
    // NOTE: encrypted_value is never serialized to API responses.
    // Decryption happens in the API layer only when explicitly requested.
}

#[derive(Debug, Deserialize)]
pub struct CreateSecret {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Plaintext secret value — encrypted before storage by the API layer.
    pub value: String,
    pub project_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateSecret {
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RotateSecret {
    /// New plaintext value — encrypted before storage by the API layer.
    pub value: String,
}

// ---------------------------------------------------------------------------
// Row mapping helpers
// ---------------------------------------------------------------------------

fn map_secret(row: &tokio_postgres::Row) -> Secret {
    Secret {
        id: row.get(0),
        name: row.get(1),
        description: row.get(2),
        project_id: row.get(3),
        created_by: row.get(4),
        current_version: row.get::<_, i32>(5) as i64,
        created_at: row.get(6),
        updated_at: row.get(7),
    }
}

fn map_secret_version(row: &tokio_postgres::Row) -> SecretVersion {
    SecretVersion {
        id: row.get(0),
        secret_id: row.get(1),
        version: row.get::<_, i32>(2) as i64,
        created_by: row.get(3),
        created_at: row.get(4),
    }
}

// ---------------------------------------------------------------------------
// Database implementation
// ---------------------------------------------------------------------------

impl Database {
    // -----------------------------------------------------------------------
    // Secrets CRUD
    // -----------------------------------------------------------------------

    /// Insert a new secret with its first encrypted version.
    pub async fn insert_secret(
        &self,
        id: &str,
        name: &str,
        description: &str,
        project_id: Option<&str>,
        encrypted_value: &[u8],
        created_by: Option<&str>,
    ) -> Result<Secret> {
        let client = self.pool.get().await?;
        client.execute(
            "INSERT INTO secrets (id, name, description, project_id, created_by, current_version)
             VALUES ($1, $2, $3, $4, $5, 1)",
            &[
                &id,
                &name,
                &description,
                &project_id as &(dyn tokio_postgres::types::ToSql + Sync),
                &created_by as &(dyn tokio_postgres::types::ToSql + Sync),
            ],
        )
        .await
        .context("Failed to insert secret")?;

        client
            .execute(
                "INSERT INTO secret_versions (secret_id, version, encrypted_value, created_by)
             VALUES ($1, 1, $2, $3)",
                &[
                    &id,
                    &encrypted_value,
                    &created_by as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await
            .context("Failed to insert initial secret version")?;
        self.get_secret(id).await
    }

    /// Get secret metadata by ID.
    pub async fn get_secret(&self, id: &str) -> Result<Secret> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, name, description, project_id, created_by, current_version,
                    created_at, updated_at
             FROM secrets WHERE id = $1",
                &[&id],
            )
            .await
            .context("Secret not found")?;
        Ok(map_secret(&row))
    }

    /// Get secret by name within a project scope.
    pub async fn get_secret_by_name(
        &self,
        name: &str,
        project_id: Option<&str>,
    ) -> Result<Option<Secret>> {
        let client = self.pool.get().await?;
        let row = match project_id {
            Some(pid) => {
                client
                    .query_opt(
                        "SELECT id, name, description, project_id, created_by, current_version,
                        created_at, updated_at
                 FROM secrets WHERE name = $1 AND project_id = $2",
                        &[&name, &pid],
                    )
                    .await?
            }
            None => {
                client
                    .query_opt(
                        "SELECT id, name, description, project_id, created_by, current_version,
                        created_at, updated_at
                 FROM secrets WHERE name = $1 AND project_id IS NULL",
                        &[&name],
                    )
                    .await?
            }
        };
        Ok(row.as_ref().map(map_secret))
    }

    /// List all secrets, optionally scoped to a project.
    pub async fn list_secrets(&self, project_id: Option<&str>) -> Result<Vec<Secret>> {
        let client = self.pool.get().await?;
        let rows = match project_id {
            Some(pid) => {
                client
                    .query(
                        "SELECT id, name, description, project_id, created_by, current_version,
                        created_at, updated_at
                 FROM secrets WHERE project_id = $1 ORDER BY name",
                        &[&pid],
                    )
                    .await?
            }
            None => {
                client
                    .query(
                        "SELECT id, name, description, project_id, created_by, current_version,
                        created_at, updated_at
                 FROM secrets ORDER BY name",
                        &[],
                    )
                    .await?
            }
        };
        Ok(rows.iter().map(map_secret).collect())
    }

    /// List secrets with pagination.
    pub async fn list_secrets_paged(
        &self,
        project_id: Option<&str>,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<Secret>> {
        let client = self.pool.get().await?;
        let limit = page.limit();
        let offset = page.offset();
        let (total, rows) = match project_id {
            Some(pid) => {
                let total: i64 = client
                    .query_one(
                        "SELECT COUNT(*) FROM secrets WHERE project_id = $1",
                        &[&pid],
                    )
                    .await?
                    .get(0);
                let rows = client
                    .query(
                        "SELECT id, name, description, project_id, created_by, current_version,
                            created_at, updated_at
                     FROM secrets WHERE project_id = $1 ORDER BY name LIMIT $2 OFFSET $3",
                        &[&pid, &limit, &offset],
                    )
                    .await?;
                (total, rows)
            }
            None => {
                let total: i64 = client
                    .query_one("SELECT COUNT(*) FROM secrets", &[])
                    .await?
                    .get(0);
                let rows = client
                    .query(
                        "SELECT id, name, description, project_id, created_by, current_version,
                            created_at, updated_at
                     FROM secrets ORDER BY name LIMIT $1 OFFSET $2",
                        &[&limit, &offset],
                    )
                    .await?;
                (total, rows)
            }
        };
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_secret).collect(),
            total,
            page,
        ))
    }

    /// Update secret description.
    pub async fn update_secret(&self, id: &str, req: &UpdateSecret) -> Result<Secret> {
        let client = self.pool.get().await?;
        if let Some(ref desc) = req.description {
            client
                .execute(
                    "UPDATE secrets SET description = $1, updated_at = NOW() WHERE id = $2",
                    &[&desc, &id],
                )
                .await?;
        }
        self.get_secret(id).await
    }

    /// Delete a secret and all its versions (CASCADE).
    pub async fn delete_secret(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM secrets WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// Count total secrets.
    pub async fn count_secrets(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM secrets", &[])
            .await
            .context("Failed to count secrets")?;
        Ok(row.get(0))
    }

    // -----------------------------------------------------------------------
    // Secret versions
    // -----------------------------------------------------------------------

    /// Add a new encrypted version to a secret.
    pub async fn insert_secret_version(
        &self,
        secret_id: &str,
        version: i64,
        encrypted_value: &[u8],
        created_by: Option<&str>,
    ) -> Result<SecretVersion> {
        let client = self.pool.get().await?;
        let version_i32 = version as i32;
        let row = client
            .query_one(
                "INSERT INTO secret_versions (secret_id, version, encrypted_value, created_by)
             VALUES ($1, $2, $3, $4)
             RETURNING id, secret_id, version, created_by, created_at",
                &[
                    &secret_id,
                    &version_i32,
                    &encrypted_value,
                    &created_by as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await
            .context("Failed to insert secret version")?;

        // Update the current_version on the parent secret
        client
            .execute(
                "UPDATE secrets SET current_version = $1, updated_at = NOW() WHERE id = $2",
                &[&version_i32, &secret_id],
            )
            .await?;

        Ok(map_secret_version(&row))
    }

    /// Get the encrypted blob for a specific version.
    pub async fn get_secret_version_encrypted(
        &self,
        secret_id: &str,
        version: i64,
    ) -> Result<Option<Vec<u8>>> {
        let client = self.pool.get().await?;
        let version_i32 = version as i32;
        let row = client
            .query_opt(
                "SELECT encrypted_value FROM secret_versions
             WHERE secret_id = $1 AND version = $2",
                &[&secret_id, &version_i32],
            )
            .await?;
        Ok(row.map(|r| r.get::<usize, Vec<u8>>(0)))
    }

    /// Get the current (latest) version number and its encrypted blob.
    pub async fn get_current_version_encrypted(
        &self,
        secret_id: &str,
    ) -> Result<Option<(i64, Vec<u8>)>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT sv.version, sv.encrypted_value
             FROM secret_versions sv
             JOIN secrets s ON s.id = sv.secret_id AND sv.version = s.current_version
             WHERE sv.secret_id = $1",
                &[&secret_id],
            )
            .await?;
        Ok(row.map(|r| (r.get::<usize, i32>(0) as i64, r.get::<usize, Vec<u8>>(1))))
    }

    // -----------------------------------------------------------------------
    // Vault key material (migration 022)
    // -----------------------------------------------------------------------

    /// The vault's KDF salt and check value. On first use, stores
    /// `new_salt`; afterwards always returns the stored salt.
    pub async fn vault_meta_get_or_create(
        &self,
        new_salt: &[u8],
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO vault_meta (id, kdf_salt) VALUES (1, $1)
             ON CONFLICT (id) DO NOTHING",
                &[&new_salt],
            )
            .await
            .context("Failed to store the vault KDF salt")?;
        let row = client
            .query_one(
                "SELECT kdf_salt, verifier FROM vault_meta WHERE id = 1",
                &[],
            )
            .await
            .context("Failed to read the vault KDF salt")?;
        Ok((row.get(0), row.get(1)))
    }

    /// Store the vault check value, unless one is already stored.
    pub async fn vault_set_verifier(&self, verifier: &[u8]) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE vault_meta SET verifier = $1 WHERE id = 1 AND verifier IS NULL",
                &[&verifier],
            )
            .await
            .context("Failed to store the vault check value")?;
        Ok(())
    }

    /// Every secret version's (secret_id, version, encrypted blob).
    pub async fn list_secret_version_blobs(&self) -> Result<Vec<(String, i64, Vec<u8>)>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT secret_id, version, encrypted_value FROM secret_versions
             ORDER BY secret_id, version",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| {
                (
                    r.get::<usize, String>(0),
                    r.get::<usize, i32>(1) as i64,
                    r.get::<usize, Vec<u8>>(2),
                )
            })
            .collect())
    }

    /// Replace one version's encrypted blob (re-encryption only).
    pub async fn update_secret_version_blob(
        &self,
        secret_id: &str,
        version: i64,
        encrypted_value: &[u8],
    ) -> Result<()> {
        let client = self.pool.get().await?;
        let version_i32 = version as i32;
        client
            .execute(
                "UPDATE secret_versions SET encrypted_value = $1
             WHERE secret_id = $2 AND version = $3",
                &[&encrypted_value, &secret_id, &version_i32],
            )
            .await
            .context("Failed to re-encrypt secret version")?;
        Ok(())
    }

    /// List all versions of a secret (metadata only, no encrypted values).
    pub async fn list_secret_versions(&self, secret_id: &str) -> Result<Vec<SecretVersion>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, secret_id, version, created_by, created_at
             FROM secret_versions WHERE secret_id = $1
             ORDER BY version DESC",
                &[&secret_id],
            )
            .await?;
        Ok(rows.iter().map(map_secret_version).collect())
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

    #[tokio::test]
    async fn test_create_and_get_secret() {
        let db = test_db().await;
        let encrypted = b"encrypted-data-here".to_vec();
        let secret = db
            .insert_secret("s1", "db-password", "Production DB", None, &encrypted, None)
            .await
            .unwrap();
        assert_eq!(secret.name, "db-password");
        assert_eq!(secret.description, "Production DB");
        assert_eq!(secret.current_version, 1);
        assert!(secret.project_id.is_none());

        let fetched = db.get_secret("s1").await.unwrap();
        assert_eq!(fetched.id, "s1");
        assert_eq!(fetched.name, "db-password");
    }

    #[tokio::test]
    async fn test_get_secret_by_name() {
        let db = test_db().await;
        let encrypted = b"data".to_vec();
        db.insert_secret("s1", "api-key", "", None, &encrypted, None)
            .await
            .unwrap();

        let found = db.get_secret_by_name("api-key", None).await.unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, "s1");

        let not_found = db.get_secret_by_name("nonexistent", None).await.unwrap();
        assert!(not_found.is_none());
    }

    #[tokio::test]
    async fn test_list_secrets() {
        let db = test_db().await;
        let e = b"enc".to_vec();
        db.insert_secret("s1", "alpha", "", None, &e, None)
            .await
            .unwrap();
        db.insert_secret("s2", "beta", "", None, &e, None)
            .await
            .unwrap();
        db.insert_secret("s3", "gamma", "", None, &e, None)
            .await
            .unwrap();

        let all = db.list_secrets(None).await.unwrap();
        assert_eq!(all.len(), 3);
        // Should be sorted by name
        assert_eq!(all[0].name, "alpha");
        assert_eq!(all[1].name, "beta");
        assert_eq!(all[2].name, "gamma");
    }

    #[tokio::test]
    async fn test_list_secrets_by_project() {
        let db = test_db().await;
        // Create a project first
        let client = db.pool.get().await.unwrap();
        client
            .execute(
                "INSERT INTO projects (id, name, enabled) VALUES ('p1', 'Project1', true)",
                &[],
            )
            .await
            .unwrap();
        let e = b"enc".to_vec();
        db.insert_secret("s1", "key1", "", Some("p1"), &e, None)
            .await
            .unwrap();
        db.insert_secret("s2", "key2", "", None, &e, None)
            .await
            .unwrap();

        let project_secrets = db.list_secrets(Some("p1")).await.unwrap();
        assert_eq!(project_secrets.len(), 1);
        assert_eq!(project_secrets[0].name, "key1");
    }

    #[tokio::test]
    async fn test_update_secret_description() {
        let db = test_db().await;
        let e = b"enc".to_vec();
        db.insert_secret("s1", "my-secret", "old desc", None, &e, None)
            .await
            .unwrap();

        let updated = db
            .update_secret(
                "s1",
                &UpdateSecret {
                    description: Some("new description".to_string()),
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.description, "new description");
    }

    #[tokio::test]
    async fn test_delete_secret_cascades() {
        let db = test_db().await;
        let e = b"enc".to_vec();
        db.insert_secret("s1", "temp", "", None, &e, None)
            .await
            .unwrap();

        // Add a second version
        db.insert_secret_version("s1", 2, b"encrypted-v2", None)
            .await
            .unwrap();

        let versions = db.list_secret_versions("s1").await.unwrap();
        assert_eq!(versions.len(), 2);

        // Delete should cascade to versions
        let deleted = db.delete_secret("s1").await.unwrap();
        assert!(deleted);

        let versions_after = db.list_secret_versions("s1").await.unwrap();
        assert_eq!(versions_after.len(), 0);
    }

    #[tokio::test]
    async fn test_secret_version_lifecycle() {
        let db = test_db().await;
        let e1 = b"encrypted-v1".to_vec();
        db.insert_secret("s1", "rotating-key", "", None, &e1, None)
            .await
            .unwrap();

        // Rotate: add version 2
        let e2 = b"encrypted-v2".to_vec();
        let v2 = db.insert_secret_version("s1", 2, &e2, None).await.unwrap();
        assert_eq!(v2.version, 2);

        // Secret should reflect new current version
        let secret = db.get_secret("s1").await.unwrap();
        assert_eq!(secret.current_version, 2);

        // List versions (should be newest first)
        let versions = db.list_secret_versions("s1").await.unwrap();
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].version, 2);
        assert_eq!(versions[1].version, 1);

        // Get specific version encrypted data
        let v1_data = db
            .get_secret_version_encrypted("s1", 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(v1_data, b"encrypted-v1");

        let v2_data = db
            .get_secret_version_encrypted("s1", 2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(v2_data, b"encrypted-v2");

        // Get current version encrypted data
        let current = db
            .get_current_version_encrypted("s1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current, (2, b"encrypted-v2".to_vec()));
    }

    #[tokio::test]
    async fn test_count_secrets() {
        let db = test_db().await;
        assert_eq!(db.count_secrets().await.unwrap(), 0);

        let e = b"enc".to_vec();
        db.insert_secret("s1", "first", "", None, &e, None)
            .await
            .unwrap();
        db.insert_secret("s2", "second", "", None, &e, None)
            .await
            .unwrap();
        assert_eq!(db.count_secrets().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn test_nonexistent_version() {
        let db = test_db().await;
        let e = b"enc".to_vec();
        db.insert_secret("s1", "my-secret", "", None, &e, None)
            .await
            .unwrap();

        let missing = db.get_secret_version_encrypted("s1", 999).await.unwrap();
        assert!(missing.is_none());
    }
}
