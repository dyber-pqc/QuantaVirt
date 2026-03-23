// ===========================================================================
// QuantaCenter Auth Provider Database Operations
// File: tools/quantacenter/src/db/auth_providers.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 7A: Multi-provider authentication framework. Stores provider
// configurations (local, LDAP, OIDC), group-to-role mappings, and handles
// JIT user provisioning via external identity linking.
// ===========================================================================

use super::Database;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthProvider {
    pub id: String,
    pub name: String,
    pub provider_type: String, // "local", "ldap", "oidc"
    pub config: String,        // JSON blob
    pub enabled: bool,
    pub priority: i32,
    pub jit_provisioning: bool,
    pub default_role: String,
    pub sync_interval_secs: i32,
    pub last_sync_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateProvider {
    pub name: String,
    pub provider_type: String,
    #[serde(default = "default_config")]
    pub config: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default = "default_jit")]
    pub jit_provisioning: bool,
    #[serde(default = "default_role")]
    pub default_role: String,
    #[serde(default = "default_sync_interval")]
    pub sync_interval_secs: i32,
}

fn default_config() -> String {
    "{}".to_string()
}
fn default_priority() -> i32 {
    100
}
fn default_jit() -> bool {
    true
}
fn default_role() -> String {
    "viewer".to_string()
}
fn default_sync_interval() -> i32 {
    3600
}

#[derive(Debug, Deserialize)]
pub struct UpdateProvider {
    pub name: Option<String>,
    pub config: Option<String>,
    pub enabled: Option<bool>,
    pub priority: Option<i64>,
    pub jit_provisioning: Option<bool>,
    pub default_role: Option<String>,
    pub sync_interval_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMapping {
    pub id: String,
    pub provider_id: String,
    pub external_group: String,
    pub role: String,
    pub project_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateGroupMapping {
    pub external_group: String,
    pub role: String,
    pub project_id: Option<String>,
}

/// LDAP-specific configuration stored in the `config` JSON blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapConfig {
    pub host: String,
    #[serde(default = "default_ldap_port")]
    pub port: u16,
    #[serde(default)]
    pub use_tls: bool,
    pub bind_dn: String,
    pub bind_password: String,
    pub base_dn: String,
    #[serde(default = "default_user_search_filter")]
    pub user_search_filter: String,
    #[serde(default = "default_username_attr")]
    pub username_attr: String,
    #[serde(default = "default_email_attr")]
    pub email_attr: String,
    #[serde(default)]
    pub group_search_base: Option<String>,
    #[serde(default = "default_group_search_filter")]
    pub group_search_filter: String,
    #[serde(default = "default_group_name_attr")]
    pub group_name_attr: String,
}

fn default_ldap_port() -> u16 {
    389
}
fn default_user_search_filter() -> String {
    "(sAMAccountName={username})".to_string()
}
fn default_username_attr() -> String {
    "sAMAccountName".to_string()
}
fn default_email_attr() -> String {
    "mail".to_string()
}
fn default_group_search_filter() -> String {
    "(member={dn})".to_string()
}
fn default_group_name_attr() -> String {
    "cn".to_string()
}

// ---------------------------------------------------------------------------
// Row mapping helpers
// ---------------------------------------------------------------------------

fn map_auth_provider(row: &tokio_postgres::Row) -> AuthProvider {
    AuthProvider {
        id: row.get(0),
        name: row.get(1),
        provider_type: row.get(2),
        config: row.get(3),
        enabled: row.get::<usize, bool>(4),
        priority: row.get(5),
        jit_provisioning: row.get::<usize, bool>(6),
        default_role: row.get(7),
        sync_interval_secs: row.get(8),
        last_sync_at: row.get(9),
        created_at: row.get(10),
        updated_at: row.get(11),
    }
}

fn map_group_mapping(row: &tokio_postgres::Row) -> GroupMapping {
    GroupMapping {
        id: row.get(0),
        provider_id: row.get(1),
        external_group: row.get(2),
        role: row.get(3),
        project_id: row.get(4),
        created_at: row.get(5),
    }
}

// ---------------------------------------------------------------------------
// Database implementation
// ---------------------------------------------------------------------------

impl Database {
    // -----------------------------------------------------------------------
    // Auth Provider CRUD
    // -----------------------------------------------------------------------

    /// Insert a new auth provider.
    pub async fn insert_auth_provider(
        &self,
        id: &str,
        req: &CreateProvider,
    ) -> Result<AuthProvider> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO auth_providers (id, name, provider_type, config, priority,
             jit_provisioning, default_role, sync_interval_secs)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &id,
                    &req.name,
                    &req.provider_type,
                    &req.config,
                    &req.priority,
                    &req.jit_provisioning,
                    &req.default_role,
                    &req.sync_interval_secs,
                ],
            )
            .await
            .with_context(|| format!("Failed to insert auth provider '{}'", req.name))?;
        self.get_auth_provider(id).await
    }

    /// Get an auth provider by ID.
    pub async fn get_auth_provider(&self, id: &str) -> Result<AuthProvider> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, name, provider_type, config, enabled, priority,
                    jit_provisioning, default_role, sync_interval_secs,
                    last_sync_at, created_at, updated_at
             FROM auth_providers WHERE id = $1",
                &[&id],
            )
            .await
            .context("Auth provider not found")?;
        Ok(map_auth_provider(&row))
    }

    /// Get an auth provider by name.
    pub async fn get_auth_provider_by_name(&self, name: &str) -> Result<Option<AuthProvider>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, name, provider_type, config, enabled, priority,
                    jit_provisioning, default_role, sync_interval_secs,
                    last_sync_at, created_at, updated_at
             FROM auth_providers WHERE name = $1",
                &[&name],
            )
            .await?;
        Ok(row.as_ref().map(map_auth_provider))
    }

    /// List all auth providers, ordered by priority (lowest first).
    pub async fn list_auth_providers(&self) -> Result<Vec<AuthProvider>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, name, provider_type, config, enabled, priority,
                    jit_provisioning, default_role, sync_interval_secs,
                    last_sync_at, created_at, updated_at
             FROM auth_providers ORDER BY priority ASC, name ASC",
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_auth_provider).collect())
    }

    /// List enabled auth providers, ordered by priority (for login chain).
    pub async fn list_enabled_providers(&self) -> Result<Vec<AuthProvider>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, name, provider_type, config, enabled, priority,
                    jit_provisioning, default_role, sync_interval_secs,
                    last_sync_at, created_at, updated_at
             FROM auth_providers WHERE enabled = true ORDER BY priority ASC",
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_auth_provider).collect())
    }

    /// Update an auth provider.
    pub async fn update_auth_provider(
        &self,
        id: &str,
        req: &UpdateProvider,
    ) -> Result<AuthProvider> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        if let Some(ref name) = req.name {
            client
                .execute(
                    "UPDATE auth_providers SET name = $1, updated_at = $2 WHERE id = $3",
                    &[&name, &now, &id],
                )
                .await?;
        }
        if let Some(ref config) = req.config {
            client
                .execute(
                    "UPDATE auth_providers SET config = $1, updated_at = $2 WHERE id = $3",
                    &[&config, &now, &id],
                )
                .await?;
        }
        if let Some(enabled) = req.enabled {
            client
                .execute(
                    "UPDATE auth_providers SET enabled = $1, updated_at = $2 WHERE id = $3",
                    &[&enabled, &now, &id],
                )
                .await?;
        }
        if let Some(priority) = req.priority {
            client
                .execute(
                    "UPDATE auth_providers SET priority = $1, updated_at = $2 WHERE id = $3",
                    &[&(priority as i32), &now, &id],
                )
                .await?;
        }
        if let Some(jit) = req.jit_provisioning {
            client.execute(
                "UPDATE auth_providers SET jit_provisioning = $1, updated_at = $2 WHERE id = $3",
                &[&jit, &now, &id],
            ).await?;
        }
        if let Some(ref role) = req.default_role {
            client
                .execute(
                    "UPDATE auth_providers SET default_role = $1, updated_at = $2 WHERE id = $3",
                    &[&role, &now, &id],
                )
                .await?;
        }
        if let Some(sync_secs) = req.sync_interval_secs {
            client.execute(
                "UPDATE auth_providers SET sync_interval_secs = $1, updated_at = $2 WHERE id = $3",
                &[&(sync_secs as i32), &now, &id],
            ).await?;
        }
        self.get_auth_provider(id).await
    }

    /// Delete an auth provider (cascades to group_mappings).
    pub async fn delete_auth_provider(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM auth_providers WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// Update the last_sync_at timestamp for a provider.
    pub async fn touch_provider_sync(&self, id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client
            .execute(
                "UPDATE auth_providers SET last_sync_at = $1, updated_at = $1 WHERE id = $2",
                &[&now, &id],
            )
            .await?;
        Ok(())
    }

    /// Count auth providers.
    pub async fn count_auth_providers(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM auth_providers", &[])
            .await
            .context("Failed to count auth providers")?;
        Ok(row.get(0))
    }

    /// Bootstrap: create the default "local" auth provider if none exist.
    pub async fn bootstrap_local_provider(&self) -> Result<bool> {
        if self.count_auth_providers().await? > 0 {
            return Ok(false);
        }
        let id = uuid::Uuid::new_v4().to_string();
        let req = CreateProvider {
            name: "local".to_string(),
            provider_type: "local".to_string(),
            config: "{}".to_string(),
            priority: 0,
            jit_provisioning: false,
            default_role: "viewer".to_string(),
            sync_interval_secs: 0,
        };
        self.insert_auth_provider(&id, &req).await?;
        tracing::info!("Bootstrap: created default 'local' auth provider");
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Group Mapping CRUD
    // -----------------------------------------------------------------------

    /// Insert a group-to-role mapping for a provider.
    pub async fn insert_group_mapping(
        &self,
        id: &str,
        provider_id: &str,
        req: &CreateGroupMapping,
    ) -> Result<GroupMapping> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO group_mappings (id, provider_id, external_group, role, project_id)
             VALUES ($1, $2, $3, $4, $5)",
                &[
                    &id,
                    &provider_id,
                    &req.external_group,
                    &req.role,
                    &req.project_id as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await
            .with_context(|| {
                format!(
                    "Failed to insert group mapping '{}' for provider '{}'",
                    req.external_group, provider_id
                )
            })?;
        self.get_group_mapping(id).await
    }

    /// Get a group mapping by ID.
    pub async fn get_group_mapping(&self, id: &str) -> Result<GroupMapping> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, provider_id, external_group, role, project_id, created_at
             FROM group_mappings WHERE id = $1",
                &[&id],
            )
            .await
            .context("Group mapping not found")?;
        Ok(map_group_mapping(&row))
    }

    /// List all group mappings for a provider.
    pub async fn list_group_mappings(&self, provider_id: &str) -> Result<Vec<GroupMapping>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, provider_id, external_group, role, project_id, created_at
             FROM group_mappings WHERE provider_id = $1
             ORDER BY external_group",
                &[&provider_id],
            )
            .await?;
        Ok(rows.iter().map(map_group_mapping).collect())
    }

    /// Delete a group mapping.
    pub async fn delete_group_mapping(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM group_mappings WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// Resolve role from a list of external groups using the provider's mappings.
    /// Returns the highest-privilege role across all matching groups.
    /// Falls back to provider's default_role if no mappings match.
    pub async fn resolve_role_from_groups(
        &self,
        provider_id: &str,
        external_groups: &[String],
    ) -> Result<String> {
        let mappings = self.list_group_mappings(provider_id).await?;
        let provider = self.get_auth_provider(provider_id).await?;

        let mut highest_level: u8 = 0;
        let mut resolved_role = provider.default_role.clone();

        for mapping in &mappings {
            if external_groups.contains(&mapping.external_group) {
                let level = role_level(&mapping.role);
                if level > highest_level {
                    highest_level = level;
                    resolved_role = mapping.role.clone();
                }
            }
        }

        Ok(resolved_role)
    }

    // -----------------------------------------------------------------------
    // External identity linking (JIT provisioning support)
    // -----------------------------------------------------------------------

    /// Find a user by their external identity (provider_id + external_id).
    pub async fn get_user_by_external_id(
        &self,
        provider_id: &str,
        external_id: &str,
    ) -> Result<Option<crate::db::users::User>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, username, email, role, enabled, last_login, created_at, updated_at
             FROM users WHERE auth_provider_id = $1 AND external_id = $2",
                &[&provider_id, &external_id],
            )
            .await?;
        Ok(row.map(|r| crate::db::users::User {
            id: r.get(0),
            username: r.get(1),
            email: r.get(2),
            role: r.get(3),
            enabled: r.get::<usize, bool>(4),
            last_login: r.get(5),
            created_at: r.get(6),
            updated_at: r.get(7),
        }))
    }

    /// JIT-provision a user from an external provider.
    /// Creates a user record linked to the external identity (no local password).
    pub async fn jit_provision_user(
        &self,
        id: &str,
        username: &str,
        email: Option<&str>,
        role: &str,
        provider_id: &str,
        external_id: &str,
    ) -> Result<crate::db::users::User> {
        let client = self.pool.get().await?;
        // Insert user with a placeholder password_hash (external auth only).
        // The "!external" marker can never be a valid argon2id hash, so
        // local password login is impossible for JIT-provisioned users.
        client.execute(
            "INSERT INTO users (id, username, email, password_hash, role, auth_provider_id, external_id)
             VALUES ($1, $2, $3, '!external', $4, $5, $6)",
            &[
                &id,
                &username,
                &email as &(dyn tokio_postgres::types::ToSql + Sync),
                &role,
                &provider_id,
                &external_id,
            ],
        )
        .await
        .with_context(|| format!("Failed to JIT-provision user '{}'", username))?;
        self.get_user_by_external_id(provider_id, external_id)
            .await?
            .context("Failed to retrieve JIT-provisioned user")
    }

    /// Update the role and external link for a JIT-provisioned user.
    pub async fn update_external_user_role(&self, user_id: &str, role: &str) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client
            .execute(
                "UPDATE users SET role = $1, updated_at = $2 WHERE id = $3",
                &[&role, &now, &user_id],
            )
            .await?;
        Ok(())
    }
}

/// Role hierarchy: admin > operator > viewer.
fn role_level(role: &str) -> u8 {
    match role {
        "admin" => 3,
        "operator" => 2,
        "viewer" => 1,
        _ => 0,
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
    async fn test_create_and_get_provider() {
        let db = test_db().await;
        let id = "prov-1";
        let req = CreateProvider {
            name: "corporate-ldap".to_string(),
            provider_type: "ldap".to_string(),
            config: r#"{"host":"ldap.corp.com"}"#.to_string(),
            priority: 10,
            jit_provisioning: true,
            default_role: "viewer".to_string(),
            sync_interval_secs: 3600,
        };
        let provider = db.insert_auth_provider(id, &req).await.unwrap();
        assert_eq!(provider.name, "corporate-ldap");
        assert_eq!(provider.provider_type, "ldap");
        assert_eq!(provider.priority, 10);
        assert!(provider.jit_provisioning);
        assert!(provider.enabled);

        let fetched = db.get_auth_provider(id).await.unwrap();
        assert_eq!(fetched.name, "corporate-ldap");
    }

    #[tokio::test]
    async fn test_list_providers_priority_order() {
        let db = test_db().await;
        // The bootstrap_local_provider runs during migrate, so "local" exists at priority 0
        // But it's not auto-created in tests. Let's create providers with explicit priorities.
        db.insert_auth_provider(
            "p1",
            &CreateProvider {
                name: "local".to_string(),
                provider_type: "local".to_string(),
                config: "{}".to_string(),
                priority: 0,
                jit_provisioning: false,
                default_role: "viewer".to_string(),
                sync_interval_secs: 0,
            },
        )
        .await
        .unwrap();

        db.insert_auth_provider(
            "p2",
            &CreateProvider {
                name: "corp-ldap".to_string(),
                provider_type: "ldap".to_string(),
                config: "{}".to_string(),
                priority: 10,
                jit_provisioning: true,
                default_role: "viewer".to_string(),
                sync_interval_secs: 3600,
            },
        )
        .await
        .unwrap();

        db.insert_auth_provider(
            "p3",
            &CreateProvider {
                name: "okta-oidc".to_string(),
                provider_type: "oidc".to_string(),
                config: "{}".to_string(),
                priority: 20,
                jit_provisioning: true,
                default_role: "operator".to_string(),
                sync_interval_secs: 3600,
            },
        )
        .await
        .unwrap();

        let providers = db.list_auth_providers().await.unwrap();
        assert_eq!(providers.len(), 3);
        assert_eq!(providers[0].name, "local"); // priority 0
        assert_eq!(providers[1].name, "corp-ldap"); // priority 10
        assert_eq!(providers[2].name, "okta-oidc"); // priority 20
    }

    #[tokio::test]
    async fn test_update_provider() {
        let db = test_db().await;
        db.insert_auth_provider(
            "p1",
            &CreateProvider {
                name: "ldap".to_string(),
                provider_type: "ldap".to_string(),
                config: "{}".to_string(),
                priority: 10,
                jit_provisioning: true,
                default_role: "viewer".to_string(),
                sync_interval_secs: 3600,
            },
        )
        .await
        .unwrap();

        let updated = db
            .update_auth_provider(
                "p1",
                &UpdateProvider {
                    name: None,
                    config: Some(r#"{"host":"ldap2.corp.com"}"#.to_string()),
                    enabled: Some(false),
                    priority: Some(5),
                    jit_provisioning: None,
                    default_role: Some("operator".to_string()),
                    sync_interval_secs: None,
                },
            )
            .await
            .unwrap();

        assert!(!updated.enabled);
        assert_eq!(updated.priority, 5);
        assert_eq!(updated.default_role, "operator");
        assert!(updated.config.contains("ldap2"));
    }

    #[tokio::test]
    async fn test_delete_provider_cascades_mappings() {
        let db = test_db().await;
        db.insert_auth_provider(
            "p1",
            &CreateProvider {
                name: "ldap".to_string(),
                provider_type: "ldap".to_string(),
                config: "{}".to_string(),
                priority: 10,
                jit_provisioning: true,
                default_role: "viewer".to_string(),
                sync_interval_secs: 3600,
            },
        )
        .await
        .unwrap();

        db.insert_group_mapping(
            "m1",
            "p1",
            &CreateGroupMapping {
                external_group: "CN=Admins,DC=corp,DC=com".to_string(),
                role: "admin".to_string(),
                project_id: None,
            },
        )
        .await
        .unwrap();

        // Delete provider should cascade to mappings
        assert!(db.delete_auth_provider("p1").await.unwrap());

        let mappings = db.list_group_mappings("p1").await.unwrap();
        assert_eq!(mappings.len(), 0);
    }

    #[tokio::test]
    async fn test_group_mapping_crud() {
        let db = test_db().await;
        db.insert_auth_provider(
            "p1",
            &CreateProvider {
                name: "ldap".to_string(),
                provider_type: "ldap".to_string(),
                config: "{}".to_string(),
                priority: 10,
                jit_provisioning: true,
                default_role: "viewer".to_string(),
                sync_interval_secs: 3600,
            },
        )
        .await
        .unwrap();

        db.insert_group_mapping(
            "m1",
            "p1",
            &CreateGroupMapping {
                external_group: "CN=Admins,DC=corp,DC=com".to_string(),
                role: "admin".to_string(),
                project_id: None,
            },
        )
        .await
        .unwrap();

        db.insert_group_mapping(
            "m2",
            "p1",
            &CreateGroupMapping {
                external_group: "CN=Operators,DC=corp,DC=com".to_string(),
                role: "operator".to_string(),
                project_id: None,
            },
        )
        .await
        .unwrap();

        let mappings = db.list_group_mappings("p1").await.unwrap();
        assert_eq!(mappings.len(), 2);

        // Delete one
        assert!(db.delete_group_mapping("m1").await.unwrap());
        let mappings = db.list_group_mappings("p1").await.unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].external_group, "CN=Operators,DC=corp,DC=com");
    }

    #[tokio::test]
    async fn test_resolve_role_highest_wins() {
        let db = test_db().await;
        db.insert_auth_provider(
            "p1",
            &CreateProvider {
                name: "ldap".to_string(),
                provider_type: "ldap".to_string(),
                config: "{}".to_string(),
                priority: 10,
                jit_provisioning: true,
                default_role: "viewer".to_string(),
                sync_interval_secs: 3600,
            },
        )
        .await
        .unwrap();

        // Map: Operators → operator, Admins → admin
        db.insert_group_mapping(
            "m1",
            "p1",
            &CreateGroupMapping {
                external_group: "Operators".to_string(),
                role: "operator".to_string(),
                project_id: None,
            },
        )
        .await
        .unwrap();

        db.insert_group_mapping(
            "m2",
            "p1",
            &CreateGroupMapping {
                external_group: "Admins".to_string(),
                role: "admin".to_string(),
                project_id: None,
            },
        )
        .await
        .unwrap();

        // User is member of both groups → should get admin (highest)
        let role = db
            .resolve_role_from_groups("p1", &["Operators".to_string(), "Admins".to_string()])
            .await
            .unwrap();
        assert_eq!(role, "admin");

        // User in Operators only → operator
        let role = db
            .resolve_role_from_groups("p1", &["Operators".to_string()])
            .await
            .unwrap();
        assert_eq!(role, "operator");

        // User in no matching groups → falls back to default (viewer)
        let role = db
            .resolve_role_from_groups("p1", &["SomeOtherGroup".to_string()])
            .await
            .unwrap();
        assert_eq!(role, "viewer");
    }

    #[tokio::test]
    async fn test_jit_provision_user() {
        let db = test_db().await;
        db.insert_auth_provider(
            "p1",
            &CreateProvider {
                name: "ldap".to_string(),
                provider_type: "ldap".to_string(),
                config: "{}".to_string(),
                priority: 10,
                jit_provisioning: true,
                default_role: "viewer".to_string(),
                sync_interval_secs: 3600,
            },
        )
        .await
        .unwrap();

        // Before provisioning: no user
        let user = db
            .get_user_by_external_id("p1", "john.doe@corp.com")
            .await
            .unwrap();
        assert!(user.is_none());

        // JIT provision
        let user = db
            .jit_provision_user(
                "u-ext-1",
                "john.doe",
                Some("john.doe@corp.com"),
                "operator",
                "p1",
                "john.doe@corp.com",
            )
            .await
            .unwrap();
        assert_eq!(user.username, "john.doe");
        assert_eq!(user.role, "operator");
        assert_eq!(user.email, Some("john.doe@corp.com".to_string()));

        // Lookup by external ID
        let found = db
            .get_user_by_external_id("p1", "john.doe@corp.com")
            .await
            .unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, "u-ext-1");
    }

    #[tokio::test]
    async fn test_enabled_providers_filter() {
        let db = test_db().await;
        db.insert_auth_provider(
            "p1",
            &CreateProvider {
                name: "local".to_string(),
                provider_type: "local".to_string(),
                config: "{}".to_string(),
                priority: 0,
                jit_provisioning: false,
                default_role: "viewer".to_string(),
                sync_interval_secs: 0,
            },
        )
        .await
        .unwrap();

        db.insert_auth_provider(
            "p2",
            &CreateProvider {
                name: "ldap".to_string(),
                provider_type: "ldap".to_string(),
                config: "{}".to_string(),
                priority: 10,
                jit_provisioning: true,
                default_role: "viewer".to_string(),
                sync_interval_secs: 3600,
            },
        )
        .await
        .unwrap();

        // Disable p2
        db.update_auth_provider(
            "p2",
            &UpdateProvider {
                name: None,
                config: None,
                enabled: Some(false),
                priority: None,
                jit_provisioning: None,
                default_role: None,
                sync_interval_secs: None,
            },
        )
        .await
        .unwrap();

        let enabled = db.list_enabled_providers().await.unwrap();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].name, "local");
    }

    #[tokio::test]
    async fn test_bootstrap_local_provider() {
        let db = test_db().await;

        // First call creates provider
        assert!(db.bootstrap_local_provider().await.unwrap());

        // Second call is a no-op
        assert!(!db.bootstrap_local_provider().await.unwrap());

        let providers = db.list_auth_providers().await.unwrap();
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].name, "local");
        assert_eq!(providers[0].provider_type, "local");
        assert_eq!(providers[0].priority, 0);
    }

    #[tokio::test]
    async fn test_get_provider_by_name() {
        let db = test_db().await;
        db.insert_auth_provider(
            "p1",
            &CreateProvider {
                name: "corp-ldap".to_string(),
                provider_type: "ldap".to_string(),
                config: "{}".to_string(),
                priority: 10,
                jit_provisioning: true,
                default_role: "viewer".to_string(),
                sync_interval_secs: 3600,
            },
        )
        .await
        .unwrap();

        let found = db.get_auth_provider_by_name("corp-ldap").await.unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, "p1");

        let not_found = db.get_auth_provider_by_name("nonexistent").await.unwrap();
        assert!(not_found.is_none());
    }
}
