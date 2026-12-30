// ===========================================================================
// QuantaCenter Database Layer
// File: tools/quantacenter/src/db/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// FortressQL (PostgreSQL 17 + PQC) backend via tokio-postgres + deadpool.
// ===========================================================================

pub mod automation;
pub mod dr;
pub mod drs;
pub mod events;
pub mod ha;
pub mod hosts;
pub mod metrics;
pub mod registry;
pub mod storage;
pub mod vms;
// Phase 3C: Platform Services
pub mod guest;
pub mod san;
pub mod sdn;
// Phase 4: Identity & Access
pub mod audit;
pub mod users;
// Phase 5: Multi-Tenancy
pub mod projects;
pub mod quotas;
// Phase 6: VM Operations
pub mod notifications;
pub mod snapshots;
pub mod templates;
pub mod webhooks;
// Phase 7: Enterprise Auth & Secrets
pub mod auth_providers;
pub mod oidc;
pub mod secrets;
// Phase 8: Operational Intelligence
pub mod policies;
// Phase 9: Production Hardening
pub mod pagination;
// Backup & Protection
pub mod backups;

use crate::config::DatabaseConfig;
use anyhow::{Context, Result};
use deadpool_postgres::{Config as PoolConfig, Pool, Runtime};
use tokio_postgres::NoTls;

/// Thread-safe database handle backed by a connection pool.
#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

impl Database {
    /// Connect to FortressQL/PostgreSQL and run migrations.
    pub async fn connect(config: &DatabaseConfig) -> Result<Self> {
        let mut pg_config = PoolConfig::new();
        pg_config.host = Some(config.host.clone());
        pg_config.port = Some(config.port);
        pg_config.dbname = Some(config.dbname.clone());
        pg_config.user = Some(config.user.clone());
        pg_config.password = config.password.clone();

        let pool = pg_config
            .create_pool(Some(Runtime::Tokio1), NoTls)
            .context("Failed to create database connection pool")?;

        // Verify connectivity
        let client = pool
            .get()
            .await
            .context("Failed to connect to FortressQL database")?;

        // Ensure we are connected
        client
            .simple_query("SELECT 1")
            .await
            .context("Failed to verify database connection")?;

        let db = Database { pool };
        db.migrate().await?;

        tracing::info!(
            host = config.host.as_str(),
            port = config.port,
            dbname = config.dbname.as_str(),
            "Database connected (FortressQL)"
        );
        Ok(db)
    }

    /// Connect to a test database. Uses TEST_DATABASE_URL env var or defaults.
    #[cfg(test)]
    pub async fn connect_test() -> Result<Self> {
        let test_host = std::env::var("TEST_DB_HOST").unwrap_or_else(|_| "localhost".into());
        let test_port: u16 = std::env::var("TEST_DB_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(5432);
        let test_dbname =
            std::env::var("TEST_DB_NAME").unwrap_or_else(|_| "quantacenter_test".into());
        let test_user = std::env::var("TEST_DB_USER").ok();

        let mut pool_config = PoolConfig::new();
        pool_config.host = Some(test_host);
        pool_config.port = Some(test_port);
        pool_config.dbname = Some(test_dbname);
        if let Some(user) = test_user {
            pool_config.user = Some(user);
        }

        let pool = pool_config
            .create_pool(Some(Runtime::Tokio1), NoTls)
            .context("Failed to create test database pool")?;

        let db = Database { pool };
        db.clean_test_tables().await?;
        db.migrate().await?;
        Ok(db)
    }

    /// Drop every table in the test database, for test isolation.
    #[cfg(test)]
    async fn clean_test_tables(&self) -> Result<()> {
        let client = self.pool.get().await?;
        // Every test drops the whole schema, so refuse to run against a
        // database that does not look like a test database.
        let db_name: String = client
            .query_one("SELECT current_database()", &[])
            .await?
            .get(0);
        anyhow::ensure!(
            db_name.contains("test"),
            "refusing to drop tables in database {:?}: test database names must contain \"test\"",
            db_name
        );
        // Drop every table in the schema. A hand-kept list went stale: it
        // still named "templates" (now vm_templates) and missed newer
        // tables, so rows leaked from one test into the next.
        client
            .batch_execute(
                "DO $$
                DECLARE r record;
                BEGIN
                    FOR r IN SELECT tablename FROM pg_tables
                             WHERE schemaname = current_schema()
                    LOOP
                        EXECUTE 'DROP TABLE IF EXISTS ' || quote_ident(r.tablename) || ' CASCADE';
                    END LOOP;
                END $$;",
            )
            .await?;
        Ok(())
    }

    /// Run schema migrations.
    async fn migrate(&self) -> Result<()> {
        let client = self.pool.get().await?;
        let sql_001 = include_str!("../../migrations/001_initial.sql");
        client
            .batch_execute(sql_001)
            .await
            .context("Failed to run migration 001_initial")?;
        let sql_002 = include_str!("../../migrations/002_phase3b.sql");
        client
            .batch_execute(sql_002)
            .await
            .context("Failed to run migration 002_phase3b")?;
        let sql_003 = include_str!("../../migrations/003_phase3c.sql");
        client
            .batch_execute(sql_003)
            .await
            .context("Failed to run migration 003_phase3c")?;
        let sql_004 = include_str!("../../migrations/004_phase4.sql");
        client
            .batch_execute(sql_004)
            .await
            .context("Failed to run migration 004_phase4")?;
        let sql_005 = include_str!("../../migrations/005_phase4c.sql");
        client
            .batch_execute(sql_005)
            .await
            .context("Failed to run migration 005_phase4c")?;
        let sql_006 = include_str!("../../migrations/006_phase5.sql");
        client
            .batch_execute(sql_006)
            .await
            .context("Failed to run migration 006_phase5")?;
        // Add columns using IF NOT EXISTS (PostgreSQL 9.6+)
        client
            .batch_execute(
                "
            ALTER TABLE events ADD COLUMN IF NOT EXISTS user_id TEXT;
            ALTER TABLE events ADD COLUMN IF NOT EXISTS source_ip TEXT;
            ALTER TABLE vms ADD COLUMN IF NOT EXISTS project_id TEXT REFERENCES projects(id);
            ALTER TABLE disks ADD COLUMN IF NOT EXISTS project_id TEXT REFERENCES projects(id);
            ALTER TABLE stacks ADD COLUMN IF NOT EXISTS project_id TEXT REFERENCES projects(id);
            ALTER TABLE san_volumes ADD COLUMN IF NOT EXISTS project_id TEXT REFERENCES projects(id);
            ALTER TABLE sdn_networks ADD COLUMN IF NOT EXISTS project_id TEXT REFERENCES projects(id);
            ALTER TABLE images ADD COLUMN IF NOT EXISTS project_id TEXT REFERENCES projects(id);
            ",
            )
            .await
            .context("Failed to add project_id columns")?;
        // Phase 5B: Resource Quotas
        let sql_007 = include_str!("../../migrations/007_phase5b.sql");
        client
            .batch_execute(sql_007)
            .await
            .context("Failed to run migration 007_phase5b")?;
        // Phase 6A: VM Snapshots
        let sql_008 = include_str!("../../migrations/008_phase6.sql");
        client
            .batch_execute(sql_008)
            .await
            .context("Failed to run migration 008_phase6")?;
        // Phase 6B: VM Templates
        let sql_009 = include_str!("../../migrations/009_phase6b.sql");
        client
            .batch_execute(sql_009)
            .await
            .context("Failed to run migration 009_phase6b")?;
        // Phase 6C: Notification Channels
        let sql_010 = include_str!("../../migrations/010_phase6c.sql");
        client
            .batch_execute(sql_010)
            .await
            .context("Failed to run migration 010_phase6c")?;
        // Phase 6E: Webhooks / Event Subscriptions
        let sql_011 = include_str!("../../migrations/011_phase6e.sql");
        client
            .batch_execute(sql_011)
            .await
            .context("Failed to run migration 011_phase6e")?;
        // Phase 7A: Auth Providers & Group Mappings
        let sql_012 = include_str!("../../migrations/012_phase7a.sql");
        client
            .batch_execute(sql_012)
            .await
            .context("Failed to run migration 012_phase7a")?;
        // Add external identity columns to users table
        client
            .batch_execute(
                "
            ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_provider_id TEXT REFERENCES auth_providers(id) ON DELETE SET NULL;
            ALTER TABLE users ADD COLUMN IF NOT EXISTS external_id TEXT;
            ",
            )
            .await
            .context("Failed to add auth_provider columns")?;
        // Phase 7B: OIDC SSO
        let sql_013 = include_str!("../../migrations/013_phase7b.sql");
        client
            .batch_execute(sql_013)
            .await
            .context("Failed to run migration 013_phase7b")?;
        // Phase 7C: Secrets Vault
        let sql_014 = include_str!("../../migrations/014_phase7c.sql");
        client
            .batch_execute(sql_014)
            .await
            .context("Failed to run migration 014_phase7c")?;
        // Phase 8A: Policy Engine
        let sql_015 = include_str!("../../migrations/015_phase8.sql");
        client
            .batch_execute(sql_015)
            .await
            .context("Failed to run migration 015_phase8")?;
        // Phase 8B: Compliance Scanning & Policy Versioning
        let sql_016 = include_str!("../../migrations/016_phase8b.sql");
        client
            .batch_execute(sql_016)
            .await
            .context("Failed to run migration 016_phase8b")?;
        // VM ISO / disk size columns
        let sql_017 = include_str!("../../migrations/017_vm_iso_disk.sql");
        client
            .batch_execute(sql_017)
            .await
            .context("Failed to run migration 017_vm_iso_disk")?;
        // v1.4.0: GPU passthrough / cloud-init columns
        let sql_018 = include_str!("../../migrations/018_vm_gpu_cloudinit.sql");
        client
            .batch_execute(sql_018)
            .await
            .context("Failed to run migration 018_vm_gpu_cloudinit")?;
        // Backup & data protection system (targets, policies, backups, CBT state)
        let sql_019 = include_str!("../../migrations/019_backup_system.sql");
        client
            .batch_execute(sql_019)
            .await
            .context("Failed to run migration 019_backup_system")?;
        // 64-bit byte counts and quotas (columns were 32-bit INTEGER)
        let sql_020 = include_str!("../../migrations/020_bigint_sizes.sql");
        client
            .batch_execute(sql_020)
            .await
            .context("Failed to run migration 020_bigint_sizes")?;
        // Backup scheduler state and one-running-backup-per-VM guard
        let sql_021 = include_str!("../../migrations/021_backup_scheduler.sql");
        client
            .batch_execute(sql_021)
            .await
            .context("Failed to run migration 021_backup_scheduler")?;
        // Vault: per-installation KDF salt and passphrase check value
        let sql_022 = include_str!("../../migrations/022_vault_v2.sql");
        client
            .batch_execute(sql_022)
            .await
            .context("Failed to run migration 022_vault_v2")?;
        // Encrypted VM disks: the vault secret holding each disk passphrase
        let sql_023 = include_str!("../../migrations/023_vm_disk_encryption.sql");
        client
            .batch_execute(sql_023)
            .await
            .context("Failed to run migration 023_vm_disk_encryption")?;
        // Tamper-evident audit log (hash chain)
        let sql_024 = include_str!("../../migrations/024_audit_chain.sql");
        client
            .batch_execute(sql_024)
            .await
            .context("Failed to run migration 024_audit_chain")?;
        // Per-host agent token and TLS certificate pin
        let sql_025 = include_str!("../../migrations/025_host_agent_credentials.sql");
        client
            .batch_execute(sql_025)
            .await
            .context("Failed to run migration 025_host_agent_credentials")?;
        // Cluster membership, fencing, anti-affinity, migration progress
        let sql_026 = include_str!("../../migrations/026_cluster_ha.sql");
        client
            .batch_execute(sql_026)
            .await
            .context("Failed to run migration 026_cluster_ha")?;
        // Per-VM TPM 2.0 (simulator or passthrough)
        let sql_027 = include_str!("../../migrations/027_vm_tpm.sql");
        client
            .batch_execute(sql_027)
            .await
            .context("Failed to run migration 027_vm_tpm")?;
        // Which member set each host is on, for fencing after a restart
        let sql_028 = include_str!("../../migrations/028_ha_restart.sql");
        client
            .batch_execute(sql_028)
            .await
            .context("Failed to run migration 028_ha_restart")?;
        Ok(())
    }

    /// Get a client from the connection pool.
    pub async fn client(&self) -> Result<deadpool_postgres::Object, deadpool_postgres::PoolError> {
        self.pool.get().await
    }
}
