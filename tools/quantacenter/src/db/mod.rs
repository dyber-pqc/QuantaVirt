// ===========================================================================
// QuantaCenter Database Layer
// File: tools/quantacenter/src/db/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

pub mod hosts;
pub mod vms;
pub mod storage;
pub mod events;
pub mod ha;
pub mod metrics;
pub mod drs;
pub mod registry;
pub mod automation;
pub mod dr;
// Phase 3C: Platform Services
pub mod san;
pub mod sdn;
pub mod guest;
// Phase 4: Identity & Access
pub mod users;
pub mod audit;
// Phase 5: Multi-Tenancy
pub mod projects;
pub mod quotas;
// Phase 6: VM Operations
pub mod snapshots;
pub mod templates;
pub mod notifications;
pub mod webhooks;

use anyhow::{Context, Result};
use rusqlite::Connection;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Thread-safe database handle.
#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    /// Open or create the database at the given path and run migrations.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("Failed to open database at {:?}", path))?;

        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;

        let db = Database {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;

        tracing::info!("Database initialized at {:?}", path);
        Ok(db)
    }

    /// Open an in-memory database (for testing).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;

        let db = Database {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    /// Run schema migrations.
    fn migrate(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let sql_001 = include_str!("../../migrations/001_initial.sql");
        conn.execute_batch(sql_001)
            .context("Failed to run migration 001_initial")?;
        let sql_002 = include_str!("../../migrations/002_phase3b.sql");
        conn.execute_batch(sql_002)
            .context("Failed to run migration 002_phase3b")?;
        let sql_003 = include_str!("../../migrations/003_phase3c.sql");
        conn.execute_batch(sql_003)
            .context("Failed to run migration 003_phase3c")?;
        let sql_004 = include_str!("../../migrations/004_phase4.sql");
        conn.execute_batch(sql_004)
            .context("Failed to run migration 004_phase4")?;
        let sql_005 = include_str!("../../migrations/005_phase4c.sql");
        conn.execute_batch(sql_005)
            .context("Failed to run migration 005_phase4c")?;
        let sql_006 = include_str!("../../migrations/006_phase5.sql");
        conn.execute_batch(sql_006)
            .context("Failed to run migration 006_phase5")?;
        // Safely add columns (ALTER TABLE is not idempotent in SQLite)
        let _ = conn.execute("ALTER TABLE events ADD COLUMN user_id TEXT", []);
        let _ = conn.execute("ALTER TABLE events ADD COLUMN source_ip TEXT", []);
        // Phase 5: Add project_id to resource tables
        let _ = conn.execute("ALTER TABLE vms ADD COLUMN project_id TEXT REFERENCES projects(id)", []);
        let _ = conn.execute("ALTER TABLE disks ADD COLUMN project_id TEXT REFERENCES projects(id)", []);
        let _ = conn.execute("ALTER TABLE stacks ADD COLUMN project_id TEXT REFERENCES projects(id)", []);
        let _ = conn.execute("ALTER TABLE san_volumes ADD COLUMN project_id TEXT REFERENCES projects(id)", []);
        let _ = conn.execute("ALTER TABLE sdn_networks ADD COLUMN project_id TEXT REFERENCES projects(id)", []);
        let _ = conn.execute("ALTER TABLE images ADD COLUMN project_id TEXT REFERENCES projects(id)", []);
        // Phase 5B: Resource Quotas
        let sql_007 = include_str!("../../migrations/007_phase5b.sql");
        conn.execute_batch(sql_007)
            .context("Failed to run migration 007_phase5b")?;
        // Phase 6A: VM Snapshots
        let sql_008 = include_str!("../../migrations/008_phase6.sql");
        conn.execute_batch(sql_008)
            .context("Failed to run migration 008_phase6")?;
        // Phase 6B: VM Templates
        let sql_009 = include_str!("../../migrations/009_phase6b.sql");
        conn.execute_batch(sql_009)
            .context("Failed to run migration 009_phase6b")?;
        // Phase 6C: Notification Channels
        let sql_010 = include_str!("../../migrations/010_phase6c.sql");
        conn.execute_batch(sql_010)
            .context("Failed to run migration 010_phase6c")?;
        // Phase 6E: Webhooks / Event Subscriptions
        let sql_011 = include_str!("../../migrations/011_phase6e.sql");
        conn.execute_batch(sql_011)
            .context("Failed to run migration 011_phase6e")?;
        Ok(())
    }

    /// Get a lock on the connection for executing queries.
    pub fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }
}
