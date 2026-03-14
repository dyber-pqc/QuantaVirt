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
        Ok(())
    }

    /// Get a lock on the connection for executing queries.
    pub fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }
}
