// ===========================================================================
// QuantaCenter Automation (IaC) Database Operations
// File: tools/quantacenter/src/db/automation.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stack {
    pub id: String,
    pub name: String,
    pub definition: String,
    pub state: String,
    pub vm_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

impl Database {
    /// Insert a stack.
    pub fn insert_stack(&self, id: &str, name: &str, definition: &str) -> Result<Stack> {
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO stacks (id, name, definition) VALUES (?1, ?2, ?3)",
                rusqlite::params![id, name, definition],
            )?;
        }
        self.get_stack(id)
    }

    /// Get a stack by ID.
    pub fn get_stack(&self, id: &str) -> Result<Stack> {
        let conn = self.conn();
        let stack = conn.query_row(
            "SELECT id, name, definition, state, vm_count, created_at, updated_at \
             FROM stacks WHERE id = ?1",
            [id],
            |row| {
                Ok(Stack {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    definition: row.get(2)?,
                    state: row.get(3)?,
                    vm_count: row.get(4)?,
                    created_at: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            },
        )?;
        Ok(stack)
    }

    /// Get a stack by name.
    pub fn get_stack_by_name(&self, name: &str) -> Result<Option<Stack>> {
        let conn = self.conn();
        let result = conn.query_row(
            "SELECT id, name, definition, state, vm_count, created_at, updated_at \
             FROM stacks WHERE name = ?1",
            [name],
            |row| {
                Ok(Stack {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    definition: row.get(2)?,
                    state: row.get(3)?,
                    vm_count: row.get(4)?,
                    created_at: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            },
        );
        match result {
            Ok(s) => Ok(Some(s)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// List all stacks.
    pub fn list_stacks(&self) -> Result<Vec<Stack>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, definition, state, vm_count, created_at, updated_at \
             FROM stacks ORDER BY name",
        )?;
        let stacks = stmt
            .query_map([], |row| {
                Ok(Stack {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    definition: row.get(2)?,
                    state: row.get(3)?,
                    vm_count: row.get(4)?,
                    created_at: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(stacks)
    }

    /// Update stack state and VM count.
    pub fn update_stack(&self, id: &str, definition: &str, vm_count: i64) -> Result<()> {
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE stacks SET definition = ?1, vm_count = ?2, updated_at = ?3 WHERE id = ?4",
            rusqlite::params![definition, vm_count, now, id],
        )?;
        Ok(())
    }

    /// Delete a stack.
    pub fn delete_stack(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM stacks WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    /// Associate a VM with a stack.
    pub fn add_stack_vm(&self, stack_id: &str, vm_id: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT OR IGNORE INTO stack_vms (stack_id, vm_id) VALUES (?1, ?2)",
            rusqlite::params![stack_id, vm_id],
        )?;
        Ok(())
    }

    /// List VMs in a stack.
    pub fn list_stack_vms(&self, stack_id: &str) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT vm_id FROM stack_vms WHERE stack_id = ?1",
        )?;
        let vm_ids = stmt
            .query_map([stack_id], |row| row.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(vm_ids)
    }
}
