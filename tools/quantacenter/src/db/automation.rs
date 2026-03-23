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

fn map_stack(row: &tokio_postgres::Row) -> Stack {
    Stack {
        id: row.get(0),
        name: row.get(1),
        definition: row.get(2),
        state: row.get(3),
        vm_count: row.get::<_, i32>(4) as i64,
        created_at: row.get(5),
        updated_at: row.get(6),
    }
}

impl Database {
    /// Insert a stack.
    pub async fn insert_stack(&self, id: &str, name: &str, definition: &str) -> Result<Stack> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO stacks (id, name, definition) VALUES ($1, $2, $3)",
                &[&id, &name, &definition],
            )
            .await?;
        self.get_stack(id).await
    }

    /// Get a stack by ID.
    pub async fn get_stack(&self, id: &str) -> Result<Stack> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT id, name, definition, state, vm_count, created_at, updated_at \
             FROM stacks WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(map_stack(&row))
    }

    /// Get a stack by name.
    pub async fn get_stack_by_name(&self, name: &str) -> Result<Option<Stack>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, name, definition, state, vm_count, created_at, updated_at \
             FROM stacks WHERE name = $1",
                &[&name],
            )
            .await?;
        Ok(row.as_ref().map(map_stack))
    }

    /// List all stacks.
    pub async fn list_stacks(&self) -> Result<Vec<Stack>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, name, definition, state, vm_count, created_at, updated_at \
             FROM stacks ORDER BY name",
                &[],
            )
            .await?;
        Ok(rows.iter().map(map_stack).collect())
    }

    /// List stacks with pagination.
    pub async fn list_stacks_paged(
        &self,
        page: &super::pagination::PaginationParams,
    ) -> Result<super::pagination::PaginatedResponse<Stack>> {
        let client = self.pool.get().await?;
        let total: i64 = client
            .query_one("SELECT COUNT(*) FROM stacks", &[])
            .await?
            .get(0);
        let limit = page.limit();
        let offset = page.offset();
        let rows = client
            .query(
                "SELECT id, name, definition, state, vm_count, created_at, updated_at \
             FROM stacks ORDER BY name LIMIT $1 OFFSET $2",
                &[&limit, &offset],
            )
            .await?;
        Ok(super::pagination::PaginatedResponse::new(
            rows.iter().map(map_stack).collect(),
            total,
            page,
        ))
    }

    /// Update stack state and VM count.
    pub async fn update_stack(&self, id: &str, definition: &str, vm_count: i64) -> Result<()> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();
        client
            .execute(
                "UPDATE stacks SET definition = $1, vm_count = $2, updated_at = $3 WHERE id = $4",
                &[&definition, &(vm_count as i32), &now, &id],
            )
            .await?;
        Ok(())
    }

    /// Delete a stack.
    pub async fn delete_stack(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM stacks WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    /// Associate a VM with a stack.
    pub async fn add_stack_vm(&self, stack_id: &str, vm_id: &str) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO stack_vms (stack_id, vm_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                &[&stack_id, &vm_id],
            )
            .await?;
        Ok(())
    }

    /// List VMs in a stack.
    pub async fn list_stack_vms(&self, stack_id: &str) -> Result<Vec<String>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT vm_id FROM stack_vms WHERE stack_id = $1",
                &[&stack_id],
            )
            .await?;
        Ok(rows.iter().map(|row| row.get::<usize, String>(0)).collect())
    }
}
