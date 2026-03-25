// ===========================================================================
// QuantaCenter Audit Log Database Operations
// File: tools/quantacenter/src/db/audit.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 4C: Immutable audit trail for every mutating API call.
// Records who did what, when, from where, with before/after snapshots.
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub timestamp: String,
    pub user_id: Option<String>,
    pub username: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub source_ip: Option<String>,
    pub user_agent: Option<String>,
    pub request_method: Option<String>,
    pub request_path: Option<String>,
    pub status_code: Option<i64>,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

/// Parameters for inserting an audit entry.
pub struct AuditInsert<'a> {
    pub user_id: Option<&'a str>,
    pub username: Option<&'a str>,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: Option<&'a str>,
    pub source_ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub request_method: Option<&'a str>,
    pub request_path: Option<&'a str>,
    pub status_code: Option<i64>,
    pub old_value: Option<&'a str>,
    pub new_value: Option<&'a str>,
}

/// Query filters for audit log.
#[derive(Debug, Deserialize, Default)]
pub struct AuditQuery {
    pub user_id: Option<String>,
    pub username: Option<String>,
    pub action: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub since: Option<String>, // ISO datetime
    pub until: Option<String>, // ISO datetime
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct AuditPage {
    pub entries: Vec<AuditEntry>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

fn map_audit_entry(row: &tokio_postgres::Row) -> AuditEntry {
    AuditEntry {
        id: row.get(0),
        timestamp: row.get(1),
        user_id: row.get(2),
        username: row.get(3),
        action: row.get(4),
        resource_type: row.get(5),
        resource_id: row.get(6),
        source_ip: row.get(7),
        user_agent: row.get(8),
        request_method: row.get(9),
        request_path: row.get(10),
        status_code: row.get::<_, Option<i32>>(11).map(|v| v as i64),
        old_value: row.get(12),
        new_value: row.get(13),
    }
}

// ---------------------------------------------------------------------------
// Database operations
// ---------------------------------------------------------------------------

impl Database {
    /// Insert an audit log entry. This is called by the audit middleware
    /// after every mutating request completes.
    pub async fn insert_audit(&self, entry: &AuditInsert<'_>) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "INSERT INTO audit_log \
             (user_id, username, action, resource_type, resource_id, \
              source_ip, user_agent, request_method, request_path, \
              status_code, old_value, new_value) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             RETURNING id",
                &[
                    &entry.user_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &entry.username as &(dyn tokio_postgres::types::ToSql + Sync),
                    &entry.action,
                    &entry.resource_type,
                    &entry.resource_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &entry.source_ip as &(dyn tokio_postgres::types::ToSql + Sync),
                    &entry.user_agent as &(dyn tokio_postgres::types::ToSql + Sync),
                    &entry.request_method as &(dyn tokio_postgres::types::ToSql + Sync),
                    &entry.request_path as &(dyn tokio_postgres::types::ToSql + Sync),
                    &entry.status_code.map(|v| v as i32)
                        as &(dyn tokio_postgres::types::ToSql + Sync),
                    &entry.old_value as &(dyn tokio_postgres::types::ToSql + Sync),
                    &entry.new_value as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await?;
        Ok(row.get::<usize, i64>(0))
    }

    /// Query audit log with filters and pagination.
    pub async fn query_audit(&self, q: &AuditQuery) -> Result<AuditPage> {
        let client = self.pool.get().await?;
        let limit = q.limit.unwrap_or(50).min(1000);
        let offset = q.offset.unwrap_or(0);

        // Build WHERE clause dynamically
        let mut conditions: Vec<String> = Vec::new();
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        let mut idx = 1;

        if let Some(ref uid) = q.user_id {
            conditions.push(format!("user_id = ${}", idx));
            params.push(Box::new(uid.clone()));
            idx += 1;
        }
        if let Some(ref uname) = q.username {
            conditions.push(format!("username LIKE ${}", idx));
            params.push(Box::new(format!("%{}%", uname)));
            idx += 1;
        }
        if let Some(ref action) = q.action {
            conditions.push(format!("action = ${}", idx));
            params.push(Box::new(action.clone()));
            idx += 1;
        }
        if let Some(ref rt) = q.resource_type {
            conditions.push(format!("resource_type = ${}", idx));
            params.push(Box::new(rt.clone()));
            idx += 1;
        }
        if let Some(ref rid) = q.resource_id {
            conditions.push(format!("resource_id = ${}", idx));
            params.push(Box::new(rid.clone()));
            idx += 1;
        }
        if let Some(ref since) = q.since {
            conditions.push(format!("timestamp >= ${}", idx));
            params.push(Box::new(since.clone()));
            idx += 1;
        }
        if let Some(ref until) = q.until {
            conditions.push(format!("timestamp <= ${}", idx));
            params.push(Box::new(until.clone()));
            idx += 1;
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        // Count total matching entries
        let count_sql = format!("SELECT COUNT(*) FROM audit_log {}", where_clause);
        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
            .iter()
            .map(|p| p.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
            .collect();
        let row = client.query_one(&count_sql, &param_refs).await?;
        let total: i64 = row.get(0);

        // Fetch page
        let query_sql = format!(
            "SELECT id, timestamp, user_id, username, action, resource_type, resource_id, \
             source_ip, user_agent, request_method, request_path, status_code, \
             old_value, new_value \
             FROM audit_log {} ORDER BY id DESC LIMIT ${} OFFSET ${}",
            where_clause,
            idx,
            idx + 1
        );
        let mut full_params = params;
        full_params.push(Box::new(limit));
        full_params.push(Box::new(offset));
        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = full_params
            .iter()
            .map(|p| p.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
            .collect();

        let rows = client.query(&query_sql, &param_refs).await?;
        let entries: Vec<AuditEntry> = rows.iter().map(map_audit_entry).collect();

        Ok(AuditPage {
            entries,
            total,
            limit,
            offset,
        })
    }

    /// Export all audit entries matching filters (no pagination limit).
    pub async fn export_audit(&self, q: &AuditQuery) -> Result<Vec<AuditEntry>> {
        // Reuse query_audit with large safety-cap limit
        let page = self
            .query_audit(&AuditQuery {
                user_id: q.user_id.clone(),
                username: q.username.clone(),
                action: q.action.clone(),
                resource_type: q.resource_type.clone(),
                resource_id: q.resource_id.clone(),
                since: q.since.clone(),
                until: q.until.clone(),
                limit: Some(100_000),
                offset: Some(0),
            })
            .await?;
        Ok(page.entries)
    }

    /// Count audit entries (for dashboard stats).
    pub async fn count_audit_entries(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM audit_log", &[])
            .await?;
        let count: i64 = row.get(0);
        Ok(count)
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
    async fn test_insert_and_query_audit() {
        let db = test_db().await;

        // Insert a few audit entries
        db.insert_audit(&AuditInsert {
            user_id: Some("user-1"),
            username: Some("admin"),
            action: "create",
            resource_type: "vm",
            resource_id: Some("vm-abc"),
            source_ip: Some("10.0.0.1"),
            user_agent: Some("curl/8.0"),
            request_method: Some("POST"),
            request_path: Some("/api/v1/vms"),
            status_code: Some(201),
            old_value: None,
            new_value: Some(r#"{"name":"test-vm"}"#),
        })
        .await
        .unwrap();

        db.insert_audit(&AuditInsert {
            user_id: Some("user-2"),
            username: Some("operator"),
            action: "delete",
            resource_type: "host",
            resource_id: Some("host-xyz"),
            source_ip: Some("10.0.0.2"),
            user_agent: None,
            request_method: Some("DELETE"),
            request_path: Some("/api/v1/hosts/host-xyz"),
            status_code: Some(204),
            old_value: Some(r#"{"name":"node-1"}"#),
            new_value: None,
        })
        .await
        .unwrap();

        // Query all
        let page = db.query_audit(&AuditQuery::default()).await.unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(page.entries.len(), 2);
        // Newest first (ORDER BY id DESC)
        assert_eq!(page.entries[0].action, "delete");
        assert_eq!(page.entries[1].action, "create");
    }

    #[tokio::test]
    async fn test_query_audit_filters() {
        let db = test_db().await;

        for i in 0..5 {
            let action = if i % 2 == 0 { "create" } else { "delete" };
            let rtype = if i < 3 { "vm" } else { "host" };
            db.insert_audit(&AuditInsert {
                user_id: Some("user-1"),
                username: Some("admin"),
                action,
                resource_type: rtype,
                resource_id: Some(&format!("res-{}", i)),
                source_ip: None,
                user_agent: None,
                request_method: None,
                request_path: None,
                status_code: Some(200),
                old_value: None,
                new_value: None,
            })
            .await
            .unwrap();
        }

        // Filter by action
        let page = db
            .query_audit(&AuditQuery {
                action: Some("create".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.total, 3); // i=0,2,4

        // Filter by resource_type
        let page = db
            .query_audit(&AuditQuery {
                resource_type: Some("host".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.total, 2); // i=3,4
    }

    #[tokio::test]
    async fn test_query_audit_pagination() {
        let db = test_db().await;

        for i in 0..10 {
            db.insert_audit(&AuditInsert {
                user_id: None,
                username: None,
                action: "test",
                resource_type: "item",
                resource_id: Some(&format!("item-{}", i)),
                source_ip: None,
                user_agent: None,
                request_method: None,
                request_path: None,
                status_code: None,
                old_value: None,
                new_value: None,
            })
            .await
            .unwrap();
        }

        // First page
        let page = db
            .query_audit(&AuditQuery {
                limit: Some(3),
                offset: Some(0),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.total, 10);
        assert_eq!(page.entries.len(), 3);
        assert_eq!(page.limit, 3);
        assert_eq!(page.offset, 0);

        // Second page
        let page = db
            .query_audit(&AuditQuery {
                limit: Some(3),
                offset: Some(3),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.entries.len(), 3);
    }

    #[tokio::test]
    async fn test_count_audit_entries() {
        let db = test_db().await;
        assert_eq!(db.count_audit_entries().await.unwrap(), 0);

        db.insert_audit(&AuditInsert {
            user_id: None,
            username: None,
            action: "test",
            resource_type: "x",
            resource_id: None,
            source_ip: None,
            user_agent: None,
            request_method: None,
            request_path: None,
            status_code: None,
            old_value: None,
            new_value: None,
        })
        .await
        .unwrap();

        assert_eq!(db.count_audit_entries().await.unwrap(), 1);
    }
}
