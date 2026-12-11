// ===========================================================================
// QuantaCenter Audit Log Database Operations
// File: tools/quantacenter/src/db/audit.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 4C: Immutable audit trail for every mutating API call.
// Records who did what, when, from where, with before/after snapshots.
//
// The entries form a hash chain: each stores the SHA-256 of the entry before
// it (prev_hash) and its own hash over that and all its fields (entry_hash).
// Inserts take a transaction-scoped advisory lock, so the chain follows id
// order. Changing, inserting or deleting an entry in the middle breaks the
// chain, which `verify_audit_chain` reports. Someone who can write to the
// database could recompute the whole chain, or drop entries from its end;
// each new head is also logged (target `quantacenter::audit_chain`), so a
// copy of the service log kept elsewhere shows what the chain was.
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// prev_hash of the first chained entry.
pub const AUDIT_CHAIN_GENESIS: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
/// Advisory lock key serialising audit inserts ("QVAUDIT").
const AUDIT_CHAIN_LOCK: i64 = 0x0051_5641_5544_4954;
const AUDIT_CHAIN_DOMAIN: &[u8] = b"quantavirt-audit-v1\0";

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

/// Hash of one entry: domain, previous hash, then every field as a presence
/// byte and a length-prefixed value, so no two different entries encode the
/// same way.
pub fn audit_entry_hash(prev_hash: &str, timestamp: &str, e: &AuditInsert<'_>) -> String {
    fn field(h: &mut Sha256, v: Option<&str>) {
        match v {
            None => h.update([0u8]),
            Some(s) => {
                h.update([1u8]);
                h.update((s.len() as u64).to_be_bytes());
                h.update(s.as_bytes());
            }
        }
    }
    let mut h = Sha256::new();
    h.update(AUDIT_CHAIN_DOMAIN);
    field(&mut h, Some(prev_hash));
    field(&mut h, Some(timestamp));
    field(&mut h, e.user_id);
    field(&mut h, e.username);
    field(&mut h, Some(e.action));
    field(&mut h, Some(e.resource_type));
    field(&mut h, e.resource_id);
    field(&mut h, e.source_ip);
    field(&mut h, e.user_agent);
    field(&mut h, e.request_method);
    field(&mut h, e.request_path);
    let status = e.status_code.map(|c| c.to_string());
    field(&mut h, status.as_deref());
    field(&mut h, e.old_value);
    field(&mut h, e.new_value);
    hex::encode(h.finalize())
}

/// Result of walking the audit chain.
#[derive(Debug, Serialize, PartialEq)]
pub struct AuditChainReport {
    /// True when every chained entry checks out.
    pub intact: bool,
    /// Entries written before the chain existed (no hash), all before it.
    pub unchained_entries: i64,
    /// Entries whose hashes were checked and match.
    pub verified_entries: i64,
    /// Last verified entry: compare `head_hash` with the one logged for
    /// `head_id` to notice entries removed from the end.
    pub head_id: Option<i64>,
    pub head_hash: Option<String>,
    /// First entry that does not check out, and why.
    pub first_broken_id: Option<i64>,
    pub problem: Option<String>,
}

// ---------------------------------------------------------------------------
// Database operations
// ---------------------------------------------------------------------------

impl Database {
    /// Insert an audit log entry. This is called by the audit middleware
    /// after every mutating request completes.
    pub async fn insert_audit(&self, entry: &AuditInsert<'_>) -> Result<i64> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&AUDIT_CHAIN_LOCK])
            .await?;
        let prev_hash: String = tx
            .query_opt(
                "SELECT entry_hash FROM audit_log WHERE entry_hash IS NOT NULL \
                 ORDER BY id DESC LIMIT 1",
                &[],
            )
            .await?
            .map(|r| r.get(0))
            .unwrap_or_else(|| AUDIT_CHAIN_GENESIS.to_string());
        // Same text form as the column's NOW() default, so time filters keep
        // comparing like with like.
        let timestamp: String = tx.query_one("SELECT NOW()::text", &[]).await?.get(0);
        let entry_hash = audit_entry_hash(&prev_hash, &timestamp, entry);
        let row = tx
            .query_one(
                "INSERT INTO audit_log \
             (user_id, username, action, resource_type, resource_id, \
              source_ip, user_agent, request_method, request_path, \
              status_code, old_value, new_value, timestamp, prev_hash, entry_hash) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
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
                    &timestamp,
                    &prev_hash,
                    &entry_hash,
                ],
            )
            .await?;
        tx.commit().await?;
        let id = row.get::<usize, i64>(0);
        tracing::info!(target: "quantacenter::audit_chain", id, hash = %entry_hash, "audit chain head");
        Ok(id)
    }

    /// Walk the whole audit log in id order and check the hash chain.
    pub async fn verify_audit_chain(&self) -> Result<AuditChainReport> {
        let client = self.pool.get().await?;
        let mut report = AuditChainReport {
            intact: true,
            unchained_entries: 0,
            verified_entries: 0,
            head_id: None,
            head_hash: None,
            first_broken_id: None,
            problem: None,
        };
        let mut expected_prev: Option<String> = None;
        let mut last_id: i64 = i64::MIN;
        loop {
            let rows = client
                .query(
                    "SELECT id, timestamp, user_id, username, action, resource_type, \
                     resource_id, source_ip, user_agent, request_method, request_path, \
                     status_code, old_value, new_value, prev_hash, entry_hash \
                     FROM audit_log WHERE id > $1 ORDER BY id LIMIT 1000",
                    &[&last_id],
                )
                .await?;
            if rows.is_empty() {
                return Ok(report);
            }
            for row in &rows {
                let e = map_audit_entry(row);
                last_id = e.id;
                let prev: Option<String> = row.get(14);
                let stored: Option<String> = row.get(15);
                let mut broken = |why: &str| {
                    report.intact = false;
                    report.first_broken_id = Some(e.id);
                    report.problem = Some(why.to_string());
                };
                let Some(stored) = stored else {
                    if expected_prev.is_some() {
                        broken("entry has no hash, but entries before it do");
                        return Ok(report);
                    }
                    report.unchained_entries += 1;
                    continue;
                };
                let want_prev = expected_prev.as_deref().unwrap_or(AUDIT_CHAIN_GENESIS);
                if prev.as_deref() != Some(want_prev) {
                    broken("prev_hash does not match the entry before it (an entry was removed, inserted or changed)");
                    return Ok(report);
                }
                let ins = AuditInsert {
                    user_id: e.user_id.as_deref(),
                    username: e.username.as_deref(),
                    action: &e.action,
                    resource_type: &e.resource_type,
                    resource_id: e.resource_id.as_deref(),
                    source_ip: e.source_ip.as_deref(),
                    user_agent: e.user_agent.as_deref(),
                    request_method: e.request_method.as_deref(),
                    request_path: e.request_path.as_deref(),
                    status_code: e.status_code,
                    old_value: e.old_value.as_deref(),
                    new_value: e.new_value.as_deref(),
                };
                if audit_entry_hash(want_prev, &e.timestamp, &ins) != stored {
                    broken(
                        "entry_hash does not match the entry's contents (the entry was changed)",
                    );
                    return Ok(report);
                }
                report.verified_entries += 1;
                report.head_id = Some(e.id);
                report.head_hash = Some(stored.clone());
                expected_prev = Some(stored);
            }
        }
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

    fn sample<'a>(action: &'a str, new_value: Option<&'a str>) -> AuditInsert<'a> {
        AuditInsert {
            user_id: Some("user-1"),
            username: Some("admin"),
            action,
            resource_type: "vm",
            resource_id: Some("vm-1"),
            source_ip: Some("10.0.0.1"),
            user_agent: None,
            request_method: Some("POST"),
            request_path: Some("/api/v1/vms"),
            status_code: Some(201),
            old_value: None,
            new_value,
        }
    }

    #[test]
    fn audit_hash_separates_fields() {
        let a = audit_entry_hash(AUDIT_CHAIN_GENESIS, "t", &sample("create", None));
        let b = audit_entry_hash(AUDIT_CHAIN_GENESIS, "t", &sample("create", Some("")));
        let c = audit_entry_hash(AUDIT_CHAIN_GENESIS, "t", &sample("delete", None));
        let d = audit_entry_hash(&a, "t", &sample("create", None));
        assert_eq!(a.len(), 64);
        assert!(a != b && a != c && a != d && b != c);
        assert_eq!(
            a,
            audit_entry_hash(AUDIT_CHAIN_GENESIS, "t", &sample("create", None))
        );
    }

    #[tokio::test]
    async fn audit_chain_detects_changed_and_removed_entries() {
        let db = test_db().await;
        let client = db.pool.get().await.unwrap();
        // An entry from before the chain existed.
        client
            .execute(
                "INSERT INTO audit_log (action, resource_type) VALUES ('legacy', 'vm')",
                &[],
            )
            .await
            .unwrap();

        let empty = db.verify_audit_chain().await.unwrap();
        assert!(empty.intact);
        assert_eq!(empty.unchained_entries, 1);
        assert_eq!(empty.verified_entries, 0);

        let id1 = db
            .insert_audit(&sample("create", Some("{}")))
            .await
            .unwrap();
        let id2 = db.insert_audit(&sample("update", None)).await.unwrap();
        let id3 = db.insert_audit(&sample("delete", None)).await.unwrap();

        let ok = db.verify_audit_chain().await.unwrap();
        assert!(ok.intact, "{ok:?}");
        assert_eq!(ok.unchained_entries, 1);
        assert_eq!(ok.verified_entries, 3);
        assert_eq!(ok.head_id, Some(id3));

        // Change an entry: its own hash no longer matches.
        client
            .execute(
                "UPDATE audit_log SET username = 'someone-else' WHERE id = $1",
                &[&id2],
            )
            .await
            .unwrap();
        let changed = db.verify_audit_chain().await.unwrap();
        assert!(!changed.intact);
        assert_eq!(changed.first_broken_id, Some(id2));
        assert_eq!(changed.verified_entries, 1);
        client
            .execute(
                "UPDATE audit_log SET username = 'admin' WHERE id = $1",
                &[&id2],
            )
            .await
            .unwrap();
        assert!(db.verify_audit_chain().await.unwrap().intact);

        // Remove an entry: the next one's prev_hash no longer matches.
        client
            .execute("DELETE FROM audit_log WHERE id = $1", &[&id2])
            .await
            .unwrap();
        let removed = db.verify_audit_chain().await.unwrap();
        assert!(!removed.intact);
        assert_eq!(removed.first_broken_id, Some(id3));

        // Remove the first chained entry too: the new first entry does not
        // start from the genesis value.
        client
            .execute("DELETE FROM audit_log WHERE id = $1", &[&id1])
            .await
            .unwrap();
        let head_cut = db.verify_audit_chain().await.unwrap();
        assert!(!head_cut.intact);
        assert_eq!(head_cut.first_broken_id, Some(id3));

        // A new unchained entry after chained ones is reported too.
        client
            .execute("DELETE FROM audit_log WHERE id = $1", &[&id3])
            .await
            .unwrap();
        db.insert_audit(&sample("create", None)).await.unwrap();
        client
            .execute(
                "INSERT INTO audit_log (action, resource_type) VALUES ('forged', 'vm')",
                &[],
            )
            .await
            .unwrap();
        let forged = db.verify_audit_chain().await.unwrap();
        assert!(!forged.intact);
        assert!(forged.problem.unwrap().contains("no hash"));
    }
}
