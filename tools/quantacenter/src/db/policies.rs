// ===========================================================================
// QuantaCenter Policy Engine Database Operations
// File: tools/quantacenter/src/db/policies.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Phase 8A: Declarative policy engine with JSON rules for admission
// control, scheduling constraints, and compliance auditing.
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Structs
// ---------------------------------------------------------------------------

/// A single rule within a policy: checks a field against a value.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub field: String,
    pub operator: String, // eq, ne, gt, gte, lt, lte, in, not_in, exists
    pub value: serde_json::Value,
}

/// A policy definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub name: String,
    pub description: String,
    pub policy_type: String,
    pub resource_type: String,
    pub rules: Vec<PolicyRule>,
    pub enforcement: String,
    pub scope: String,
    pub project_id: Option<String>,
    pub enabled: bool,
    pub priority: i32,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreatePolicy {
    pub name: String,
    pub description: Option<String>,
    pub policy_type: String,
    pub resource_type: String,
    pub rules: Vec<PolicyRule>,
    pub enforcement: Option<String>,
    pub scope: Option<String>,
    pub project_id: Option<String>,
    pub priority: Option<i32>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePolicy {
    pub name: Option<String>,
    pub description: Option<String>,
    pub rules: Option<Vec<PolicyRule>>,
    pub enforcement: Option<String>,
    pub enabled: Option<bool>,
    pub priority: Option<i32>,
}

/// A recorded policy violation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub id: String,
    pub policy_id: String,
    pub policy_name: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub action: String,
    pub message: String,
    pub user_id: Option<String>,
    pub project_id: Option<String>,
    pub details: serde_json::Value,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct ViolationQuery {
    pub policy_id: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub action: Option<String>,
    pub project_id: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Result of evaluating a single rule.
#[derive(Debug, Clone, Serialize)]
pub struct RuleViolation {
    pub rule: PolicyRule,
    pub actual_value: serde_json::Value,
    pub message: String,
}

/// Result of evaluating a policy.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyEvalEntry {
    pub policy_id: String,
    pub policy_name: String,
    pub enforcement: String,
    pub rule_violations: Vec<RuleViolation>,
}

/// Overall evaluation result.
#[derive(Debug, Clone, Serialize)]
pub struct EvaluationResult {
    pub allowed: bool,
    pub violations: Vec<PolicyEvalEntry>,
}

// ---------------------------------------------------------------------------
// Row mapping
// ---------------------------------------------------------------------------

fn map_policy(row: &tokio_postgres::Row) -> Policy {
    let rules_json: serde_json::Value = row.get(5);
    let rules: Vec<PolicyRule> =
        serde_json::from_value(rules_json).unwrap_or_default();
    Policy {
        id: row.get(0),
        name: row.get(1),
        description: row.get(2),
        policy_type: row.get(3),
        resource_type: row.get(4),
        rules,
        enforcement: row.get(6),
        scope: row.get(7),
        project_id: row.get(8),
        enabled: row.get(9),
        priority: row.get(10),
        created_by: row.get(11),
        created_at: row.get(12),
        updated_at: row.get(13),
    }
}

const POLICY_COLS: &str = "id, name, description, policy_type, resource_type, \
    rules, enforcement, scope, project_id, enabled, priority, \
    created_by, created_at, updated_at";

fn map_violation(row: &tokio_postgres::Row) -> PolicyViolation {
    PolicyViolation {
        id: row.get(0),
        policy_id: row.get(1),
        policy_name: row.get(2),
        resource_type: row.get(3),
        resource_id: row.get(4),
        action: row.get(5),
        message: row.get(6),
        user_id: row.get(7),
        project_id: row.get(8),
        details: row.get(9),
        created_at: row.get(10),
    }
}

const VIOLATION_COLS: &str = "id, policy_id, policy_name, resource_type, \
    resource_id, action, message, user_id, project_id, details, created_at";

// ---------------------------------------------------------------------------
// Database methods
// ---------------------------------------------------------------------------

impl Database {
    pub async fn insert_policy(
        &self,
        id: &str,
        req: &CreatePolicy,
        created_by: Option<&str>,
    ) -> Result<Policy> {
        let client = self.pool.get().await?;
        let rules_json = serde_json::to_value(&req.rules)?;
        let enforcement = req.enforcement.as_deref().unwrap_or("enforce");
        let scope = req.scope.as_deref().unwrap_or("global");
        let description = req.description.as_deref().unwrap_or("");
        let priority = req.priority.unwrap_or(100);
        client
            .execute(
                "INSERT INTO policies (id, name, description, policy_type, resource_type, \
                 rules, enforcement, scope, project_id, priority, created_by) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[
                    &id,
                    &req.name.as_str(),
                    &description,
                    &req.policy_type.as_str(),
                    &req.resource_type.as_str(),
                    &rules_json,
                    &enforcement,
                    &scope,
                    &req.project_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &priority,
                    &created_by as &(dyn tokio_postgres::types::ToSql + Sync),
                ],
            )
            .await?;
        self.get_policy(id).await
    }

    pub async fn get_policy(&self, id: &str) -> Result<Policy> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                &format!("SELECT {} FROM policies WHERE id = $1", POLICY_COLS),
                &[&id],
            )
            .await?;
        Ok(map_policy(&row))
    }

    pub async fn get_policy_by_name(&self, name: &str) -> Result<Option<Policy>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {} FROM policies WHERE name = $1", POLICY_COLS),
                &[&name],
            )
            .await?;
        Ok(row.as_ref().map(map_policy))
    }

    pub async fn list_policies(
        &self,
        policy_type: Option<&str>,
        resource_type: Option<&str>,
        project_id: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<Vec<Policy>> {
        let client = self.pool.get().await?;
        let mut sql = format!("SELECT {} FROM policies WHERE 1=1", POLICY_COLS);
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        let mut idx = 1;

        if let Some(pt) = policy_type {
            sql.push_str(&format!(" AND policy_type = ${}", idx));
            params.push(Box::new(pt.to_string()));
            idx += 1;
        }
        if let Some(rt) = resource_type {
            sql.push_str(&format!(" AND resource_type = ${}", idx));
            params.push(Box::new(rt.to_string()));
            idx += 1;
        }
        if let Some(pid) = project_id {
            sql.push_str(&format!(" AND (project_id = ${} OR scope = 'global')", idx));
            params.push(Box::new(pid.to_string()));
            idx += 1;
        }
        if let Some(en) = enabled {
            sql.push_str(&format!(" AND enabled = ${}", idx));
            params.push(Box::new(en));
            let _ = idx + 1;
        }
        sql.push_str(" ORDER BY priority ASC, name ASC");

        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync)).collect();
        let rows = client.query(&sql, &param_refs).await?;
        Ok(rows.iter().map(map_policy).collect())
    }

    pub async fn update_policy(&self, id: &str, req: &UpdatePolicy) -> Result<Policy> {
        let client = self.pool.get().await?;
        let now = chrono::Utc::now().to_rfc3339();

        if let Some(ref name) = req.name {
            client
                .execute(
                    "UPDATE policies SET name = $1, updated_at = $2 WHERE id = $3",
                    &[&name.as_str(), &now.as_str(), &id],
                )
                .await?;
        }
        if let Some(ref desc) = req.description {
            client
                .execute(
                    "UPDATE policies SET description = $1, updated_at = $2 WHERE id = $3",
                    &[&desc.as_str(), &now.as_str(), &id],
                )
                .await?;
        }
        if let Some(ref rules) = req.rules {
            let rules_json = serde_json::to_value(rules)?;
            client
                .execute(
                    "UPDATE policies SET rules = $1, updated_at = $2 WHERE id = $3",
                    &[&rules_json, &now.as_str(), &id],
                )
                .await?;
        }
        if let Some(ref enforcement) = req.enforcement {
            client
                .execute(
                    "UPDATE policies SET enforcement = $1, updated_at = $2 WHERE id = $3",
                    &[&enforcement.as_str(), &now.as_str(), &id],
                )
                .await?;
        }
        if let Some(enabled) = req.enabled {
            client
                .execute(
                    "UPDATE policies SET enabled = $1, updated_at = $2 WHERE id = $3",
                    &[&enabled, &now.as_str(), &id],
                )
                .await?;
        }
        if let Some(priority) = req.priority {
            client
                .execute(
                    "UPDATE policies SET priority = $1, updated_at = $2 WHERE id = $3",
                    &[&priority, &now.as_str(), &id],
                )
                .await?;
        }
        self.get_policy(id).await
    }

    pub async fn delete_policy(&self, id: &str) -> Result<bool> {
        let client = self.pool.get().await?;
        let rows = client
            .execute("DELETE FROM policies WHERE id = $1", &[&id])
            .await?;
        Ok(rows > 0)
    }

    pub async fn insert_violation(
        &self,
        id: &str,
        policy_id: &str,
        policy_name: &str,
        resource_type: &str,
        resource_id: Option<&str>,
        action: &str,
        message: &str,
        user_id: Option<&str>,
        project_id: Option<&str>,
        details: &serde_json::Value,
    ) -> Result<PolicyViolation> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO policy_violations \
                 (id, policy_id, policy_name, resource_type, resource_id, \
                  action, message, user_id, project_id, details) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                &[
                    &id,
                    &policy_id,
                    &policy_name,
                    &resource_type,
                    &resource_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &action,
                    &message,
                    &user_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &project_id as &(dyn tokio_postgres::types::ToSql + Sync),
                    &details,
                ],
            )
            .await?;
        let row = client
            .query_one(
                &format!("SELECT {} FROM policy_violations WHERE id = $1", VIOLATION_COLS),
                &[&id],
            )
            .await?;
        Ok(map_violation(&row))
    }

    pub async fn list_violations(&self, query: &ViolationQuery) -> Result<Vec<PolicyViolation>> {
        let client = self.pool.get().await?;
        let mut sql = format!("SELECT {} FROM policy_violations WHERE 1=1", VIOLATION_COLS);
        let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> = Vec::new();
        let mut idx = 1;

        if let Some(ref pid) = query.policy_id {
            sql.push_str(&format!(" AND policy_id = ${}", idx));
            params.push(Box::new(pid.clone()));
            idx += 1;
        }
        if let Some(ref rt) = query.resource_type {
            sql.push_str(&format!(" AND resource_type = ${}", idx));
            params.push(Box::new(rt.clone()));
            idx += 1;
        }
        if let Some(ref rid) = query.resource_id {
            sql.push_str(&format!(" AND resource_id = ${}", idx));
            params.push(Box::new(rid.clone()));
            idx += 1;
        }
        if let Some(ref a) = query.action {
            sql.push_str(&format!(" AND action = ${}", idx));
            params.push(Box::new(a.clone()));
            idx += 1;
        }
        if let Some(ref pid) = query.project_id {
            sql.push_str(&format!(" AND project_id = ${}", idx));
            params.push(Box::new(pid.clone()));
            idx += 1;
        }

        sql.push_str(" ORDER BY created_at DESC");

        let limit = query.limit.unwrap_or(100);
        sql.push_str(&format!(" LIMIT ${}", idx));
        params.push(Box::new(limit));
        idx += 1;

        let offset = query.offset.unwrap_or(0);
        sql.push_str(&format!(" OFFSET ${}", idx));
        params.push(Box::new(offset));

        let param_refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            params.iter().map(|p| p.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync)).collect();
        let rows = client.query(&sql, &param_refs).await?;
        Ok(rows.iter().map(map_violation).collect())
    }

    pub async fn count_violations(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one("SELECT COUNT(*) FROM policy_violations", &[])
            .await?;
        Ok(row.get(0))
    }

    /// Evaluate all enabled policies matching the resource type.
    /// If `dry_run` is true, violations are not persisted.
    pub async fn evaluate_policies(
        &self,
        resource_type: &str,
        resource: &serde_json::Value,
        project_id: Option<&str>,
        user_id: Option<&str>,
        dry_run: bool,
    ) -> Result<EvaluationResult> {
        // Load matching policies (global + project-scoped)
        let policies = self
            .list_policies(None, Some(resource_type), project_id, Some(true))
            .await?;

        let mut allowed = true;
        let mut violations = Vec::new();

        for policy in &policies {
            if policy.enforcement == "disabled" {
                continue;
            }

            let rule_violations = evaluate_rules(&policy.rules, resource);
            if rule_violations.is_empty() {
                continue;
            }

            let action = if policy.enforcement == "enforce" {
                allowed = false;
                "blocked"
            } else {
                "warned"
            };

            let message = rule_violations
                .iter()
                .map(|v| v.message.as_str())
                .collect::<Vec<_>>()
                .join("; ");

            if !dry_run {
                let vid = uuid::Uuid::new_v4().to_string();
                let details = serde_json::to_value(&rule_violations).unwrap_or_default();
                let _ = self
                    .insert_violation(
                        &vid,
                        &policy.id,
                        &policy.name,
                        resource_type,
                        None,
                        action,
                        &message,
                        user_id,
                        project_id,
                        &details,
                    )
                    .await;
            }

            violations.push(PolicyEvalEntry {
                policy_id: policy.id.clone(),
                policy_name: policy.name.clone(),
                enforcement: policy.enforcement.clone(),
                rule_violations,
            });
        }

        Ok(EvaluationResult {
            allowed,
            violations,
        })
    }
}

// ---------------------------------------------------------------------------
// Rule evaluation (pure logic, no DB)
// ---------------------------------------------------------------------------

/// Evaluate a set of rules against a resource JSON object.
/// Returns a list of violated rules with details.
pub fn evaluate_rules(
    rules: &[PolicyRule],
    resource: &serde_json::Value,
) -> Vec<RuleViolation> {
    let mut violations = Vec::new();

    for rule in rules {
        let actual = resource.get(&rule.field);
        let violated = match rule.operator.as_str() {
            "exists" => {
                let should_exist = rule.value.as_bool().unwrap_or(true);
                if should_exist {
                    actual.is_none()
                } else {
                    actual.is_some()
                }
            }
            "eq" => match actual {
                Some(v) => v != &rule.value,
                None => true,
            },
            "ne" => match actual {
                Some(v) => v == &rule.value,
                None => false,
            },
            "gt" | "gte" | "lt" | "lte" => {
                let actual_num = actual.and_then(|v| v.as_f64());
                let expected_num = rule.value.as_f64();
                match (actual_num, expected_num) {
                    (Some(a), Some(e)) => match rule.operator.as_str() {
                        "gt" => a <= e,
                        "gte" => a < e,
                        "lt" => a >= e,
                        "lte" => a > e,
                        _ => false,
                    },
                    _ => true, // missing or non-numeric = violation
                }
            }
            "in" => {
                let list = rule.value.as_array();
                match (actual, list) {
                    (Some(v), Some(arr)) => !arr.contains(v),
                    _ => true,
                }
            }
            "not_in" => {
                let list = rule.value.as_array();
                match (actual, list) {
                    (Some(v), Some(arr)) => arr.contains(v),
                    _ => false,
                }
            }
            _ => false, // unknown operator = no violation
        };

        if violated {
            violations.push(RuleViolation {
                rule: rule.clone(),
                actual_value: actual.cloned().unwrap_or(serde_json::Value::Null),
                message: format!(
                    "Field '{}' {} {}: actual = {}",
                    rule.field,
                    rule.operator,
                    rule.value,
                    actual
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "null".to_string())
                ),
            });
        }
    }

    violations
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
    async fn test_policy_crud() {
        let db = test_db().await;
        let policy = db
            .insert_policy(
                "pol-1",
                &CreatePolicy {
                    name: "require-pqc".to_string(),
                    description: Some("All VMs must have PQC enabled".to_string()),
                    policy_type: "admission".to_string(),
                    resource_type: "vm".to_string(),
                    rules: vec![PolicyRule {
                        field: "pqc_enabled".to_string(),
                        operator: "eq".to_string(),
                        value: serde_json::json!(true),
                    }],
                    enforcement: Some("enforce".to_string()),
                    scope: None,
                    project_id: None,
                    priority: None,
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(policy.name, "require-pqc");
        assert_eq!(policy.enforcement, "enforce");
        assert_eq!(policy.scope, "global");
        assert!(policy.enabled);
        assert_eq!(policy.rules.len(), 1);

        // Get
        let got = db.get_policy("pol-1").await.unwrap();
        assert_eq!(got.name, "require-pqc");

        // Update
        let updated = db
            .update_policy(
                "pol-1",
                &UpdatePolicy {
                    name: None,
                    description: Some("Updated description".to_string()),
                    rules: None,
                    enforcement: Some("audit".to_string()),
                    enabled: None,
                    priority: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.enforcement, "audit");
        assert_eq!(updated.description, "Updated description");

        // Delete
        assert!(db.delete_policy("pol-1").await.unwrap());
        assert!(!db.delete_policy("pol-1").await.unwrap());
    }

    #[tokio::test]
    async fn test_duplicate_policy_name() {
        let db = test_db().await;
        let req = CreatePolicy {
            name: "unique-name".to_string(),
            description: None,
            policy_type: "admission".to_string(),
            resource_type: "vm".to_string(),
            rules: vec![],
            enforcement: None,
            scope: None,
            project_id: None,
            priority: None,
        };
        db.insert_policy("pol-a", &req, None).await.unwrap();
        let err = db.insert_policy("pol-b", &req, None).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn test_list_policies_filter() {
        let db = test_db().await;
        let mk = |id: &str, name: &str, ptype: &str, rtype: &str| CreatePolicy {
            name: name.to_string(),
            description: None,
            policy_type: ptype.to_string(),
            resource_type: rtype.to_string(),
            rules: vec![],
            enforcement: None,
            scope: None,
            project_id: None,
            priority: None,
        };
        db.insert_policy("p1", &mk("p1", "a", "admission", "vm"), None)
            .await
            .unwrap();
        db.insert_policy("p2", &mk("p2", "b", "compliance", "vm"), None)
            .await
            .unwrap();
        db.insert_policy("p3", &mk("p3", "c", "admission", "host"), None)
            .await
            .unwrap();

        let admission = db.list_policies(Some("admission"), None, None, None).await.unwrap();
        assert_eq!(admission.len(), 2);

        let vm_only = db.list_policies(None, Some("vm"), None, None).await.unwrap();
        assert_eq!(vm_only.len(), 2);
    }

    #[tokio::test]
    async fn test_evaluate_rules_eq_bool() {
        let rules = vec![PolicyRule {
            field: "pqc_enabled".to_string(),
            operator: "eq".to_string(),
            value: serde_json::json!(true),
        }];
        // Resource has pqc_enabled = false → violation
        let resource = serde_json::json!({"pqc_enabled": false});
        let violations = evaluate_rules(&rules, &resource);
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("pqc_enabled"));

        // Resource has pqc_enabled = true → no violation
        let resource = serde_json::json!({"pqc_enabled": true});
        let violations = evaluate_rules(&rules, &resource);
        assert!(violations.is_empty());
    }

    #[tokio::test]
    async fn test_evaluate_rules_lte_number() {
        let rules = vec![PolicyRule {
            field: "vcpus".to_string(),
            operator: "lte".to_string(),
            value: serde_json::json!(8),
        }];
        // 4 vcpus → allowed
        let resource = serde_json::json!({"vcpus": 4});
        assert!(evaluate_rules(&rules, &resource).is_empty());

        // 8 vcpus → allowed (lte)
        let resource = serde_json::json!({"vcpus": 8});
        assert!(evaluate_rules(&rules, &resource).is_empty());

        // 16 vcpus → violation
        let resource = serde_json::json!({"vcpus": 16});
        assert_eq!(evaluate_rules(&rules, &resource).len(), 1);
    }

    #[tokio::test]
    async fn test_evaluate_rules_in_list() {
        let rules = vec![PolicyRule {
            field: "format".to_string(),
            operator: "in".to_string(),
            value: serde_json::json!(["qcow2", "raw"]),
        }];
        let resource = serde_json::json!({"format": "qcow2"});
        assert!(evaluate_rules(&rules, &resource).is_empty());

        let resource = serde_json::json!({"format": "vmdk"});
        assert_eq!(evaluate_rules(&rules, &resource).len(), 1);
    }

    #[tokio::test]
    async fn test_evaluate_rules_exists() {
        let rules = vec![PolicyRule {
            field: "ha_enabled".to_string(),
            operator: "exists".to_string(),
            value: serde_json::json!(true),
        }];
        // Field missing → violation
        let resource = serde_json::json!({"name": "my-vm"});
        assert_eq!(evaluate_rules(&rules, &resource).len(), 1);

        // Field present → no violation
        let resource = serde_json::json!({"ha_enabled": false});
        assert!(evaluate_rules(&rules, &resource).is_empty());
    }

    #[tokio::test]
    async fn test_evaluate_policies_enforce_blocks() {
        let db = test_db().await;
        db.insert_policy(
            "pol-enforce",
            &CreatePolicy {
                name: "pqc-required".to_string(),
                description: None,
                policy_type: "admission".to_string(),
                resource_type: "vm".to_string(),
                rules: vec![PolicyRule {
                    field: "pqc_enabled".to_string(),
                    operator: "eq".to_string(),
                    value: serde_json::json!(true),
                }],
                enforcement: Some("enforce".to_string()),
                scope: None,
                project_id: None,
                priority: None,
            },
            None,
        )
        .await
        .unwrap();

        // Evaluate with pqc_enabled=false → blocked
        let resource = serde_json::json!({"pqc_enabled": false, "vcpus": 4});
        let result = db
            .evaluate_policies("vm", &resource, None, None, false)
            .await
            .unwrap();
        assert!(!result.allowed);
        assert_eq!(result.violations.len(), 1);
        assert_eq!(result.violations[0].enforcement, "enforce");

        // Verify violation was recorded
        let violations = db
            .list_violations(&ViolationQuery {
                policy_id: None,
                resource_type: None,
                resource_id: None,
                action: Some("blocked".to_string()),
                project_id: None,
                limit: None,
                offset: None,
            })
            .await
            .unwrap();
        assert_eq!(violations.len(), 1);
    }

    #[tokio::test]
    async fn test_evaluate_policies_audit_allows() {
        let db = test_db().await;
        db.insert_policy(
            "pol-audit",
            &CreatePolicy {
                name: "audit-pqc".to_string(),
                description: None,
                policy_type: "compliance".to_string(),
                resource_type: "vm".to_string(),
                rules: vec![PolicyRule {
                    field: "pqc_enabled".to_string(),
                    operator: "eq".to_string(),
                    value: serde_json::json!(true),
                }],
                enforcement: Some("audit".to_string()),
                scope: None,
                project_id: None,
                priority: None,
            },
            None,
        )
        .await
        .unwrap();

        // Evaluate with pqc_enabled=false → allowed (audit mode) but warned
        let resource = serde_json::json!({"pqc_enabled": false});
        let result = db
            .evaluate_policies("vm", &resource, None, None, false)
            .await
            .unwrap();
        assert!(result.allowed);
        assert_eq!(result.violations.len(), 1);
        assert_eq!(result.violations[0].enforcement, "audit");

        // Verify violation was recorded as "warned"
        let violations = db
            .list_violations(&ViolationQuery {
                policy_id: None,
                resource_type: None,
                resource_id: None,
                action: Some("warned".to_string()),
                project_id: None,
                limit: None,
                offset: None,
            })
            .await
            .unwrap();
        assert_eq!(violations.len(), 1);
    }

    #[tokio::test]
    async fn test_cascade_delete_policy_removes_violations() {
        let db = test_db().await;
        db.insert_policy(
            "pol-del",
            &CreatePolicy {
                name: "to-delete".to_string(),
                description: None,
                policy_type: "admission".to_string(),
                resource_type: "vm".to_string(),
                rules: vec![PolicyRule {
                    field: "vcpus".to_string(),
                    operator: "lte".to_string(),
                    value: serde_json::json!(4),
                }],
                enforcement: Some("enforce".to_string()),
                scope: None,
                project_id: None,
                priority: None,
            },
            None,
        )
        .await
        .unwrap();

        // Trigger violation
        let resource = serde_json::json!({"vcpus": 16});
        db.evaluate_policies("vm", &resource, None, None, false)
            .await
            .unwrap();
        assert_eq!(db.count_violations().await.unwrap(), 1);

        // Delete policy → violations cascade
        db.delete_policy("pol-del").await.unwrap();
        assert_eq!(db.count_violations().await.unwrap(), 0);
    }
}
