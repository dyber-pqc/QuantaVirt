// ===========================================================================
// QuantaCenter Metrics Database Operations
// File: tools/quantacenter/src/db/metrics.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use super::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricSample {
    pub id: i64,
    pub timestamp: String,
    pub host_id: String,
    pub metric_name: String,
    pub value: f64,
    pub labels: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    pub metric_name: String,
    pub operator: String,
    pub threshold: f64,
    pub duration_secs: i64,
    pub severity: String,
    pub enabled: bool,
    pub notify: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEvent {
    pub id: i64,
    pub rule_id: String,
    pub host_id: Option<String>,
    pub state: String,
    pub fired_at: String,
    pub resolved_at: Option<String>,
    pub value: Option<f64>,
}

#[derive(Debug, Deserialize)]
pub struct CreateAlertRule {
    pub name: String,
    pub metric_name: String,
    #[serde(default = "default_operator")]
    pub operator: String,
    pub threshold: f64,
    #[serde(default)]
    pub duration_secs: i64,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default = "default_notify")]
    pub notify: String,
}

fn default_operator() -> String { ">".to_string() }
fn default_severity() -> String { "warning".to_string() }
fn default_notify() -> String { "[]".to_string() }

impl Database {
    /// Insert a metric sample.
    pub fn insert_metric(
        &self,
        host_id: &str,
        metric_name: &str,
        value: f64,
        labels: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO metrics (host_id, metric_name, value, labels) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![host_id, metric_name, value, labels.unwrap_or("{}")],
        )?;
        Ok(())
    }

    /// Query metrics for a host within a time range.
    pub fn query_metrics(
        &self,
        host_id: &str,
        metric_name: &str,
        since: &str,
        limit: i64,
    ) -> Result<Vec<MetricSample>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, host_id, metric_name, value, labels \
             FROM metrics WHERE host_id = ?1 AND metric_name = ?2 \
             AND timestamp >= ?3 ORDER BY timestamp DESC LIMIT ?4",
        )?;
        let samples = stmt
            .query_map(rusqlite::params![host_id, metric_name, since, limit], |row| {
                Ok(MetricSample {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    host_id: row.get(2)?,
                    metric_name: row.get(3)?,
                    value: row.get(4)?,
                    labels: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(samples)
    }

    /// Get latest metric value for a host.
    pub fn get_latest_metric(&self, host_id: &str, metric_name: &str) -> Result<Option<f64>> {
        let conn = self.conn();
        let result = conn.query_row(
            "SELECT value FROM metrics WHERE host_id = ?1 AND metric_name = ?2 \
             ORDER BY timestamp DESC LIMIT 1",
            rusqlite::params![host_id, metric_name],
            |row| row.get(0),
        );
        match result {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Get host metrics summary (latest values for all metrics).
    pub fn get_host_metrics_summary(&self, host_id: &str) -> Result<Vec<MetricSample>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, host_id, metric_name, value, labels FROM metrics \
             WHERE host_id = ?1 AND id IN \
             (SELECT MAX(id) FROM metrics WHERE host_id = ?1 GROUP BY metric_name) \
             ORDER BY metric_name",
        )?;
        let samples = stmt
            .query_map([host_id], |row| {
                Ok(MetricSample {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    host_id: row.get(2)?,
                    metric_name: row.get(3)?,
                    value: row.get(4)?,
                    labels: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(samples)
    }

    /// Delete metrics older than the given timestamp (retention cleanup).
    pub fn delete_old_metrics(&self, before: &str) -> Result<usize> {
        let conn = self.conn();
        let rows = conn.execute(
            "DELETE FROM metrics WHERE timestamp < ?1",
            [before],
        )?;
        Ok(rows)
    }

    /// Create an alert rule.
    pub fn insert_alert_rule(&self, id: &str, rule: &CreateAlertRule) -> Result<AlertRule> {
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO alert_rules (id, name, metric_name, operator, threshold, \
                 duration_secs, severity, notify) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    id,
                    rule.name,
                    rule.metric_name,
                    rule.operator,
                    rule.threshold,
                    rule.duration_secs,
                    rule.severity,
                    rule.notify
                ],
            )?;
        }
        self.get_alert_rule(id)
    }

    /// Get an alert rule.
    pub fn get_alert_rule(&self, id: &str) -> Result<AlertRule> {
        let conn = self.conn();
        let rule = conn.query_row(
            "SELECT id, name, metric_name, operator, threshold, duration_secs, \
             severity, enabled, notify, created_at FROM alert_rules WHERE id = ?1",
            [id],
            |row| {
                Ok(AlertRule {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    metric_name: row.get(2)?,
                    operator: row.get(3)?,
                    threshold: row.get(4)?,
                    duration_secs: row.get(5)?,
                    severity: row.get(6)?,
                    enabled: row.get::<_, i64>(7)? != 0,
                    notify: row.get(8)?,
                    created_at: row.get(9)?,
                })
            },
        )?;
        Ok(rule)
    }

    /// List all alert rules.
    pub fn list_alert_rules(&self) -> Result<Vec<AlertRule>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, metric_name, operator, threshold, duration_secs, \
             severity, enabled, notify, created_at FROM alert_rules ORDER BY name",
        )?;
        let rules = stmt
            .query_map([], |row| {
                Ok(AlertRule {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    metric_name: row.get(2)?,
                    operator: row.get(3)?,
                    threshold: row.get(4)?,
                    duration_secs: row.get(5)?,
                    severity: row.get(6)?,
                    enabled: row.get::<_, i64>(7)? != 0,
                    notify: row.get(8)?,
                    created_at: row.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rules)
    }

    /// Delete an alert rule.
    pub fn delete_alert_rule(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let rows = conn.execute("DELETE FROM alert_rules WHERE id = ?1", [id])?;
        Ok(rows > 0)
    }

    /// Get currently firing alerts.
    pub fn list_firing_alerts(&self) -> Result<Vec<AlertEvent>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, rule_id, host_id, state, fired_at, resolved_at, value \
             FROM alert_history WHERE state = 'firing' ORDER BY fired_at DESC",
        )?;
        let events = stmt
            .query_map([], |row| {
                Ok(AlertEvent {
                    id: row.get(0)?,
                    rule_id: row.get(1)?,
                    host_id: row.get(2)?,
                    state: row.get(3)?,
                    fired_at: row.get(4)?,
                    resolved_at: row.get(5)?,
                    value: row.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(events)
    }

    /// Insert a firing alert.
    pub fn insert_firing_alert(
        &self,
        rule_id: &str,
        host_id: Option<&str>,
        value: f64,
    ) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO alert_history (rule_id, host_id, state, value) VALUES (?1, ?2, 'firing', ?3)",
            rusqlite::params![rule_id, host_id, value],
        )?;
        Ok(())
    }

    /// Resolve a firing alert.
    pub fn resolve_alert(&self, alert_id: i64) -> Result<()> {
        let conn = self.conn();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE alert_history SET state = 'resolved', resolved_at = ?1 WHERE id = ?2",
            rusqlite::params![now, alert_id],
        )?;
        Ok(())
    }
}
