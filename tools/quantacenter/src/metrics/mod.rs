// ===========================================================================
// QuantaCenter Metrics Collector & Alert Evaluator
// File: tools/quantacenter/src/metrics/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Collects metrics from host agents, stores in time-series DB,
// evaluates alert rules, and triggers notifications.

use crate::db::Database;
use serde::Deserialize;
use tokio::sync::watch;

/// Metric names collected from host agents.
pub const METRIC_CPU_USAGE: &str = "host.cpu.usage_pct";
pub const METRIC_MEM_USAGE: &str = "host.memory.usage_pct";
pub const METRIC_DISK_READ: &str = "host.disk.read_mbps";
pub const METRIC_DISK_WRITE: &str = "host.disk.write_mbps";
pub const METRIC_NET_RX: &str = "host.net.rx_mbps";
pub const METRIC_NET_TX: &str = "host.net.tx_mbps";

/// Metrics payload from the host agent.
#[derive(Debug, Deserialize)]
pub struct HostMetrics {
    #[serde(default)]
    pub cpu_usage_pct: f64,
    #[serde(default)]
    pub memory_usage_pct: f64,
    #[serde(default)]
    pub disk_read_mbps: f64,
    #[serde(default)]
    pub disk_write_mbps: f64,
    #[serde(default)]
    pub net_rx_mbps: f64,
    #[serde(default)]
    pub net_tx_mbps: f64,
}

/// Start the metrics collector background task.
pub fn start_metrics_collector(
    db: Database,
    interval_secs: u64,
    agent: crate::agent::client::AgentHttp,
    shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        metrics_loop(db, interval_secs, agent, shutdown).await;
    })
}

async fn metrics_loop(
    db: Database,
    interval_secs: u64,
    agent: crate::agent::client::AgentHttp,
    mut shutdown: watch::Receiver<bool>,
) {
    let interval = std::time::Duration::from_secs(interval_secs);

    loop {
        tokio::select! {
            _ = tokio::time::sleep(interval) => {
                if let Err(e) = collect_all_metrics(&db, &agent).await {
                    tracing::error!("Metrics collection failed: {}", e);
                }
                if let Err(e) = evaluate_alerts(&db).await {
                    tracing::error!("Alert evaluation failed: {}", e);
                }
                // Retention: delete metrics older than 7 days
                let cutoff = (chrono::Utc::now() - chrono::Duration::days(7)).to_rfc3339();
                let _ = db.delete_old_metrics(&cutoff).await;
            }
            _ = shutdown.changed() => {
                tracing::info!("Metrics collector shutting down");
                break;
            }
        }
    }
}

/// Collect metrics from all online hosts.
async fn collect_all_metrics(
    db: &Database,
    agent: &crate::agent::client::AgentHttp,
) -> anyhow::Result<()> {
    let hosts = db.list_hosts().await?;

    let client = agent;

    for host in &hosts {
        if host.state != "online" {
            continue;
        }

        let url = format!("{}/api/v1/metrics", host.address);
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(metrics) = resp.json::<HostMetrics>().await {
                    store_host_metrics(db, &host.id, &metrics).await;
                    tracing::debug!("Collected metrics from host {}", host.name);
                }
            }
            Ok(_) | Err(_) => {
                // Compute metrics from poller data as fallback
                if host.vcpus_total > 0 {
                    let cpu_pct = (host.vcpus_used as f64 / host.vcpus_total as f64) * 100.0;
                    let _ = db
                        .insert_metric(&host.id, METRIC_CPU_USAGE, cpu_pct, None)
                        .await;
                }
                if host.memory_mb > 0 {
                    let mem_pct = (host.memory_used as f64 / host.memory_mb as f64) * 100.0;
                    let _ = db
                        .insert_metric(&host.id, METRIC_MEM_USAGE, mem_pct, None)
                        .await;
                }
            }
        }
    }

    Ok(())
}

/// Store host metrics in the time-series database.
async fn store_host_metrics(db: &Database, host_id: &str, metrics: &HostMetrics) {
    let _ = db
        .insert_metric(host_id, METRIC_CPU_USAGE, metrics.cpu_usage_pct, None)
        .await;
    let _ = db
        .insert_metric(host_id, METRIC_MEM_USAGE, metrics.memory_usage_pct, None)
        .await;
    let _ = db
        .insert_metric(host_id, METRIC_DISK_READ, metrics.disk_read_mbps, None)
        .await;
    let _ = db
        .insert_metric(host_id, METRIC_DISK_WRITE, metrics.disk_write_mbps, None)
        .await;
    let _ = db
        .insert_metric(host_id, METRIC_NET_RX, metrics.net_rx_mbps, None)
        .await;
    let _ = db
        .insert_metric(host_id, METRIC_NET_TX, metrics.net_tx_mbps, None)
        .await;
}

/// Evaluate all enabled alert rules against current metrics.
async fn evaluate_alerts(db: &Database) -> anyhow::Result<()> {
    let rules = db.list_alert_rules().await?;
    let hosts = db.list_hosts().await?;

    for rule in &rules {
        if !rule.enabled {
            continue;
        }

        for host in &hosts {
            if host.state != "online" {
                continue;
            }

            if let Ok(Some(value)) = db.get_latest_metric(&host.id, &rule.metric_name).await {
                let triggered = match rule.operator.as_str() {
                    ">" => value > rule.threshold,
                    ">=" => value >= rule.threshold,
                    "<" => value < rule.threshold,
                    "<=" => value <= rule.threshold,
                    "==" => (value - rule.threshold).abs() < f64::EPSILON,
                    _ => false,
                };

                if triggered {
                    tracing::warn!(
                        "Alert '{}' fired: {} {} {} on host {} (value={})",
                        rule.name,
                        rule.metric_name,
                        rule.operator,
                        rule.threshold,
                        host.name,
                        value
                    );
                    let _ = db
                        .insert_firing_alert(&rule.id, Some(&host.id), value)
                        .await;
                    let _ = db
                        .insert_event(
                            "alert",
                            &rule.id,
                            "fired",
                            Some(&format!(
                                "{} {} {} on {} (value={})",
                                rule.metric_name, rule.operator, rule.threshold, host.name, value
                            )),
                        )
                        .await;
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_store_host_metrics() {
        let db = Database::open_in_memory().await.unwrap();
        let host_req = crate::db::hosts::CreateHost {
            name: "metrics-host".into(),
            address: "http://metrics:8080".into(),
            vcpus_total: Some(16),
            memory_mb: Some(32768),
            pqc_capable: Some(false),
        };
        db.insert_host("hm1", &host_req).await.unwrap();

        let metrics = HostMetrics {
            cpu_usage_pct: 45.5,
            memory_usage_pct: 62.3,
            disk_read_mbps: 100.0,
            disk_write_mbps: 50.0,
            net_rx_mbps: 200.0,
            net_tx_mbps: 150.0,
        };

        store_host_metrics(&db, "hm1", &metrics).await;

        let cpu = db.get_latest_metric("hm1", METRIC_CPU_USAGE).await.unwrap();
        assert_eq!(cpu, Some(45.5));

        let mem = db.get_latest_metric("hm1", METRIC_MEM_USAGE).await.unwrap();
        assert_eq!(mem, Some(62.3));
    }

    #[tokio::test]
    async fn test_alert_evaluation() {
        let db = Database::open_in_memory().await.unwrap();
        let host_req = crate::db::hosts::CreateHost {
            name: "alert-host".into(),
            address: "http://alert:8080".into(),
            vcpus_total: Some(16),
            memory_mb: Some(32768),
            pqc_capable: Some(false),
        };
        db.insert_host("ha1", &host_req).await.unwrap();
        db.update_host_resources("ha1", 16, 8, 32768, 16384, false, Some("1.0"))
            .await
            .unwrap();

        // Insert a metric above threshold
        db.insert_metric("ha1", METRIC_CPU_USAGE, 95.0, None)
            .await
            .unwrap();

        // Create an alert rule
        let rule = crate::db::metrics::CreateAlertRule {
            name: "high_cpu".into(),
            metric_name: METRIC_CPU_USAGE.into(),
            operator: ">".into(),
            threshold: 90.0,
            duration_secs: 0,
            severity: "warning".into(),
            notify: "[]".into(),
        };
        db.insert_alert_rule("ar1", &rule).await.unwrap();

        // Evaluate alerts
        evaluate_alerts(&db).await.unwrap();

        // Check that alert was fired
        let firing = db.list_firing_alerts().await.unwrap();
        assert_eq!(firing.len(), 1);
        assert_eq!(firing[0].rule_id, "ar1");
    }
}
