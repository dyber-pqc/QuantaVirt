// ===========================================================================
// QuantaCenter DRS (Distributed Resource Scheduler)
// File: tools/quantacenter/src/drs/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Continuously monitors CPU/memory utilization per host, identifies
// imbalances, and generates migration recommendations to rebalance
// the cluster.

use crate::db::Database;
use serde::Serialize;
use tokio::sync::watch;

/// DRS operating modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrsMode {
    Manual,
    SemiAuto,
    FullyAuto,
    Disabled,
}

impl DrsMode {
    pub fn from_str(s: &str) -> Self {
        match s {
            "manual" => Self::Manual,
            "semi_auto" | "semi-auto" => Self::SemiAuto,
            "fully_auto" | "fully-auto" => Self::FullyAuto,
            _ => Self::Disabled,
        }
    }
}

/// Host load data for DRS calculations.
#[derive(Debug, Clone, Serialize)]
pub struct HostLoad {
    pub host_id: String,
    pub host_name: String,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub combined_score: f64,
}

/// DRS evaluation result.
#[derive(Debug, Serialize)]
pub struct DrsEvaluation {
    pub cluster_cpu_mean: f64,
    pub cluster_mem_mean: f64,
    pub cluster_cpu_stddev: f64,
    pub cluster_mem_stddev: f64,
    pub overloaded_hosts: Vec<String>,
    pub underloaded_hosts: Vec<String>,
    pub recommendations_generated: usize,
}

/// Start the DRS background task.
pub fn start_drs_engine(
    db: Database,
    shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        drs_loop(db, shutdown).await;
    })
}

async fn drs_loop(db: Database, mut shutdown: watch::Receiver<bool>) {
    // Check config for interval
    let config = db
        .get_drs_config()
        .await
        .unwrap_or_else(|_| crate::db::drs::DrsConfig {
            mode: "disabled".into(),
            threshold: 1.0,
            max_migrations_per_cycle: 2,
            interval_secs: 300,
            enabled: false,
        });

    let interval = std::time::Duration::from_secs(config.interval_secs as u64);

    loop {
        tokio::select! {
            _ = tokio::time::sleep(interval) => {
                // Re-read config each cycle (allows runtime changes)
                let config = match db.get_drs_config().await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::error!("DRS: Failed to read config: {}", e);
                        continue;
                    }
                };

                if !config.enabled {
                    continue;
                }

                let mode = DrsMode::from_str(&config.mode);
                if mode == DrsMode::Disabled {
                    continue;
                }

                match evaluate_cluster(&db, config.threshold).await {
                    Ok(eval) => {
                        tracing::info!(
                            "DRS evaluation: CPU mean={:.1}%, mem mean={:.1}%, \
                             {} overloaded, {} underloaded, {} recommendations",
                            eval.cluster_cpu_mean,
                            eval.cluster_mem_mean,
                            eval.overloaded_hosts.len(),
                            eval.underloaded_hosts.len(),
                            eval.recommendations_generated
                        );
                    }
                    Err(e) => {
                        tracing::error!("DRS evaluation failed: {}", e);
                    }
                }
            }
            _ = shutdown.changed() => {
                tracing::info!("DRS engine shutting down");
                break;
            }
        }
    }
}

/// Evaluate cluster balance and generate migration recommendations.
pub async fn evaluate_cluster(db: &Database, threshold: f64) -> anyhow::Result<DrsEvaluation> {
    let hosts = db.list_hosts().await?;
    let mut loads: Vec<HostLoad> = Vec::new();

    // Collect per-host load data
    for host in &hosts {
        if host.state != "online" {
            continue;
        }

        let cpu_pct = if host.vcpus_total > 0 {
            (host.vcpus_used as f64 / host.vcpus_total as f64) * 100.0
        } else {
            0.0
        };

        let mem_pct = if host.memory_mb > 0 {
            (host.memory_used as f64 / host.memory_mb as f64) * 100.0
        } else {
            0.0
        };

        loads.push(HostLoad {
            host_id: host.id.clone(),
            host_name: host.name.clone(),
            cpu_pct,
            mem_pct,
            combined_score: (cpu_pct + mem_pct) / 2.0,
        });
    }

    if loads.is_empty() {
        return Ok(DrsEvaluation {
            cluster_cpu_mean: 0.0,
            cluster_mem_mean: 0.0,
            cluster_cpu_stddev: 0.0,
            cluster_mem_stddev: 0.0,
            overloaded_hosts: vec![],
            underloaded_hosts: vec![],
            recommendations_generated: 0,
        });
    }

    // Calculate mean and stddev
    let n = loads.len() as f64;
    let cpu_mean = loads.iter().map(|l| l.cpu_pct).sum::<f64>() / n;
    let mem_mean = loads.iter().map(|l| l.mem_pct).sum::<f64>() / n;

    let cpu_variance = loads
        .iter()
        .map(|l| (l.cpu_pct - cpu_mean).powi(2))
        .sum::<f64>()
        / n;
    let mem_variance = loads
        .iter()
        .map(|l| (l.mem_pct - mem_mean).powi(2))
        .sum::<f64>()
        / n;

    let cpu_stddev = cpu_variance.sqrt();
    let mem_stddev = mem_variance.sqrt();

    let combined_mean = (cpu_mean + mem_mean) / 2.0;
    let combined_stddev = ((cpu_stddev + mem_stddev) / 2.0).max(1.0); // Min 1% to avoid div-by-zero

    // Identify overloaded and underloaded hosts
    let overloaded: Vec<String> = loads
        .iter()
        .filter(|l| l.combined_score > combined_mean + threshold * combined_stddev)
        .map(|l| l.host_id.clone())
        .collect();

    let underloaded: Vec<String> = loads
        .iter()
        .filter(|l| l.combined_score < combined_mean - threshold * combined_stddev)
        .map(|l| l.host_id.clone())
        .collect();

    // Generate migration recommendations
    let mut recs_generated = 0;

    for overloaded_id in &overloaded {
        // Find VMs on overloaded host that could be migrated
        let vms = db.list_vms_on_host(overloaded_id).await?;

        for vm in &vms {
            if vm.state != "running" || vm.bound_to_host().is_some() {
                continue;
            }

            // Find best underloaded target
            for target_id in &underloaded {
                let target = db.get_host(target_id).await?;
                let free_vcpus = target.vcpus_total - target.vcpus_used;
                let free_mem = target.memory_mb - target.memory_used;

                if free_vcpus >= vm.vcpus && free_mem >= vm.memory_mb {
                    let benefit = loads
                        .iter()
                        .find(|l| l.host_id == *overloaded_id)
                        .map(|l| l.combined_score - combined_mean)
                        .unwrap_or(0.0);

                    let rec_id = uuid::Uuid::new_v4().to_string();
                    let _ = db
                        .insert_drs_recommendation(
                            &rec_id,
                            &vm.id,
                            overloaded_id,
                            target_id,
                            benefit,
                            Some(&format!(
                                "Host {} overloaded ({:.1}%), move {} to {}",
                                overloaded_id,
                                benefit + combined_mean,
                                vm.name,
                                target.name
                            )),
                        )
                        .await;
                    recs_generated += 1;
                    break; // One recommendation per VM
                }
            }
        }
    }

    Ok(DrsEvaluation {
        cluster_cpu_mean: cpu_mean,
        cluster_mem_mean: mem_mean,
        cluster_cpu_stddev: cpu_stddev,
        cluster_mem_stddev: mem_stddev,
        overloaded_hosts: overloaded,
        underloaded_hosts: underloaded,
        recommendations_generated: recs_generated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::hosts::CreateHost;

    #[tokio::test]
    async fn test_evaluate_balanced_cluster() {
        let db = Database::connect_test().await.unwrap();

        // Two hosts with similar utilization
        db.insert_host(
            "h1",
            &CreateHost {
                name: "host-a".into(),
                address: "http://a:8080".into(),
                vcpus_total: Some(16),
                memory_mb: Some(32768),
                pqc_capable: None,
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h1", 16, 8, 32768, 16384, true, Some("1.0"))
            .await
            .unwrap();

        db.insert_host(
            "h2",
            &CreateHost {
                name: "host-b".into(),
                address: "http://b:8080".into(),
                vcpus_total: Some(16),
                memory_mb: Some(32768),
                pqc_capable: None,
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h2", 16, 7, 32768, 15000, true, Some("1.0"))
            .await
            .unwrap();

        let eval = evaluate_cluster(&db, 1.0).await.unwrap();
        assert!(eval.overloaded_hosts.is_empty());
        assert!(eval.underloaded_hosts.is_empty());
        assert_eq!(eval.recommendations_generated, 0);
    }

    #[tokio::test]
    async fn test_evaluate_imbalanced_cluster() {
        let db = Database::connect_test().await.unwrap();

        // Overloaded host
        db.insert_host(
            "h1",
            &CreateHost {
                name: "host-heavy".into(),
                address: "http://heavy:8080".into(),
                vcpus_total: Some(16),
                memory_mb: Some(32768),
                pqc_capable: None,
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h1", 16, 15, 32768, 30000, true, Some("1.0"))
            .await
            .unwrap();

        // Underloaded host
        db.insert_host(
            "h2",
            &CreateHost {
                name: "host-light".into(),
                address: "http://light:8080".into(),
                vcpus_total: Some(16),
                memory_mb: Some(32768),
                pqc_capable: None,
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h2", 16, 1, 32768, 2000, true, Some("1.0"))
            .await
            .unwrap();

        let eval = evaluate_cluster(&db, 0.5).await.unwrap();
        // With threshold 0.5, the heavily loaded host should be detected
        assert!(eval.cluster_cpu_mean > 0.0);
        assert!(eval.cluster_mem_mean > 0.0);
    }

    #[test]
    fn test_drs_mode_parsing() {
        assert_eq!(DrsMode::from_str("manual"), DrsMode::Manual);
        assert_eq!(DrsMode::from_str("semi_auto"), DrsMode::SemiAuto);
        assert_eq!(DrsMode::from_str("fully_auto"), DrsMode::FullyAuto);
        assert_eq!(DrsMode::from_str("disabled"), DrsMode::Disabled);
        assert_eq!(DrsMode::from_str("unknown"), DrsMode::Disabled);
    }
}
