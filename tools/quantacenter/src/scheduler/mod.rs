// ===========================================================================
// QuantaCenter VM Placement Scheduler
// File: tools/quantacenter/src/scheduler/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Spread placement: pick the online host with the most free resources.

pub mod placement;

use crate::db::Database;
use anyhow::{bail, Result};

/// Pick the best host for a VM with the given resource requirements.
/// Uses spread placement — selects the host with the most free resources.
pub async fn pick_host(db: &Database, vcpus_needed: i64, memory_mb_needed: i64) -> Result<String> {
    let hosts = db.list_hosts().await?;

    let mut best: Option<(&str, i64)> = None;

    for host in &hosts {
        if host.state != "online" {
            continue;
        }

        let free_vcpus = host.vcpus_total - host.vcpus_used;
        let free_mem = host.memory_mb - host.memory_used;

        if free_vcpus < vcpus_needed || free_mem < memory_mb_needed {
            continue;
        }

        // Score = free_mem + free_vcpus * 1024 (weight memory more)
        let score = free_mem + free_vcpus * 1024;

        if best.is_none() || score > best.unwrap().1 {
            best = Some((&host.id, score));
        }
    }

    match best {
        Some((id, _)) => Ok(id.to_string()),
        None => bail!(
            "No host has {} vCPUs and {} MB memory available",
            vcpus_needed,
            memory_mb_needed
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::hosts::CreateHost;

    #[tokio::test]
    async fn test_pick_host_spread() {
        let db = Database::connect_test().await.unwrap();

        // Register two hosts
        let _h1 = db
            .insert_host(
                "h1",
                &CreateHost {
                    name: "host-a".into(),
                    address: "http://a:8080".into(),
                    vcpus_total: None,
                    memory_mb: None,
                    pqc_capable: None,
                },
            )
            .await
            .unwrap();
        db.update_host_resources("h1", 16, 4, 32768, 8192, true, Some("1.0"))
            .await
            .unwrap();

        let _h2 = db
            .insert_host(
                "h2",
                &CreateHost {
                    name: "host-b".into(),
                    address: "http://b:8080".into(),
                    vcpus_total: None,
                    memory_mb: None,
                    pqc_capable: None,
                },
            )
            .await
            .unwrap();
        db.update_host_resources("h2", 32, 2, 65536, 4096, true, Some("1.0"))
            .await
            .unwrap();

        // Spread should pick host-b (more free resources)
        let picked = pick_host(&db, 2, 2048).await.unwrap();
        assert_eq!(picked, "h2");
    }

    #[tokio::test]
    async fn test_pick_host_no_capacity() {
        let db = Database::connect_test().await.unwrap();
        db.insert_host(
            "h1",
            &CreateHost {
                name: "host-full".into(),
                address: "http://full:8080".into(),
                vcpus_total: None,
                memory_mb: None,
                pqc_capable: None,
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h1", 4, 4, 8192, 8192, false, None)
            .await
            .unwrap();

        let result = pick_host(&db, 2, 2048).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_pick_host_skips_offline() {
        let db = Database::connect_test().await.unwrap();
        db.insert_host(
            "h1",
            &CreateHost {
                name: "offline-host".into(),
                address: "http://off:8080".into(),
                vcpus_total: None,
                memory_mb: None,
                pqc_capable: None,
            },
        )
        .await
        .unwrap();
        // State is 'registering' (not online), should be skipped
        db.update_host_state("h1", "offline").await.unwrap();

        let result = pick_host(&db, 1, 512).await;
        assert!(result.is_err());
    }
}
