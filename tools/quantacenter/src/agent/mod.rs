// ===========================================================================
// QuantaCenter Host Agent Client
// File: tools/quantacenter/src/agent/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Background poller that checks host health and updates inventory.

pub mod client;
pub mod poller;

use crate::config::PollerConfig;
use crate::db::Database;
use client::AgentHttp;
use tokio::sync::watch;

/// Start the background host polling task.
pub fn start_poller(
    db: Database,
    config: PollerConfig,
    agent: AgentHttp,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval = tokio::time::Duration::from_secs(config.interval_secs);
        let mut ticker = tokio::time::interval(interval);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    poller::poll_all_hosts(&db, &config, &agent).await;
                }
                _ = shutdown.changed() => {
                    tracing::info!("Host poller shutting down");
                    break;
                }
            }
        }
    })
}
