// ===========================================================================
// QuantaCenter HA (High Availability) Manager
// File: tools/quantacenter/src/ha/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Monitors host heartbeats, detects failures via a state machine
// (online → suspect → faulted → fencing → fenced → recovering → recovered),
// coordinates fencing, and orchestrates VM recovery on surviving hosts.

pub mod heartbeat;
pub mod fence;
pub mod recovery;

use crate::config::PollerConfig;
use crate::db::Database;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// HA configuration embedded in the poller config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaConfig {
    /// Enable HA monitoring (default: true).
    pub enabled: bool,
    /// Heartbeat interval in seconds.
    pub heartbeat_interval_secs: u64,
    /// Number of missed heartbeats before marking suspect.
    pub suspect_after_missed: u32,
    /// Number of missed heartbeats before marking faulted.
    pub faulted_after_missed: u32,
    /// Max concurrent VM recoveries per cycle.
    pub max_recoveries_per_cycle: usize,
}

impl Default for HaConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            heartbeat_interval_secs: 30,
            suspect_after_missed: 1,
            faulted_after_missed: 3,
            max_recoveries_per_cycle: 5,
        }
    }
}

/// HA host states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaHostState {
    Online,
    Suspect,
    Faulted,
    Fencing,
    Fenced,
    Recovering,
    Recovered,
}

impl HaHostState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Suspect => "suspect",
            Self::Faulted => "faulted",
            Self::Fencing => "fencing",
            Self::Fenced => "fenced",
            Self::Recovering => "recovering",
            Self::Recovered => "recovered",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "online" => Some(Self::Online),
            "suspect" => Some(Self::Suspect),
            "faulted" => Some(Self::Faulted),
            "fencing" => Some(Self::Fencing),
            "fenced" => Some(Self::Fenced),
            "recovering" => Some(Self::Recovering),
            "recovered" => Some(Self::Recovered),
            _ => None,
        }
    }
}

/// HA VM states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaVmState {
    Protected,
    Relocating,
    Restarted,
    Failed,
}

impl HaVmState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Protected => "ha_protected",
            Self::Relocating => "ha_relocating",
            Self::Restarted => "ha_restarted",
            Self::Failed => "ha_failed",
        }
    }
}

/// HA cluster status summary.
#[derive(Debug, Serialize)]
pub struct HaStatus {
    pub enabled: bool,
    pub hosts_protected: i64,
    pub vms_protected: i64,
    pub hosts_faulted: i64,
    pub recent_events: Vec<HaEvent>,
}

/// HA event record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaEvent {
    pub timestamp: String,
    pub event_type: String,
    pub entity_id: String,
    pub details: String,
}

/// Start the HA monitor background task.
pub fn start_ha_monitor(
    db: Database,
    poller_config: PollerConfig,
    shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let ha_config = HaConfig {
        heartbeat_interval_secs: poller_config.interval_secs,
        suspect_after_missed: 1,
        faulted_after_missed: poller_config.offline_after_missed,
        ..Default::default()
    };

    tokio::spawn(async move {
        ha_monitor_loop(db, ha_config, shutdown).await;
    })
}

async fn ha_monitor_loop(
    db: Database,
    config: HaConfig,
    mut shutdown: watch::Receiver<bool>,
) {
    let interval_duration = std::time::Duration::from_secs(config.heartbeat_interval_secs);

    loop {
        tokio::select! {
            _ = tokio::time::sleep(interval_duration) => {
                if config.enabled {
                    if let Err(e) = heartbeat::check_heartbeats(&db, &config).await {
                        tracing::error!("HA heartbeat check failed: {}", e);
                    }

                    // Attempt recovery for faulted hosts
                    if let Err(e) = recovery::recover_faulted_hosts(&db, &config).await {
                        tracing::error!("HA recovery failed: {}", e);
                    }
                }
            }
            _ = shutdown.changed() => {
                tracing::info!("HA monitor shutting down");
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ha_host_state_round_trip() {
        let states = [
            HaHostState::Online,
            HaHostState::Suspect,
            HaHostState::Faulted,
            HaHostState::Fencing,
            HaHostState::Fenced,
            HaHostState::Recovering,
            HaHostState::Recovered,
        ];
        for state in &states {
            let s = state.as_str();
            let parsed = HaHostState::from_str(s).unwrap();
            assert_eq!(*state, parsed);
        }
    }

    #[test]
    fn ha_config_defaults() {
        let config = HaConfig::default();
        assert!(config.enabled);
        assert_eq!(config.heartbeat_interval_secs, 30);
        assert_eq!(config.suspect_after_missed, 1);
        assert_eq!(config.faulted_after_missed, 3);
        assert_eq!(config.max_recoveries_per_cycle, 5);
    }

    #[test]
    fn ha_vm_state_strings() {
        assert_eq!(HaVmState::Protected.as_str(), "ha_protected");
        assert_eq!(HaVmState::Relocating.as_str(), "ha_relocating");
        assert_eq!(HaVmState::Restarted.as_str(), "ha_restarted");
        assert_eq!(HaVmState::Failed.as_str(), "ha_failed");
    }
}
