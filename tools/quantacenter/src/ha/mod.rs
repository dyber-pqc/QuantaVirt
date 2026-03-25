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

pub mod fence;
pub mod heartbeat;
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

async fn ha_monitor_loop(db: Database, config: HaConfig, mut shutdown: watch::Receiver<bool>) {
    let interval_duration = std::time::Duration::from_secs(config.heartbeat_interval_secs);
    /// Maximum age (in seconds) of a host's `last_seen` before it is considered offline.
    const OFFLINE_THRESHOLD_SECS: i64 = 90;

    loop {
        tokio::select! {
            _ = tokio::time::sleep(interval_duration) => {
                if config.enabled {
                    // -------------------------------------------------------
                    // Phase 1: Heartbeat-driven state machine (suspect/faulted)
                    // -------------------------------------------------------
                    if let Err(e) = heartbeat::check_heartbeats(&db, &config).await {
                        tracing::error!("HA heartbeat check failed: {}", e);
                    }

                    // -------------------------------------------------------
                    // Phase 2: Simple offline detection & direct VM failover
                    //
                    // Any host whose last_seen is older than OFFLINE_THRESHOLD_SECS
                    // is marked "offline" and its running VMs are failed-over to a
                    // surviving online host.
                    // -------------------------------------------------------
                    if let Err(e) = check_and_failover_offline_hosts(&db, OFFLINE_THRESHOLD_SECS).await {
                        tracing::error!("HA offline failover check failed: {}", e);
                    }

                    // -------------------------------------------------------
                    // Phase 3: Full recovery for faulted hosts (fencing + placement)
                    // -------------------------------------------------------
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

/// Check all hosts for staleness and failover running VMs from offline hosts.
///
/// For each host whose `last_seen` is older than `threshold_secs`:
/// 1. Mark the host as "offline".
/// 2. Find all VMs on that host with state = "running".
/// 3. For each VM: set state to "stopped", then attempt to place it on another
///    online host. If placed, update host_id and set state back to "running".
/// 4. Insert an ha_failover event for every affected VM.
async fn check_and_failover_offline_hosts(
    db: &Database,
    threshold_secs: i64,
) -> anyhow::Result<()> {
    let hosts = db.list_hosts().await?;
    let now = chrono::Utc::now();

    for host in &hosts {
        // Only process hosts that are currently online or suspect
        if host.state != "online" && host.state != "suspect" {
            continue;
        }

        // Determine staleness from last_seen
        let is_stale = match host.last_seen.as_deref() {
            Some(ts) => {
                if let Ok(last) = ts.parse::<chrono::DateTime<chrono::Utc>>() {
                    let elapsed = now.signed_duration_since(last).num_seconds();
                    elapsed > threshold_secs
                } else {
                    false
                }
            }
            // No last_seen recorded — skip (host never checked in)
            None => false,
        };

        if !is_stale {
            continue;
        }

        // Mark host offline
        tracing::warn!(
            "HA: Host {} ({}) last_seen exceeded {}s threshold — marking offline",
            host.name,
            host.id,
            threshold_secs
        );
        let _ = db.update_host_state(&host.id, "offline").await;
        let _ = db
            .insert_event(
                "host",
                &host.id,
                "ha_offline",
                Some(&format!(
                    "Host {} marked offline (last_seen stale > {}s)",
                    host.name, threshold_secs
                )),
            )
            .await;

        // Find running VMs on the offline host
        let vms = db.list_vms_on_host(&host.id).await.unwrap_or_default();
        let running_vms: Vec<_> = vms.into_iter().filter(|v| v.state == "running").collect();

        if running_vms.is_empty() {
            tracing::info!(
                "HA: Host {} has no running VMs — no failover needed",
                host.name
            );
            continue;
        }

        // Find an online target host
        let all_hosts = db.list_hosts().await.unwrap_or_default();
        let target_host = all_hosts
            .iter()
            .find(|h| h.id != host.id && h.state == "online");

        for vm in &running_vms {
            // Step 1: Stop the VM
            let _ = db.update_vm_state(&vm.id, "stopped").await;

            match target_host {
                Some(new_host) => {
                    // Step 2: Relocate to the new host
                    let _ = db.update_vm_host(&vm.id, &new_host.id).await;
                    let _ = db.update_vm_state(&vm.id, "running").await;

                    tracing::info!("HA: restarted VM {} on host {}", vm.name, new_host.name);

                    // Step 3: Record failover event
                    let _ = db
                        .insert_event(
                            "vm",
                            &vm.id,
                            "ha_failover",
                            Some(&format!(
                                "VM {} relocated from offline host {} to {}",
                                vm.name, host.name, new_host.name
                            )),
                        )
                        .await;
                }
                None => {
                    tracing::warn!("HA: VM {} has no failover target", vm.name);

                    let _ = db
                        .insert_event(
                            "vm",
                            &vm.id,
                            "ha_failover",
                            Some(&format!(
                                "VM {} stopped — no online host available for failover",
                                vm.name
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
