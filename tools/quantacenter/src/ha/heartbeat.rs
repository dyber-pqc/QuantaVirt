// ===========================================================================
// QuantaCenter HA Heartbeat Monitor
// File: tools/quantacenter/src/ha/heartbeat.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Tracks host heartbeats and transitions hosts through HA states:
// online → suspect (1 missed) → faulted (N missed) → fencing → fenced

use super::HaConfig;
use crate::db::Database;
use anyhow::Result;
use chrono::{DateTime, Utc};

/// Check all host heartbeats and update HA states accordingly.
pub async fn check_heartbeats(db: &Database, config: &HaConfig) -> Result<()> {
    let hosts = db.list_hosts().await?;
    let now = Utc::now();

    for host in &hosts {
        // Skip hosts in maintenance mode
        if host.state == "maintenance" {
            continue;
        }

        // Check HA policy — only process HA-monitored hosts
        let ha_enabled = db.get_ha_policy_for_host(&host.id).await.unwrap_or(true);
        if !ha_enabled {
            continue;
        }

        let missed = calculate_missed_heartbeats(
            host.last_seen.as_deref(),
            &now,
            config.heartbeat_interval_secs,
        );

        let new_state = determine_ha_state(
            &host.state,
            missed,
            config.suspect_after_missed,
            config.faulted_after_missed,
        );

        if let Some(new_state) = new_state {
            tracing::warn!(
                "HA: Host {} ({}) state transition: {} → {} (missed {} heartbeats)",
                host.name,
                host.id,
                host.state,
                new_state,
                missed
            );
            let _ = db.update_host_state(&host.id, new_state).await;
            let _ = db.insert_event(
                "host",
                &host.id,
                &format!("ha_{}", new_state),
                Some(&format!(
                    "missed {} heartbeats, threshold={}",
                    missed, config.faulted_after_missed
                )),
            ).await;
            let _ = db.insert_ha_event(
                &format!("host_{}", new_state),
                &host.id,
                &format!(
                    "Host {} transitioned to {} after {} missed heartbeats",
                    host.name, new_state, missed
                ),
            ).await;
        }
    }

    Ok(())
}

/// Calculate how many heartbeat intervals have been missed.
pub fn calculate_missed_heartbeats(
    last_seen: Option<&str>,
    now: &DateTime<Utc>,
    interval_secs: u64,
) -> u32 {
    match last_seen {
        Some(ts) => {
            if let Ok(last) = ts.parse::<DateTime<Utc>>() {
                let elapsed = now.signed_duration_since(last);
                let elapsed_secs = elapsed.num_seconds().max(0) as u64;
                if elapsed_secs > interval_secs {
                    ((elapsed_secs - interval_secs) / interval_secs + 1) as u32
                } else {
                    0
                }
            } else {
                0
            }
        }
        // Host never checked in — don't count as missed
        None => 0,
    }
}

/// Determine if a host should transition to a new HA state based on missed heartbeats.
/// Returns Some(new_state_str) if transition needed, None if no change.
pub fn determine_ha_state(
    current_state: &str,
    missed: u32,
    suspect_threshold: u32,
    faulted_threshold: u32,
) -> Option<&'static str> {
    match current_state {
        "online" => {
            if missed >= faulted_threshold {
                Some("faulted")
            } else if missed >= suspect_threshold {
                Some("suspect")
            } else {
                None
            }
        }
        "suspect" => {
            if missed >= faulted_threshold {
                Some("faulted")
            } else if missed == 0 {
                // Heartbeat recovered
                Some("online")
            } else {
                None
            }
        }
        // Don't auto-transition from faulted/fencing/fenced states
        // (recovery module handles those)
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn test_missed_heartbeats_none_last_seen() {
        let now = Utc::now();
        assert_eq!(calculate_missed_heartbeats(None, &now, 30), 0);
    }

    #[test]
    fn test_missed_heartbeats_recent() {
        let now = Utc::now();
        let last = (now - Duration::seconds(10)).to_rfc3339();
        assert_eq!(calculate_missed_heartbeats(Some(&last), &now, 30), 0);
    }

    #[test]
    fn test_missed_heartbeats_one_missed() {
        let now = Utc::now();
        // 45 seconds elapsed, interval=30: (45-30)/30 + 1 = 1
        let last = (now - Duration::seconds(45)).to_rfc3339();
        assert_eq!(calculate_missed_heartbeats(Some(&last), &now, 30), 1);
    }

    #[test]
    fn test_missed_heartbeats_three_missed() {
        let now = Utc::now();
        // 100 seconds elapsed, interval=30: (100-30)/30 + 1 = 70/30+1 = 2+1 = 3
        let last = (now - Duration::seconds(100)).to_rfc3339();
        assert_eq!(calculate_missed_heartbeats(Some(&last), &now, 30), 3);
    }

    #[test]
    fn test_state_transition_online_to_suspect() {
        assert_eq!(
            determine_ha_state("online", 1, 1, 3),
            Some("suspect")
        );
    }

    #[test]
    fn test_state_transition_online_to_faulted() {
        assert_eq!(
            determine_ha_state("online", 3, 1, 3),
            Some("faulted")
        );
    }

    #[test]
    fn test_state_no_transition_online_no_missed() {
        assert_eq!(determine_ha_state("online", 0, 1, 3), None);
    }

    #[test]
    fn test_state_transition_suspect_to_online() {
        assert_eq!(
            determine_ha_state("suspect", 0, 1, 3),
            Some("online")
        );
    }

    #[test]
    fn test_state_transition_suspect_to_faulted() {
        assert_eq!(
            determine_ha_state("suspect", 3, 1, 3),
            Some("faulted")
        );
    }

    #[test]
    fn test_state_no_transition_faulted() {
        // Faulted doesn't auto-transition
        assert_eq!(determine_ha_state("faulted", 5, 1, 3), None);
    }

    #[test]
    fn test_state_no_transition_maintenance() {
        assert_eq!(determine_ha_state("maintenance", 10, 1, 3), None);
    }
}
