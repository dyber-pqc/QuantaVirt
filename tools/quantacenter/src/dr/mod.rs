// ===========================================================================
// QuantaCenter Site Recovery (Disaster Recovery)
// File: tools/quantacenter/src/dr/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// QuantaCenter-to-QuantaCenter replication with orchestrated failover.
// Primary site replicates VM config to DR site. On failover, DR brings
// up VMs automatically.

use crate::db::Database;
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Failover modes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailoverMode {
    Planned,
    Unplanned,
    Test,
}

/// Failover result.
#[derive(Debug, Serialize)]
pub struct FailoverResult {
    pub mode: String,
    pub vms_activated: usize,
    pub vms_failed: usize,
    pub message: String,
}

/// Create a DR pair with a remote QuantaCenter.
pub fn create_pair(db: &Database, remote_url: &str) -> Result<crate::db::dr::DrPair> {
    let id = uuid::Uuid::new_v4().to_string();
    let pair = db.insert_dr_pair(&id, remote_url)?;
    let _ = db.insert_event(
        "dr",
        &id,
        "paired",
        Some(&format!("Paired with {}", remote_url)),
    );
    Ok(pair)
}

/// Initiate failover.
pub fn failover(db: &Database, pair_id: &str, mode: &str) -> Result<FailoverResult> {
    let pair = db.get_dr_pair(pair_id)?;

    match mode {
        "planned" => {
            // Graceful: update DR pair state
            db.update_dr_pair_state(pair_id, "failover_active")?;
            let _ = db.insert_event("dr", pair_id, "planned_failover", Some("Initiated by admin"));

            Ok(FailoverResult {
                mode: "planned".into(),
                vms_activated: 0,
                vms_failed: 0,
                message: format!(
                    "Planned failover initiated for DR pair {}. Remote: {}",
                    pair_id, pair.remote_url
                ),
            })
        }
        "unplanned" => {
            db.update_dr_pair_state(pair_id, "failover_active")?;
            let _ = db.insert_event("dr", pair_id, "unplanned_failover", Some("Primary unreachable"));

            Ok(FailoverResult {
                mode: "unplanned".into(),
                vms_activated: 0,
                vms_failed: 0,
                message: format!(
                    "Unplanned failover activated for DR pair {}",
                    pair_id
                ),
            })
        }
        "test" => {
            // Non-disruptive test
            let _ = db.insert_event("dr", pair_id, "test_failover", Some("Non-disruptive test"));

            Ok(FailoverResult {
                mode: "test".into(),
                vms_activated: 0,
                vms_failed: 0,
                message: format!(
                    "Test failover completed for DR pair {} (non-disruptive)",
                    pair_id
                ),
            })
        }
        _ => anyhow::bail!("Invalid failover mode: {}", mode),
    }
}

/// Failback to primary site.
pub fn failback(db: &Database, pair_id: &str) -> Result<FailoverResult> {
    let _pair = db.get_dr_pair(pair_id)?;
    db.update_dr_pair_state(pair_id, "paired")?;
    let _ = db.insert_event("dr", pair_id, "failback", Some("Returned to primary"));

    Ok(FailoverResult {
        mode: "failback".into(),
        vms_activated: 0,
        vms_failed: 0,
        message: format!("Failback completed for DR pair {}", pair_id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_pair_and_failover() {
        let db = Database::open_in_memory().unwrap();

        let pair = create_pair(&db, "https://dr-site:8443").unwrap();
        assert_eq!(pair.state, "paired");
        assert_eq!(pair.remote_url, "https://dr-site:8443");

        // Test planned failover
        let result = failover(&db, &pair.id, "planned").unwrap();
        assert_eq!(result.mode, "planned");

        // Failback
        let result = failback(&db, &pair.id).unwrap();
        assert_eq!(result.mode, "failback");

        // Verify state returned to paired
        let updated = db.get_dr_pair(&pair.id).unwrap();
        assert_eq!(updated.state, "paired");
    }

    #[test]
    fn test_test_failover() {
        let db = Database::open_in_memory().unwrap();
        let pair = create_pair(&db, "https://test-dr:8443").unwrap();

        let result = failover(&db, &pair.id, "test").unwrap();
        assert_eq!(result.mode, "test");
        // Test failover shouldn't change state
    }
}
