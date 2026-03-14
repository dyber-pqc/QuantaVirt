// ===========================================================================
// QuantaVirt Guest Agent — Time Synchronization
// File: tools/quantavirt-guest-agent/src/time_sync.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use anyhow::Result;

/// Sync guest system clock to host-provided timestamp.
///
/// The host sends its current UTC timestamp (milliseconds since epoch).
/// We compute the delta and adjust the guest clock if drift exceeds threshold.
pub fn sync_time(host_timestamp_ms: i64) -> Result<TimeSyncResult> {
    let guest_now_ms = chrono::Utc::now().timestamp_millis();
    let drift_ms = host_timestamp_ms - guest_now_ms;

    tracing::info!(
        "Time sync: host={}ms, guest={}ms, drift={}ms",
        host_timestamp_ms,
        guest_now_ms,
        drift_ms
    );

    // Only adjust if drift exceeds 500ms
    if drift_ms.abs() < 500 {
        return Ok(TimeSyncResult {
            adjusted: false,
            drift_ms,
            method: "none".into(),
        });
    }

    // Platform-specific clock adjustment
    #[cfg(target_os = "linux")]
    {
        // Use date command or adjtimex for slew
        let secs = host_timestamp_ms / 1000;
        let result = std::process::Command::new("date")
            .arg("+%s")
            .arg("-s")
            .arg(format!("@{}", secs))
            .status();

        match result {
            Ok(status) if status.success() => {
                tracing::info!("Clock adjusted via date command (drift={}ms)", drift_ms);
                Ok(TimeSyncResult {
                    adjusted: true,
                    drift_ms,
                    method: "date".into(),
                })
            }
            _ => {
                tracing::warn!("Failed to adjust clock, drift={}ms", drift_ms);
                Ok(TimeSyncResult {
                    adjusted: false,
                    drift_ms,
                    method: "failed".into(),
                })
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        tracing::warn!("Time sync not implemented for this platform");
        Ok(TimeSyncResult {
            adjusted: false,
            drift_ms,
            method: "unsupported".into(),
        })
    }
}

/// Result of a time synchronization attempt.
#[derive(Debug, Clone)]
pub struct TimeSyncResult {
    pub adjusted: bool,
    pub drift_ms: i64,
    pub method: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_time_sync_small_drift() {
        // Current time should have negligible drift from itself
        let now_ms = chrono::Utc::now().timestamp_millis();
        let result = sync_time(now_ms).unwrap();
        assert!(!result.adjusted);
        assert!(result.drift_ms.abs() < 500);
    }
}
