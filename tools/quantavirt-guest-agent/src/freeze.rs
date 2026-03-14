// ===========================================================================
// QuantaVirt Guest Agent — Filesystem Freeze/Thaw
// File: tools/quantavirt-guest-agent/src/freeze.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use anyhow::Result;

/// Freeze all mounted filesystems for consistent snapshots.
pub fn freeze_filesystems() -> Result<FreezeResult> {
    tracing::info!("Freezing filesystems for snapshot consistency");

    #[cfg(target_os = "linux")]
    {
        let mounts = get_freezable_mounts();
        let mut frozen = Vec::new();
        let mut errors = Vec::new();

        for mount in &mounts {
            match freeze_mount(mount) {
                Ok(()) => frozen.push(mount.clone()),
                Err(e) => {
                    tracing::warn!("Failed to freeze {}: {}", mount, e);
                    errors.push(format!("{}: {}", mount, e));
                }
            }
        }

        Ok(FreezeResult {
            frozen_count: frozen.len(),
            frozen_mounts: frozen,
            errors,
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        // On Windows, use VSS (Volume Shadow Copy Service) in production
        Ok(FreezeResult {
            frozen_count: 0,
            frozen_mounts: Vec::new(),
            errors: vec!["Freeze not supported on this platform".into()],
        })
    }
}

/// Thaw all frozen filesystems.
pub fn thaw_filesystems() -> Result<FreezeResult> {
    tracing::info!("Thawing filesystems");

    #[cfg(target_os = "linux")]
    {
        let mounts = get_freezable_mounts();
        let mut thawed = Vec::new();
        let mut errors = Vec::new();

        for mount in &mounts {
            match thaw_mount(mount) {
                Ok(()) => thawed.push(mount.clone()),
                Err(e) => {
                    tracing::warn!("Failed to thaw {}: {}", mount, e);
                    errors.push(format!("{}: {}", mount, e));
                }
            }
        }

        Ok(FreezeResult {
            frozen_count: thawed.len(),
            frozen_mounts: thawed,
            errors,
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(FreezeResult {
            frozen_count: 0,
            frozen_mounts: Vec::new(),
            errors: vec!["Thaw not supported on this platform".into()],
        })
    }
}

/// Result of a freeze or thaw operation.
#[derive(Debug, Clone)]
pub struct FreezeResult {
    pub frozen_count: usize,
    pub frozen_mounts: Vec<String>,
    pub errors: Vec<String>,
}

#[cfg(target_os = "linux")]
fn get_freezable_mounts() -> Vec<String> {
    // Read /proc/mounts and filter to freezable filesystems
    let mut mounts = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/proc/mounts") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                let mount_point = parts[1];
                let fs_type = parts[2];
                // Only freeze ext4, xfs, btrfs (skip pseudo filesystems)
                if matches!(fs_type, "ext4" | "xfs" | "btrfs" | "ext3") {
                    mounts.push(mount_point.to_string());
                }
            }
        }
    }
    mounts
}

#[cfg(target_os = "linux")]
fn freeze_mount(mount_point: &str) -> Result<()> {
    let status = std::process::Command::new("fsfreeze")
        .arg("--freeze")
        .arg(mount_point)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        anyhow::bail!("fsfreeze --freeze failed for {}", mount_point);
    }
}

#[cfg(target_os = "linux")]
fn thaw_mount(mount_point: &str) -> Result<()> {
    let status = std::process::Command::new("fsfreeze")
        .arg("--unfreeze")
        .arg(mount_point)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        anyhow::bail!("fsfreeze --unfreeze failed for {}", mount_point);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_freeze_result_creation() {
        let result = FreezeResult {
            frozen_count: 2,
            frozen_mounts: vec!["/".into(), "/home".into()],
            errors: Vec::new(),
        };
        assert_eq!(result.frozen_count, 2);
        assert!(result.errors.is_empty());
    }
}
