// ===========================================================================
// QuantaVirt Guest Agent — Filesystem Freeze/Thaw
// File: tools/quantavirt-guest-agent/src/freeze.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Freezes and thaws mounted filesystems for snapshot consistency. Uses the
// FIFREEZE/FITHAW ioctls directly when available, with a fallback to the
// `fsfreeze` command. Tracks frozen mounts and thaws them on Drop as a
// safety net.

#![allow(dead_code)]

use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Freezable filesystem types (skip pseudo/virtual filesystems).
const FREEZABLE_FS_TYPES: &[&str] = &["ext2", "ext3", "ext4", "xfs", "btrfs"];

/// FIFREEZE ioctl number: _IOWR('X', 119, int) = 0x5877 on Linux x86_64.
#[cfg(target_os = "linux")]
const FIFREEZE: libc::c_ulong = 0xC0045877;

/// FITHAW ioctl number: _IOWR('X', 120, int) = 0xC0045878 on Linux x86_64.
#[cfg(target_os = "linux")]
const FITHAW: libc::c_ulong = 0xC0045878;

/// Result of a freeze or thaw operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreezeResult {
    pub frozen_count: usize,
    pub frozen_mounts: Vec<String>,
    pub errors: Vec<String>,
}

/// Tracks frozen filesystems and thaws them on drop as a safety net.
///
/// When a snapshot is requested the host sends FreezeRequest, we freeze
/// all eligible mounts, then the host takes the snapshot and sends
/// ThawRequest. If the agent crashes between freeze and thaw, the Drop
/// impl ensures we don't leave filesystems stuck.
pub struct FreezeGuard {
    frozen: Vec<String>,
}

impl FreezeGuard {
    pub fn new() -> Self {
        Self {
            frozen: Vec::new(),
        }
    }

    /// Record a mount point as frozen.
    pub fn add(&mut self, mount_point: String) {
        self.frozen.push(mount_point);
    }

    /// Thaw all tracked mounts and clear the list. Returns per-mount errors.
    pub fn thaw_all(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        // Thaw in reverse order (child mounts before parents).
        for mount in self.frozen.drain(..).rev() {
            if let Err(e) = thaw_mount(&mount) {
                let msg = format!("{}: {}", mount, e);
                tracing::error!("Failed to thaw {}: {}", mount, e);
                errors.push(msg);
            } else {
                tracing::info!("Thawed: {}", mount);
            }
        }
        errors
    }

    /// List of currently frozen mount points.
    pub fn frozen_mounts(&self) -> &[String] {
        &self.frozen
    }
}

impl Drop for FreezeGuard {
    fn drop(&mut self) {
        if !self.frozen.is_empty() {
            tracing::warn!(
                "FreezeGuard dropped with {} frozen mounts — emergency thaw",
                self.frozen.len()
            );
            let errors = self.thaw_all();
            for err in &errors {
                tracing::error!("Emergency thaw error: {}", err);
            }
        }
    }
}

/// Freeze all mounted filesystems for consistent snapshots.
pub fn freeze_filesystems() -> Result<(FreezeResult, FreezeGuard)> {
    tracing::info!("Freezing filesystems for snapshot consistency");

    #[cfg(target_os = "linux")]
    {
        let mounts = get_freezable_mounts();
        let mut guard = FreezeGuard::new();
        let mut errors = Vec::new();

        for mount in &mounts {
            match freeze_mount(mount) {
                Ok(()) => {
                    tracing::info!("Frozen: {}", mount);
                    guard.add(mount.clone());
                }
                Err(e) => {
                    tracing::warn!("Failed to freeze {}: {}", mount, e);
                    errors.push(format!("{}: {}", mount, e));
                }
            }
        }

        let result = FreezeResult {
            frozen_count: guard.frozen.len(),
            frozen_mounts: guard.frozen.clone(),
            errors,
        };

        Ok((result, guard))
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok((
            FreezeResult {
                frozen_count: 0,
                frozen_mounts: Vec::new(),
                errors: vec!["Freeze not supported on this platform".into()],
            },
            FreezeGuard::new(),
        ))
    }
}

/// Thaw all frozen filesystems tracked by the guard.
pub fn thaw_filesystems(guard: &mut FreezeGuard) -> Result<FreezeResult> {
    tracing::info!("Thawing filesystems");

    let mounts = guard.frozen.clone();
    let errors = guard.thaw_all();

    Ok(FreezeResult {
        frozen_count: mounts.len(),
        frozen_mounts: mounts,
        errors,
    })
}

// ---------------------------------------------------------------------------
// Linux-specific implementation
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn get_freezable_mounts() -> Vec<String> {
    let mut mounts = Vec::new();
    let content = match std::fs::read_to_string("/proc/mounts") {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("Cannot read /proc/mounts: {}", e);
            return mounts;
        }
    };

    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 {
            let mount_point = parts[1];
            let fs_type = parts[2];
            if FREEZABLE_FS_TYPES.contains(&fs_type) {
                mounts.push(mount_point.to_string());
            }
        }
    }

    mounts
}

/// Freeze a single mount point. Tries ioctl first, falls back to fsfreeze.
#[cfg(target_os = "linux")]
fn freeze_mount(mount_point: &str) -> Result<()> {
    match freeze_ioctl(mount_point) {
        Ok(()) => Ok(()),
        Err(e) => {
            tracing::debug!(
                "FIFREEZE ioctl failed for {} ({}), falling back to fsfreeze",
                mount_point,
                e
            );
            freeze_command(mount_point)
        }
    }
}

/// Thaw a single mount point. Tries ioctl first, falls back to fsfreeze.
fn thaw_mount(mount_point: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        match thaw_ioctl(mount_point) {
            Ok(()) => Ok(()),
            Err(e) => {
                tracing::debug!(
                    "FITHAW ioctl failed for {} ({}), falling back to fsfreeze",
                    mount_point,
                    e
                );
                thaw_command(mount_point)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mount_point;
        anyhow::bail!("Thaw not supported on this platform");
    }
}

/// Use FIFREEZE ioctl on an open file descriptor for the mount point.
#[cfg(target_os = "linux")]
fn freeze_ioctl(mount_point: &str) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let file = std::fs::File::open(mount_point)?;
    let fd = file.as_raw_fd();
    let ret = unsafe { libc::ioctl(fd, FIFREEZE, 0) };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("FIFREEZE ioctl: {}", err);
    }
    Ok(())
}

/// Use FITHAW ioctl on an open file descriptor for the mount point.
#[cfg(target_os = "linux")]
fn thaw_ioctl(mount_point: &str) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let file = std::fs::File::open(mount_point)?;
    let fd = file.as_raw_fd();
    let ret = unsafe { libc::ioctl(fd, FITHAW, 0) };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("FITHAW ioctl: {}", err);
    }
    Ok(())
}

/// Fallback: use the `fsfreeze --freeze` command.
#[cfg(target_os = "linux")]
fn freeze_command(mount_point: &str) -> Result<()> {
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

/// Fallback: use the `fsfreeze --unfreeze` command.
#[cfg(target_os = "linux")]
fn thaw_command(mount_point: &str) -> Result<()> {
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

    #[test]
    fn test_freeze_guard_drop_safety() {
        // Guard with no mounts should drop cleanly.
        let guard = FreezeGuard::new();
        drop(guard);
    }

    #[test]
    fn test_freeze_guard_add_and_list() {
        let mut guard = FreezeGuard::new();
        guard.add("/mnt/data".into());
        guard.add("/home".into());
        assert_eq!(guard.frozen_mounts().len(), 2);
        // Thaw will fail on test systems but should not panic.
        let errors = guard.thaw_all();
        // On non-Linux or test environments these mounts don't exist,
        // but the guard should be empty after thaw_all.
        assert!(guard.frozen_mounts().is_empty());
        let _ = errors;
    }

    #[test]
    fn test_freeze_result_serialization() {
        let result = FreezeResult {
            frozen_count: 1,
            frozen_mounts: vec!["/".into()],
            errors: Vec::new(),
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("frozen_count"));
        let decoded: FreezeResult = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.frozen_count, 1);
    }
}
