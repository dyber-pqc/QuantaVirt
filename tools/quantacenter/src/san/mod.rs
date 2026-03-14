// ===========================================================================
// QuantaCenter SAN Controller (QuantaSAN)
// File: tools/quantacenter/src/san/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Manages distributed storage pools, volumes, and chunk placement.
// QuantaSAN aggregates local disks across hosts into storage pools,
// creates replicated volumes, and presents them as block devices to VMs
// via iSCSI/NVMe-oF targets on host agents.

pub mod metadata;
pub mod placement;
pub mod pool;

use serde::{Deserialize, Serialize};

/// SAN pool states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolState {
    Active,
    Degraded,
    Offline,
}

impl PoolState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Degraded => "degraded",
            Self::Offline => "offline",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "degraded" => Some(Self::Degraded),
            "offline" => Some(Self::Offline),
            _ => None,
        }
    }
}

/// Volume states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeState {
    Healthy,
    Degraded,
    Rebuilding,
    Offline,
}

impl VolumeState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Rebuilding => "rebuilding",
            Self::Offline => "offline",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "healthy" => Some(Self::Healthy),
            "degraded" => Some(Self::Degraded),
            "rebuilding" => Some(Self::Rebuilding),
            "offline" => Some(Self::Offline),
            _ => None,
        }
    }
}

/// Chunk replica states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkState {
    Synced,
    Syncing,
    Stale,
    Missing,
}

impl ChunkState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Synced => "synced",
            Self::Syncing => "syncing",
            Self::Stale => "stale",
            Self::Missing => "missing",
        }
    }
}

/// SAN cluster status summary.
#[derive(Debug, Serialize)]
pub struct SanStatus {
    pub pools_total: i64,
    pub pools_active: i64,
    pub volumes_total: i64,
    pub volumes_healthy: i64,
    pub total_capacity_bytes: i64,
    pub used_bytes: i64,
}

/// Default chunk size: 4 MB.
pub const CHUNK_SIZE: u64 = 4 * 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_state_round_trip() {
        let states = [PoolState::Active, PoolState::Degraded, PoolState::Offline];
        for state in &states {
            let s = state.as_str();
            let parsed = PoolState::from_str(s).unwrap();
            assert_eq!(*state, parsed);
        }
    }

    #[test]
    fn volume_state_round_trip() {
        let states = [
            VolumeState::Healthy,
            VolumeState::Degraded,
            VolumeState::Rebuilding,
            VolumeState::Offline,
        ];
        for state in &states {
            let s = state.as_str();
            let parsed = VolumeState::from_str(s).unwrap();
            assert_eq!(*state, parsed);
        }
    }

    #[test]
    fn chunk_size_is_4mb() {
        assert_eq!(CHUNK_SIZE, 4 * 1024 * 1024);
    }
}
