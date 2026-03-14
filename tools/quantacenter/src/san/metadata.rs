// ===========================================================================
// QuantaSAN Metadata Structures
// File: tools/quantacenter/src/san/metadata.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use serde::{Deserialize, Serialize};

/// Storage pool metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanPool {
    pub id: String,
    pub name: String,
    pub state: String,
    pub total_bytes: i64,
    pub used_bytes: i64,
    pub created_at: String,
}

/// Pool member (host disk).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolMember {
    pub pool_id: String,
    pub host_id: String,
    pub disk_path: String,
    pub capacity_bytes: i64,
    pub used_bytes: i64,
    pub state: String,
}

/// SAN volume metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanVolume {
    pub id: String,
    pub name: String,
    pub pool_id: String,
    pub size_bytes: i64,
    pub replicas: i64,
    pub state: String,
    pub encryption_enabled: bool,
    pub vm_id: Option<String>,
    pub created_at: String,
}

/// Chunk placement record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkPlacement {
    pub volume_id: String,
    pub chunk_idx: i64,
    pub host_id: String,
    pub disk_path: String,
    pub state: String,
}

/// Volume health summary.
#[derive(Debug, Serialize)]
pub struct VolumeHealth {
    pub volume_id: String,
    pub total_chunks: i64,
    pub synced_chunks: i64,
    pub degraded_chunks: i64,
    pub missing_chunks: i64,
}
