// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

pub mod chain;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupType {
    Full,
    Incremental,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionInfo {
    pub algorithm: String,
    pub encapsulated_key: String,
    pub key_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockInfo {
    pub block_size: u32,
    pub total_blocks: u64,
    pub dirty_blocks: u64,
    pub bitmap_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecksumInfo {
    pub algorithm: String,
    pub manifest: String,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub backup_id: Uuid,
    pub vm_id: String,
    pub vm_name: String,
    pub backup_type: BackupType,
    pub parent_id: Option<Uuid>,
    pub generation: u64,
    pub timestamp: DateTime<Utc>,
    pub encryption: Option<EncryptionInfo>,
    pub blocks: BlockInfo,
    pub checksums: ChecksumInfo,
    pub compression: String,
    pub size_bytes: u64,
    pub disk_size_bytes: u64,
    pub data_file: String,
}

impl Manifest {
    pub fn new_full(vm_id: &str, vm_name: &str, disk_size: u64, block_size: u32) -> Self {
        let total_blocks = (disk_size + block_size as u64 - 1) / block_size as u64;
        Self {
            version: 1,
            backup_id: Uuid::new_v4(),
            vm_id: vm_id.to_string(),
            vm_name: vm_name.to_string(),
            backup_type: BackupType::Full,
            parent_id: None,
            generation: 0,
            timestamp: Utc::now(),
            encryption: None,
            blocks: BlockInfo {
                block_size,
                total_blocks,
                dirty_blocks: total_blocks,
                bitmap_file: "blocks.bitmap".into(),
            },
            checksums: ChecksumInfo {
                algorithm: "SHA3-256".into(),
                manifest: String::new(),
                data: String::new(),
            },
            compression: "lz4".into(),
            size_bytes: 0,
            disk_size_bytes: disk_size,
            data_file: "data.qvbk".into(),
        }
    }

    pub fn new_incremental(
        vm_id: &str,
        vm_name: &str,
        parent: &Manifest,
        generation: u64,
        dirty_blocks: u64,
    ) -> Self {
        Self {
            version: 1,
            backup_id: Uuid::new_v4(),
            vm_id: vm_id.to_string(),
            vm_name: vm_name.to_string(),
            backup_type: BackupType::Incremental,
            parent_id: Some(parent.backup_id),
            generation,
            timestamp: Utc::now(),
            encryption: None,
            blocks: BlockInfo {
                block_size: parent.blocks.block_size,
                total_blocks: parent.blocks.total_blocks,
                dirty_blocks,
                bitmap_file: "blocks.bitmap".into(),
            },
            checksums: ChecksumInfo {
                algorithm: "SHA3-256".into(),
                manifest: String::new(),
                data: String::new(),
            },
            compression: "lz4".into(),
            size_bytes: 0,
            disk_size_bytes: parent.disk_size_bytes,
            data_file: "data.qvbk".into(),
        }
    }

    pub fn to_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(data: &str) -> anyhow::Result<Self> {
        Ok(serde_json::from_str(data)?)
    }
}
