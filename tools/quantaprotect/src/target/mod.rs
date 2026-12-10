// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

pub mod local;
#[cfg(feature = "s3")]
pub mod s3;

use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::manifest::Manifest;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestSummary {
    pub backup_id: String,
    pub vm_id: String,
    pub backup_type: String,
    pub generation: u64,
    pub timestamp: DateTime<Utc>,
    pub size_bytes: u64,
}

#[async_trait]
pub trait BackupTarget: Send + Sync {
    async fn write_manifest(&self, backup_id: &str, manifest: &Manifest) -> Result<()>;
    async fn write_data(&self, backup_id: &str, data: &[u8]) -> Result<u64>;
    async fn write_bitmap(&self, backup_id: &str, bitmap: &[u8]) -> Result<()>;
    async fn read_manifest(&self, backup_id: &str) -> Result<Manifest>;
    async fn read_data(&self, backup_id: &str) -> Result<Vec<u8>>;
    async fn read_bitmap(&self, backup_id: &str) -> Result<Vec<u8>>;
    async fn list_backups(&self, vm_id: &str) -> Result<Vec<ManifestSummary>>;
    async fn delete_backup(&self, backup_id: &str) -> Result<()>;
    async fn set_immutable(&self, backup_id: &str, until: DateTime<Utc>) -> Result<()>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum TargetConfig {
    Local {
        path: String,
    },
    S3 {
        bucket: String,
        /// Custom endpoint for S3-compatible stores (MinIO, Ceph RGW, ...),
        /// e.g. `http://minio:9000`. `None` means AWS S3 for `region`.
        #[serde(default)]
        endpoint: Option<String>,
        #[serde(default = "default_region")]
        region: String,
        access_key_id: String,
        secret_access_key: String,
        /// Path-style addressing (`endpoint/bucket/key`), which most
        /// S3-compatible stores need.
        #[serde(default)]
        use_path_style: bool,
        /// Optional key prefix inside the bucket.
        #[serde(default)]
        prefix: Option<String>,
    },
}

fn default_region() -> String {
    "us-east-1".into()
}

/// Open the backup target described by `config`.
pub async fn open(config: &TargetConfig) -> Result<Box<dyn BackupTarget>> {
    match config {
        TargetConfig::Local { path } => Ok(Box::new(local::LocalTarget::new(path))),
        #[cfg(feature = "s3")]
        TargetConfig::S3 {
            bucket,
            endpoint,
            region,
            access_key_id,
            secret_access_key,
            use_path_style,
            prefix,
        } => {
            let mut t = s3::S3Target::new(
                bucket,
                region,
                endpoint.as_deref(),
                access_key_id,
                secret_access_key,
                *use_path_style,
            )
            .await?;
            if let Some(p) = prefix.as_deref().filter(|p| !p.is_empty()) {
                t = t.with_prefix(p);
            }
            Ok(Box::new(t))
        }
        #[cfg(not(feature = "s3"))]
        TargetConfig::S3 { .. } => {
            anyhow::bail!(
                "S3 backup target requested but quantaprotect was built without the `s3` feature"
            )
        }
    }
}
