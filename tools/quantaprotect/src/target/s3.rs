// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// S3-compatible object store backup target. Works with AWS S3,
// MinIO, Ceph RGW, and other S3-compatible stores.

use super::{BackupTarget, ManifestSummary};
use crate::manifest::Manifest;
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use s3::creds::Credentials;
use s3::Bucket;
use s3::Region;

pub struct S3Target {
    bucket: Box<Bucket>,
    prefix: String,
}

impl S3Target {
    pub async fn new(
        bucket_name: &str,
        region: &str,
        endpoint: Option<&str>,
        access_key: &str,
        secret_key: &str,
        use_path_style: bool,
    ) -> Result<Self> {
        let region = if let Some(ep) = endpoint {
            Region::Custom {
                region: region.to_string(),
                endpoint: ep.to_string(),
            }
        } else {
            region.parse().context("parse S3 region")?
        };

        let credentials = Credentials::new(Some(access_key), Some(secret_key), None, None, None)
            .context("create S3 credentials")?;

        let mut bucket =
            Bucket::new(bucket_name, region, credentials).context("create S3 bucket handle")?;

        if use_path_style {
            bucket = bucket.with_path_style();
        }

        Ok(Self {
            bucket,
            prefix: String::new(),
        })
    }

    pub fn with_prefix(mut self, prefix: &str) -> Self {
        self.prefix = prefix.trim_end_matches('/').to_string();
        self
    }

    fn key(&self, backup_id: &str, file: &str) -> String {
        if self.prefix.is_empty() {
            format!("{}/{}", backup_id, file)
        } else {
            format!("{}/{}/{}", self.prefix, backup_id, file)
        }
    }
}

#[async_trait]
impl BackupTarget for S3Target {
    async fn write_manifest(&self, backup_id: &str, manifest: &Manifest) -> Result<()> {
        let json = manifest.to_json()?;
        let key = self.key(backup_id, "manifest.json");
        self.bucket
            .put_object(&key, json.as_bytes())
            .await
            .context("put manifest to S3")?;
        Ok(())
    }

    async fn write_data(&self, backup_id: &str, data: &[u8]) -> Result<u64> {
        let key = self.key(backup_id, "data.qvbk");
        self.bucket
            .put_object(&key, data)
            .await
            .context("put data to S3")?;
        Ok(data.len() as u64)
    }

    async fn write_bitmap(&self, backup_id: &str, bitmap: &[u8]) -> Result<()> {
        let key = self.key(backup_id, "blocks.bitmap");
        self.bucket
            .put_object(&key, bitmap)
            .await
            .context("put bitmap to S3")?;
        Ok(())
    }

    async fn read_manifest(&self, backup_id: &str) -> Result<Manifest> {
        let key = self.key(backup_id, "manifest.json");
        let response = self
            .bucket
            .get_object(&key)
            .await
            .context("get manifest from S3")?;
        let data = String::from_utf8(response.to_vec())?;
        Manifest::from_json(&data)
    }

    async fn read_data(&self, backup_id: &str) -> Result<Vec<u8>> {
        let key = self.key(backup_id, "data.qvbk");
        let response = self
            .bucket
            .get_object(&key)
            .await
            .context("get data from S3")?;
        Ok(response.to_vec())
    }

    async fn read_bitmap(&self, backup_id: &str) -> Result<Vec<u8>> {
        let key = self.key(backup_id, "blocks.bitmap");
        let response = self
            .bucket
            .get_object(&key)
            .await
            .context("get bitmap from S3")?;
        Ok(response.to_vec())
    }

    async fn list_backups(&self, vm_id: &str) -> Result<Vec<ManifestSummary>> {
        let prefix = if self.prefix.is_empty() {
            String::new()
        } else {
            format!("{}/", self.prefix)
        };

        let results = self
            .bucket
            .list(prefix, Some("/".to_string()))
            .await
            .context("list S3 objects")?;

        let mut summaries = Vec::new();
        for result in &results {
            // rust-s3 >= 0.37: common_prefixes is Option<Vec<_>>, prefix is String.
            for prefix in result.common_prefixes.iter().flatten() {
                let p = &prefix.prefix;
                let backup_id = p.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                if let Ok(manifest) = self.read_manifest(backup_id).await {
                    if manifest.vm_id == vm_id {
                        summaries.push(ManifestSummary {
                            backup_id: manifest.backup_id.to_string(),
                            vm_id: manifest.vm_id.clone(),
                            backup_type: format!("{:?}", manifest.backup_type),
                            generation: manifest.generation,
                            timestamp: manifest.timestamp,
                            size_bytes: manifest.size_bytes,
                        });
                    }
                }
            }
        }

        summaries.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        Ok(summaries)
    }

    async fn delete_backup(&self, backup_id: &str) -> Result<()> {
        let files = ["manifest.json", "data.qvbk", "blocks.bitmap"];
        for file in &files {
            let key = self.key(backup_id, file);
            let _ = self.bucket.delete_object(&key).await;
        }
        Ok(())
    }

    async fn set_immutable(&self, backup_id: &str, until: DateTime<Utc>) -> Result<()> {
        tracing::info!(
            "S3 Object Lock retention for {} until {} — requires bucket-level Object Lock config",
            backup_id,
            until
        );
        Ok(())
    }
}
