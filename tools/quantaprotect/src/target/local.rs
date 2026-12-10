// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Local/NFS filesystem backup target. Writes backups to a directory
// tree: {base_path}/{backup_id}/{manifest.json,data.qvbk,blocks.bitmap}

use super::{BackupTarget, ManifestSummary};
use crate::manifest::Manifest;
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::path::PathBuf;
use tokio::fs;

pub struct LocalTarget {
    base_path: PathBuf,
}

impl LocalTarget {
    pub fn new(base_path: impl Into<PathBuf>) -> Self {
        Self {
            base_path: base_path.into(),
        }
    }

    fn backup_dir(&self, backup_id: &str) -> PathBuf {
        self.base_path.join(backup_id)
    }

    fn manifest_path(&self, backup_id: &str) -> PathBuf {
        self.backup_dir(backup_id).join("manifest.json")
    }

    fn data_path(&self, backup_id: &str) -> PathBuf {
        self.backup_dir(backup_id).join("data.qvbk")
    }

    fn bitmap_path(&self, backup_id: &str) -> PathBuf {
        self.backup_dir(backup_id).join("blocks.bitmap")
    }
}

#[async_trait]
impl BackupTarget for LocalTarget {
    async fn write_manifest(&self, backup_id: &str, manifest: &Manifest) -> Result<()> {
        let dir = self.backup_dir(backup_id);
        fs::create_dir_all(&dir)
            .await
            .context("create backup dir")?;

        let json = manifest.to_json()?;
        let tmp = dir.join(".manifest.json.tmp");
        fs::write(&tmp, &json).await.context("write manifest tmp")?;
        fs::rename(&tmp, self.manifest_path(backup_id))
            .await
            .context("rename manifest")?;
        Ok(())
    }

    async fn write_data(&self, backup_id: &str, data: &[u8]) -> Result<u64> {
        let dir = self.backup_dir(backup_id);
        fs::create_dir_all(&dir)
            .await
            .context("create backup dir")?;

        let tmp = dir.join(".data.qvbk.tmp");
        fs::write(&tmp, data).await.context("write data tmp")?;
        fs::rename(&tmp, self.data_path(backup_id))
            .await
            .context("rename data")?;
        Ok(data.len() as u64)
    }

    async fn write_bitmap(&self, backup_id: &str, bitmap: &[u8]) -> Result<()> {
        let dir = self.backup_dir(backup_id);
        fs::create_dir_all(&dir)
            .await
            .context("create backup dir")?;

        fs::write(self.bitmap_path(backup_id), bitmap)
            .await
            .context("write bitmap")?;
        Ok(())
    }

    async fn read_manifest(&self, backup_id: &str) -> Result<Manifest> {
        let data = fs::read_to_string(self.manifest_path(backup_id))
            .await
            .context("read manifest")?;
        Manifest::from_json(&data)
    }

    async fn read_data(&self, backup_id: &str) -> Result<Vec<u8>> {
        fs::read(self.data_path(backup_id))
            .await
            .context("read data")
    }

    async fn read_bitmap(&self, backup_id: &str) -> Result<Vec<u8>> {
        fs::read(self.bitmap_path(backup_id))
            .await
            .context("read bitmap")
    }

    async fn list_backups(&self, vm_id: &str) -> Result<Vec<ManifestSummary>> {
        let mut results = Vec::new();
        // A target nothing has been written to yet holds no backups.
        let mut entries = match fs::read_dir(&self.base_path).await {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(results),
            Err(e) => return Err(e).context("list backup directory"),
        };

        while let Some(entry) = entries.next_entry().await? {
            let manifest_path = entry.path().join("manifest.json");
            if !manifest_path.exists() {
                continue;
            }
            if let Ok(data) = fs::read_to_string(&manifest_path).await {
                if let Ok(manifest) = Manifest::from_json(&data) {
                    if manifest.vm_id == vm_id {
                        results.push(ManifestSummary {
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

        results.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        Ok(results)
    }

    async fn delete_backup(&self, backup_id: &str) -> Result<()> {
        let dir = self.backup_dir(backup_id);
        if dir.exists() {
            fs::remove_dir_all(&dir)
                .await
                .context("delete backup dir")?;
        }
        Ok(())
    }

    async fn set_immutable(&self, _backup_id: &str, _until: DateTime<Utc>) -> Result<()> {
        tracing::warn!("immutability not supported for local targets");
        Ok(())
    }
}
