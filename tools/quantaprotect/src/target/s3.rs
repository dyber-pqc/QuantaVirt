// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// S3-compatible object store backup target. Works with AWS S3,
// MinIO, Ceph RGW, and other S3-compatible stores.
//
// Layout: {prefix}/{backup_id}/{manifest.json,data.qvbk,blocks.bitmap}
//
// rust-s3 is built without its `fail-on-err` feature, so an HTTP error
// (403, 404, 5xx) comes back as an `Ok` response carrying the error status.
// Every call here checks the status itself so failures are never mistaken
// for success.

use super::{BackupTarget, ManifestSummary};
use crate::manifest::Manifest;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use s3::creds::Credentials;
use s3::{Bucket, BucketConfiguration, Region};

const MANIFEST: &str = "manifest.json";
const DATA: &str = "data.qvbk";
const BITMAP: &str = "blocks.bitmap";

pub struct S3Target {
    bucket: Box<Bucket>,
    prefix: String,
    list_page_size: Option<usize>,
}

fn check(status: u16, what: &str, key: &str, body: &[u8]) -> Result<()> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let snippet: String = String::from_utf8_lossy(body).chars().take(300).collect();
    bail!(
        "S3 {} of {:?} failed with HTTP {}: {}",
        what,
        key,
        status,
        snippet
    )
}

/// The LocationConstraint to create a bucket with: none for us-east-1 (S3
/// requires it to be absent there) or an unnamed region, else the region.
fn location_constraint(region: &Region) -> Option<Region> {
    let name = match region {
        Region::Custom { region, .. } => region.as_str(),
        Region::UsEast1 => return None,
        other => return Some(other.clone()),
    };
    if name.is_empty() || name == "us-east-1" {
        None
    } else {
        Some(region.clone())
    }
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
                endpoint: ep.trim_end_matches('/').to_string(),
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
            list_page_size: None,
        })
    }

    pub fn with_prefix(mut self, prefix: &str) -> Self {
        self.prefix = prefix.trim_matches('/').to_string();
        self
    }

    /// Ask for at most `n` entries per list request (default: the server's,
    /// 1000 on S3). Listing follows continuation tokens either way; a small
    /// page size is mainly useful to exercise that.
    pub fn with_list_page_size(mut self, n: usize) -> Self {
        self.list_page_size = Some(n.max(1));
        self
    }

    /// Create the bucket if it does not exist yet. An existing bucket owned
    /// by these credentials is not an error.
    pub async fn ensure_bucket(&self) -> Result<()> {
        use s3::command::Command;
        use s3::request::{tokio_backend::ReqwestRequest, Request};

        let name = self.bucket.name();
        // Not Bucket::create: it always sends the region as a
        // LocationConstraint unless the region is the built-in UsEast1, so a
        // custom endpoint with region "us-east-1" sends
        // <LocationConstraint>us-east-1</LocationConstraint>, which AWS (and
        // S3 servers that follow it) refuse with InvalidLocationConstraint.
        let mut config = BucketConfiguration::default();
        if let Some(region) = location_constraint(&self.bucket.region()) {
            config.set_region(region);
        }
        let request = ReqwestRequest::new(&self.bucket, "", Command::CreateBucket { config })
            .await
            .context("create S3 bucket")?;
        let resp = request
            .response_data(false)
            .await
            .context("create S3 bucket")?;
        let text = String::from_utf8_lossy(resp.as_slice());
        match resp.status_code() {
            200..=299 => Ok(()),
            409 if text.contains("BucketAlreadyOwnedByYou") => Ok(()),
            // Some servers (Versity Gateway, Ceph RGW, and any server when two
            // creates race) answer BucketAlreadyExists even for our own
            // bucket. It is ours if it is in our own bucket list.
            409 if text.contains("BucketAlreadyExists") => {
                if self.bucket.exists().await.context("list S3 buckets")? {
                    Ok(())
                } else {
                    bail!("S3 bucket {:?} exists and belongs to another account", name)
                }
            }
            code => bail!(
                "S3 create bucket {:?} failed with HTTP {}: {}",
                name,
                code,
                text.chars().take(300).collect::<String>()
            ),
        }
    }

    fn root(&self) -> String {
        if self.prefix.is_empty() {
            String::new()
        } else {
            format!("{}/", self.prefix)
        }
    }

    fn key(&self, backup_id: &str, file: &str) -> String {
        format!("{}{}/{}", self.root(), backup_id, file)
    }

    async fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        // put_object_stream uploads objects of 8 MiB and more as multipart
        // uploads (8 MiB parts, a few in flight) and smaller ones with a
        // single PUT, checking the status of every request. A single PUT is
        // capped at 5 GiB by S3, so disk-sized data must go this way.
        let mut reader = data;
        let resp = self
            .bucket
            .put_object_stream(&mut reader, key)
            .await
            .with_context(|| format!("S3 upload of {:?}", key))?;
        check(resp.status_code(), "upload", key, &[])?;
        if resp.uploaded_bytes() != data.len() {
            bail!(
                "S3 upload of {:?} sent {} of {} bytes",
                key,
                resp.uploaded_bytes(),
                data.len()
            );
        }
        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>> {
        let resp = self
            .bucket
            .get_object(key)
            .await
            .with_context(|| format!("S3 download of {:?}", key))?;
        check(resp.status_code(), "download", key, resp.as_slice())?;
        Ok(resp.to_vec())
    }

    /// List one level below `prefix`, following continuation tokens across
    /// pages. Returns (object keys, common prefixes).
    async fn list_all(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let mut keys = Vec::new();
        let mut prefixes = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let (page, status) = self
                .bucket
                .list_page(
                    prefix.to_string(),
                    delimiter.map(str::to_string),
                    token.take(),
                    None,
                    self.list_page_size,
                )
                .await
                .with_context(|| format!("S3 list of {:?}", prefix))?;
            check(status, "list", prefix, &[])?;
            keys.extend(page.contents.into_iter().map(|o| o.key));
            prefixes.extend(page.common_prefixes.into_iter().flatten().map(|p| p.prefix));
            match page.next_continuation_token {
                Some(t) if page.is_truncated => token = Some(t),
                _ => break,
            }
        }
        Ok((keys, prefixes))
    }
}

#[async_trait]
impl BackupTarget for S3Target {
    async fn write_manifest(&self, backup_id: &str, manifest: &Manifest) -> Result<()> {
        let json = manifest.to_json()?;
        self.put(&self.key(backup_id, MANIFEST), json.as_bytes())
            .await
            .context("put manifest to S3")
    }

    async fn write_data(&self, backup_id: &str, data: &[u8]) -> Result<u64> {
        self.put(&self.key(backup_id, DATA), data)
            .await
            .context("put data to S3")?;
        Ok(data.len() as u64)
    }

    async fn write_bitmap(&self, backup_id: &str, bitmap: &[u8]) -> Result<()> {
        self.put(&self.key(backup_id, BITMAP), bitmap)
            .await
            .context("put bitmap to S3")
    }

    async fn read_manifest(&self, backup_id: &str) -> Result<Manifest> {
        let data = self
            .get(&self.key(backup_id, MANIFEST))
            .await
            .context("get manifest from S3")?;
        Manifest::from_json(&String::from_utf8(data)?)
    }

    async fn read_data(&self, backup_id: &str) -> Result<Vec<u8>> {
        self.get(&self.key(backup_id, DATA))
            .await
            .context("get data from S3")
    }

    async fn read_bitmap(&self, backup_id: &str) -> Result<Vec<u8>> {
        self.get(&self.key(backup_id, BITMAP))
            .await
            .context("get bitmap from S3")
    }

    async fn list_backups(&self, vm_id: &str) -> Result<Vec<ManifestSummary>> {
        let (_, prefixes) = self.list_all(&self.root(), Some("/")).await?;

        let mut summaries = Vec::new();
        for p in &prefixes {
            let backup_id = p.trim_end_matches('/').rsplit('/').next().unwrap_or("");
            if backup_id.is_empty() {
                continue;
            }
            // A prefix without a readable manifest is not a (complete) backup:
            // data is written before the manifest, and deleted before it.
            match self.read_manifest(backup_id).await {
                Ok(manifest) if manifest.vm_id == vm_id => summaries.push(ManifestSummary {
                    backup_id: manifest.backup_id.to_string(),
                    vm_id: manifest.vm_id.clone(),
                    backup_type: format!("{:?}", manifest.backup_type),
                    generation: manifest.generation,
                    timestamp: manifest.timestamp,
                    size_bytes: manifest.size_bytes,
                }),
                Ok(_) => {}
                Err(e) => tracing::debug!("skipping S3 prefix {:?}: {:#}", p, e),
            }
        }

        summaries.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        Ok(summaries)
    }

    async fn delete_backup(&self, backup_id: &str) -> Result<()> {
        if backup_id.is_empty() || backup_id.contains('/') {
            bail!("invalid backup id {:?}", backup_id);
        }
        let dir = format!("{}{}/", self.root(), backup_id);
        let (mut keys, _) = self.list_all(&dir, None).await?;
        // Delete the manifest last: until it is gone the backup is still
        // listed, so an interrupted delete is retried by the next run.
        let manifest_key = self.key(backup_id, MANIFEST);
        keys.sort_by_key(|k| *k == manifest_key);
        for key in &keys {
            let resp = self
                .bucket
                .delete_object(key)
                .await
                .with_context(|| format!("S3 delete of {:?}", key))?;
            // 404: already gone, which is what we want.
            if resp.status_code() != 404 {
                check(resp.status_code(), "delete", key, resp.as_slice())?;
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn custom(region: &str) -> Region {
        Region::Custom {
            region: region.to_string(),
            endpoint: "http://127.0.0.1:9000".to_string(),
        }
    }

    #[test]
    fn us_east_1_buckets_are_created_without_a_location_constraint() {
        assert_eq!(location_constraint(&Region::UsEast1), None);
        assert_eq!(location_constraint(&custom("us-east-1")), None);
        assert_eq!(location_constraint(&custom("")), None);
    }

    #[test]
    fn other_regions_keep_their_location_constraint() {
        assert_eq!(location_constraint(&Region::EuWest1), Some(Region::EuWest1));
        assert_eq!(
            location_constraint(&custom("eu-central-1")),
            Some(custom("eu-central-1"))
        );
    }
}
