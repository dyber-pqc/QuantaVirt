// ===========================================================================
// QuantaCenter — QuantaProtect restore and verification
// File: tools/quantacenter/src/backup_scheduler/restore.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// A backup is restored in two steps:
//
// 1. Rebuild the disk from the backup's chain on its target: read the
//    manifests from the backup back to its full (each must belong to the
//    same VM and name itself correctly), then let quantaprotect's restore
//    engine apply the full and every incremental. The engine authenticates
//    each manifest (MAC, key from QUANTAPROTECT_BACKUP_KEY), decrypts, and
//    fails closed when a block's data does not match the manifest's
//    SHA3-256. Verification is this step alone, with the result thrown away.
// 2. Send the image to the VM's host agent (PUT .../disks/:disk/restore)
//    with its SHA-256. The agent writes it into a new image (encrypted with
//    the VM's own passphrase when its disk is encrypted) and swaps it in
//    only if every byte arrived and the checksum matches; the VM must be
//    stopped and cannot start meanwhile.
//
// The image is held in memory, as a backup's capture is.

use super::open_target;
use crate::agent::client::AgentHttp;
use crate::db::backups::BackupRecord;
use crate::db::vms::Vm;
use crate::db::Database;
use anyhow::{bail, Context, Result};
use quantaprotect::engine::restore::RestoreEngine;
use quantaprotect::manifest::{BackupType, Manifest};
use quantaprotect::target::BackupTarget;
use sha2::{Digest, Sha256};
use std::time::Duration;
use zeroize::Zeroizing;

/// Longest chain followed (guards against a cyclic parent link).
const MAX_CHAIN: usize = 10_000;

/// Header carrying the image's SHA-256 (the agent's restore endpoint).
pub const SHA256_HEADER: &str = "x-quantavirt-content-sha256";

/// The manifests of backup `manifest_id`'s chain, full first.
pub async fn load_chain(
    target: &dyn BackupTarget,
    manifest_id: &str,
    vm_id: &str,
) -> Result<Vec<Manifest>> {
    let mut chain = Vec::new();
    let mut id = manifest_id.to_string();
    loop {
        if chain.len() >= MAX_CHAIN {
            bail!(
                "backup chain of {} is longer than {}",
                manifest_id,
                MAX_CHAIN
            );
        }
        let m = target
            .read_manifest(&id)
            .await
            .with_context(|| format!("read manifest of backup {}", id))?;
        check_link(&m, &id, vm_id)?;
        let parent = m.parent_id;
        let full = m.backup_type == BackupType::Full;
        chain.push(m);
        if full {
            break;
        }
        id = parent
            .with_context(|| format!("incremental backup {} has no parent", id))?
            .to_string();
    }
    chain.reverse();
    Ok(chain)
}

/// A manifest read as `id` must be that backup, of `vm_id`.
pub fn check_link(m: &Manifest, id: &str, vm_id: &str) -> Result<()> {
    if m.backup_id.to_string() != id {
        bail!(
            "the manifest stored as backup {} describes backup {}",
            id,
            m.backup_id
        );
    }
    if m.vm_id != vm_id {
        bail!(
            "backup {} belongs to VM {}, not {}: refusing to use it",
            id,
            m.vm_id,
            vm_id
        );
    }
    Ok(())
}

/// The target a backup was written to.
async fn target_id_of(db: &Database, b: &BackupRecord) -> Result<String> {
    if let Some(t) = &b.target_id {
        return Ok(t.clone());
    }
    let policy = b
        .policy_id
        .as_deref()
        .context("backup has neither a target nor a policy")?;
    Ok(db
        .get_protection_policy(policy)
        .await
        .context("load protection policy")?
        .target_id)
}

/// Rebuild a completed backup's disk image, checking every layer.
pub async fn rebuild_disk(
    db: &Database,
    vault_key: Option<&Zeroizing<[u8; 32]>>,
    b: &BackupRecord,
) -> Result<Vec<u8>> {
    if b.state != "completed" {
        bail!("backup {} is {}, not completed", b.id, b.state);
    }
    let manifest_id = b
        .manifest_key
        .as_deref()
        .with_context(|| format!("backup {} has no manifest", b.id))?;
    let target_id = target_id_of(db, b).await?;
    let target = open_target(db, vault_key, &target_id).await?;
    let chain = load_chain(target.as_ref(), manifest_id, &b.vm_id).await?;
    let refs: Vec<&Manifest> = chain.iter().collect();
    let disk = RestoreEngine::new(true, true)
        .restore_chain(&refs, target.as_ref())
        .await
        .context("rebuild the disk from the backup chain")?;
    let want = chain.last().map(|m| m.disk_size_bytes).unwrap_or(0);
    if disk.len() as u64 != want {
        bail!(
            "rebuilt disk is {} bytes, the backup says {}",
            disk.len(),
            want
        );
    }
    Ok(disk)
}

/// What the agent reports after a restore.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct AgentRestoreReport {
    pub size: u64,
    pub bytes_written: u64,
    pub sha256: String,
    #[serde(default)]
    pub encrypted: bool,
}

/// One entry of the agent's `GET /api/v1/vms/:id/disks`.
#[derive(serde::Deserialize)]
struct AgentDisk {
    name: String,
}

/// Hand `image` to the VM's host agent, which replaces the VM's disk.
pub async fn send_to_agent(
    http: &AgentHttp,
    db: &Database,
    vm: &Vm,
    image: Vec<u8>,
    timeout: Duration,
) -> Result<AgentRestoreReport> {
    let host_id = vm
        .host_id
        .as_deref()
        .context("VM is not placed on a host")?;
    let host = db.get_host(host_id).await.context("load VM host")?;
    let base = host.address.trim_end_matches('/').to_string();

    let list_url = format!("{}/api/v1/vms/{}/disks", base, vm.id);
    let resp = http
        .get(&list_url)
        .send()
        .await
        .with_context(|| format!("list disks on host agent at {}", base))?;
    if !resp.status().is_success() {
        bail!("GET {} returned {}", list_url, resp.status());
    }
    let disks: Vec<AgentDisk> = resp.json().await.context("parse agent disk list")?;
    // Backups are of the VM's first disk; restore onto the same one.
    let disk = disks
        .first()
        .context("the host agent reports no disk for this VM")?;

    let sha = hex::encode(Sha256::digest(&image));
    let url = format!("{}/api/v1/vms/{}/disks/{}/restore", base, vm.id, disk.name);
    let resp = http
        .put(&url)
        .timeout(timeout)
        .header(SHA256_HEADER, &sha)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(image)
        .send()
        .await
        .with_context(|| format!("send the disk image to the host agent at {}", base))?;
    let status = resp.status();
    if !status.is_success() {
        let msg = resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v["error"].as_str().map(String::from))
            .unwrap_or_default();
        if status == reqwest::StatusCode::NOT_FOUND && msg.is_empty() {
            bail!(
                "host agent at {} does not support disk restores (upgrade it)",
                base
            );
        }
        bail!("the host agent refused the restore ({}): {}", status, msg);
    }
    let report: AgentRestoreReport = resp.json().await.context("parse agent restore report")?;
    if report.sha256 != sha {
        bail!("the host agent restored an image with another checksum");
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use quantaprotect::target::local::LocalTarget;

    fn manifest(id: uuid::Uuid, vm: &str, ty: BackupType, parent: Option<uuid::Uuid>) -> Manifest {
        let mut m = Manifest::new_full(vm, "vm", 65536, 4096);
        m.backup_type = ty;
        m.backup_id = id;
        m.parent_id = parent;
        m
    }

    #[tokio::test]
    async fn chains_are_followed_to_the_full_and_stay_on_one_vm() {
        let dir = std::env::temp_dir().join(format!("qc-restore-chain-{}", uuid::Uuid::new_v4()));
        let t = LocalTarget::new(&dir);
        let (f, i1, i2) = (
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
        );
        t.write_manifest(&f.to_string(), &manifest(f, "vm-a", BackupType::Full, None))
            .await
            .unwrap();
        t.write_manifest(
            &i1.to_string(),
            &manifest(i1, "vm-a", BackupType::Incremental, Some(f)),
        )
        .await
        .unwrap();
        t.write_manifest(
            &i2.to_string(),
            &manifest(i2, "vm-a", BackupType::Incremental, Some(i1)),
        )
        .await
        .unwrap();

        let chain = load_chain(&t, &i2.to_string(), "vm-a").await.unwrap();
        let ids: Vec<_> = chain.iter().map(|m| m.backup_id).collect();
        assert_eq!(ids, vec![f, i1, i2]);

        // Another VM's chain is refused.
        let err = load_chain(&t, &i2.to_string(), "vm-b").await.unwrap_err();
        assert!(err.to_string().contains("belongs to VM vm-a"), "{err:#}");

        // A manifest stored under another backup's id is refused.
        let x = uuid::Uuid::new_v4();
        t.write_manifest(
            &x.to_string(),
            &manifest(i1, "vm-a", BackupType::Incremental, Some(f)),
        )
        .await
        .unwrap();
        let err = load_chain(&t, &x.to_string(), "vm-a").await.unwrap_err();
        assert!(err.to_string().contains("describes backup"), "{err:#}");

        // An incremental whose parent is gone.
        let orphan = uuid::Uuid::new_v4();
        t.write_manifest(
            &orphan.to_string(),
            &manifest(
                orphan,
                "vm-a",
                BackupType::Incremental,
                Some(uuid::Uuid::new_v4()),
            ),
        )
        .await
        .unwrap();
        assert!(load_chain(&t, &orphan.to_string(), "vm-a").await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
