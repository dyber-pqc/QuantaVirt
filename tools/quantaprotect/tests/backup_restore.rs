// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Integration tests for the QuantaProtect backup engine: end-to-end
// full and incremental backup -> restore round-trips against the local
// target, with and without encryption/compression.

use quantaprotect::cbt::bitmap::BlockBitmap;
use quantaprotect::engine::full::FullBackupEngine;
use quantaprotect::engine::incremental::IncrementalBackupEngine;
use quantaprotect::engine::restore::RestoreEngine;
use quantaprotect::engine::{BackupJob, JobState};
use quantaprotect::manifest::BackupType;
use quantaprotect::target::local::LocalTarget;

use anyhow::Result;
use std::path::PathBuf;

const BLOCK_SIZE: u32 = 4096;

/// Per-test scratch directory under the system temp dir. Cleared up front so
/// repeated runs start clean; each backup lives under its own UUID anyway.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("quantaprotect-it").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// A deterministic test disk filled with a recognizable pattern.
fn make_disk(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 251) as u8).collect()
}

#[tokio::test]
async fn full_backup_restore_plain() -> Result<()> {
    let dir = scratch("full_plain");
    let target = LocalTarget::new(&dir);
    let disk = make_disk(1024 * 1024); // 1 MiB

    let mut job = BackupJob::new("vm-1", "TestVM", "local-1");
    let engine = FullBackupEngine::new(BLOCK_SIZE, false, false);
    let manifest = engine
        .run(&disk, "vm-1", "TestVM", &target, &mut job)
        .await?;

    assert!(
        matches!(job.state, JobState::Completed),
        "job should complete"
    );
    assert!(matches!(manifest.backup_type, BackupType::Full));
    assert!(manifest.encryption.is_none());
    assert_eq!(manifest.disk_size_bytes, disk.len() as u64);

    // The manifest must be retrievable from the target and parse back.
    let backup_id = manifest.backup_id.to_string();
    let reread = target_read_manifest(&target, &backup_id).await?;
    assert_eq!(reread.backup_id, manifest.backup_id);

    let restore = RestoreEngine::new(false, false);
    let restored = restore.restore_chain(&[&manifest], &target).await?;
    assert_eq!(restored, disk, "restored disk must match the original");
    Ok(())
}

#[tokio::test]
async fn full_backup_restore_encrypted_compressed() -> Result<()> {
    // A backup key must be configured for encrypted backups (the DEK is
    // wrapped under it rather than stored in plaintext).
    std::env::set_var("QUANTAPROTECT_BACKUP_KEY", "integration-test-backup-key");

    let dir = scratch("full_enc_comp");
    let target = LocalTarget::new(&dir);
    let disk = make_disk(2 * 1024 * 1024); // 2 MiB

    let mut job = BackupJob::new("vm-2", "SecureVM", "local-1");
    let engine = FullBackupEngine::new(BLOCK_SIZE, true, true);
    let manifest = engine
        .run(&disk, "vm-2", "SecureVM", &target, &mut job)
        .await?;

    assert!(matches!(job.state, JobState::Completed));
    let enc = manifest
        .encryption
        .as_ref()
        .expect("encrypted backup must record encryption info");
    assert_eq!(enc.algorithm, "AES-256-GCM/KEK-wrap");
    // The stored key must be the wrapped blob (nonce+ct+tag = 60 bytes),
    // not a bare 32-byte DEK.
    assert!(
        enc.encapsulated_key.len() > 64,
        "data key must be wrapped, not stored in plaintext"
    );

    // The stored data must not equal the plaintext (it is encrypted).
    let stored = target_read_data(&target, &manifest.backup_id.to_string()).await?;
    assert_ne!(stored, disk, "stored backup data must be encrypted");

    let restore = RestoreEngine::new(true, true);
    let restored = restore.restore_chain(&[&manifest], &target).await?;
    assert_eq!(
        restored, disk,
        "decrypted+decompressed disk must match original"
    );
    Ok(())
}

#[tokio::test]
async fn incremental_backup_restore_chain() -> Result<()> {
    let dir = scratch("incremental");
    let target = LocalTarget::new(&dir);
    let mut disk = make_disk(1024 * 1024); // 1 MiB

    // Full baseline.
    let mut job_full = BackupJob::new("vm-3", "ChainVM", "local-1");
    let full_engine = FullBackupEngine::new(BLOCK_SIZE, false, false);
    let full = full_engine
        .run(&disk, "vm-3", "ChainVM", &target, &mut job_full)
        .await?;

    // Mutate two blocks and record them as dirty in a CBT bitmap.
    disk[BLOCK_SIZE as usize] = 0xBB; // block index 1
    disk[2 * BLOCK_SIZE as usize] = 0xCC; // block index 2
    let mut bitmap = BlockBitmap::new(disk.len() as u64, BLOCK_SIZE);
    bitmap.generation = 1;
    bitmap.set(1);
    bitmap.set(2);
    assert_eq!(bitmap.dirty_count(), 2);

    // Incremental against the full baseline.
    let mut job_inc = BackupJob::new("vm-3", "ChainVM", "local-1");
    let inc_engine = IncrementalBackupEngine::new(false, false);
    let inc = inc_engine
        .run(
            &disk,
            &bitmap,
            &full,
            "vm-3",
            "ChainVM",
            &target,
            &mut job_inc,
        )
        .await?;

    assert!(matches!(inc.backup_type, BackupType::Incremental));
    assert_eq!(inc.parent_id, Some(full.backup_id));

    // Restoring the full+incremental chain must reproduce the mutated disk.
    let restore = RestoreEngine::new(false, false);
    let restored = restore.restore_chain(&[&full, &inc], &target).await?;
    assert_eq!(restored, disk, "restored chain must match the mutated disk");
    Ok(())
}

// --- helpers that exercise the BackupTarget trait directly ------------------

async fn target_read_manifest(
    target: &LocalTarget,
    backup_id: &str,
) -> Result<quantaprotect::manifest::Manifest> {
    use quantaprotect::target::BackupTarget;
    Ok(target.read_manifest(backup_id).await?)
}

async fn target_read_data(target: &LocalTarget, backup_id: &str) -> Result<Vec<u8>> {
    use quantaprotect::target::BackupTarget;
    Ok(target.read_data(backup_id).await?)
}
