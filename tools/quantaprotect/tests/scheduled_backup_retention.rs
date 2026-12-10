// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// End-to-end tests of the protection runner against the local target:
// full -> incremental chain selection, restore of every point in a chain,
// and chain-safe retention that really deletes from the target.

use anyhow::Result;
use quantaprotect::cbt::bitmap::BlockBitmap;
use quantaprotect::engine::BackupJob;
use quantaprotect::manifest::BackupType;
use quantaprotect::schedule::retention::RetentionPolicy;
use quantaprotect::schedule::runner::{
    enforce_retention, load_manifests, restore_backup, run_backup, DiskImage, RunOptions,
};
use quantaprotect::target::local::LocalTarget;
use quantaprotect::target::BackupTarget;
use std::path::PathBuf;

const BLOCK: u32 = 4096;
const DISK: usize = 256 * 1024;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("quantaprotect-sched-it")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    // Deliberately not created: the first backup must cope with a target
    // directory that does not exist yet.
    dir
}

/// A disk plus a CBT tracker that mimics the hypervisor's: each capture
/// returns the blocks written since the previous capture.
struct FakeVm {
    disk: Vec<u8>,
    dirty: BlockBitmap,
    generation: u64,
}

impl FakeVm {
    fn new() -> Self {
        Self {
            disk: (0..DISK).map(|i| (i % 251) as u8).collect(),
            dirty: BlockBitmap::new(DISK as u64, BLOCK),
            generation: 0,
        }
    }
    fn write(&mut self, block: usize, byte: u8) {
        let off = block * BLOCK as usize;
        self.disk[off..off + BLOCK as usize].fill(byte);
        self.dirty.set(block as u64);
    }
    fn capture(&mut self) -> (Vec<u8>, BlockBitmap) {
        self.generation += 1;
        let mut bm = std::mem::replace(&mut self.dirty, BlockBitmap::new(DISK as u64, BLOCK));
        bm.generation = self.generation;
        (self.disk.clone(), bm)
    }
}

fn opts(retention: Option<RetentionPolicy>, force_full: bool) -> RunOptions {
    RunOptions {
        encrypt: true,
        compress: true,
        full_interval_days: 7,
        force_full,
        retention,
    }
}

fn keep_last(n: u32) -> RetentionPolicy {
    RetentionPolicy {
        max_count: Some(n),
        max_age_days: None,
        keep_daily: None,
        keep_weekly: None,
        keep_monthly: None,
    }
}

async fn backup(
    target: &LocalTarget,
    vm: &mut FakeVm,
    o: &RunOptions,
) -> Result<(quantaprotect::manifest::Manifest, Vec<u8>)> {
    let (data, bm) = vm.capture();
    let mut job = BackupJob::new("vm-s", "SchedVM", "local");
    let out = run_backup(
        target,
        "vm-s",
        "SchedVM",
        DiskImage {
            data: &data,
            cbt: Some(&bm),
        },
        o,
        &mut job,
    )
    .await?;
    if let Some(Err(e)) = &out.retention {
        panic!("retention failed: {e}");
    }
    Ok((out.manifest, data))
}

#[tokio::test]
async fn chain_selection_restore_and_chain_safe_retention() -> Result<()> {
    std::env::set_var("QUANTAPROTECT_BACKUP_KEY", "integration-test-backup-key");
    let target = LocalTarget::new(scratch("chain"));
    let mut vm = FakeVm::new();

    // First run: nothing on the target -> full.
    let (f1, d_f1) = backup(&target, &mut vm, &opts(None, false)).await?;
    assert_eq!(f1.backup_type, BackupType::Full);
    assert_eq!(f1.generation, 1, "full records the CBT generation");

    // Following runs: valid chain + CBT -> incrementals.
    let mut points = vec![(f1.clone(), d_f1)];
    for (i, byte) in [0xA1u8, 0xA2, 0xA3].into_iter().enumerate() {
        vm.write(i + 2, byte);
        let (m, d) = backup(&target, &mut vm, &opts(Some(keep_last(2)), false)).await?;
        assert_eq!(m.backup_type, BackupType::Incremental);
        assert_eq!(m.parent_id, Some(points.last().unwrap().0.backup_id));
        points.push((m, d));
    }

    // keep_last(2) selected only the two newest incrementals, but they need
    // the rest of the chain: nothing may have been deleted.
    assert_eq!(load_manifests(&target, "vm-s").await?.len(), 4);
    for (m, data) in &points {
        let restored = restore_backup(&target, "vm-s", m.backup_id).await?;
        assert_eq!(
            &restored, data,
            "restore of {:?} {}",
            m.backup_type, m.backup_id
        );
    }

    // A CBT generation gap (someone else consumed a bitmap) forces a full.
    vm.write(9, 0xB0);
    let _lost = vm.capture();
    vm.write(10, 0xB1);
    let (f2, d_f2) = backup(&target, &mut vm, &opts(Some(keep_last(2)), false)).await?;
    assert_eq!(f2.backup_type, BackupType::Full);

    // Retention ran after f2: newest two are f2 and the last incremental,
    // which still needs its chain -> still nothing deleted.
    assert_eq!(load_manifests(&target, "vm-s").await?.len(), 5);

    // One incremental on the new chain: now the old chain is unneeded.
    vm.write(11, 0xC0);
    let (i4, d_i4) = backup(&target, &mut vm, &opts(Some(keep_last(2)), false)).await?;
    assert_eq!(i4.backup_type, BackupType::Incremental);
    assert_eq!(i4.parent_id, Some(f2.backup_id));

    let left = load_manifests(&target, "vm-s").await?;
    let ids: Vec<_> = left.iter().map(|m| m.backup_id).collect();
    assert_eq!(ids, vec![f2.backup_id, i4.backup_id], "old chain deleted");
    for (m, _) in &points {
        assert!(target
            .read_manifest(&m.backup_id.to_string())
            .await
            .is_err());
        assert!(restore_backup(&target, "vm-s", m.backup_id).await.is_err());
    }
    assert_eq!(restore_backup(&target, "vm-s", f2.backup_id).await?, d_f2);
    assert_eq!(restore_backup(&target, "vm-s", i4.backup_id).await?, d_i4);
    Ok(())
}

#[tokio::test]
async fn forced_full_and_no_cbt_take_full_backups() -> Result<()> {
    // Same key as the other test: they run in parallel (see backup_restore.rs).
    std::env::set_var("QUANTAPROTECT_BACKUP_KEY", "integration-test-backup-key");
    let target = LocalTarget::new(scratch("forced"));
    let mut vm = FakeVm::new();
    let o = RunOptions {
        encrypt: false,
        compress: false,
        ..opts(None, false)
    };
    let (m1, _) = backup(&target, &mut vm, &o).await?;
    assert_eq!(m1.compression, "none");
    let (m2, _) = backup(
        &target,
        &mut vm,
        &RunOptions {
            force_full: true,
            ..o.clone()
        },
    )
    .await?;
    assert_eq!(m2.backup_type, BackupType::Full);

    // No CBT bitmap -> full, and it restores.
    let data = vm.disk.clone();
    let mut job = BackupJob::new("vm-s", "SchedVM", "local");
    let out = run_backup(
        &target,
        "vm-s",
        "SchedVM",
        DiskImage {
            data: &data,
            cbt: None,
        },
        &o,
        &mut job,
    )
    .await?;
    assert_eq!(out.backup_type(), BackupType::Full);
    assert_eq!(
        restore_backup(&target, "vm-s", out.manifest.backup_id).await?,
        data
    );

    // Policy with full_interval_days = 0 -> always full.
    let (m4, _) = backup(
        &target,
        &mut vm,
        &RunOptions {
            full_interval_days: 0,
            ..o
        },
    )
    .await?;
    assert_eq!(m4.backup_type, BackupType::Full);

    // Standalone retention: keep 1 -> the three older fulls go.
    let r = enforce_retention(&target, "vm-s", &keep_last(1), chrono::Utc::now()).await?;
    assert_eq!(r.deleted.len(), 3);
    assert!(r.failed.is_empty());
    assert_eq!(load_manifests(&target, "vm-s").await?.len(), 1);
    Ok(())
}
