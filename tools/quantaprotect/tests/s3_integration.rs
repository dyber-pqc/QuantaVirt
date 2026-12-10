// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// End-to-end test of the S3 target against a real S3 API (Versity Gateway in CI; any S3 server works):
// backup -> list (paginated) -> restore -> verify bytes -> retention delete.
//
// Needs the `s3` feature and a reachable endpoint; skipped otherwise:
//
//   QP_S3_ENDPOINT=http://127.0.0.1:9000 \
//   QP_S3_ACCESS_KEY=minioadmin QP_S3_SECRET_KEY=minioadmin \
//   cargo test -p quantaprotect --features s3 --test s3_integration -- --nocapture
//
// Optional: QP_S3_BUCKET (default "quantaprotect-it"), QP_S3_REGION
// (default "us-east-1"). Set QP_S3_REQUIRED=1 to fail instead of skipping
// when QP_S3_ENDPOINT is missing (CI does).

#![cfg(feature = "s3")]

use anyhow::{Context, Result};
use quantaprotect::cbt::bitmap::BlockBitmap;
use quantaprotect::engine::BackupJob;
use quantaprotect::manifest::BackupType;
use quantaprotect::schedule::retention::RetentionPolicy;
use quantaprotect::schedule::runner::{
    load_manifests, restore_backup, run_backup, DiskImage, RunOptions,
};
use quantaprotect::target::s3::S3Target;
use quantaprotect::target::{self, BackupTarget, TargetConfig};
use rand::RngCore;

struct Env {
    endpoint: String,
    access: String,
    secret: String,
    bucket: String,
    region: String,
}

fn env() -> Option<Env> {
    let endpoint = match std::env::var("QP_S3_ENDPOINT") {
        Ok(e) if !e.is_empty() => e,
        _ => {
            if std::env::var("QP_S3_REQUIRED").is_ok_and(|v| v == "1") {
                panic!("QP_S3_REQUIRED=1 but QP_S3_ENDPOINT is not set");
            }
            eprintln!("QP_S3_ENDPOINT not set; skipping S3 integration test");
            return None;
        }
    };
    let var = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
    Some(Env {
        endpoint,
        access: var("QP_S3_ACCESS_KEY", "minioadmin"),
        secret: var("QP_S3_SECRET_KEY", "minioadmin"),
        bucket: var("QP_S3_BUCKET", "quantaprotect-it"),
        region: var("QP_S3_REGION", "us-east-1"),
    })
}

async fn s3_target(e: &Env, prefix: &str) -> Result<S3Target> {
    let t = S3Target::new(
        &e.bucket,
        &e.region,
        Some(&e.endpoint),
        &e.access,
        &e.secret,
        true,
    )
    .await?
    .with_prefix(prefix)
    // Force several list pages even for a handful of backups.
    .with_list_page_size(1);
    t.ensure_bucket().await?;
    Ok(t)
}

const BLOCK: u32 = 65536;
// 20 MiB of random data: incompressible, so the stored object is above the
// 8 MiB multipart threshold and goes up as a multipart upload.
const DISK: usize = 20 * 1024 * 1024;

#[tokio::test]
async fn s3_backup_list_restore_retention_roundtrip() -> Result<()> {
    let Some(e) = env() else { return Ok(()) };
    std::env::set_var("QUANTAPROTECT_BACKUP_KEY", "s3-integration-test-key");
    let prefix = format!("it-{}", uuid::Uuid::new_v4());
    let t = s3_target(&e, &prefix).await?;
    let vm = "vm-s3";

    let mut disk = vec![0u8; DISK];
    rand::thread_rng().fill_bytes(&mut disk);
    let opts = |retention: Option<RetentionPolicy>, force_full: bool| RunOptions {
        encrypt: true,
        compress: true,
        full_interval_days: 7,
        force_full,
        retention,
    };
    let mut generation = 1u64;
    let mut bitmap = |dirty: &[u64]| {
        let mut b = BlockBitmap::new(DISK as u64, BLOCK);
        b.generation = generation;
        generation += 1;
        for d in dirty {
            b.set(*d);
        }
        b
    };

    // 1. Full backup (multipart upload).
    let bm = bitmap(&[]);
    let mut job = BackupJob::new(vm, "S3VM", "s3");
    let full = run_backup(
        &t,
        vm,
        "S3VM",
        DiskImage {
            data: &disk,
            cbt: Some(&bm),
        },
        &opts(None, false),
        &mut job,
    )
    .await
    .context("full backup to S3")?
    .manifest;
    assert_eq!(full.backup_type, BackupType::Full);
    assert!(
        full.size_bytes > 8 * 1024 * 1024,
        "data object must exceed the multipart threshold"
    );
    let disk_full = disk.clone();

    // 2. Two incrementals.
    let mut snapshots = vec![(full.clone(), disk_full)];
    for (i, byte) in [0x11u8, 0x22].into_iter().enumerate() {
        let blk = 3 + i * 7;
        disk[blk * BLOCK as usize..(blk + 1) * BLOCK as usize].fill(byte);
        let bm = bitmap(&[blk as u64]);
        let mut job = BackupJob::new(vm, "S3VM", "s3");
        let m = run_backup(
            &t,
            vm,
            "S3VM",
            DiskImage {
                data: &disk,
                cbt: Some(&bm),
            },
            &opts(None, false),
            &mut job,
        )
        .await?
        .manifest;
        assert_eq!(m.backup_type, BackupType::Incremental);
        snapshots.push((m, disk.clone()));
    }

    // 3. List: three backups, found through paginated listing.
    let listed = t.list_backups(vm).await?;
    assert_eq!(listed.len(), 3, "listed: {:?}", listed);
    assert!(t.list_backups("some-other-vm").await?.is_empty());

    // 4. Restore every point and compare bytes.
    for (m, expected) in &snapshots {
        let restored = restore_backup(&t, vm, m.backup_id).await?;
        assert!(
            restored == *expected,
            "restored bytes differ for {}",
            m.backup_id
        );
    }

    // 5. New full + incremental with keep-last-2 retention: the old chain
    //    (full + 2 incrementals) is deleted from the bucket, children first.
    let bm = bitmap(&[]);
    let mut job = BackupJob::new(vm, "S3VM", "s3");
    let keep2 = RetentionPolicy {
        max_count: Some(2),
        max_age_days: None,
        keep_daily: None,
        keep_weekly: None,
        keep_monthly: None,
    };
    let f2 = run_backup(
        &t,
        vm,
        "S3VM",
        DiskImage {
            data: &disk,
            cbt: Some(&bm),
        },
        &opts(Some(keep2.clone()), true),
        &mut job,
    )
    .await?;
    assert_eq!(f2.backup_type(), BackupType::Full);
    let r = f2
        .retention
        .expect("retention ran")
        .map_err(anyhow::Error::msg)?;
    assert!(
        r.deleted.is_empty(),
        "the old chain is still needed by a kept incremental"
    );

    disk[0..BLOCK as usize].fill(0x33);
    let bm = bitmap(&[0]);
    let mut job = BackupJob::new(vm, "S3VM", "s3");
    let i3 = run_backup(
        &t,
        vm,
        "S3VM",
        DiskImage {
            data: &disk,
            cbt: Some(&bm),
        },
        &opts(Some(keep2), false),
        &mut job,
    )
    .await?;
    assert_eq!(i3.backup_type(), BackupType::Incremental);
    let r = i3
        .retention
        .expect("retention ran")
        .map_err(anyhow::Error::msg)?;
    let expected_deleted: Vec<_> = snapshots.iter().rev().map(|(m, _)| m.backup_id).collect();
    assert_eq!(r.deleted, expected_deleted);
    assert!(r.failed.is_empty());

    let left: Vec<_> = load_manifests(&t, vm)
        .await?
        .iter()
        .map(|m| m.backup_id)
        .collect();
    assert_eq!(left, vec![f2.manifest.backup_id, i3.manifest.backup_id]);
    for (m, _) in &snapshots {
        let id = m.backup_id.to_string();
        assert!(
            t.read_manifest(&id).await.is_err(),
            "manifest of {} still present",
            id
        );
        assert!(
            t.read_data(&id).await.is_err(),
            "data of {} still present",
            id
        );
    }
    assert_eq!(restore_backup(&t, vm, i3.manifest.backup_id).await?, disk);

    // Deleting something already gone is not an error.
    t.delete_backup(&snapshots[0].0.backup_id.to_string())
        .await?;

    // Clean up the run's prefix.
    t.delete_backup(&i3.manifest.backup_id.to_string()).await?;
    t.delete_backup(&f2.manifest.backup_id.to_string()).await?;
    assert!(t.list_backups(vm).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn s3_errors_are_reported_not_swallowed() -> Result<()> {
    let Some(e) = env() else { return Ok(()) };
    let prefix = format!("it-{}", uuid::Uuid::new_v4());
    let t = s3_target(&e, &prefix).await?;

    // Missing objects are errors, not empty successes.
    let missing = uuid::Uuid::new_v4().to_string();
    assert!(t.read_manifest(&missing).await.is_err());
    assert!(t.read_data(&missing).await.is_err());

    // Bad credentials fail writes and lists instead of "succeeding".
    let cfg = TargetConfig::S3 {
        bucket: e.bucket.clone(),
        endpoint: Some(e.endpoint.clone()),
        region: e.region.clone(),
        access_key_id: "not-a-key".into(),
        secret_access_key: "not-a-secret".into(),
        use_path_style: true,
        prefix: Some(prefix),
    };
    let bad = target::open(&cfg).await?;
    assert!(bad.write_data("x", b"hello").await.is_err());
    assert!(bad.list_backups("vm").await.is_err());
    Ok(())
}
