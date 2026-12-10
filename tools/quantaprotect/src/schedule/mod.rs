// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Protection-policy scheduling: when a policy's next backup is due, whether
// that backup should be full or incremental, and (in `runner`) running it
// and enforcing retention afterwards.

pub mod cron;
pub mod retention;
pub mod runner;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::cbt::bitmap::BlockBitmap;
use crate::manifest::chain::BackupChain;
use crate::manifest::{BackupType, Manifest};
use cron::CronSchedule;
use retention::RetentionPolicy;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionPolicy {
    pub id: String,
    pub name: String,
    pub target_id: String,
    pub schedule_cron: Option<String>,
    /// Delete backups older than this many days (0 = no age limit).
    pub retention_days: u32,
    /// Keep at most this many backups (0 = no count limit).
    pub retention_count: u32,
    /// Start a new full backup once the current chain's full is this many
    /// days old. 0 means every backup is a full backup.
    pub full_interval_days: u32,
    pub encryption: bool,
    pub compression: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

impl Default for ProtectionPolicy {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            target_id: String::new(),
            schedule_cron: None,
            retention_days: 30,
            retention_count: 10,
            full_interval_days: 7,
            encryption: true,
            compression: "lz4".into(),
            enabled: true,
            created_at: Utc::now(),
        }
    }
}

impl ProtectionPolicy {
    /// The policy's parsed schedule, `Ok(None)` when it has no schedule
    /// (manual backups only).
    pub fn schedule(&self) -> anyhow::Result<Option<CronSchedule>> {
        match self.schedule_cron.as_deref().map(str::trim) {
            None | Some("") => Ok(None),
            Some(expr) => CronSchedule::parse(expr).map(Some),
        }
    }

    /// Retention rules derived from the policy's count/age limits.
    pub fn retention(&self) -> RetentionPolicy {
        RetentionPolicy {
            max_count: (self.retention_count > 0).then_some(self.retention_count),
            max_age_days: (self.retention_days > 0).then_some(self.retention_days),
            keep_daily: None,
            keep_weekly: None,
            keep_monthly: None,
        }
    }

    /// Whether the policy's data is compressed (anything but "none").
    pub fn compress(&self) -> bool {
        !self.compression.eq_ignore_ascii_case("none")
    }
}

/// When the next scheduled backup is due.
///
/// The schedule is anchored to the last recorded run (`last_run`), so a
/// restarted scheduler picks up where it left off instead of counting from
/// process start. A VM that has never been backed up under the policy is
/// anchored to `anchor` (normally when the VM was assigned to the policy).
/// Slots missed while the scheduler was down collapse into a single run:
/// the returned time is the first slot after the last run, which is in the
/// past, so the backup is due immediately.
pub fn next_run(
    schedule: &CronSchedule,
    last_run: Option<DateTime<Utc>>,
    anchor: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    schedule.next_after(last_run.unwrap_or(anchor))
}

/// True when a backup is due at `now`.
pub fn is_due(
    schedule: &CronSchedule,
    last_run: Option<DateTime<Utc>>,
    anchor: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    next_run(schedule, last_run, anchor).is_some_and(|t| t <= now)
}

/// What kind of backup to take next, and why.
#[derive(Debug, Clone)]
pub enum BackupPlan {
    Full {
        reason: String,
    },
    Incremental {
        parent: Box<Manifest>,
        reason: String,
    },
}

impl BackupPlan {
    pub fn backup_type(&self) -> BackupType {
        match self {
            BackupPlan::Full { .. } => BackupType::Full,
            BackupPlan::Incremental { .. } => BackupType::Incremental,
        }
    }

    pub fn reason(&self) -> &str {
        match self {
            BackupPlan::Full { reason } | BackupPlan::Incremental { reason, .. } => reason,
        }
    }
}

/// Decide between a full and an incremental backup.
///
/// An incremental is taken only when all of these hold; otherwise a full:
/// - the caller did not force a full (`force_full`);
/// - the policy allows incrementals (`full_interval_days > 0`) and the
///   current chain's full backup is younger than `full_interval_days`;
/// - the newest existing backup restores cleanly, i.e. its parent links
///   reach a full backup with nothing missing;
/// - a CBT bitmap is available, covers the same disk geometry as that
///   newest backup, and is exactly the next CBT generation after it (so no
///   changed blocks were consumed by anyone else in between).
pub fn plan_backup(
    existing: &[Manifest],
    disk_size: u64,
    cbt: Option<&BlockBitmap>,
    full_interval_days: u32,
    force_full: bool,
    now: DateTime<Utc>,
) -> BackupPlan {
    let full = |reason: &str| BackupPlan::Full {
        reason: reason.to_string(),
    };
    if force_full {
        return full("full backup requested");
    }
    if full_interval_days == 0 {
        return full("policy takes full backups only");
    }
    let Some(latest) = existing.iter().max_by_key(|m| m.timestamp) else {
        return full("no existing backup chain");
    };

    let mut chain = BackupChain::new();
    for m in existing {
        chain.add(m.clone());
    }
    let restore_chain = match chain.chain_for_restore(latest.backup_id) {
        Ok(c) => c,
        Err(e) => return full(&format!("latest backup chain is broken: {e}")),
    };
    let chain_full = restore_chain[0];
    if now - chain_full.timestamp >= Duration::days(full_interval_days as i64) {
        return full(&format!(
            "chain's full backup is older than {} days",
            full_interval_days
        ));
    }

    let Some(bitmap) = cbt else {
        return full("no changed-block bitmap available");
    };
    if latest.disk_size_bytes != disk_size {
        return full("disk size changed since the last backup");
    }
    if bitmap.block_size != latest.blocks.block_size
        || bitmap.num_blocks != latest.blocks.total_blocks
    {
        return full("changed-block bitmap geometry does not match the chain");
    }
    if bitmap.generation != latest.generation + 1 {
        return full(&format!(
            "changed-block bitmap generation {} does not follow backup generation {}",
            bitmap.generation, latest.generation
        ));
    }

    BackupPlan::Incremental {
        parent: Box::new(latest.clone()),
        reason: format!(
            "valid chain ({} backups since full)",
            restore_chain.len() - 1
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(d: u32, h: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, d, h, 0, 0).unwrap()
    }

    #[test]
    fn next_run_anchors_on_last_run_not_now() {
        let s = CronSchedule::parse("0 2 * * *").unwrap();
        // Last ran Jan 3 02:00; the scheduler restarts Jan 5 12:00. The run
        // is due (missed slots collapse into one), not pushed to Jan 6.
        let next = next_run(&s, Some(at(3, 2)), at(1, 0)).unwrap();
        assert_eq!(next, at(4, 2));
        assert!(is_due(&s, Some(at(3, 2)), at(1, 0), at(5, 12)));
        // After that run is recorded, the next one is tomorrow.
        assert!(!is_due(&s, Some(at(5, 12)), at(1, 0), at(5, 13)));
        assert_eq!(next_run(&s, Some(at(5, 12)), at(1, 0)), Some(at(6, 2)));
        // Never run: anchored to assignment time.
        assert!(!is_due(&s, None, at(5, 3), at(5, 23)));
        assert!(is_due(&s, None, at(5, 3), at(6, 2)));
    }

    fn chain_of(n_inc: usize, full_at: DateTime<Utc>) -> Vec<Manifest> {
        let mut full = Manifest::new_full("vm", "vm", 64 * 4096, 4096);
        full.timestamp = full_at;
        let mut out = vec![full];
        for i in 0..n_inc {
            let parent = out.last().unwrap().clone();
            let mut inc = Manifest::new_incremental("vm", "vm", &parent, parent.generation + 1, 1);
            inc.timestamp = parent.timestamp + Duration::hours(1);
            let _ = i;
            out.push(inc);
        }
        out
    }

    fn bitmap(generation: u64) -> BlockBitmap {
        let mut b = BlockBitmap::new(64 * 4096, 4096);
        b.generation = generation;
        b.set(3);
        b
    }

    #[test]
    fn plan_prefers_incremental_on_valid_chain() {
        let chain = chain_of(2, at(1, 0));
        let p = plan_backup(&chain, 64 * 4096, Some(&bitmap(3)), 7, false, at(2, 0));
        match p {
            BackupPlan::Incremental { parent, .. } => {
                assert_eq!(parent.backup_id, chain[2].backup_id)
            }
            other => panic!("expected incremental, got {:?}", other),
        }
    }

    #[test]
    fn plan_falls_back_to_full() {
        let chain = chain_of(2, at(1, 0));
        let size = 64 * 4096;
        let bt = |p: BackupPlan| p.backup_type();
        assert_eq!(
            bt(plan_backup(&[], size, Some(&bitmap(1)), 7, false, at(2, 0))),
            BackupType::Full
        );
        assert_eq!(
            bt(plan_backup(
                &chain,
                size,
                Some(&bitmap(3)),
                7,
                true,
                at(2, 0)
            )),
            BackupType::Full
        );
        assert_eq!(
            bt(plan_backup(
                &chain,
                size,
                Some(&bitmap(3)),
                0,
                false,
                at(2, 0)
            )),
            BackupType::Full
        );
        // Full is too old.
        assert_eq!(
            bt(plan_backup(
                &chain,
                size,
                Some(&bitmap(3)),
                7,
                false,
                at(9, 0)
            )),
            BackupType::Full
        );
        // No CBT / skipped generation / resized disk.
        assert_eq!(
            bt(plan_backup(&chain, size, None, 7, false, at(2, 0))),
            BackupType::Full
        );
        assert_eq!(
            bt(plan_backup(
                &chain,
                size,
                Some(&bitmap(5)),
                7,
                false,
                at(2, 0)
            )),
            BackupType::Full
        );
        assert_eq!(
            bt(plan_backup(
                &chain,
                size * 2,
                Some(&bitmap(3)),
                7,
                false,
                at(2, 0)
            )),
            BackupType::Full
        );
        // Broken chain: the middle incremental is gone.
        let broken = vec![chain[0].clone(), chain[2].clone()];
        assert_eq!(
            bt(plan_backup(
                &broken,
                size,
                Some(&bitmap(3)),
                7,
                false,
                at(2, 0)
            )),
            BackupType::Full
        );
    }

    #[test]
    fn policy_conversions() {
        let p = ProtectionPolicy {
            retention_count: 0,
            retention_days: 14,
            schedule_cron: Some("  ".into()),
            compression: "none".into(),
            ..Default::default()
        };
        let r = p.retention();
        assert_eq!(r.max_count, None);
        assert_eq!(r.max_age_days, Some(14));
        assert!(p.schedule().unwrap().is_none());
        assert!(!p.compress());
        let bad = ProtectionPolicy {
            schedule_cron: Some("nope".into()),
            ..Default::default()
        };
        assert!(bad.schedule().is_err());
    }
}
