// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Backup retention policy enforcement. Supports:
// - Count-based: keep last N backups
// - Age-based: delete backups older than N days
// - GFS (Grandfather-Father-Son): keep daily/weekly/monthly
//
// Rules select which backups the policy wants to keep. Retention is
// chain-aware: every ancestor (parent, grandparent, ... back to the full) of
// a kept incremental is kept too, because the incremental cannot be restored
// without it. Only backups that no kept backup depends on are deleted.
//
// The newest backup is always kept, even if every rule would expire it, so a
// scheduler that has been failing for longer than `max_age_days` does not
// wipe the last good restore point.

use crate::manifest::{BackupType, Manifest};
use chrono::{DateTime, Datelike, Duration, Utc};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct RetentionPolicy {
    pub max_count: Option<u32>,
    pub max_age_days: Option<u32>,
    pub keep_daily: Option<u32>,
    pub keep_weekly: Option<u32>,
    pub keep_monthly: Option<u32>,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_count: Some(10),
            max_age_days: Some(30),
            keep_daily: None,
            keep_weekly: None,
            keep_monthly: None,
        }
    }
}

/// The outcome of evaluating a retention policy against one VM's backups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionPlan {
    /// Backups selected directly by the rules (plus the newest backup).
    pub keep: Vec<Uuid>,
    /// Backups the rules would expire but that a kept incremental depends on.
    pub kept_for_chain: Vec<Uuid>,
    /// Backups to delete, ordered so that children come before their
    /// parents. Deleting in this order never leaves an incremental whose
    /// parent is already gone if the process stops halfway.
    pub delete: Vec<Uuid>,
}

impl RetentionPolicy {
    pub fn gfs(daily: u32, weekly: u32, monthly: u32) -> Self {
        Self {
            max_count: None,
            max_age_days: None,
            keep_daily: Some(daily),
            keep_weekly: Some(weekly),
            keep_monthly: Some(monthly),
        }
    }

    /// IDs of the backups to delete, children before parents. See [`plan`].
    ///
    /// [`plan`]: RetentionPolicy::plan
    pub fn apply(&self, manifests: &[Manifest], now: DateTime<Utc>) -> Vec<Uuid> {
        self.plan(manifests, now).delete
    }

    /// Evaluate the policy against the backups of a single VM.
    ///
    /// A backup is selected for keeping when it passes every active rule:
    /// it is among the newest `max_count`, it is no older than
    /// `max_age_days`, and (if any GFS rule is set) it is the newest backup
    /// of one of the retained days/weeks/months. The newest backup is always
    /// selected. The selection is then closed over parent links.
    pub fn plan(&self, manifests: &[Manifest], now: DateTime<Utc>) -> RetentionPlan {
        let mut sorted: Vec<&Manifest> = manifests.iter().collect();
        // Newest first; ties broken by generation so a child sorts before
        // its parent even when both carry the same timestamp.
        sorted.sort_by(|a, b| {
            b.timestamp
                .cmp(&a.timestamp)
                .then(b.generation.cmp(&a.generation))
        });

        let gfs_keep: Option<HashSet<Uuid>> = if self.keep_daily.is_some()
            || self.keep_weekly.is_some()
            || self.keep_monthly.is_some()
        {
            Some(self.compute_gfs_keep(&sorted).into_iter().collect())
        } else {
            None
        };
        let cutoff = self
            .max_age_days
            .map(|days| now - Duration::days(days as i64));

        let mut selected: HashSet<Uuid> = HashSet::new();
        for (idx, m) in sorted.iter().enumerate() {
            let within_count = self.max_count.is_none_or(|n| idx < n as usize);
            let within_age = cutoff.is_none_or(|c| m.timestamp >= c);
            let within_gfs = gfs_keep.as_ref().is_none_or(|k| k.contains(&m.backup_id));
            if within_count && within_age && within_gfs {
                selected.insert(m.backup_id);
            }
        }
        if let Some(newest) = sorted.first() {
            selected.insert(newest.backup_id);
        }

        // Close the selection over parent links.
        let by_id: HashMap<Uuid, &Manifest> = sorted.iter().map(|m| (m.backup_id, *m)).collect();
        let mut needed: HashSet<Uuid> = selected.clone();
        for id in &selected {
            let mut cur = by_id.get(id).copied();
            while let Some(m) = cur {
                if m.backup_type == BackupType::Full {
                    break;
                }
                let Some(parent_id) = m.parent_id else { break };
                needed.insert(parent_id);
                cur = by_id.get(&parent_id).copied();
            }
        }

        let depth = |m: &Manifest| -> usize {
            let mut d = 0;
            let mut cur = m;
            let mut seen = HashSet::new();
            while cur.backup_type != BackupType::Full {
                let Some(p) = cur.parent_id.and_then(|p| by_id.get(&p)) else {
                    break;
                };
                if !seen.insert(p.backup_id) {
                    break; // defensive: malformed cyclic metadata
                }
                d += 1;
                cur = p;
            }
            d
        };

        let mut plan = RetentionPlan::default();
        let mut delete: Vec<(&Manifest, usize)> = Vec::new();
        for m in &sorted {
            if selected.contains(&m.backup_id) {
                plan.keep.push(m.backup_id);
            } else if needed.contains(&m.backup_id) {
                plan.kept_for_chain.push(m.backup_id);
            } else {
                delete.push((m, depth(m)));
            }
        }
        // Deepest chain members first, then newest first.
        delete.sort_by(|(a, da), (b, db)| {
            db.cmp(da)
                .then(b.timestamp.cmp(&a.timestamp))
                .then(b.generation.cmp(&a.generation))
        });
        plan.delete = delete.into_iter().map(|(m, _)| m.backup_id).collect();
        plan
    }

    fn compute_gfs_keep(&self, sorted: &[&Manifest]) -> Vec<Uuid> {
        let mut keep = Vec::new();

        if let Some(daily) = self.keep_daily {
            let mut days_seen = HashSet::new();
            for m in sorted {
                let day = m.timestamp.date_naive();
                if days_seen.len() < daily as usize && days_seen.insert(day) {
                    keep.push(m.backup_id);
                }
            }
        }

        if let Some(weekly) = self.keep_weekly {
            let mut weeks_seen = HashSet::new();
            for m in sorted {
                let week = m.timestamp.date_naive().iso_week();
                let key = (week.year(), week.week());
                if weeks_seen.len() < weekly as usize && weeks_seen.insert(key) {
                    keep.push(m.backup_id);
                }
            }
        }

        if let Some(monthly) = self.keep_monthly {
            let mut months_seen = HashSet::new();
            for m in sorted {
                let key = (m.timestamp.year(), m.timestamp.month());
                if months_seen.len() < monthly as usize && months_seen.insert(key) {
                    keep.push(m.backup_id);
                }
            }
        }

        keep.sort();
        keep.dedup();
        keep
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t(day: u32, hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, day, hour, 0, 0).unwrap()
    }

    fn full(at: DateTime<Utc>) -> Manifest {
        let mut m = Manifest::new_full("vm", "vm", 1 << 20, 4096);
        m.timestamp = at;
        m
    }

    fn inc(parent: &Manifest, at: DateTime<Utc>) -> Manifest {
        let mut m = Manifest::new_incremental("vm", "vm", parent, parent.generation + 1, 1);
        m.timestamp = at;
        m
    }

    fn count_only(n: u32) -> RetentionPolicy {
        RetentionPolicy {
            max_count: Some(n),
            max_age_days: None,
            keep_daily: None,
            keep_weekly: None,
            keep_monthly: None,
        }
    }

    /// Every incremental that survives must have its whole parent chain.
    fn assert_chain_safe(all: &[Manifest], deleted: &[Uuid]) {
        let deleted: HashSet<_> = deleted.iter().copied().collect();
        let by_id: HashMap<_, _> = all.iter().map(|m| (m.backup_id, m)).collect();
        for m in all.iter().filter(|m| !deleted.contains(&m.backup_id)) {
            let mut cur = m;
            while let Some(p) = cur.parent_id {
                assert!(
                    !deleted.contains(&p),
                    "kept backup {} depends on deleted {}",
                    m.backup_id,
                    p
                );
                match by_id.get(&p) {
                    Some(pm) => cur = pm,
                    None => break,
                }
            }
        }
    }

    #[test]
    fn count_rule_keeps_parents_of_kept_incrementals() {
        // F I1 I2 I3, keep 2: I3 and I2 are selected; I1 and F are needed.
        let f = full(t(1, 0));
        let i1 = inc(&f, t(1, 1));
        let i2 = inc(&i1, t(1, 2));
        let i3 = inc(&i2, t(1, 3));
        let all = vec![f.clone(), i1.clone(), i2.clone(), i3.clone()];
        let p = count_only(2);
        let plan = p.plan(&all, t(2, 0));
        assert!(plan.delete.is_empty(), "nothing may be deleted: {:?}", plan);
        assert_eq!(plan.keep, vec![i3.backup_id, i2.backup_id]);
        assert_eq!(plan.kept_for_chain, vec![i1.backup_id, f.backup_id]);
    }

    #[test]
    fn whole_old_chain_is_deleted_once_a_new_full_exists() {
        // Old chain F1 I1 I2, new chain F2 I3; keep 2 -> old chain goes.
        let f1 = full(t(1, 0));
        let i1 = inc(&f1, t(1, 1));
        let i2 = inc(&i1, t(1, 2));
        let f2 = full(t(2, 0));
        let i3 = inc(&f2, t(2, 1));
        let all = vec![f1.clone(), i1.clone(), i2.clone(), f2.clone(), i3.clone()];
        let p = RetentionPolicy {
            max_count: Some(2),
            max_age_days: None,
            keep_daily: None,
            keep_weekly: None,
            keep_monthly: None,
        };
        let del = p.apply(&all, t(3, 0));
        // Children before parents.
        assert_eq!(del, vec![i2.backup_id, i1.backup_id, f1.backup_id]);
        assert_chain_safe(&all, &del);
    }

    #[test]
    fn age_rule_never_orphans_and_keeps_newest() {
        let f = full(t(1, 0));
        let i1 = inc(&f, t(10, 0));
        let i2 = inc(&i1, t(20, 0));
        let all = vec![f.clone(), i1.clone(), i2.clone()];
        let p = RetentionPolicy {
            max_count: None,
            max_age_days: Some(5),
            keep_daily: None,
            keep_weekly: None,
            keep_monthly: None,
        };
        // Only i2 is young enough, but it needs i1 and f.
        let plan = p.plan(&all, t(22, 0));
        assert!(plan.delete.is_empty());
        // Everything is too old: the newest backup (and its chain) survive.
        let plan = p.plan(&all, t(31, 0));
        assert_eq!(plan.keep, vec![i2.backup_id]);
        assert!(plan.delete.is_empty());
    }

    #[test]
    fn expired_branch_is_deleted() {
        // A branch (I2a and I2b both based on I1): keeping only the newest
        // (I2b) needs I1 and F but not the sibling I2a.
        let f = full(t(1, 0));
        let i1 = inc(&f, t(1, 1));
        let i2a = inc(&i1, t(1, 2));
        let i2b = inc(&i1, t(1, 3));
        let all = vec![f.clone(), i1.clone(), i2a.clone(), i2b.clone()];
        let p = RetentionPolicy {
            max_count: Some(1),
            max_age_days: None,
            keep_daily: None,
            keep_weekly: None,
            keep_monthly: None,
        };
        let del = p.apply(&all, t(2, 0));
        assert_eq!(del, vec![i2a.backup_id]);
        assert_chain_safe(&all, &del);
    }

    #[test]
    fn gfs_is_chain_safe() {
        // Daily fulls with hourly incrementals for 10 days; keep 3 dailies.
        let mut all = Vec::new();
        for day in 1..=10 {
            let f = full(t(day, 0));
            let mut prev = f.clone();
            all.push(f);
            for h in 1..=3 {
                let i = inc(&prev, t(day, h));
                prev = i.clone();
                all.push(i);
            }
        }
        let p = RetentionPolicy::gfs(3, 0, 0);
        let plan = p.plan(&all, t(11, 0));
        assert_chain_safe(&all, &plan.delete);
        // Days 8-10: last incremental of each day is selected, and each
        // pulls in its day's full and earlier incrementals.
        assert_eq!(plan.keep.len(), 3);
        assert_eq!(plan.kept_for_chain.len(), 3 * 3);
        assert_eq!(plan.delete.len(), 7 * 4);
    }

    #[test]
    fn orphaned_incrementals_can_be_deleted() {
        // An incremental whose parent is already gone protects nothing.
        let f = full(t(1, 0));
        let i1 = inc(&f, t(1, 1));
        let orphan = inc(&i1, t(1, 2));
        let f2 = full(t(3, 0));
        let all = vec![orphan.clone(), f2.clone()];
        let p = RetentionPolicy {
            max_count: Some(1),
            max_age_days: None,
            keep_daily: None,
            keep_weekly: None,
            keep_monthly: None,
        };
        assert_eq!(p.apply(&all, t(4, 0)), vec![orphan.backup_id]);
    }

    #[test]
    fn empty_input() {
        assert!(RetentionPolicy::default().apply(&[], Utc::now()).is_empty());
    }
}
