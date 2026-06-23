// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Backup retention policy enforcement. Supports:
// - Count-based: keep last N backups
// - Age-based: delete backups older than N days
// - GFS (Grandfather-Father-Son): keep daily/weekly/monthly

use crate::manifest::{BackupType, Manifest};
use chrono::{DateTime, Datelike, Duration, Utc};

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

    pub fn apply(&self, manifests: &[Manifest], now: DateTime<Utc>) -> Vec<uuid::Uuid> {
        let mut to_delete = Vec::new();
        let mut sorted: Vec<&Manifest> = manifests.iter().collect();
        sorted.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));

        if let Some(max_count) = self.max_count {
            if sorted.len() > max_count as usize {
                for m in &sorted[max_count as usize..] {
                    if m.backup_type == BackupType::Full {
                        continue;
                    }
                    to_delete.push(m.backup_id);
                }
            }
        }

        if let Some(max_age_days) = self.max_age_days {
            let cutoff = now - Duration::days(max_age_days as i64);
            for m in &sorted {
                if m.timestamp < cutoff {
                    to_delete.push(m.backup_id);
                }
            }
        }

        if self.keep_daily.is_some()
            || self.keep_weekly.is_some()
            || self.keep_monthly.is_some()
        {
            let gfs_keep = self.compute_gfs_keep(&sorted, now);
            for m in &sorted {
                if !gfs_keep.contains(&m.backup_id) {
                    to_delete.push(m.backup_id);
                }
            }
        }

        to_delete.sort();
        to_delete.dedup();
        to_delete
    }

    fn compute_gfs_keep(
        &self,
        sorted: &[&Manifest],
        _now: DateTime<Utc>,
    ) -> Vec<uuid::Uuid> {
        let mut keep = Vec::new();

        if let Some(daily) = self.keep_daily {
            let mut days_seen = std::collections::HashSet::new();
            for m in sorted {
                let day = m.timestamp.date_naive();
                if days_seen.len() < daily as usize && days_seen.insert(day) {
                    keep.push(m.backup_id);
                }
            }
        }

        if let Some(weekly) = self.keep_weekly {
            let mut weeks_seen = std::collections::HashSet::new();
            for m in sorted {
                let week = m.timestamp.date_naive().iso_week();
                let key = (week.year(), week.week());
                if weeks_seen.len() < weekly as usize && weeks_seen.insert(key) {
                    keep.push(m.backup_id);
                }
            }
        }

        if let Some(monthly) = self.keep_monthly {
            let mut months_seen = std::collections::HashSet::new();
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
