// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

pub mod full;
pub mod incremental;
pub mod restore;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobState {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupJob {
    pub id: Uuid,
    pub vm_id: String,
    pub vm_name: String,
    pub target_id: String,
    pub state: JobState,
    pub progress_pct: u8,
    pub blocks_written: u64,
    pub blocks_total: u64,
    pub bytes_written: u64,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
    pub backup_id: Option<Uuid>,
}

impl BackupJob {
    pub fn new(vm_id: &str, vm_name: &str, target_id: &str) -> Self {
        Self {
            id: Uuid::new_v4(),
            vm_id: vm_id.to_string(),
            vm_name: vm_name.to_string(),
            target_id: target_id.to_string(),
            state: JobState::Pending,
            progress_pct: 0,
            blocks_written: 0,
            blocks_total: 0,
            bytes_written: 0,
            started_at: None,
            completed_at: None,
            error: None,
            backup_id: None,
        }
    }

    pub fn start(&mut self) {
        self.state = JobState::Running;
        self.started_at = Some(Utc::now());
    }

    pub fn complete(&mut self, backup_id: Uuid) {
        self.state = JobState::Completed;
        self.completed_at = Some(Utc::now());
        self.progress_pct = 100;
        self.backup_id = Some(backup_id);
    }

    pub fn fail(&mut self, error: String) {
        self.state = JobState::Failed;
        self.completed_at = Some(Utc::now());
        self.error = Some(error);
    }

    pub fn update_progress(&mut self, blocks_written: u64, blocks_total: u64, bytes_written: u64) {
        self.blocks_written = blocks_written;
        self.blocks_total = blocks_total;
        self.bytes_written = bytes_written;
        if blocks_total > 0 {
            self.progress_pct = ((blocks_written * 100) / blocks_total).min(99) as u8;
        }
    }
}
