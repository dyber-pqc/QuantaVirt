// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

pub mod retention;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionPolicy {
    pub id: String,
    pub name: String,
    pub target_id: String,
    pub schedule_cron: Option<String>,
    pub retention_days: u32,
    pub retention_count: u32,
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
