// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.

pub mod bitmap;
pub mod qcow2_diff;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbtStatus {
    pub enabled: bool,
    pub generation: u64,
    pub dirty_blocks: u64,
    pub total_blocks: u64,
    pub block_size: u32,
    pub disk_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbtBitmapResponse {
    pub generation: u64,
    pub block_size: u32,
    pub total_blocks: u64,
    pub dirty_blocks: u64,
    pub bitmap: Vec<u8>,
}
