// ===========================================================================
// QuantaVirt Guest Agent — Memory Statistics
// File: tools/quantavirt-guest-agent/src/memory.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Parses /proc/meminfo for detailed memory and swap statistics. Reports
// MemTotal, MemFree, MemAvailable, Buffers, Cached, SReclaimable,
// SwapTotal, and SwapFree.

#![allow(dead_code)]

use crate::heartbeat::MemoryInfo;
use serde::{Deserialize, Serialize};

/// Extended memory statistics including swap and buffer breakdown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetailedMemoryInfo {
    pub total_kb: u64,
    pub free_kb: u64,
    pub available_kb: u64,
    pub buffers_kb: u64,
    pub cached_kb: u64,
    pub slab_reclaimable_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
}

/// Collect basic memory statistics (for heartbeat compatibility).
pub fn collect_memory_stats() -> MemoryInfo {
    let detailed = collect_detailed_memory_stats();
    MemoryInfo {
        total_kb: detailed.total_kb,
        free_kb: detailed.free_kb,
        available_kb: detailed.available_kb,
        cached_kb: detailed.cached_kb,
    }
}

/// Collect detailed memory statistics including swap and buffers.
pub fn collect_detailed_memory_stats() -> DetailedMemoryInfo {
    #[cfg(target_os = "linux")]
    {
        parse_proc_meminfo()
    }
    #[cfg(target_os = "windows")]
    {
        collect_windows_memory()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        DetailedMemoryInfo {
            total_kb: 0,
            free_kb: 0,
            available_kb: 0,
            buffers_kb: 0,
            cached_kb: 0,
            slab_reclaimable_kb: 0,
            swap_total_kb: 0,
            swap_free_kb: 0,
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_meminfo() -> DetailedMemoryInfo {
    let content = match std::fs::read_to_string("/proc/meminfo") {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("Cannot read /proc/meminfo: {}", e);
            return DetailedMemoryInfo {
                total_kb: 0,
                free_kb: 0,
                available_kb: 0,
                buffers_kb: 0,
                cached_kb: 0,
                slab_reclaimable_kb: 0,
                swap_total_kb: 0,
                swap_free_kb: 0,
            };
        }
    };

    let mut total = 0u64;
    let mut free = 0u64;
    let mut available = 0u64;
    let mut buffers = 0u64;
    let mut cached = 0u64;
    let mut slab_reclaimable = 0u64;
    let mut swap_total = 0u64;
    let mut swap_free = 0u64;

    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let val = parts[1].parse::<u64>().unwrap_or(0);
            match parts[0] {
                "MemTotal:" => total = val,
                "MemFree:" => free = val,
                "MemAvailable:" => available = val,
                "Buffers:" => buffers = val,
                "Cached:" => cached = val,
                "SReclaimable:" => slab_reclaimable = val,
                "SwapTotal:" => swap_total = val,
                "SwapFree:" => swap_free = val,
                _ => {}
            }
        }
    }

    // If MemAvailable isn't reported (older kernels < 3.14), estimate it
    if available == 0 && total > 0 {
        available = free + buffers + cached + slab_reclaimable;
    }

    DetailedMemoryInfo {
        total_kb: total,
        free_kb: free,
        available_kb: available,
        buffers_kb: buffers,
        cached_kb: cached,
        slab_reclaimable_kb: slab_reclaimable,
        swap_total_kb: swap_total,
        swap_free_kb: swap_free,
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_memory() -> DetailedMemoryInfo {
    // In production: use GlobalMemoryStatusEx Win32 API
    DetailedMemoryInfo {
        total_kb: 0,
        free_kb: 0,
        available_kb: 0,
        buffers_kb: 0,
        cached_kb: 0,
        slab_reclaimable_kb: 0,
        swap_total_kb: 0,
        swap_free_kb: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_memory_stats() {
        let stats = collect_memory_stats();
        #[cfg(target_os = "linux")]
        {
            assert!(
                stats.total_kb > 0,
                "Expected non-zero total memory on Linux"
            );
        }
        let _ = stats;
    }

    #[test]
    fn test_collect_detailed_memory_stats() {
        let stats = collect_detailed_memory_stats();
        #[cfg(target_os = "linux")]
        {
            assert!(stats.total_kb > 0);
            // available should be computed even on older kernels
            assert!(stats.available_kb > 0);
        }
        let _ = stats;
    }

    #[test]
    fn test_detailed_memory_serialization() {
        let info = DetailedMemoryInfo {
            total_kb: 8192000,
            free_kb: 1024000,
            available_kb: 4096000,
            buffers_kb: 512000,
            cached_kb: 2048000,
            slab_reclaimable_kb: 256000,
            swap_total_kb: 4096000,
            swap_free_kb: 4000000,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("swap_total_kb"));
        assert!(json.contains("buffers_kb"));
        let decoded: DetailedMemoryInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.total_kb, 8192000);
    }
}
