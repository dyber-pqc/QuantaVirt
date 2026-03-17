// ===========================================================================
// QuantaVirt Guest Agent — Memory Statistics
// File: tools/quantavirt-guest-agent/src/memory.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use crate::heartbeat::MemoryInfo;

/// Collect detailed memory statistics from the guest OS.
pub fn collect_memory_stats() -> MemoryInfo {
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
        MemoryInfo {
            total_kb: 0,
            free_kb: 0,
            available_kb: 0,
            cached_kb: 0,
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_meminfo() -> MemoryInfo {
    let content = match std::fs::read_to_string("/proc/meminfo") {
        Ok(c) => c,
        Err(_) => {
            return MemoryInfo {
                total_kb: 0,
                free_kb: 0,
                available_kb: 0,
                cached_kb: 0,
            }
        }
    };

    let mut total = 0u64;
    let mut free = 0u64;
    let mut available = 0u64;
    let mut cached = 0u64;
    let mut buffers = 0u64;
    let mut slab_reclaimable = 0u64;

    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let val = parts[1].parse::<u64>().unwrap_or(0);
            match parts[0] {
                "MemTotal:" => total = val,
                "MemFree:" => free = val,
                "MemAvailable:" => available = val,
                "Cached:" => cached = val,
                "Buffers:" => buffers = val,
                "SReclaimable:" => slab_reclaimable = val,
                _ => {}
            }
        }
    }

    // If MemAvailable isn't reported (older kernels), estimate it
    if available == 0 && total > 0 {
        available = free + buffers + cached + slab_reclaimable;
    }

    MemoryInfo {
        total_kb: total,
        free_kb: free,
        available_kb: available,
        cached_kb: cached,
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_memory() -> MemoryInfo {
    // In production: use GlobalMemoryStatusEx Win32 API
    MemoryInfo {
        total_kb: 0,
        free_kb: 0,
        available_kb: 0,
        cached_kb: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_memory_stats() {
        let stats = collect_memory_stats();
        // On Linux CI, we should get non-zero values
        // On other platforms, zeros are acceptable
        #[cfg(target_os = "linux")]
        {
            assert!(
                stats.total_kb > 0,
                "Expected non-zero total memory on Linux"
            );
        }
        let _ = stats; // suppress unused warning on non-Linux
    }
}
