// ===========================================================================
// QuantaVirt Guest Agent — Heartbeat & Guest Info Collection
// File: tools/quantavirt-guest-agent/src/heartbeat.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use serde::{Deserialize, Serialize};

/// Network interface info reported by guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub mac: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

/// Memory statistics reported by guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryInfo {
    pub total_kb: u64,
    pub free_kb: u64,
    pub available_kb: u64,
    pub cached_kb: u64,
}

/// Disk usage reported by guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskUsage {
    pub mount: String,
    pub total_gb: u64,
    pub used_gb: u64,
}

/// Complete guest info payload sent on heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestInfo {
    pub agent_version: String,
    pub os_type: String,
    pub os_name: String,
    pub kernel: String,
    pub hostname: String,
    pub uptime_secs: u64,
    pub interfaces: Vec<InterfaceInfo>,
    pub memory: MemoryInfo,
    pub disk_usage: Vec<DiskUsage>,
    pub agent_capabilities: Vec<String>,
}

/// Collect guest information from the running OS.
pub fn collect_guest_info() -> GuestInfo {
    GuestInfo {
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        os_type: detect_os_type(),
        os_name: detect_os_name(),
        kernel: detect_kernel(),
        hostname: detect_hostname(),
        uptime_secs: detect_uptime(),
        interfaces: detect_interfaces(),
        memory: detect_memory(),
        disk_usage: detect_disk_usage(),
        agent_capabilities: vec![
            "shutdown".into(),
            "time_sync".into(),
            "file_transfer".into(),
            "exec".into(),
            "freeze".into(),
        ],
    }
}

fn detect_os_type() -> String {
    if cfg!(target_os = "linux") {
        "linux".into()
    } else if cfg!(target_os = "windows") {
        "windows".into()
    } else {
        "unknown".into()
    }
}

fn detect_os_name() -> String {
    #[cfg(target_os = "linux")]
    {
        // Try /etc/os-release
        if let Ok(content) = std::fs::read_to_string("/etc/os-release") {
            for line in content.lines() {
                if let Some(name) = line.strip_prefix("PRETTY_NAME=") {
                    return name.trim_matches('"').to_string();
                }
            }
        }
        "Linux".into()
    }
    #[cfg(target_os = "windows")]
    {
        "Windows".into()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        "Unknown OS".into()
    }
}

fn detect_kernel() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(ver) = std::fs::read_to_string("/proc/version") {
            if let Some(kernel) = ver.split_whitespace().nth(2) {
                return kernel.to_string();
            }
        }
        "unknown".into()
    }
    #[cfg(not(target_os = "linux"))]
    {
        "unknown".into()
    }
}

fn detect_hostname() -> String {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        "unknown".into()
    }
}

fn detect_uptime() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/uptime") {
            if let Some(secs) = content.split_whitespace().next() {
                return secs.parse::<f64>().unwrap_or(0.0) as u64;
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn detect_interfaces() -> Vec<InterfaceInfo> {
    // Simplified: in production, parse /sys/class/net/*/address and `ip addr`
    Vec::new()
}

fn detect_memory() -> MemoryInfo {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/meminfo") {
            let mut total = 0u64;
            let mut free = 0u64;
            let mut available = 0u64;
            let mut cached = 0u64;

            for line in content.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let val = parts[1].parse::<u64>().unwrap_or(0);
                    match parts[0] {
                        "MemTotal:" => total = val,
                        "MemFree:" => free = val,
                        "MemAvailable:" => available = val,
                        "Cached:" => cached = val,
                        _ => {}
                    }
                }
            }

            return MemoryInfo {
                total_kb: total,
                free_kb: free,
                available_kb: available,
                cached_kb: cached,
            };
        }
    }
    MemoryInfo {
        total_kb: 0,
        free_kb: 0,
        available_kb: 0,
        cached_kb: 0,
    }
}

fn detect_disk_usage() -> Vec<DiskUsage> {
    // Simplified: in production, read /proc/mounts + statvfs
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_guest_info() {
        let info = collect_guest_info();
        assert!(!info.agent_version.is_empty());
        assert!(!info.os_type.is_empty());
        assert_eq!(info.agent_capabilities.len(), 5);
        assert!(info.agent_capabilities.contains(&"shutdown".to_string()));
    }

    #[test]
    fn test_guest_info_serialization() {
        let info = collect_guest_info();
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("agent_version"));
        assert!(json.contains("os_type"));

        // Round-trip
        let decoded: GuestInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.agent_version, info.agent_version);
    }
}
