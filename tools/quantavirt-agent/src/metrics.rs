// ===========================================================================
// QuantaVirt Host Agent — System Metrics Collection
// File: tools/quantavirt-agent/src/metrics.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Collects system resource metrics from procfs/sysfs on Linux.
// Falls back to safe defaults on non-Linux (e.g., during development on macOS/WSL).

use crate::config::SystemConfig;
use serde::{Deserialize, Serialize};

/// Aggregated system resource snapshot.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SystemInfo {
    pub vcpus_total: i64,
    pub vcpus_used: i64,
    pub memory_mb: i64,
    pub memory_used: i64,
    pub cpu_usage_pct: f64,
    pub vms_running: i64,
    pub disk_read_mbps: f64,
    pub disk_write_mbps: f64,
    pub net_rx_mbps: f64,
    pub net_tx_mbps: f64,
}

/// Detailed metrics snapshot for the observability pipeline (3B.4).
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct MetricsSnapshot {
    pub timestamp: String,
    pub host: SystemInfo,
}

/// Collect system information from procfs (without VM controller integration).
pub fn collect_system_info(config: &SystemConfig) -> SystemInfo {
    let vcpus_total = read_cpu_count(&config.proc_path);
    let (memory_mb, memory_used) = read_memory_info(&config.proc_path);
    let cpu_usage_pct = read_cpu_usage(&config.proc_path);
    let (disk_read, disk_write) = read_disk_io(&config.proc_path);
    let (net_rx, net_tx) = read_net_io(&config.proc_path);

    SystemInfo {
        vcpus_total,
        vcpus_used: 0,
        memory_mb,
        memory_used,
        cpu_usage_pct,
        vms_running: 0,
        disk_read_mbps: disk_read,
        disk_write_mbps: disk_write,
        net_rx_mbps: net_rx,
        net_tx_mbps: net_tx,
    }
}

/// Collect system information with VM controller data integrated.
pub fn collect_system_info_with_vms(
    config: &SystemConfig,
    vm_controller: &crate::controller::VmController,
) -> SystemInfo {
    let mut info = collect_system_info(config);
    let summary = vm_controller.resource_summary();
    info.vcpus_used = summary.vcpus_allocated;
    info.vms_running = summary.vms_running;
    info
}

/// Read total CPU count from /proc/cpuinfo.
fn read_cpu_count(proc_path: &str) -> i64 {
    let path = format!("{}/cpuinfo", proc_path);
    match std::fs::read_to_string(&path) {
        Ok(content) => content
            .lines()
            .filter(|l| l.starts_with("processor"))
            .count() as i64,
        Err(_) => {
            // Fallback: try sysconf nprocessors
            fallback_cpu_count()
        }
    }
}

/// Read memory info from /proc/meminfo.
fn read_memory_info(proc_path: &str) -> (i64, i64) {
    let path = format!("{}/meminfo", proc_path);
    match std::fs::read_to_string(&path) {
        Ok(content) => {
            let mut total_kb: i64 = 0;
            let mut available_kb: i64 = 0;

            for line in content.lines() {
                if line.starts_with("MemTotal:") {
                    total_kb = parse_meminfo_value(line);
                } else if line.starts_with("MemAvailable:") {
                    available_kb = parse_meminfo_value(line);
                }
            }

            let total_mb = total_kb / 1024;
            let used_mb = (total_kb - available_kb) / 1024;
            (total_mb, used_mb)
        }
        Err(_) => fallback_memory_info(),
    }
}

/// Parse a meminfo line like "MemTotal:       16384 kB" into kB value.
fn parse_meminfo_value(line: &str) -> i64 {
    line.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0)
}

/// Read instantaneous CPU usage from /proc/stat (simplified).
fn read_cpu_usage(proc_path: &str) -> f64 {
    let path = format!("{}/stat", proc_path);
    match std::fs::read_to_string(&path) {
        Ok(content) => {
            // First line: cpu  user nice system idle iowait irq softirq steal
            if let Some(cpu_line) = content.lines().next() {
                let parts: Vec<&str> = cpu_line.split_whitespace().collect();
                if parts.len() >= 5 {
                    let user: f64 = parts[1].parse().unwrap_or(0.0);
                    let nice: f64 = parts[2].parse().unwrap_or(0.0);
                    let system: f64 = parts[3].parse().unwrap_or(0.0);
                    let idle: f64 = parts[4].parse().unwrap_or(0.0);
                    let total = user + nice + system + idle;
                    if total > 0.0 {
                        return ((total - idle) / total) * 100.0;
                    }
                }
            }
            0.0
        }
        Err(_) => 0.0,
    }
}

/// Read aggregate disk I/O from /proc/diskstats.
/// Returns (read_mbps, write_mbps) as cumulative sector counts converted to MB.
/// Note: This returns cumulative totals, not rate. Rate calculation requires
/// two samples — the observability pipeline (3B.4) will handle delta computation.
fn read_disk_io(proc_path: &str) -> (f64, f64) {
    let path = format!("{}/diskstats", proc_path);
    match std::fs::read_to_string(&path) {
        Ok(content) => {
            let mut read_sectors: u64 = 0;
            let mut write_sectors: u64 = 0;

            for line in content.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                // diskstats format: major minor name rd_ios rd_merges rd_sectors rd_ticks
                //                   wr_ios wr_merges wr_sectors wr_ticks ...
                if parts.len() >= 10 {
                    let name = parts[2];
                    // Only count whole disks (sda, vda, nvme0n1), not partitions
                    if is_whole_disk(name) {
                        read_sectors += parts[5].parse::<u64>().unwrap_or(0);
                        write_sectors += parts[9].parse::<u64>().unwrap_or(0);
                    }
                }
            }

            // Convert 512-byte sectors to MB
            let read_mb = (read_sectors * 512) as f64 / (1024.0 * 1024.0);
            let write_mb = (write_sectors * 512) as f64 / (1024.0 * 1024.0);
            (read_mb, write_mb)
        }
        Err(_) => (0.0, 0.0),
    }
}

/// Check if a device name is a whole disk (not a partition).
fn is_whole_disk(name: &str) -> bool {
    // sd[a-z], vd[a-z], nvme[0-9]n[0-9] (no p suffix)
    if name.starts_with("sd") || name.starts_with("vd") {
        // sda yes, sda1 no
        name.len() == 3
    } else if name.starts_with("nvme") {
        // nvme0n1 yes, nvme0n1p1 no
        !name.contains('p')
    } else {
        false
    }
}

/// Read aggregate network I/O from /proc/net/dev.
/// Returns (rx_mb, tx_mb) as cumulative byte counts converted to MB.
fn read_net_io(proc_path: &str) -> (f64, f64) {
    let path = format!("{}/net/dev", proc_path);
    match std::fs::read_to_string(&path) {
        Ok(content) => {
            let mut rx_bytes: u64 = 0;
            let mut tx_bytes: u64 = 0;

            for line in content.lines().skip(2) {
                // Format: "  iface: rx_bytes rx_packets ... tx_bytes tx_packets ..."
                if let Some((iface, stats)) = line.split_once(':') {
                    let iface = iface.trim();
                    // Skip loopback
                    if iface == "lo" {
                        continue;
                    }
                    let parts: Vec<&str> = stats.split_whitespace().collect();
                    if parts.len() >= 9 {
                        rx_bytes += parts[0].parse::<u64>().unwrap_or(0);
                        tx_bytes += parts[8].parse::<u64>().unwrap_or(0);
                    }
                }
            }

            let rx_mb = rx_bytes as f64 / (1024.0 * 1024.0);
            let tx_mb = tx_bytes as f64 / (1024.0 * 1024.0);
            (rx_mb, tx_mb)
        }
        Err(_) => (0.0, 0.0),
    }
}

/// Fallback CPU count when procfs is not available.
fn fallback_cpu_count() -> i64 {
    std::thread::available_parallelism()
        .map(|n| n.get() as i64)
        .unwrap_or(1)
}

/// Fallback memory info when procfs is not available.
fn fallback_memory_info() -> (i64, i64) {
    // Return reasonable defaults for dev/testing
    (16384, 4096)
}

/// Create a timestamped metrics snapshot.
pub fn snapshot(config: &SystemConfig) -> MetricsSnapshot {
    MetricsSnapshot {
        timestamp: chrono::Utc::now().to_rfc3339(),
        host: collect_system_info(config),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_meminfo_value() {
        assert_eq!(parse_meminfo_value("MemTotal:       16384 kB"), 16384);
        assert_eq!(parse_meminfo_value("MemAvailable:    8192 kB"), 8192);
        assert_eq!(parse_meminfo_value("BadLine"), 0);
    }

    #[test]
    fn test_fallback_cpu_count() {
        let count = fallback_cpu_count();
        assert!(count >= 1);
    }

    #[test]
    fn test_fallback_memory_info() {
        let (total, used) = fallback_memory_info();
        assert_eq!(total, 16384);
        assert_eq!(used, 4096);
    }

    #[test]
    fn test_system_info_serializes() {
        let info = SystemInfo {
            vcpus_total: 8,
            vcpus_used: 2,
            memory_mb: 32768,
            memory_used: 16000,
            cpu_usage_pct: 45.5,
            vms_running: 3,
            disk_read_mbps: 100.0,
            disk_write_mbps: 50.0,
            net_rx_mbps: 10.0,
            net_tx_mbps: 5.0,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"vcpus_total\":8"));
        assert!(json.contains("\"cpu_usage_pct\":45.5"));
    }

    #[test]
    fn test_collect_system_info_non_linux() {
        // On non-Linux, should return fallback values without panicking
        let config = SystemConfig {
            proc_path: "/nonexistent/proc".to_string(),
            sys_path: "/nonexistent/sys".to_string(),
        };
        let info = collect_system_info(&config);
        assert!(info.vcpus_total >= 1);
        assert!(info.memory_mb > 0);
    }

    #[test]
    fn test_is_whole_disk() {
        assert!(is_whole_disk("sda"));
        assert!(is_whole_disk("vdb"));
        assert!(is_whole_disk("nvme0n1"));
        assert!(!is_whole_disk("sda1"));
        assert!(!is_whole_disk("vdb2"));
        assert!(!is_whole_disk("nvme0n1p1"));
        assert!(!is_whole_disk("loop0"));
    }

    #[test]
    fn test_disk_io_nonexistent() {
        let (read, write) = read_disk_io("/nonexistent");
        assert_eq!(read, 0.0);
        assert_eq!(write, 0.0);
    }

    #[test]
    fn test_net_io_nonexistent() {
        let (rx, tx) = read_net_io("/nonexistent");
        assert_eq!(rx, 0.0);
        assert_eq!(tx, 0.0);
    }

    #[test]
    fn test_collect_with_vms() {
        let config = SystemConfig {
            proc_path: "/nonexistent".to_string(),
            sys_path: "/nonexistent".to_string(),
        };
        let tmp =
            std::env::temp_dir().join(format!("quantavirt-metrics-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let ctrl = crate::controller::VmController {
            vms: std::sync::Mutex::new(std::collections::HashMap::new()),
            vm_manager: crate::vm_launcher::VmManager::new_with_dir(tmp),
            restoring: Default::default(),
        };
        ctrl.register_vm(&crate::controller::RegisterVmRequest {
            id: "vm-1".to_string(),
            name: "test".to_string(),
            vcpus: 4,
            memory_mb: 8192,
            pqc_enabled: false,
            disk_path: None,
            cdrom_path: None,
            disk_size_gb: None,
            firmware: "bios".to_string(),
            boot_order: "cdn".to_string(),
            gpu_passthrough: None,
            pci_devices: Vec::new(),
            cloud_init_hostname: None,
            cloud_init_ssh_keys: None,
            storage_backend: None,
            ceph_pool: None,
            ceph_monitors: None,
            port_forwards: None,
            wrapped_disk_key: None,
            tpm: None,
        })
        .unwrap();
        let info = collect_system_info_with_vms(&config, &ctrl);
        // VM is stopped, so vcpus_used and vms_running should be 0
        assert_eq!(info.vcpus_used, 0);
        assert_eq!(info.vms_running, 0);
    }

    #[test]
    fn test_snapshot_has_timestamp() {
        let config = SystemConfig {
            proc_path: "/nonexistent".to_string(),
            sys_path: "/nonexistent".to_string(),
        };
        let snap = snapshot(&config);
        assert!(!snap.timestamp.is_empty());
        // Should be a valid RFC3339 timestamp
        assert!(snap.timestamp.contains('T'));
    }
}
