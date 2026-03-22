// ===========================================================================
// QuantaVirt Guest Agent — Network Information
// File: tools/quantavirt-guest-agent/src/network.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Detects network interfaces by reading sysfs and procfs. Collects MAC
// addresses, link state, IPv4 addresses (from `ip addr show`), and IPv6
// addresses (from /proc/net/if_inet6).

#![allow(dead_code)]

use crate::heartbeat::InterfaceInfo;

/// Detect network interfaces in the guest OS.
pub fn detect_interfaces() -> Vec<InterfaceInfo> {
    #[cfg(target_os = "linux")]
    {
        detect_linux_interfaces()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_interfaces() -> Vec<InterfaceInfo> {
    let mut interfaces = Vec::new();

    let net_dir = std::path::Path::new("/sys/class/net");
    let entries = match std::fs::read_dir(net_dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!("Cannot read /sys/class/net: {}", e);
            return interfaces;
        }
    };

    // Pre-parse IPv6 addresses from /proc/net/if_inet6 (one pass for all ifaces).
    let ipv6_map = parse_proc_if_inet6();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();

        // Skip loopback
        if name == "lo" {
            continue;
        }

        let iface_dir = net_dir.join(&name);

        // MAC address
        let mac = read_sysfs_attr(&iface_dir, "address")
            .unwrap_or_else(|| "00:00:00:00:00:00".into());

        // Operational state
        let _operstate = read_sysfs_attr(&iface_dir, "operstate")
            .unwrap_or_else(|| "unknown".into());

        // IPv4 — parse from `ip addr show <iface>`
        let ipv4 = parse_ipv4_addresses(&name);

        // IPv6 — look up from pre-parsed /proc/net/if_inet6
        let ipv6 = ipv6_map
            .get(&name)
            .cloned()
            .unwrap_or_default();

        interfaces.push(InterfaceInfo {
            name,
            mac,
            ipv4,
            ipv6,
        });
    }

    interfaces
}

/// Read a single sysfs attribute file, trimming whitespace.
#[cfg(target_os = "linux")]
fn read_sysfs_attr(iface_dir: &std::path::Path, attr: &str) -> Option<String> {
    let path = iface_dir.join(attr);
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

/// Parse IPv4 addresses for a single interface using `ip addr show <iface>`.
///
/// Looks for lines like:
///     inet 10.0.2.15/24 brd 10.0.2.255 scope global dynamic eth0
#[cfg(target_os = "linux")]
fn parse_ipv4_addresses(iface_name: &str) -> Vec<String> {
    let output = match std::process::Command::new("ip")
        .args(["addr", "show", iface_name])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return Vec::new(),
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut addrs = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        // Match "inet <addr>/<prefix> ..." — extract just the address part.
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            if let Some(cidr) = rest.split_whitespace().next() {
                // Keep CIDR notation (e.g. "10.0.2.15/24")
                addrs.push(cidr.to_string());
            }
        }
    }

    addrs
}

/// Parse /proc/net/if_inet6 into a map of iface_name -> list of IPv6 addresses.
///
/// Format per line (fixed-width, space-separated):
///   <hex_addr> <idx> <prefix_len> <scope> <flags> <iface_name>
/// Example:
///   fe80000000000000021cccfffe3a1b3e 03 40 20 80 eth0
#[cfg(target_os = "linux")]
fn parse_proc_if_inet6() -> std::collections::HashMap<String, Vec<String>> {
    let mut map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();

    let content = match std::fs::read_to_string("/proc/net/if_inet6") {
        Ok(c) => c,
        Err(_) => return map,
    };

    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }

        let hex_addr = parts[0];
        let prefix_len = parts[2];
        let iface_name = parts[5];

        // Skip loopback
        if iface_name == "lo" {
            continue;
        }

        // Convert 32-char hex to standard IPv6 notation.
        if let Some(ipv6) = hex_to_ipv6(hex_addr, prefix_len) {
            map.entry(iface_name.to_string())
                .or_default()
                .push(ipv6);
        }
    }

    map
}

/// Convert a 32-character hex string to an IPv6 address with prefix length.
///
/// Example: "fe80000000000000021cccfffe3a1b3e" with prefix "40"
///       -> "fe80::21c:ccff:fe3a:1b3e/40"
#[cfg(target_os = "linux")]
fn hex_to_ipv6(hex: &str, prefix_len: &str) -> Option<String> {
    if hex.len() != 32 {
        return None;
    }

    // Split into 8 groups of 4 hex chars.
    let groups: Vec<&str> = (0..8)
        .map(|i| &hex[i * 4..(i + 1) * 4])
        .collect();

    // Build the full address with colons, then parse via std to get compressed form.
    let full = groups.join(":");
    let addr: std::net::Ipv6Addr = full.parse().ok()?;
    Some(format!("{}/{}", addr, prefix_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_interfaces() {
        let ifaces = detect_interfaces();
        // On CI/test environments, we may or may not have interfaces
        // Just verify it doesn't panic
        for iface in &ifaces {
            assert!(!iface.name.is_empty());
            assert!(!iface.mac.is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_hex_to_ipv6() {
        let result = hex_to_ipv6("fe800000000000000000000000000001", "64");
        assert_eq!(result, Some("fe80::1/64".to_string()));

        let result = hex_to_ipv6("00000000000000000000000000000001", "128");
        assert_eq!(result, Some("::1/128".to_string()));

        // Too short
        assert!(hex_to_ipv6("fe80", "64").is_none());
    }
}
