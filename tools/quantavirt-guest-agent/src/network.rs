// ===========================================================================
// QuantaVirt Guest Agent — Network Information
// File: tools/quantavirt-guest-agent/src/network.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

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

    // Read /sys/class/net for interface names
    let net_dir = std::path::Path::new("/sys/class/net");
    if let Ok(entries) = std::fs::read_dir(net_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();

            // Skip loopback
            if name == "lo" {
                continue;
            }

            // Read MAC address
            let mac_path = net_dir.join(&name).join("address");
            let mac = std::fs::read_to_string(&mac_path)
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "00:00:00:00:00:00".into());

            interfaces.push(InterfaceInfo {
                name,
                mac,
                ipv4: Vec::new(), // Would parse `ip addr` output in production
                ipv6: Vec::new(),
            });
        }
    }

    interfaces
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
}
