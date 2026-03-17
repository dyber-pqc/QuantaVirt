// ===========================================================================
// QuantaNet IPAM (IP Address Management)
// File: tools/quantacenter/src/sdn/ipam.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Manages IP address allocation within SDN networks.

use anyhow::{bail, Result};

/// Parse a CIDR subnet string (e.g., "10.100.0.0/24") into base IP and prefix length.
pub fn parse_cidr(cidr: &str) -> Result<(u32, u32)> {
    let parts: Vec<&str> = cidr.split('/').collect();
    if parts.len() != 2 {
        bail!("Invalid CIDR: {}", cidr);
    }
    let ip = parse_ipv4(parts[0])?;
    let prefix: u32 = parts[1]
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid prefix length"))?;
    if prefix > 32 {
        bail!("Invalid prefix length: {}", prefix);
    }
    Ok((ip, prefix))
}

/// Parse an IPv4 address string into a u32.
pub fn parse_ipv4(s: &str) -> Result<u32> {
    let octets: Vec<u8> = s
        .split('.')
        .map(|o| {
            o.parse::<u8>()
                .map_err(|_| anyhow::anyhow!("Invalid octet"))
        })
        .collect::<Result<Vec<_>>>()?;
    if octets.len() != 4 {
        bail!("Invalid IPv4 address: {}", s);
    }
    Ok(((octets[0] as u32) << 24)
        | ((octets[1] as u32) << 16)
        | ((octets[2] as u32) << 8)
        | (octets[3] as u32))
}

/// Format a u32 IP as a dotted-decimal string.
pub fn format_ipv4(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

/// Calculate the number of usable host IPs in a subnet.
pub fn host_count(prefix: u32) -> u64 {
    if prefix >= 31 {
        return if prefix == 31 { 2 } else { 1 };
    }
    (1u64 << (32 - prefix)) - 2
}

/// Allocate the next available IP from a DHCP range.
/// Returns None if range is exhausted.
pub fn next_available_ip(
    dhcp_start: &str,
    dhcp_end: &str,
    used_ips: &[String],
) -> Result<Option<String>> {
    let start = parse_ipv4(dhcp_start)?;
    let end = parse_ipv4(dhcp_end)?;

    let used_set: std::collections::HashSet<u32> = used_ips
        .iter()
        .filter_map(|ip| parse_ipv4(ip).ok())
        .collect();

    for ip_num in start..=end {
        if !used_set.contains(&ip_num) {
            return Ok(Some(format_ipv4(ip_num)));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cidr_valid() {
        let (ip, prefix) = parse_cidr("10.100.0.0/24").unwrap();
        assert_eq!(ip, 0x0A640000);
        assert_eq!(prefix, 24);
    }

    #[test]
    fn parse_cidr_invalid() {
        assert!(parse_cidr("invalid").is_err());
        assert!(parse_cidr("10.0.0.0/33").is_err());
    }

    #[test]
    fn format_ipv4_round_trip() {
        let ip = parse_ipv4("192.168.1.100").unwrap();
        assert_eq!(format_ipv4(ip), "192.168.1.100");
    }

    #[test]
    fn host_count_slash24() {
        assert_eq!(host_count(24), 254);
    }

    #[test]
    fn host_count_slash16() {
        assert_eq!(host_count(16), 65534);
    }

    #[test]
    fn next_ip_allocation() {
        let used = vec!["10.0.0.100".into(), "10.0.0.101".into()];
        let ip = next_available_ip("10.0.0.100", "10.0.0.110", &used)
            .unwrap()
            .unwrap();
        assert_eq!(ip, "10.0.0.102");
    }

    #[test]
    fn next_ip_exhausted() {
        let used = vec!["10.0.0.1".into(), "10.0.0.2".into()];
        let ip = next_available_ip("10.0.0.1", "10.0.0.2", &used).unwrap();
        assert!(ip.is_none());
    }
}
