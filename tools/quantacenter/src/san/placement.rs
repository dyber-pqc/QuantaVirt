// ===========================================================================
// QuantaSAN Volume Placement Algorithm
// File: tools/quantacenter/src/san/placement.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Determines which hosts store chunks for a given volume. Spreads replicas
// across different hosts to maximize fault tolerance.

use crate::san::metadata::PoolMember;
use anyhow::{bail, Result};

/// Select N hosts from the pool members to place volume replicas on.
/// Hosts are selected by spreading across unique host_ids, preferring
/// those with the most available capacity.
pub fn select_replica_hosts(
    members: &[PoolMember],
    replicas: usize,
) -> Result<Vec<PoolMember>> {
    if members.is_empty() {
        bail!("No pool members available for placement");
    }

    // Deduplicate by host_id, keeping the member with most capacity
    let mut host_map: std::collections::HashMap<String, &PoolMember> =
        std::collections::HashMap::new();
    for member in members {
        if member.state != "online" {
            continue;
        }
        let entry = host_map.entry(member.host_id.clone()).or_insert(member);
        if member.capacity_bytes - member.used_bytes
            > entry.capacity_bytes - entry.used_bytes
        {
            host_map.insert(member.host_id.clone(), member);
        }
    }

    let mut candidates: Vec<&PoolMember> = host_map.values().copied().collect();
    if candidates.is_empty() {
        bail!("No online pool members available");
    }

    // Sort by available capacity descending
    candidates.sort_by(|a, b| {
        let a_free = a.capacity_bytes - a.used_bytes;
        let b_free = b.capacity_bytes - b.used_bytes;
        b_free.cmp(&a_free)
    });

    let count = replicas.min(candidates.len());
    if count < replicas {
        tracing::warn!(
            "Only {} hosts available for {} replicas — volume will be under-replicated",
            count,
            replicas
        );
    }

    Ok(candidates[..count].iter().map(|m| (*m).clone()).collect())
}

/// Calculate the number of chunks needed for a volume.
pub fn chunks_needed(size_bytes: i64, chunk_size: u64) -> i64 {
    let cs = chunk_size as i64;
    (size_bytes + cs - 1) / cs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_member(host: &str, cap: i64, used: i64) -> PoolMember {
        PoolMember {
            pool_id: "pool-1".into(),
            host_id: host.into(),
            disk_path: "/dev/sda".into(),
            capacity_bytes: cap,
            used_bytes: used,
            state: "online".into(),
        }
    }

    #[test]
    fn select_spread_across_hosts() {
        let members = vec![
            make_member("host-1", 100_000, 10_000),
            make_member("host-2", 200_000, 20_000),
            make_member("host-3", 150_000, 0),
        ];
        let selected = select_replica_hosts(&members, 2).unwrap();
        assert_eq!(selected.len(), 2);
        // Should pick the two hosts with most free capacity
        assert_eq!(selected[0].host_id, "host-2"); // 180k free
        assert_eq!(selected[1].host_id, "host-3"); // 150k free
    }

    #[test]
    fn select_under_replicated() {
        let members = vec![make_member("host-1", 100_000, 0)];
        let selected = select_replica_hosts(&members, 3).unwrap();
        assert_eq!(selected.len(), 1); // only 1 host available
    }

    #[test]
    fn select_empty_fails() {
        let result = select_replica_hosts(&[], 2);
        assert!(result.is_err());
    }

    #[test]
    fn chunks_needed_exact() {
        assert_eq!(chunks_needed(4 * 1024 * 1024, 4 * 1024 * 1024), 1);
    }

    #[test]
    fn chunks_needed_partial() {
        assert_eq!(chunks_needed(5 * 1024 * 1024, 4 * 1024 * 1024), 2);
    }

    #[test]
    fn chunks_needed_zero() {
        assert_eq!(chunks_needed(0, 4 * 1024 * 1024), 0);
    }
}
