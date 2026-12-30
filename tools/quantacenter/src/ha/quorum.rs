// ===========================================================================
// QuantaCenter HA Quorum and Cluster Membership
// File: tools/quantacenter/src/ha/quorum.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Cluster members are the hosts whose agent certificate and lease port
// QuantaCenter knows. The agents hold quorum leases from each other
// (tools/quantavirt-agent/src/cluster.rs, same arithmetic):
//
//   * a host keeps its lease while a majority of members (itself included)
//     renews it, and kills its HA VMs when it loses it;
//   * to fence host X, QuantaCenter revokes X on the other members and
//     needs `revocations_needed(N)` acknowledgements: every majority X could
//     still hold then contains a revoker, so X's lease ends within one TTL.
//
// A QuantaCenter that can reach fewer members than that (it is in a minority
// partition, or most of the cluster is down) cannot fence, so it restarts
// nothing.

use crate::db::hosts::Host;
use sha2::{Digest, Sha256};

/// Votes needed out of `n` members.
pub fn majority(n: usize) -> usize {
    n / 2 + 1
}

/// Revocation acknowledgements (from members other than the fenced host)
/// needed before the fenced host's lease is certain to end.
pub fn revocations_needed(n: usize) -> usize {
    n - majority(n) + 1
}

/// A cluster member: a host with a known agent certificate and lease port.
#[derive(Debug, Clone, PartialEq)]
pub struct Member {
    pub host_id: String,
    pub peer_addr: String,
    pub cert_sha256: String,
}

/// The members among `hosts`.
pub fn members(hosts: &[Host]) -> Vec<Member> {
    let mut m: Vec<Member> = hosts
        .iter()
        .filter_map(|h| {
            let cert = h.cluster_cert_sha256.as_ref()?;
            let port = h.cluster_port.filter(|p| *p > 0 && *p <= 65535)?;
            let host = crate::migration::address_host(&h.address)?;
            let peer_addr = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            Some(Member {
                host_id: h.id.clone(),
                peer_addr,
                cert_sha256: cert.clone(),
            })
        })
        .collect();
    m.sort_by(|a, b| a.host_id.cmp(&b.host_id));
    m
}

/// Names a member set: agents only grant leases within the same one, so a
/// host that missed a membership change cannot hold a lease with an old
/// count of members.
pub fn cluster_id(members: &[Member]) -> String {
    let mut h = Sha256::new();
    for m in members {
        h.update(m.host_id.as_bytes());
        h.update([0]);
        h.update(m.peer_addr.as_bytes());
        h.update([0]);
        h.update(m.cert_sha256.to_ascii_uppercase().as_bytes());
        h.update([1]);
    }
    hex::encode(&h.finalize()[..12])
}

/// Whether QuantaCenter may treat host `x` as fenced through the quorum
/// lease: `acks` members other than `x` acknowledged its revocation.
pub fn can_fence(n_members: usize, acks: usize) -> bool {
    n_members >= 2 && acks >= revocations_needed(n_members)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(id: &str, addr: &str, cert: Option<&str>, port: Option<i64>) -> Host {
        Host {
            id: id.into(),
            name: id.into(),
            address: addr.into(),
            state: "online".into(),
            vcpus_total: 0,
            vcpus_used: 0,
            memory_mb: 0,
            memory_used: 0,
            pqc_capable: true,
            version: None,
            last_seen: None,
            created_at: String::new(),
            cluster_cert_sha256: cert.map(String::from),
            cluster_port: port,
            fenced_at: None,
            fence_method: None,
            cluster_acked_id: None,
            cluster_acked_ttl_secs: None,
        }
    }

    #[test]
    fn quorum_arithmetic() {
        let table = [
            (1, 1, 1),
            (2, 2, 1),
            (3, 2, 2),
            (4, 3, 2),
            (5, 3, 3),
            (7, 4, 4),
        ];
        for (n, maj, rev) in table {
            assert_eq!(majority(n), maj, "majority({n})");
            assert_eq!(revocations_needed(n), rev, "revocations_needed({n})");
            // A host's lease majority (size maj, containing it) and a
            // revoking set (size rev, not containing it) cannot be disjoint
            // inside n members.
            assert!((maj - 1) + rev > n - 1, "n={n}");
        }
    }

    #[test]
    fn fencing_needs_enough_acknowledgements() {
        // Three hosts, one failed: both survivors must revoke.
        assert!(!can_fence(3, 1));
        assert!(can_fence(3, 2));
        // A QuantaCenter partitioned with one of three hosts cannot fence
        // the other two.
        assert!(!can_fence(3, 1));
        // Five hosts: three revocations.
        assert!(!can_fence(5, 2));
        assert!(can_fence(5, 3));
        // A single host can never be fenced through the lease.
        assert!(!can_fence(1, 0));
    }

    #[test]
    fn members_need_certificate_and_port() {
        let hosts = [
            host("b", "https://10.0.0.2:8443", Some("AA"), Some(49151)),
            host("a", "https://10.0.0.1:8443", Some("BB"), Some(49151)),
            host("c", "https://10.0.0.3:8443", None, Some(49151)),
            host("d", "https://[fd00::4]:8443", Some("CC"), Some(5000)),
            host("e", "https://10.0.0.5:8443", Some("DD"), None),
        ];
        let m = members(&hosts);
        let ids: Vec<&str> = m.iter().map(|m| m.host_id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "d"]);
        assert_eq!(m[0].peer_addr, "10.0.0.1:49151");
        assert_eq!(m[2].peer_addr, "[fd00::4]:5000");
    }

    #[test]
    fn cluster_id_changes_with_the_member_set() {
        let a = host("a", "https://10.0.0.1:8443", Some("AA"), Some(1));
        let b = host("b", "https://10.0.0.2:8443", Some("BB"), Some(1));
        let ab = cluster_id(&members(&[a.clone(), b.clone()]));
        let ba = cluster_id(&members(&[b.clone(), a.clone()]));
        assert_eq!(ab, ba, "order does not matter");
        let only_a = cluster_id(&members(std::slice::from_ref(&a)));
        assert_ne!(ab, only_a);
        let mut b2 = b;
        b2.cluster_cert_sha256 = Some("CC".into());
        assert_ne!(ab, cluster_id(&members(&[a, b2])), "a new certificate");
    }
}
