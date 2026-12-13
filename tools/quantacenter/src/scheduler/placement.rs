// ===========================================================================
// QuantaCenter VM Placement Planner
// File: tools/quantacenter/src/scheduler/placement.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Places a batch of VMs (an HA restart after a host failure, a host
// evacuation) on the hosts that can take them:
//
//   * highest HA priority first (then the larger VM first, so big VMs are
//     not starved by small ones, then by id for a stable order);
//   * a host takes a VM only if its free vCPUs and memory, after everything
//     already planned in this batch, cover the VM;
//   * anti-affinity groups are hard: two VMs of the same group never share
//     a host (counting VMs already running there). A VM with no host left
//     that satisfies its group is not placed;
//   * among the remaining hosts, spread: the most free memory plus 1 GiB per
//     free vCPU, ties broken by host id.

use std::collections::{HashMap, HashSet};

/// A host that may receive VMs.
#[derive(Debug, Clone)]
pub struct HostCapacity {
    pub id: String,
    pub free_vcpus: i64,
    pub free_memory_mb: i64,
    /// Anti-affinity groups of the VMs on this host now.
    pub groups: HashSet<String>,
}

/// A VM to place.
#[derive(Debug, Clone)]
pub struct VmDemand {
    pub id: String,
    pub vcpus: i64,
    pub memory_mb: i64,
    pub priority: i64,
    pub group: Option<String>,
}

/// Where each VM goes; `None` when no host can take it.
#[derive(Debug, Clone, PartialEq)]
pub struct Placement {
    pub vm_id: String,
    pub host_id: Option<String>,
    /// Why it was not placed.
    pub reason: Option<String>,
}

fn score(h: &HostCapacity) -> i64 {
    h.free_memory_mb + h.free_vcpus * 1024
}

/// Plan placements for `vms` over `hosts`. `hosts` is not modified.
pub fn plan(hosts: &[HostCapacity], vms: &[VmDemand]) -> Vec<Placement> {
    let mut hosts: Vec<HostCapacity> = hosts.to_vec();
    let mut order: Vec<&VmDemand> = vms.iter().collect();
    order.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then(b.memory_mb.cmp(&a.memory_mb))
            .then(b.vcpus.cmp(&a.vcpus))
            .then(a.id.cmp(&b.id))
    });
    let mut out: HashMap<String, Placement> = HashMap::new();
    for vm in order {
        let fits = |h: &HostCapacity| h.free_vcpus >= vm.vcpus && h.free_memory_mb >= vm.memory_mb;
        let allowed = |h: &HostCapacity| vm.group.as_ref().is_none_or(|g| !h.groups.contains(g));
        let best = hosts
            .iter_mut()
            .filter(|h| fits(h) && allowed(h))
            .max_by(|a, b| score(a).cmp(&score(b)).then(b.id.cmp(&a.id)));
        let placement = match best {
            Some(h) => {
                h.free_vcpus -= vm.vcpus;
                h.free_memory_mb -= vm.memory_mb;
                if let Some(g) = &vm.group {
                    h.groups.insert(g.clone());
                }
                Placement {
                    vm_id: vm.id.clone(),
                    host_id: Some(h.id.clone()),
                    reason: None,
                }
            }
            None => {
                let reason = if hosts.is_empty() {
                    "no eligible host".to_string()
                } else if !hosts.iter().any(fits) {
                    format!(
                        "no host has {} vCPUs and {} MB free",
                        vm.vcpus, vm.memory_mb
                    )
                } else {
                    format!(
                        "every host with room already runs a VM of anti-affinity group {:?}",
                        vm.group.as_deref().unwrap_or("")
                    )
                };
                Placement {
                    vm_id: vm.id.clone(),
                    host_id: None,
                    reason: Some(reason),
                }
            }
        };
        out.insert(vm.id.clone(), placement);
    }
    // Report in the caller's order.
    vms.iter().filter_map(|v| out.remove(&v.id)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(id: &str, vcpus: i64, mem: i64, groups: &[&str]) -> HostCapacity {
        HostCapacity {
            id: id.into(),
            free_vcpus: vcpus,
            free_memory_mb: mem,
            groups: groups.iter().map(|g| g.to_string()).collect(),
        }
    }

    fn vm(id: &str, vcpus: i64, mem: i64, prio: i64, group: Option<&str>) -> VmDemand {
        VmDemand {
            id: id.into(),
            vcpus,
            memory_mb: mem,
            priority: prio,
            group: group.map(String::from),
        }
    }

    fn target(p: &[Placement], id: &str) -> Option<String> {
        p.iter().find(|x| x.vm_id == id).unwrap().host_id.clone()
    }

    #[test]
    fn spreads_by_free_capacity_and_accounts_within_the_batch() {
        let hosts = [host("a", 8, 8192, &[]), host("b", 8, 6144, &[])];
        let p = plan(
            &hosts,
            &[vm("v1", 2, 4096, 0, None), vm("v2", 2, 4096, 0, None)],
        );
        // v1 to the emptier a; then a has 4096 left, b 6144: v2 to b.
        assert_eq!(target(&p, "v1").as_deref(), Some("a"));
        assert_eq!(target(&p, "v2").as_deref(), Some("b"));
    }

    #[test]
    fn capacity_is_respected() {
        let hosts = [host("a", 2, 2048, &[])];
        let p = plan(
            &hosts,
            &[vm("v1", 2, 2048, 0, None), vm("v2", 1, 512, 0, None)],
        );
        assert_eq!(target(&p, "v1").as_deref(), Some("a"));
        assert_eq!(target(&p, "v2"), None);
        assert!(p[1].reason.as_ref().unwrap().contains("free"));
    }

    #[test]
    fn higher_priority_wins_scarce_capacity() {
        let hosts = [host("a", 2, 2048, &[])];
        let p = plan(
            &hosts,
            &[vm("low", 2, 2048, 1, None), vm("high", 2, 2048, 10, None)],
        );
        assert_eq!(target(&p, "high").as_deref(), Some("a"));
        assert_eq!(target(&p, "low"), None);
        // Results come back in the caller's order.
        assert_eq!(p[0].vm_id, "low");
    }

    #[test]
    fn anti_affinity_separates_a_group() {
        let hosts = [host("a", 16, 16384, &[]), host("b", 16, 16384, &[])];
        let p = plan(
            &hosts,
            &[
                vm("db1", 1, 512, 0, Some("db")),
                vm("db2", 1, 512, 0, Some("db")),
                vm("web", 1, 512, 0, None),
            ],
        );
        let (t1, t2) = (target(&p, "db1"), target(&p, "db2"));
        assert!(t1.is_some() && t2.is_some());
        assert_ne!(t1, t2);
    }

    #[test]
    fn anti_affinity_counts_vms_already_running_and_is_hard() {
        // b already runs a "db" VM; a is full.
        let hosts = [host("a", 0, 0, &[]), host("b", 16, 16384, &["db"])];
        let p = plan(&hosts, &[vm("db2", 1, 512, 0, Some("db"))]);
        assert_eq!(target(&p, "db2"), None);
        assert!(p[0].reason.as_ref().unwrap().contains("anti-affinity"));
        // A VM of another group still goes to b.
        let p = plan(&hosts, &[vm("cache", 1, 512, 0, Some("cache"))]);
        assert_eq!(target(&p, "cache").as_deref(), Some("b"));
    }

    #[test]
    fn three_group_members_on_two_hosts_leave_one_unplaced() {
        let hosts = [host("a", 16, 16384, &[]), host("b", 16, 16384, &[])];
        let p = plan(
            &hosts,
            &[
                vm("g1", 1, 512, 5, Some("g")),
                vm("g2", 1, 512, 1, Some("g")),
                vm("g3", 1, 512, 3, Some("g")),
            ],
        );
        // The two highest priorities are placed, apart.
        assert!(target(&p, "g1").is_some());
        assert!(target(&p, "g3").is_some());
        assert_ne!(target(&p, "g1"), target(&p, "g3"));
        assert_eq!(target(&p, "g2"), None);
    }

    #[test]
    fn no_hosts() {
        let p = plan(&[], &[vm("v", 1, 1, 0, None)]);
        assert_eq!(p[0].host_id, None);
        assert_eq!(p[0].reason.as_deref(), Some("no eligible host"));
    }
}
