// ===========================================================================
// QuantaCenter HA Recovery
// File: tools/quantacenter/src/ha/recovery.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
//   * HA VMs of a fenced host are placed on online hosts
//     (scheduler::placement: priority, capacity, anti-affinity) and claimed
//     with a compare-and-swap on (VM, old host): one claim per failure,
//     however many monitors or retries run. A claimed VM is `ha_pending` on
//     its new host until that host's agent runs it.
//   * `ha_pending` VMs on online hosts are started (again) until they run;
//     a VM the agent already runs is only marked running.
//   * HA VMs that their own host killed when it lost its lease (self-fence)
//     are restarted in place once the host holds its lease again and
//     QuantaCenter reaches a majority of the cluster.
//   * A VM whose migration is unfinished may be running on the destination.
//     It is restarted only once the migration is settled (migration/mod.rs)
//     or the destination is fenced as well.
//   * A fenced host that comes back is cleaned of the VMs that moved away
//     and returns to service.

use crate::api::AppState;
use crate::db::events::MigrationRecord;
use crate::db::ha::HaPolicy;
use crate::db::hosts::Host;
use crate::db::vms::Vm;
use crate::scheduler::placement::{self, HostCapacity, VmDemand};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

/// VM states an HA restart takes over: the VM was meant to be running.
pub const RESTART_STATES: &[&str] = &["running", "starting", "ha_pending"];

/// VM states that hold resources on their host.
fn holds_resources(state: &str) -> bool {
    !matches!(state, "stopped" | "error" | "ha_failed")
}

const AGENT_TIMEOUT: Duration = Duration::from_secs(10);

/// Free capacity and anti-affinity groups of the hosts `eligible` accepts.
pub fn capacities(
    hosts: &[Host],
    vms: &[Vm],
    policies: &HashMap<String, HaPolicy>,
    eligible: impl Fn(&Host) -> bool,
) -> Vec<HostCapacity> {
    hosts
        .iter()
        .filter(|h| eligible(h))
        .map(|h| {
            let on_host: Vec<&Vm> = vms
                .iter()
                .filter(|v| {
                    v.host_id.as_deref() == Some(h.id.as_str()) && holds_resources(&v.state)
                })
                .collect();
            let vcpus: i64 = on_host.iter().map(|v| v.vcpus).sum();
            let mem: i64 = on_host.iter().map(|v| v.memory_mb).sum();
            HostCapacity {
                id: h.id.clone(),
                free_vcpus: h.vcpus_total - h.vcpus_used.max(vcpus),
                free_memory_mb: h.memory_mb - h.memory_used.max(mem),
                groups: on_host
                    .iter()
                    .filter_map(|v| {
                        policies
                            .get(&v.id)
                            .filter(|p| p.enabled)
                            .and_then(|p| p.anti_affinity_group.clone())
                    })
                    .collect::<HashSet<_>>(),
            }
        })
        .collect()
}

/// What placing `vm` needs.
pub fn demand(vm: &Vm, policies: &HashMap<String, HaPolicy>) -> VmDemand {
    let p = policies.get(&vm.id).filter(|p| p.enabled);
    VmDemand {
        id: vm.id.clone(),
        vcpus: vm.vcpus,
        memory_mb: vm.memory_mb,
        priority: p.map(|p| p.priority).unwrap_or(0),
        group: p.and_then(|p| p.anti_affinity_group.clone()),
    }
}

fn ha_enabled(policies: &HashMap<String, HaPolicy>, vm_id: &str) -> bool {
    policies.get(vm_id).is_some_and(|p| p.enabled)
}

/// The VMs that may be running on the destination of a migration.
fn in_transit(migrations: &[MigrationRecord], hosts: &[Host]) -> HashSet<String> {
    migrations
        .iter()
        .filter(|m| m.state != "queued")
        .filter(|m| {
            hosts
                .iter()
                .any(|h| h.id == m.dst_host && h.state != "fenced")
        })
        .map(|m| m.vm_id.clone())
        .collect()
}

/// Where to restart `victims`. A VM bound to its host waits for it.
fn plan_restarts(
    targets: &[HostCapacity],
    victims: &[&Vm],
    policies: &HashMap<String, HaPolicy>,
) -> Vec<placement::Placement> {
    let (bound, free): (Vec<&Vm>, Vec<&Vm>) =
        victims.iter().partition(|v| v.bound_to_host().is_some());
    let demands: Vec<VmDemand> = free.iter().map(|v| demand(v, policies)).collect();
    let mut plan = placement::plan(targets, &demands);
    plan.extend(bound.iter().map(|v| {
        placement::Placement {
            vm_id: v.id.clone(),
            host_id: None,
            reason: v
                .bound_to_host()
                .map(|why| format!("{why}; it restarts there when the host is back")),
        }
    }));
    plan
}

/// Claim the HA VMs of fenced hosts for healthy hosts. Returns how many
/// were claimed (they start once their new hosts guard them).
pub(crate) async fn restart_from_fenced(state: &Arc<AppState>, hosts: &[Host]) -> usize {
    let fenced: HashSet<&str> = hosts
        .iter()
        .filter(|h| h.state == "fenced")
        .map(|h| h.id.as_str())
        .collect();
    if fenced.is_empty() {
        return 0;
    }
    let db = &state.db;
    // The migrations first: one that finishes in between has moved its VM.
    let Ok(migrations) = db.list_active_migrations().await else {
        return 0;
    };
    let (Ok(policies), Ok(vms)) = (db.list_ha_policies().await, db.list_vms().await) else {
        return 0;
    };
    let in_transit = in_transit(&migrations, hosts);
    let victims: Vec<&Vm> = vms
        .iter()
        .filter(|v| {
            v.host_id.as_deref().is_some_and(|h| fenced.contains(h))
                && ha_enabled(&policies, &v.id)
                && RESTART_STATES.contains(&v.state.as_str())
                && !in_transit.contains(&v.id)
        })
        .collect();
    if victims.is_empty() {
        return 0;
    }
    let targets = capacities(hosts, &vms, &policies, |h| h.state == "online");
    let plan = plan_restarts(&targets, &victims, &policies);

    let mut claimed = 0;
    for p in plan {
        let Some(vm) = victims.iter().find(|v| v.id == p.vm_id) else {
            continue;
        };
        let from = vm.host_id.clone().unwrap_or_default();
        match p.host_id {
            Some(to) => match db
                .claim_vm_restart(&vm.id, &from, &to, RESTART_STATES)
                .await
            {
                Ok(true) => {
                    claimed += 1;
                    let msg = format!(
                        "HA restart of VM {} ({}) claimed: fenced host {from} -> {to}",
                        vm.name, vm.id
                    );
                    tracing::warn!("HA: {msg}");
                    let _ = db
                        .insert_event("vm", &vm.id, "ha_restart_claimed", Some(&msg))
                        .await;
                    let _ = db.insert_ha_event("vm_restart_claimed", &vm.id, &msg).await;
                }
                Ok(false) => {}
                Err(e) => tracing::error!("HA: claim VM {}: {e}", vm.id),
            },
            None => {
                if vm.state != "ha_pending"
                    && db
                        .cas_vm_state(&vm.id, &from, &vm.state, "ha_pending")
                        .await
                        .unwrap_or(false)
                {
                    let msg = format!(
                        "VM {} ({}) on fenced host {from} cannot be restarted yet: {}",
                        vm.name,
                        vm.id,
                        p.reason.as_deref().unwrap_or("no host can take it")
                    );
                    tracing::error!("HA: {msg}");
                    let _ = db
                        .insert_event("vm", &vm.id, "ha_unplaced", Some(&msg))
                        .await;
                    let _ = db.insert_ha_event("vm_unplaced", &vm.id, &msg).await;
                }
            }
        }
    }
    claimed
}

#[derive(Deserialize)]
struct AgentVm {
    id: String,
    state: String,
    #[serde(default)]
    error: Option<String>,
}

/// Start `vm` on `host` (registering it first). Ok(true): it runs now;
/// Ok(false): it already ran.
pub(crate) async fn start_on_host(state: &AppState, vm: &Vm, host: &Host) -> Result<bool, String> {
    let http = &state.agent_http;
    let url = format!("{}/api/v1/vms/{}", host.address, vm.id);
    if let Ok(r) = http.get(&url).timeout(AGENT_TIMEOUT).send().await {
        if r.status().is_success() {
            if let Ok(a) = r.json::<AgentVm>().await {
                if a.state == "running" {
                    return Ok(false);
                }
            }
        }
    }
    let wrapped = crate::api::disk_keys::wrap_for_host(state, vm, host)
        .await
        .map_err(|e| format!("encrypted disk: {e}"))?;
    let resp = http
        .post(format!("{}/api/v1/vms", host.address))
        .timeout(AGENT_TIMEOUT)
        .json(&crate::api::vms::agent_register_body(
            &vm.id,
            vm,
            wrapped.as_deref(),
        ))
        .send()
        .await
        .map_err(|e| format!("register: {e}"))?;
    if !(resp.status().is_success() || resp.status() == reqwest::StatusCode::CONFLICT) {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "register: HTTP {status}: {}",
            crate::migration::agent_error(&body)
        ));
    }
    let resp = http
        .post(format!("{}/api/v1/vms/{}/start", host.address, vm.id))
        .timeout(Duration::from_secs(60))
        .send()
        .await
        .map_err(|e| format!("start: {e}"))?;
    if resp.status().is_success() {
        Ok(true)
    } else {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        Err(format!(
            "start: HTTP {status}: {}",
            crate::migration::agent_error(&body)
        ))
    }
}

/// Start the `ha_pending` VMs of online hosts, a few at a time.
pub(crate) async fn start_pending(state: &Arc<AppState>, hosts: &[Host]) {
    let Ok(vms) = state.db.list_vms().await else {
        return;
    };
    let online: HashMap<&str, &Host> = hosts
        .iter()
        .filter(|h| h.state == "online")
        .map(|h| (h.id.as_str(), h))
        .collect();
    let pending: Vec<(Vm, Host)> = vms
        .into_iter()
        .filter(|v| v.state == "ha_pending")
        .filter_map(|v| {
            let h = online.get(v.host_id.as_deref()?)?;
            Some(((*h).clone(), v))
        })
        .map(|(h, v)| (v, h))
        .collect();
    if pending.is_empty() {
        return;
    }
    let slots = Arc::new(tokio::sync::Semaphore::new(
        state.ha.max_concurrent_restarts.max(1),
    ));
    let mut set = tokio::task::JoinSet::new();
    for (vm, host) in pending {
        let state = state.clone();
        let slots = slots.clone();
        set.spawn(async move {
            let Ok(_permit) = slots.acquire_owned().await else {
                return;
            };
            match start_on_host(&state, &vm, &host).await {
                Ok(started) => {
                    if state
                        .db
                        .cas_vm_state(&vm.id, &host.id, "ha_pending", "running")
                        .await
                        .unwrap_or(false)
                    {
                        let msg = if started {
                            format!(
                                "HA restarted VM {} ({}) on host {}",
                                vm.name, vm.id, host.name
                            )
                        } else {
                            format!("VM {} ({}) runs on host {}", vm.name, vm.id, host.name)
                        };
                        tracing::warn!("HA: {msg}");
                        let _ = state
                            .db
                            .insert_event("vm", &vm.id, "ha_restarted", Some(&msg))
                            .await;
                        let _ = state.db.insert_ha_event("vm_restarted", &vm.id, &msg).await;
                    }
                }
                Err(e) => tracing::warn!(
                    "HA: VM {} ({}) on host {} not started yet: {e}",
                    vm.name,
                    vm.id,
                    host.name
                ),
            }
        });
    }
    while set.join_next().await.is_some() {}
}

/// A fenced host that checks in again: remove the VMs that were restarted
/// elsewhere, then put it back in service.
pub(crate) async fn rejoin(state: &Arc<AppState>, hosts: &[Host]) {
    let now = chrono::Utc::now();
    for h in hosts.iter().filter(|h| h.state == "fenced") {
        let fresh = super::heartbeat::age_secs(h.last_seen.as_deref(), &now)
            .is_some_and(|a| a < state.ha.suspect_after_secs as i64);
        let seen_since_fence = match (&h.last_seen, &h.fenced_at) {
            (Some(seen), Some(fenced)) => seen > fenced,
            _ => fresh,
        };
        if !fresh || !seen_since_fence {
            continue;
        }
        let http = &state.agent_http;
        let agent_vms: Vec<AgentVm> = match crate::migration::agent_json(
            http.get(format!("{}/api/v1/vms", h.address))
                .timeout(AGENT_TIMEOUT),
            "list VMs",
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("HA: fenced host {} back but: {e}", h.name);
                continue;
            }
        };
        let Ok(vms) = state.db.list_vms().await else {
            continue;
        };
        let moved: Vec<&AgentVm> = agent_vms
            .iter()
            .filter(|a| {
                vms.iter()
                    .any(|v| v.id == a.id && v.host_id.as_deref().is_some_and(|vh| vh != h.id))
            })
            .collect();
        let mut clean = true;
        for a in moved {
            if a.state != "stopped" {
                let r = http
                    .post(format!("{}/api/v1/vms/{}/stop", h.address, a.id))
                    .timeout(AGENT_TIMEOUT)
                    .send()
                    .await;
                if !r.is_ok_and(|r| r.status().is_success()) {
                    tracing::error!(
                        "HA: returning host {} still has VM {} ({}) that now runs elsewhere \
                         and did not stop it",
                        h.name,
                        a.id,
                        a.state
                    );
                    clean = false;
                    continue;
                }
            }
            let _ = http
                .delete(format!("{}/api/v1/vms/{}", h.address, a.id))
                .timeout(AGENT_TIMEOUT)
                .send()
                .await;
            tracing::info!("HA: removed VM {} from returning host {}", a.id, h.name);
        }
        if !clean {
            continue;
        }
        if state
            .db
            .cas_host_state(&h.id, &["fenced"], "online")
            .await
            .unwrap_or(false)
        {
            let msg = format!("fenced host {} ({}) is back and in service", h.name, h.id);
            tracing::warn!("HA: {msg}");
            let _ = state
                .db
                .insert_event("host", &h.id, "ha_rejoined", Some(&msg))
                .await;
            let _ = state.db.insert_ha_event("host_rejoined", &h.id, &msg).await;
        }
    }
}

#[derive(Deserialize)]
struct AgentClusterStatus {
    #[serde(default)]
    holds_lease: bool,
    #[serde(default)]
    self_fenced_vms: Vec<String>,
}

/// HA VMs that their host killed on losing its lease run again once the
/// host holds the lease again. Only called while QuantaCenter reaches a
/// majority of the members.
pub(crate) async fn restart_self_fenced(state: &Arc<AppState>, hosts: &[Host], push: &super::Push) {
    let Ok(migrations) = state.db.list_active_migrations().await else {
        return;
    };
    let in_transit = in_transit(&migrations, hosts);
    let Ok(vms) = state.db.list_vms().await else {
        return;
    };
    let Ok(policies) = state.db.list_ha_policies().await else {
        return;
    };
    let http = &state.agent_http;
    for h in hosts
        .iter()
        .filter(|h| h.state == "online" && push.reachable.contains(&h.id))
    {
        let mine: Vec<&Vm> = vms
            .iter()
            .filter(|v| {
                v.host_id.as_deref() == Some(h.id.as_str())
                    && matches!(v.state.as_str(), "running" | "starting")
                    && ha_enabled(&policies, &v.id)
                    && !in_transit.contains(&v.id)
            })
            .collect();
        if mine.is_empty() {
            continue;
        }
        let st: AgentClusterStatus = match crate::migration::agent_json(
            http.get(format!("{}/api/v1/cluster/status", h.address))
                .timeout(AGENT_TIMEOUT),
            "cluster status",
        )
        .await
        {
            Ok(s) => s,
            Err(_) => continue,
        };
        if !st.holds_lease || st.self_fenced_vms.is_empty() {
            continue;
        }
        for vm in mine.iter().filter(|v| st.self_fenced_vms.contains(&v.id)) {
            let a: AgentVm = match crate::migration::agent_json(
                http.get(format!("{}/api/v1/vms/{}", h.address, vm.id))
                    .timeout(AGENT_TIMEOUT),
                "VM status",
            )
            .await
            {
                Ok(a) => a,
                Err(_) => continue,
            };
            let self_fenced = a
                .error
                .as_deref()
                .is_some_and(|e| e.contains("self-fenced"));
            if a.state != "stopped" || !self_fenced {
                continue;
            }
            if state
                .db
                .cas_vm_state(&vm.id, &h.id, &vm.state, "ha_pending")
                .await
                .unwrap_or(false)
            {
                let msg = format!(
                    "VM {} ({}) self-fenced on host {}, which holds its lease again: \
                     restarting it there",
                    vm.name, vm.id, h.name
                );
                tracing::warn!("HA: {msg}");
                let _ = state
                    .db
                    .insert_event("vm", &vm.id, "ha_self_fenced", Some(&msg))
                    .await;
            }
        }
    }
}

/// One VM in a recovery plan.
#[derive(Debug, Serialize)]
pub struct VmRecoveryPlan {
    pub vm_id: String,
    pub vm_name: String,
    pub source_host_id: String,
    pub target_host_id: Option<String>,
    pub status: String,
    pub error: Option<String>,
}

/// What a failure of a host would do (dry run).
#[derive(Debug, Serialize)]
pub struct RecoverySummary {
    pub host_id: String,
    pub host_name: String,
    pub vms_recovered: usize,
    pub vms_failed: usize,
    pub plans: Vec<VmRecoveryPlan>,
}

/// Simulate the failure of `host_id`: where would its VMs restart? Changes
/// nothing.
pub async fn simulate_failover(
    db: &crate::db::Database,
    host_id: &str,
) -> anyhow::Result<RecoverySummary> {
    let host = db.get_host(host_id).await?;
    let hosts = db.list_hosts().await?;
    let vms = db.list_vms().await?;
    let policies = db.list_ha_policies().await?;
    let on_host: Vec<&Vm> = vms
        .iter()
        .filter(|v| v.host_id.as_deref() == Some(host_id))
        .collect();
    let targets = capacities(&hosts, &vms, &policies, |h| {
        h.state == "online" && h.id != host_id
    });
    let victims: Vec<&Vm> = on_host
        .iter()
        .filter(|v| ha_enabled(&policies, &v.id))
        .copied()
        .collect();
    let plan = plan_restarts(&targets, &victims, &policies);

    let mut plans = Vec::new();
    let (mut recovered, mut failed) = (0, 0);
    for vm in on_host {
        let p = plan.iter().find(|p| p.vm_id == vm.id);
        let (status, target, error) = match p {
            None => (
                "would_skip",
                None,
                Some("HA not enabled for this VM".to_string()),
            ),
            Some(p) if p.host_id.is_some() => {
                recovered += 1;
                ("would_recover", p.host_id.clone(), None)
            }
            Some(p) => {
                failed += 1;
                ("would_fail", None, p.reason.clone())
            }
        };
        plans.push(VmRecoveryPlan {
            vm_id: vm.id.clone(),
            vm_name: vm.name.clone(),
            source_host_id: host_id.to_string(),
            target_host_id: target,
            status: status.into(),
            error,
        });
    }
    Ok(RecoverySummary {
        host_id: host_id.to_string(),
        host_name: host.name,
        vms_recovered: recovered,
        vms_failed: failed,
        plans,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::hosts::CreateHost;
    use crate::db::vms::CreateVm;
    use crate::db::Database;

    fn host(id: &str, state: &str, vcpus: i64, mem: i64) -> Host {
        Host {
            id: id.into(),
            name: id.into(),
            address: format!("https://{id}:8443"),
            state: state.into(),
            vcpus_total: vcpus,
            vcpus_used: 0,
            memory_mb: mem,
            memory_used: 0,
            pqc_capable: true,
            version: None,
            last_seen: None,
            created_at: String::new(),
            cluster_cert_sha256: None,
            cluster_port: None,
            fenced_at: None,
            fence_method: None,
            cluster_acked_id: None,
            cluster_acked_ttl_secs: None,
        }
    }

    fn vm(id: &str, host: &str, state: &str, vcpus: i64, mem: i64) -> Vm {
        let mut v: Vm = serde_json::from_value(serde_json::json!({
            "id": id, "name": id, "host_id": host, "state": state,
            "vcpus": vcpus, "memory_mb": mem, "pqc_enabled": true,
            "created_at": "", "encrypted_disk": false,
        }))
        .expect("Vm from JSON");
        v.host_id = Some(host.into());
        v
    }

    fn policy(vm: &str, group: Option<&str>) -> (String, HaPolicy) {
        (
            vm.into(),
            HaPolicy {
                vm_id: vm.into(),
                enabled: true,
                priority: 1,
                restart_order: 0,
                anti_affinity_group: group.map(String::from),
            },
        )
    }

    #[test]
    fn a_vm_in_transit_waits_for_its_destination() {
        let mig = |vm: &str, dst: &str, state: &str| MigrationRecord {
            id: format!("m-{vm}"),
            vm_id: vm.into(),
            src_host: "a".into(),
            dst_host: dst.into(),
            state: state.into(),
            started_at: None,
            completed_at: None,
            error: None,
            options: None,
            progress: None,
            reason: None,
            updated_at: None,
        };
        let hosts = [
            host("a", "fenced", 8, 8192),
            host("b", "online", 8, 8192),
            host("c", "faulted", 8, 8192),
            host("d", "fenced", 8, 8192),
        ];
        let migs = [
            mig("to-online", "b", "in_progress"),
            mig("to-faulted", "c", "in_progress"),
            mig("to-fenced", "d", "in_progress"),
            mig("to-removed", "x", "in_progress"),
            mig("waiting", "b", "queued"),
        ];
        let t = in_transit(&migs, &hosts);
        assert_eq!(
            t,
            HashSet::from(["to-online".to_string(), "to-faulted".to_string()])
        );
    }

    #[test]
    fn a_vm_with_a_tpm_is_not_restarted_on_another_host() {
        let hosts = [host("a", "fenced", 8, 8192), host("b", "online", 8, 8192)];
        let plain = vm("v1", "a", "running", 2, 2048);
        let mut tpm = vm("v2", "a", "running", 2, 2048);
        tpm.tpm_mode = Some("simulator".into());
        let policies: HashMap<_, _> = [policy("v1", None), policy("v2", None)].into();
        let vms = [plain.clone(), tpm.clone()];
        let targets = capacities(&hosts, &vms, &policies, |h| h.state == "online");
        let plan = plan_restarts(&targets, &[&plain, &tpm], &policies);
        let of = |id: &str| plan.iter().find(|p| p.vm_id == id).unwrap();
        assert_eq!(of("v1").host_id.as_deref(), Some("b"));
        assert_eq!(of("v2").host_id, None);
        assert!(of("v2").reason.as_deref().unwrap().contains("has a TPM"));
    }

    #[test]
    fn capacity_counts_running_vms_and_their_groups() {
        let hosts = [
            host("a", "online", 8, 8192),
            host("b", "fenced", 8, 8192),
            host("c", "maintenance", 8, 8192),
        ];
        let vms = [
            vm("v1", "a", "running", 2, 2048),
            vm("v2", "a", "stopped", 4, 4096),
            vm("v3", "a", "ha_pending", 1, 1024),
            vm("v4", "b", "running", 1, 1024),
        ];
        let policies: HashMap<_, _> = [policy("v1", Some("db")), policy("v2", Some("web"))]
            .into_iter()
            .collect();
        let caps = capacities(&hosts, &vms, &policies, |h| h.state == "online");
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].id, "a");
        assert_eq!(caps[0].free_vcpus, 8 - 3);
        assert_eq!(caps[0].free_memory_mb, 8192 - 3072);
        // The stopped VM's group does not bind the host.
        assert_eq!(caps[0].groups, HashSet::from(["db".to_string()]));
    }

    #[test]
    fn restart_plan_keeps_anti_affinity_apart() {
        // Two DB replicas lived on the failed host c; a third runs on a.
        let hosts = [
            host("a", "online", 16, 16384),
            host("b", "online", 16, 16384),
            host("c", "fenced", 16, 16384),
        ];
        let vms = [
            vm("db1", "a", "running", 2, 2048),
            vm("db2", "c", "running", 2, 2048),
            vm("db3", "c", "running", 2, 2048),
        ];
        let policies: HashMap<_, _> = [
            policy("db1", Some("db")),
            policy("db2", Some("db")),
            policy("db3", Some("db")),
        ]
        .into_iter()
        .collect();
        let caps = capacities(&hosts, &vms, &policies, |h| h.state == "online");
        let demands: Vec<_> = vms[1..].iter().map(|v| demand(v, &policies)).collect();
        let plan = placement::plan(&caps, &demands);
        let placed: Vec<_> = plan.iter().filter(|p| p.host_id.is_some()).collect();
        // Only b is free of the group: one of the two restarts there, the
        // other waits.
        assert_eq!(placed.len(), 1);
        assert_eq!(placed[0].host_id.as_deref(), Some("b"));
        assert!(plan
            .iter()
            .any(|p| p.host_id.is_none() && p.reason.is_some()));
    }

    #[tokio::test]
    async fn test_simulate_failover() {
        let db = Database::connect_test().await.unwrap();

        db.insert_host(
            "h1",
            &CreateHost {
                name: "host-a".into(),
                address: "http://a:8080".into(),
                vcpus_total: Some(16),
                memory_mb: Some(32768),
                pqc_capable: Some(true),
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h1", 16, 4, 32768, 8192, true, Some("1.0"))
            .await
            .unwrap();

        db.insert_host(
            "h2",
            &CreateHost {
                name: "host-b".into(),
                address: "http://b:8080".into(),
                vcpus_total: Some(32),
                memory_mb: Some(65536),
                pqc_capable: Some(true),
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h2", 32, 2, 65536, 4096, true, Some("1.0"))
            .await
            .unwrap();

        db.insert_vm(
            "vm1",
            Some("h1"),
            &CreateVm {
                name: "web-1".into(),
                vcpus: 2,
                memory_mb: 2048,
                pqc_enabled: true,
                host_id: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        db.set_vm_ha_enabled("vm1", true, 1).await.unwrap();

        let summary = simulate_failover(&db, "h1").await.unwrap();
        assert_eq!(summary.vms_recovered, 1);
        assert_eq!(summary.vms_failed, 0);
        assert_eq!(summary.plans.len(), 1);
        assert_eq!(summary.plans[0].status, "would_recover");
        assert_eq!(summary.plans[0].target_host_id.as_deref(), Some("h2"));
    }

    #[tokio::test]
    async fn test_recovery_skips_non_ha_vms() {
        let db = Database::connect_test().await.unwrap();

        db.insert_host(
            "h1",
            &CreateHost {
                name: "host-a".into(),
                address: "http://a:8080".into(),
                vcpus_total: Some(16),
                memory_mb: Some(32768),
                pqc_capable: Some(true),
            },
        )
        .await
        .unwrap();

        db.insert_host(
            "h2",
            &CreateHost {
                name: "host-b".into(),
                address: "http://b:8080".into(),
                vcpus_total: Some(32),
                memory_mb: Some(65536),
                pqc_capable: Some(true),
            },
        )
        .await
        .unwrap();
        db.update_host_resources("h2", 32, 0, 65536, 0, true, Some("1.0"))
            .await
            .unwrap();

        db.insert_vm(
            "vm-noha",
            Some("h1"),
            &CreateVm {
                name: "test-vm".into(),
                vcpus: 2,
                memory_mb: 2048,
                pqc_enabled: false,
                host_id: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let summary = simulate_failover(&db, "h1").await.unwrap();
        assert_eq!(summary.vms_recovered, 0);
        assert_eq!(summary.plans[0].status, "would_skip");
    }

    /// Exactly once: two monitors racing to restart the same VM from the
    /// same failed host; only one claim wins.
    #[tokio::test]
    async fn restart_claim_is_exactly_once() {
        let db = Database::connect_test().await.unwrap();
        for (id, name) in [("hx1", "x-a"), ("hx2", "x-b"), ("hx3", "x-c")] {
            db.insert_host(
                id,
                &CreateHost {
                    name: name.into(),
                    address: format!("http://{name}:8080"),
                    vcpus_total: Some(8),
                    memory_mb: Some(8192),
                    pqc_capable: Some(true),
                },
            )
            .await
            .unwrap();
        }
        db.insert_vm(
            "vmx",
            Some("hx1"),
            &CreateVm {
                name: "x".into(),
                vcpus: 1,
                memory_mb: 512,
                pqc_enabled: true,
                host_id: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        db.update_vm_state("vmx", "running").await.unwrap();

        let (a, b) = tokio::join!(
            db.claim_vm_restart("vmx", "hx1", "hx2", RESTART_STATES),
            db.claim_vm_restart("vmx", "hx1", "hx3", RESTART_STATES),
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        assert!(a ^ b, "exactly one claim wins (a={a}, b={b})");
        let v = db.get_vm("vmx").await.unwrap();
        assert_eq!(v.state, "ha_pending");
        assert_eq!(v.ha_restarts, 1);
        assert_eq!(v.host_id.as_deref(), Some(if a { "hx2" } else { "hx3" }));
        // A later retry from the old host claims nothing.
        assert!(!db
            .claim_vm_restart("vmx", "hx1", "hx2", RESTART_STATES)
            .await
            .unwrap());
        // A user-stopped VM is not restarted.
        db.update_vm_state("vmx", "stopped").await.unwrap();
        let host = v.host_id.unwrap();
        assert!(!db
            .claim_vm_restart("vmx", &host, "hx1", RESTART_STATES)
            .await
            .unwrap());
    }
}
