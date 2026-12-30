// ===========================================================================
// QuantaCenter HA (High Availability) Monitor
// File: tools/quantacenter/src/ha/mod.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// Every `[ha] check_interval_secs` (and whenever something kicks it):
//
//   1. learn each agent's cluster identity (certificate, lease port);
//   2. move hosts online -> suspect -> faulted by the age of their last
//      heartbeat or poll (heartbeat.rs);
//   3. start fencing faulted hosts (fence.rs): through the agents' quorum
//      lease, else the configured fence command, else wait for an admin;
//   4. push the cluster membership (members, revoked hosts, each host's HA
//      VMs) to every reachable agent; an agent's answer acknowledges the
//      revocations in it;
//   5. finish fencing once enough members acknowledged a revocation and one
//      lease TTL (plus margin) has passed;
//   6. restart the HA VMs of fenced hosts on healthy hosts, exactly once
//      (recovery.rs); restart HA VMs that self-fenced when their host has
//      its lease back and QuantaCenter sees a majority; take fenced hosts
//      back once they return, removing VMs that moved away.
//
// Nothing is restarted while a host might still run it: a host is fenced
// only through a lease revocation a majority acknowledged, a fence command
// that succeeded, or an admin's confirmation.
//
// QuantaCenter may stop at any point of this. What it needs to carry on is in
// the database: host and VM states, and which member set each host is on
// (hosts.cluster_acked_id). A fencing found under way at the start is run
// again from the revocation (fence.rs); a VM is claimed by a compare-and-swap,
// so it is not restarted twice.

pub mod fence;
pub mod heartbeat;
pub mod quorum;
pub mod recovery;

use crate::api::AppState;
use crate::db::hosts::Host;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Host states QuantaCenter pushes membership to (alive as far as it
/// knows). Faulted, fencing and fenced hosts get nothing.
const PUSH_STATES: &[&str] = &["online", "suspect", "offline", "maintenance", "registering"];

/// How long a membership push may take.
const PUSH_TIMEOUT: Duration = Duration::from_secs(3);

/// A check that comes this much later than it should, or a database that
/// takes this long to answer, means QuantaCenter was not watching.
const STALL: Duration = Duration::from_secs(5);

/// What QuantaCenter's HA monitor sees (GET /api/v1/ha/status).
#[derive(Debug, Clone, Default, Serialize)]
pub struct HaView {
    pub enabled: bool,
    pub cluster_id: Option<String>,
    /// Cluster members (hosts with a known agent certificate and lease port).
    pub members: Vec<String>,
    /// Members that took the last membership push.
    pub reachable: Vec<String>,
    pub majority: usize,
    /// QuantaCenter reaches a majority of the members. Without it,
    /// QuantaCenter fences nothing and restarts nothing.
    pub has_quorum: bool,
    /// Reachable members without a running fence watchdog: if the agent there
    /// hangs, nothing kills the host's HA VMs when its lease ends.
    pub without_watchdog: Vec<String>,
    pub fencing: Vec<FenceView>,
    pub last_check: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FenceView {
    pub host_id: String,
    pub method: String,
    /// Members that acknowledged the host's lease revocation.
    pub acks: Vec<String>,
    pub acks_needed: usize,
    /// Seconds until the host's lease has certainly ended.
    pub fenced_in_secs: Option<u64>,
    /// Why fencing does not progress, if it does not.
    pub blocked: Option<String>,
}

/// State kept between checks, in memory only: everything here can be lost to
/// a QuantaCenter restart (fence.rs starts revocations again).
pub(crate) struct Monitor {
    /// Since when QuantaCenter has been watching the hosts without a break.
    pub watching_since: Instant,
    /// Hosts being fenced through the quorum lease.
    pub revocations: HashMap<String, fence::Revocation>,
    /// Hosts being fenced by the fence command -> when it last ran.
    pub fence_cmd: HashMap<String, Instant>,
    /// Failed hosts that answered when asked whether they are back -> since
    /// when.
    pub answered: HashMap<String, Instant>,
    /// Those of them that are not fenced for now, because their heartbeat
    /// should arrive any moment.
    pub answering: HashSet<String>,
    /// VMs the agent of their host does not know -> since when.
    pub unknown: HashMap<String, Instant>,
    /// VMs restarted in place after they died.
    pub relapses: HashMap<String, recovery::Relapse>,
    /// Messages already logged once.
    pub logged: HashSet<String>,
}

impl Monitor {
    fn new() -> Self {
        Monitor {
            watching_since: Instant::now(),
            revocations: HashMap::new(),
            fence_cmd: HashMap::new(),
            answered: HashMap::new(),
            answering: HashSet::new(),
            unknown: HashMap::new(),
            relapses: HashMap::new(),
            logged: HashSet::new(),
        }
    }

    /// QuantaCenter was not watching until now: old `last_seen` times say
    /// nothing about the hosts.
    fn start_watching(&mut self) {
        self.watching_since = Instant::now();
    }

    /// Log `msg` (and record an event) the first time `key` is seen.
    pub async fn once(&mut self, state: &AppState, key: String, host_id: &str, msg: &str) {
        if self.logged.insert(key) {
            tracing::warn!("HA: {msg}");
            let _ = state.db.insert_ha_event("ha_blocked", host_id, msg).await;
        }
    }
}

/// Result of one membership push round.
pub(crate) struct Push {
    pub members: Vec<quorum::Member>,
    pub cluster_id: String,
    pub revoked: Vec<String>,
    /// Members that took this round's membership.
    pub reachable: HashSet<String>,
    /// Those of them that reported no running fence watchdog.
    pub without_watchdog: Vec<String>,
}

impl Push {
    pub fn has_quorum(&self) -> bool {
        !self.members.is_empty() && self.reachable.len() >= quorum::majority(self.members.len())
    }
}

/// Start the HA monitor.
pub fn start_ha_monitor(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if !state.ha.enabled {
            tracing::info!("HA monitor disabled ([ha] enabled = false)");
            let _ = shutdown.changed().await;
            return;
        }
        let interval = Duration::from_secs(state.ha.check_interval_secs.max(1));
        let mut mon = Monitor::new();
        loop {
            if let Err(e) = tick(&state, &mut mon).await {
                tracing::error!("HA monitor: {e:#}");
                // Without the database no heartbeat was recorded either.
                mon.start_watching();
            }
            let slept_from = chrono::Utc::now();
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = state.ha_kick.notified() => {}
                _ = shutdown.changed() => {
                    tracing::info!("HA monitor shutting down");
                    break;
                }
            }
            if stalled(slept_from, chrono::Utc::now(), interval) {
                tracing::warn!(
                    "HA monitor: QuantaCenter was suspended or the clock changed; \
                     host failure times start over"
                );
                mon.start_watching();
            }
        }
    })
}

/// Whether a sleep of `interval` that ran from `from` to `to` on the wall
/// clock was no sleep of `interval` (the process or the machine was stopped,
/// or the clock was set).
fn stalled(
    from: chrono::DateTime<chrono::Utc>,
    to: chrono::DateTime<chrono::Utc>,
    interval: Duration,
) -> bool {
    match to.signed_duration_since(from).to_std() {
        Ok(d) => d > interval + STALL,
        Err(_) => true,
    }
}

async fn tick(state: &Arc<AppState>, mon: &mut Monitor) -> anyhow::Result<()> {
    let db = &state.db;
    let ha = &state.ha;

    // 1. Cluster identities.
    let asked = Instant::now();
    let hosts = db.list_hosts().await?;
    if asked.elapsed() > STALL {
        // Heartbeats waited for the database as well.
        mon.start_watching();
    }
    learn_identities(state, &hosts).await;

    // 2. Failure detection.
    let hosts = db.list_hosts().await?;
    let now = chrono::Utc::now();
    let watched = mon.watching_since.elapsed().as_secs() as i64;
    for h in &hosts {
        let age = heartbeat::age_secs(h.last_seen.as_deref(), &now);
        let Some(next) = heartbeat::next_state(
            &h.state,
            age,
            watched,
            ha.suspect_after_secs,
            ha.faulted_after_secs,
        ) else {
            continue;
        };
        if db.cas_host_state(&h.id, &[h.state.as_str()], next).await? {
            let msg = format!(
                "host {} ({}) {} -> {next} (last seen {}s ago)",
                h.name,
                h.id,
                h.state,
                age.unwrap_or(-1)
            );
            if next == "online" {
                tracing::info!("HA: {msg}");
            } else {
                tracing::warn!("HA: {msg}");
            }
            let _ = db
                .insert_event("host", &h.id, &format!("ha_{next}"), Some(&msg))
                .await;
            if next == "faulted" {
                let _ = db.insert_ha_event("host_faulted", &h.id, &msg).await;
            }
        }
    }

    // 3. Start fencing faulted hosts; abort fencing of hosts that came back
    //    before their revocation took hold.
    let hosts = db.list_hosts().await?;
    let members = quorum::members(&hosts);
    let cid = quorum::cluster_id(&members);
    fence::begin(state, mon, &hosts, &members, &cid).await;

    // 4. Membership.
    let hosts = db.list_hosts().await?;
    let push = push_membership(state, mon, &hosts).await?;

    // 5. Fencing progress.
    fence::progress(state, mon, &hosts, &push).await;

    // 6. Recovery.
    let hosts = db.list_hosts().await?;
    recovery::rejoin(state, &hosts).await;
    if push.has_quorum() {
        recovery::restart_lost(state, mon, &hosts, &push).await;
    }
    if recovery::restart_from_fenced(state, &hosts).await > 0 {
        // Claimed VMs changed hosts: their new hosts must guard them (count
        // them as HA VMs that need the lease) before they start.
        let _ = push_membership(state, mon, &hosts).await;
    }
    recovery::start_pending(state, &hosts).await;

    // The view the API reports.
    let now_i = Instant::now();
    let view = HaView {
        enabled: true,
        cluster_id: (!push.members.is_empty()).then(|| push.cluster_id.clone()),
        members: push.members.iter().map(|m| m.host_id.clone()).collect(),
        reachable: {
            let mut r: Vec<String> = push.reachable.iter().cloned().collect();
            r.sort();
            r
        },
        majority: quorum::majority(push.members.len().max(1)),
        has_quorum: push.has_quorum(),
        without_watchdog: push.without_watchdog.clone(),
        fencing: fence::views(mon, &hosts, &push, now_i),
        last_check: Some(chrono::Utc::now().to_rfc3339()),
    };
    *state.ha_view.lock().unwrap_or_else(|e| e.into_inner()) = view;
    Ok(())
}

#[derive(serde::Deserialize)]
struct AgentIdentity {
    cert_sha256: String,
    #[serde(default)]
    cluster_port: Option<u16>,
}

/// Fetch the certificate fingerprint and lease port of agents that QuantaCenter
/// hears from but does not know yet (or whose identity changed).
async fn learn_identities(state: &Arc<AppState>, hosts: &[Host]) {
    for h in hosts {
        if !matches!(h.state.as_str(), "online" | "maintenance") {
            continue;
        }
        if h.cluster_cert_sha256.is_some() && h.cluster_port.is_some() {
            continue;
        }
        let url = format!("{}/api/v1/migration/identity", h.address);
        let ident: AgentIdentity = match crate::migration::agent_json(
            state.agent_http.get(&url).timeout(PUSH_TIMEOUT),
            "agent identity",
        )
        .await
        {
            Ok(i) => i,
            Err(e) => {
                tracing::debug!("HA: host {}: {e}", h.name);
                continue;
            }
        };
        if ident.cluster_port.is_none() {
            tracing::debug!(
                "HA: host {} has no cluster lease listener; it is not a cluster member",
                h.name
            );
        }
        if ident.cluster_port.map(i64::from) == h.cluster_port
            && Some(&ident.cert_sha256) == h.cluster_cert_sha256.as_ref()
        {
            continue;
        }
        match state
            .db
            .set_host_cluster_identity(&h.id, &ident.cert_sha256, ident.cluster_port)
            .await
        {
            Ok(()) => tracing::info!(
                "HA: host {} cluster identity {} (lease port {:?})",
                h.name,
                ident.cert_sha256,
                ident.cluster_port
            ),
            Err(e) => tracing::warn!("HA: host {}: store identity: {e}", h.name),
        }
    }
}

/// What to store about a host before sending it member set `cluster_id` with
/// lease TTL `ttl` (seconds), given what is stored. The host may take the push
/// without QuantaCenter ever learning it, so from here on the row must be true
/// whether or not it did. None: it is already.
fn ack_before_push(
    acked: Option<(&str, i64)>,
    cluster_id: &str,
    ttl: i64,
) -> Option<Option<(String, i64)>> {
    match acked {
        Some((id, t)) if id == cluster_id => (t < ttl).then(|| Some((id.to_string(), ttl))),
        Some(_) => Some(None),
        None => None,
    }
}

/// The longest lease (seconds) a host may hold once it answered a push with
/// lease TTL `ttl`: what it earned under earlier settings runs on.
fn ack_ttl(status: &serde_json::Value, members: usize, ttl: i64) -> i64 {
    // A single member always holds its lease; nobody could revoke it.
    if members < 2 {
        return ttl;
    }
    let left = status
        .get("lease_remaining_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        .div_ceil(1000);
    ttl.max(i64::try_from(left).unwrap_or(i64::MAX))
}

/// Push the current membership to every member QuantaCenter considers
/// alive. Each push the agent took also acknowledges the revocations in it.
pub(crate) async fn push_membership(
    state: &Arc<AppState>,
    mon: &mut Monitor,
    hosts: &[Host],
) -> anyhow::Result<Push> {
    let members = quorum::members(hosts);
    let cluster_id = quorum::cluster_id(&members);
    let member_ids: HashSet<&str> = members.iter().map(|m| m.host_id.as_str()).collect();
    let mut revoked: Vec<String> = hosts
        .iter()
        .filter(|h| matches!(h.state.as_str(), "fencing" | "fenced"))
        .filter(|h| h.state == "fenced" || !mon.answering.contains(&h.id))
        .filter(|h| member_ids.contains(h.id.as_str()))
        .map(|h| h.id.clone())
        .collect();
    revoked.sort();

    let policies = state.db.list_ha_policies().await?;
    let vms = state.db.list_vms().await?;
    let mut ha_vms: HashMap<&str, Vec<String>> = HashMap::new();
    for vm in &vms {
        let Some(host) = vm.host_id.as_deref() else {
            continue;
        };
        if policies.get(&vm.id).is_some_and(|p| p.enabled) {
            ha_vms.entry(host).or_default().push(vm.id.clone());
        }
    }
    // A VM that is migrating may start running on the destination any moment:
    // the destination guards it as well.
    let moving = state.db.list_active_migrations().await?;
    for m in moving.iter().filter(|m| m.state != "queued") {
        let list = ha_vms.entry(m.dst_host.as_str()).or_default();
        if policies.get(&m.vm_id).is_some_and(|p| p.enabled) && !list.contains(&m.vm_id) {
            list.push(m.vm_id.clone());
        }
    }

    let specs: Vec<serde_json::Value> = members
        .iter()
        .map(|m| {
            serde_json::json!({
                "host_id": m.host_id,
                "peer_addr": m.peer_addr,
                "cert_sha256": m.cert_sha256,
            })
        })
        .collect();
    let ttl = state.ha.lease_ttl_secs as i64;
    let ttl_ms = state.ha.lease_ttl_secs * 1000;
    let renew_ms = state.ha.lease_renew_ms;

    let mut set = tokio::task::JoinSet::new();
    for h in hosts {
        if !member_ids.contains(h.id.as_str()) || !PUSH_STATES.contains(&h.state.as_str()) {
            continue;
        }
        let acked = h
            .cluster_acked_id
            .as_deref()
            .map(|id| (id, h.cluster_acked_ttl_secs.unwrap_or(i64::MAX)));
        if let Some(ack) = ack_before_push(acked, &cluster_id, ttl) {
            let ack = ack.as_ref().map(|(id, t)| (id.as_str(), *t));
            state.db.set_host_cluster_ack(&h.id, ack).await?;
        }
        let body = serde_json::json!({
            "cluster_id": cluster_id,
            "self_host_id": h.id,
            "lease_ttl_ms": ttl_ms,
            "renew_interval_ms": renew_ms,
            "members": specs,
            "revoked": revoked,
            "ha_vms": ha_vms.get(h.id.as_str()).cloned().unwrap_or_default(),
        });
        let req = state
            .agent_http
            .put(format!("{}/api/v1/cluster/membership", h.address))
            .timeout(PUSH_TIMEOUT)
            .json(&body);
        let (id, name) = (h.id.clone(), h.name.clone());
        set.spawn(async move {
            let r: Result<serde_json::Value, String> =
                crate::migration::agent_json(req, "cluster membership").await;
            (id, name, r)
        });
    }
    let mut reachable = HashSet::new();
    let mut without_watchdog = Vec::new();
    while let Some(res) = set.join_next().await {
        let Ok((id, name, r)) = res else { continue };
        match r {
            Ok(status) => {
                mon.logged.remove(&format!("push:{id}"));
                let took = (cluster_id.as_str(), ack_ttl(&status, members.len(), ttl));
                let stored = hosts.iter().find(|h| h.id == id).and_then(|h| {
                    Some((h.cluster_acked_id.as_deref()?, h.cluster_acked_ttl_secs?))
                });
                if stored != Some(took) {
                    state.db.set_host_cluster_ack(&id, Some(took)).await?;
                }
                // Agents from before the report say nothing.
                let watchdog = status.get("fence_watchdog").and_then(|v| v.as_bool());
                let key = format!("watchdog:{id}");
                if watchdog == Some(false) {
                    without_watchdog.push(id.clone());
                    let guards = ha_vms.get(id.as_str()).is_some_and(|v| !v.is_empty());
                    if guards && mon.logged.insert(key) {
                        tracing::warn!(
                            "HA: host {name} runs HA VMs without a fence watchdog; start \
                             quantavirt-fence-watchdog.service there"
                        );
                    }
                } else {
                    mon.logged.remove(&key);
                }
                reachable.insert(id);
            }
            Err(e) => {
                if mon.logged.insert(format!("push:{id}")) {
                    tracing::warn!("HA: membership push to host {name} failed: {e}");
                }
            }
        }
    }
    without_watchdog.sort();
    Ok(Push {
        members,
        cluster_id,
        revoked,
        reachable,
        without_watchdog,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(n: usize, reachable: &[&str]) -> Push {
        Push {
            members: (0..n)
                .map(|i| quorum::Member {
                    host_id: format!("h{i}"),
                    peer_addr: format!("10.0.0.{i}:49151"),
                    cert_sha256: "AA".into(),
                })
                .collect(),
            cluster_id: "c".into(),
            revoked: vec![],
            reachable: reachable.iter().map(|s| s.to_string()).collect(),
            without_watchdog: vec![],
        }
    }

    /// QuantaCenter may stop between any two steps of a push; the stored
    /// acknowledgement has to hold for a host that took it and one that did
    /// not.
    #[test]
    fn stored_ack_is_safe_before_the_push() {
        // Nothing known, or nothing changes: nothing to write.
        assert_eq!(ack_before_push(None, "c1", 30), None);
        assert_eq!(ack_before_push(Some(("c1", 30)), "c1", 30), None);
        // Another set: from now on the host may be on either.
        assert_eq!(ack_before_push(Some(("c0", 30)), "c1", 30), Some(None));
        // A longer lease counts before the host has it, a shorter one only
        // once the host answered.
        assert_eq!(
            ack_before_push(Some(("c1", 10)), "c1", 30),
            Some(Some(("c1".to_string(), 30)))
        );
        assert_eq!(ack_before_push(Some(("c1", 60)), "c1", 30), None);
    }

    #[test]
    fn acked_ttl_covers_a_lease_earned_under_longer_settings() {
        let st = |ms: serde_json::Value| serde_json::json!({ "lease_remaining_ms": ms });
        assert_eq!(ack_ttl(&st(9_300.into()), 3, 10), 10);
        assert_eq!(ack_ttl(&st(serde_json::Value::Null), 3, 10), 10);
        // The TTL was lowered from 60 s; the lease held still has 41.2 s.
        assert_eq!(ack_ttl(&st(41_200.into()), 3, 10), 42);
        // A single member reports an endless lease.
        assert_eq!(ack_ttl(&st((u64::MAX / 1_000_000).into()), 1, 10), 10);
    }

    #[test]
    fn a_stopped_quantacenter_is_noticed() {
        let t = chrono::Utc::now();
        let s = |ms: i64| {
            stalled(
                t,
                t + chrono::Duration::milliseconds(ms),
                Duration::from_secs(5),
            )
        };
        assert!(!s(0), "kicked at once");
        assert!(!s(5_100));
        assert!(s(60_000), "suspended");
        assert!(s(-3_000), "clock set back");
    }

    #[test]
    fn quantacenter_needs_a_majority_of_members() {
        assert!(!push(0, &[]).has_quorum());
        assert!(push(1, &["h0"]).has_quorum());
        assert!(!push(3, &["h0"]).has_quorum(), "minority side");
        assert!(push(3, &["h1", "h2"]).has_quorum());
        assert!(!push(4, &["h0", "h1"]).has_quorum());
        assert!(push(4, &["h0", "h1", "h3"]).has_quorum());
    }
}
