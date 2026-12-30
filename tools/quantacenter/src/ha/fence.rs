// ===========================================================================
// QuantaCenter HA Fencing
// File: tools/quantacenter/src/ha/fence.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// A faulted host's HA VMs are restarted elsewhere only once the host is
// fenced: certain not to run them any more. Three ways, tried in order:
//
//   quorum_lease   The host is a cluster member that acknowledged the
//                  current member set. QuantaCenter revokes its lease on the
//                  other members; once `revocations_needed(N)` of them took
//                  the revocation, no majority can renew the host's lease,
//                  so within one lease TTL it has killed its HA VMs (the
//                  agent, or its fence watchdog if the agent is gone, does
//                  this on its own clock). QuantaCenter waits TTL + margin
//                  from the last needed acknowledgement. Which set the host
//                  acknowledged is in the database, so a QuantaCenter that
//                  restarted during a fencing takes it up again: it collects
//                  the acknowledgements and waits anew (the wait is not
//                  carried over, as it is measured on a clock of its own).
//   fence_command  `[ha] fence_command` (e.g. an IPMI power-off script),
//                  run with QV_HOST_ID / QV_HOST_NAME / QV_HOST_ADDRESS;
//                  exit status 0 means the host is off. After a failure,
//                  or a QuantaCenter restart, it runs again.
//   manual         An admin confirms the host is off:
//                  POST /api/v1/ha/hosts/:id/confirm-fenced.
//
// There is no "assume fenced after a timeout".

use super::{heartbeat, quorum, FenceView, Monitor, Push};
use crate::api::AppState;
use crate::db::hosts::Host;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const QUORUM_LEASE: &str = "quorum_lease";
pub const FENCE_COMMAND: &str = "fence_command";
pub const MANUAL: &str = "manual";

const FENCE_CMD_RETRY: Duration = Duration::from_secs(30);
const FENCE_CMD_TIMEOUT: Duration = Duration::from_secs(120);

/// How long a host may take to answer when QuantaCenter asks if it is back.
const ASK_TIMEOUT: Duration = Duration::from_secs(1);

/// How a faulted host can be fenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    QuorumLease,
    Command,
    /// Only an admin can.
    Manual,
}

/// Pick the fencing method for faulted host `host_id`, which is on member set
/// `acked`.
pub fn method_for(
    host_id: &str,
    members: &[quorum::Member],
    cluster_id: &str,
    acked: Option<&str>,
    has_command: bool,
) -> Method {
    let member = members.iter().any(|m| m.host_id == host_id);
    // The host must have taken the current member set: under an older set
    // it might hold a lease the current members cannot revoke.
    if member && members.len() >= 2 && acked == Some(cluster_id) {
        Method::QuorumLease
    } else if has_command {
        Method::Command
    } else {
        Method::Manual
    }
}

/// A quorum-lease revocation under way.
#[derive(Debug, Clone)]
pub struct Revocation {
    pub cluster_id: String,
    /// Members (other than the host) that took a membership revoking it.
    pub acks: HashSet<String>,
    /// When the host's lease has certainly ended; set once enough members
    /// acknowledged. From then on fencing is committed.
    pub ready_at: Option<Instant>,
}

/// Outcome of counting one push round.
#[derive(Debug, PartialEq, Eq)]
pub enum Tally {
    /// Not enough acknowledgements yet.
    Waiting { acks: usize, needed: usize },
    /// Enough; the lease ends by `ready_at`.
    Holding,
    /// The lease has ended: the host is fenced.
    Fenced,
    /// The member set changed since the revocation began.
    Stale,
}

impl Revocation {
    pub fn new(cluster_id: &str) -> Self {
        Revocation {
            cluster_id: cluster_id.to_string(),
            acks: HashSet::new(),
            ready_at: None,
        }
    }

    /// Count the members that took `push` (which revokes `host_id` if it
    /// lists it) and decide. `hold` is the lease TTL plus margin.
    pub fn record(&mut self, host_id: &str, push: &Push, hold: Duration, now: Instant) -> Tally {
        if push.cluster_id != self.cluster_id {
            return Tally::Stale;
        }
        if push.revoked.iter().any(|r| r == host_id) {
            for p in &push.reachable {
                if p != host_id && push.members.iter().any(|m| &m.host_id == p) {
                    self.acks.insert(p.clone());
                }
            }
        }
        let n = push.members.len();
        if self.ready_at.is_none() && quorum::can_fence(n, self.acks.len()) {
            self.ready_at = Some(now + hold);
        }
        match self.ready_at {
            Some(t) if now >= t => Tally::Fenced,
            Some(_) => Tally::Holding,
            None => Tally::Waiting {
                acks: self.acks.len(),
                needed: quorum::revocations_needed(n.max(1)),
            },
        }
    }
}

/// How long to wait once enough members revoked `h`'s lease: the longest
/// lease it may hold (its TTL may be older than the configured one), plus the
/// margin.
fn hold_for(h: &Host, ttl_secs: u64, margin_secs: u64) -> Duration {
    let ttl = h
        .cluster_acked_ttl_secs
        .map(|t| t.max(0) as u64)
        .unwrap_or(0)
        .max(ttl_secs);
    Duration::from_secs(ttl.saturating_add(margin_secs))
}

fn fresh(state: &AppState, h: &Host) -> bool {
    heartbeat::age_secs(h.last_seen.as_deref(), &chrono::Utc::now())
        .is_some_and(|a| a < state.ha.suspect_after_secs as i64)
}

/// Faulted hosts start fencing; fencing hosts that came back before their
/// revocation took hold go back online.
pub(crate) async fn begin(
    state: &Arc<AppState>,
    mon: &mut Monitor,
    hosts: &[Host],
    members: &[quorum::Member],
    cluster_id: &str,
) {
    let db = &state.db;
    ask_if_back(state, mon, hosts).await;
    for h in hosts {
        match h.state.as_str() {
            "faulted" if mon.answering.contains(&h.id) => {}
            "faulted" => {
                let method = method_for(
                    &h.id,
                    members,
                    cluster_id,
                    h.cluster_acked_id.as_deref(),
                    state.ha.fence_command.is_some(),
                );
                if method == Method::Manual {
                    let msg = format!(
                        "host {} ({}) is faulted and cannot be fenced automatically (it is not a \
                         cluster member on the current member set and no [ha] fence_command is \
                         set); once it is powered off, confirm with \
                         POST /api/v1/ha/hosts/{}/confirm-fenced",
                        h.name, h.id, h.id
                    );
                    mon.once(state, format!("manual:{}", h.id), &h.id, &msg)
                        .await;
                    continue;
                }
                if !db
                    .cas_host_state(&h.id, &["faulted"], "fencing")
                    .await
                    .unwrap_or(false)
                {
                    continue;
                }
                let how = match method {
                    Method::QuorumLease => {
                        mon.revocations
                            .insert(h.id.clone(), Revocation::new(cluster_id));
                        "revoking its quorum lease"
                    }
                    _ => "running the fence command",
                };
                let msg = format!("fencing host {} ({}): {how}", h.name, h.id);
                tracing::warn!("HA: {msg}");
                let _ = db
                    .insert_event("host", &h.id, "ha_fencing", Some(&msg))
                    .await;
                let _ = db.insert_ha_event("host_fencing", &h.id, &msg).await;
            }
            "fencing" => {
                let committed = mon
                    .revocations
                    .get(&h.id)
                    .is_some_and(|r| r.ready_at.is_some());
                if fresh(state, h)
                    && !committed
                    && db
                        .cas_host_state(&h.id, &["fencing"], "online")
                        .await
                        .unwrap_or(false)
                {
                    mon.revocations.remove(&h.id);
                    mon.fence_cmd.remove(&h.id);
                    let msg = format!(
                        "host {} ({}) is back before its fencing took hold; fencing aborted",
                        h.name, h.id
                    );
                    tracing::warn!("HA: {msg}");
                    let _ = db
                        .insert_event("host", &h.id, "ha_fence_aborted", Some(&msg))
                        .await;
                    let _ = db.insert_ha_event("fence_aborted", &h.id, &msg).await;
                    continue;
                }
                if mon.answering.contains(&h.id) {
                    // Its revocation is withdrawn for now, so nothing that
                    // was acknowledged so far counts.
                    mon.revocations.remove(&h.id);
                    continue;
                }
                // Fencing under way that this QuantaCenter knows nothing of:
                // it was started before a restart (or the member set changed
                // and changed back).
                let method = method_for(
                    &h.id,
                    members,
                    cluster_id,
                    h.cluster_acked_id.as_deref(),
                    state.ha.fence_command.is_some(),
                );
                if method == Method::QuorumLease && !mon.revocations.contains_key(&h.id) {
                    mon.revocations
                        .insert(h.id.clone(), Revocation::new(cluster_id));
                    let msg = format!(
                        "fencing of host {} ({}) was under way; revoking its quorum lease again",
                        h.name, h.id
                    );
                    tracing::warn!("HA: {msg}");
                    let _ = db
                        .insert_event("host", &h.id, "ha_fencing", Some(&msg))
                        .await;
                    let _ = db.insert_ha_event("fence_resumed", &h.id, &msg).await;
                }
            }
            _ => {}
        }
    }
}

/// Ask the hosts that are failed, but not certain to be fenced yet, whether
/// they are back. When a network split heals, the first host to return can
/// complete the majority that fences the others, whose heartbeats are only
/// just on their way. One that answers gets `suspect_after_secs` for its
/// heartbeat to arrive; after that its fencing goes on.
async fn ask_if_back(state: &Arc<AppState>, mon: &mut Monitor, hosts: &[Host]) {
    let failed: Vec<&Host> = hosts
        .iter()
        .filter(|h| matches!(h.state.as_str(), "faulted" | "fencing"))
        .collect();
    mon.answered
        .retain(|id, _| failed.iter().any(|h| &h.id == id));
    mon.answering.clear();
    let mut set = tokio::task::JoinSet::new();
    for h in failed {
        let committed = mon
            .revocations
            .get(&h.id)
            .is_some_and(|r| r.ready_at.is_some());
        if committed || fresh(state, h) {
            continue;
        }
        let req = state
            .agent_http
            .get(format!("{}/api/v1/cluster/status", h.address))
            .timeout(ASK_TIMEOUT);
        let id = h.id.clone();
        set.spawn(async move {
            let r = crate::migration::agent_json::<serde_json::Value>(req, "cluster status").await;
            r.is_ok().then_some(id)
        });
    }
    let grace = Duration::from_secs(state.ha.suspect_after_secs);
    while let Some(r) = set.join_next().await {
        let Ok(Some(id)) = r else { continue };
        let first = mon.answered.entry(id.clone()).or_insert_with(Instant::now);
        if first.elapsed() < grace {
            mon.answering.insert(id);
        }
    }
}

/// Advance fencing with this round's acknowledgements.
pub(crate) async fn progress(
    state: &Arc<AppState>,
    mon: &mut Monitor,
    hosts: &[Host],
    push: &Push,
) {
    let db = &state.db;
    let fencing: Vec<&Host> = hosts.iter().filter(|h| h.state == "fencing").collect();
    mon.revocations
        .retain(|id, _| fencing.iter().any(|h| &h.id == id));
    mon.fence_cmd
        .retain(|id, _| fencing.iter().any(|h| &h.id == id));
    let now = Instant::now();

    for h in fencing {
        if mon.answering.contains(&h.id) {
            continue;
        }
        let hold = hold_for(h, state.ha.lease_ttl_secs, state.ha.fence_margin_secs);
        if let Some(rev) = mon.revocations.get_mut(&h.id) {
            let before = rev.ready_at;
            match rev.record(&h.id, push, hold, now) {
                Tally::Fenced => {
                    mon.revocations.remove(&h.id);
                    mark_fenced(
                        state,
                        h,
                        QUORUM_LEASE,
                        "a majority of members revoked its lease and one lease TTL passed",
                    )
                    .await;
                }
                Tally::Holding => {
                    if before.is_none() {
                        let acks: Vec<&String> = rev.acks.iter().collect();
                        tracing::warn!(
                            "HA: host {} ({}): lease revocation acknowledged by {:?}; \
                             fenced in {}s",
                            h.name,
                            h.id,
                            acks,
                            hold.as_secs()
                        );
                    }
                }
                Tally::Waiting { acks, needed } => {
                    let msg = format!(
                        "fencing of host {} ({}) waits: {acks} of {needed} needed members \
                         acknowledged its lease revocation (QuantaCenter reaches {} of {} \
                         members)",
                        h.name,
                        h.id,
                        push.reachable.len(),
                        push.members.len()
                    );
                    mon.once(state, format!("wait:{}:{acks}", h.id), &h.id, &msg)
                        .await;
                }
                Tally::Stale => {
                    mon.revocations.remove(&h.id);
                    let msg = format!(
                        "the cluster member set changed while host {} ({}) was being fenced; \
                         it may still hold a lease under the old set, so it needs the fence \
                         command or an admin's confirmation",
                        h.name, h.id
                    );
                    mon.once(state, format!("stale:{}", h.id), &h.id, &msg)
                        .await;
                }
            }
        } else if let Some(cmd) = state.ha.fence_command.clone() {
            let due = mon
                .fence_cmd
                .get(&h.id)
                .is_none_or(|t| t.elapsed() >= FENCE_CMD_RETRY);
            if !due {
                continue;
            }
            mon.fence_cmd.insert(h.id.clone(), Instant::now());
            match run_fence_command(&cmd, h).await {
                Ok(()) => mark_fenced(state, h, FENCE_COMMAND, "the fence command succeeded").await,
                Err(e) => {
                    tracing::error!("HA: fence command for host {} failed: {e}", h.name);
                    let _ = db
                        .insert_ha_event(
                            "fence_command_failed",
                            &h.id,
                            &format!("fence command failed: {e}"),
                        )
                        .await;
                }
            }
        } else {
            let msg = format!(
                "fencing of host {} ({}) cannot finish automatically (its lease cannot be \
                 revoked under the current member set and no [ha] fence_command is set); once \
                 it is powered off, confirm with POST /api/v1/ha/hosts/{}/confirm-fenced",
                h.name, h.id, h.id
            );
            mon.once(state, format!("manual:{}", h.id), &h.id, &msg)
                .await;
        }
    }
}

async fn mark_fenced(state: &AppState, h: &Host, method: &str, why: &str) {
    match state.db.set_host_fenced(&h.id, method).await {
        Ok(true) => {
            let msg = format!("host {} ({}) fenced ({method}): {why}", h.name, h.id);
            tracing::warn!("HA: {msg}");
            let _ = state
                .db
                .insert_event("host", &h.id, "ha_fenced", Some(&msg))
                .await;
            let _ = state.db.insert_ha_event("host_fenced", &h.id, &msg).await;
        }
        Ok(false) => {}
        Err(e) => tracing::error!("HA: mark host {} fenced: {e}", h.name),
    }
}

async fn run_fence_command(cmd: &str, h: &Host) -> Result<(), String> {
    let mut c = tokio::process::Command::new("sh");
    c.arg("-c")
        .arg(cmd)
        .env("QV_HOST_ID", &h.id)
        .env("QV_HOST_NAME", &h.name)
        .env("QV_HOST_ADDRESS", &h.address)
        .kill_on_drop(true);
    let out = tokio::time::timeout(FENCE_CMD_TIMEOUT, c.output())
        .await
        .map_err(|_| format!("timed out after {}s", FENCE_CMD_TIMEOUT.as_secs()))?
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// An admin confirms that a faulted or fencing host is powered off.
pub async fn manual_fence_confirm(state: &AppState, host_id: &str) -> anyhow::Result<Host> {
    let host = state.db.get_host(host_id).await?;
    if !state.db.set_host_fenced(host_id, MANUAL).await? {
        anyhow::bail!(
            "host {} is '{}'; only a faulted or fencing host can be confirmed fenced",
            host.name,
            host.state
        );
    }
    let msg = format!(
        "host {} ({}) confirmed fenced by an admin",
        host.name, host.id
    );
    tracing::warn!("HA: {msg}");
    let _ = state
        .db
        .insert_event("host", host_id, "ha_fenced", Some(&msg))
        .await;
    let _ = state.db.insert_ha_event("host_fenced", host_id, &msg).await;
    state.ha_kick.notify_one();
    state.db.get_host(host_id).await
}

/// Fencing as the API reports it.
pub(crate) fn views(mon: &Monitor, hosts: &[Host], push: &Push, now: Instant) -> Vec<FenceView> {
    hosts
        .iter()
        .filter(|h| matches!(h.state.as_str(), "faulted" | "fencing"))
        .map(|h| {
            let needed = quorum::revocations_needed(push.members.len().max(1));
            if let Some(r) = mon.revocations.get(&h.id) {
                let mut acks: Vec<String> = r.acks.iter().cloned().collect();
                acks.sort();
                FenceView {
                    host_id: h.id.clone(),
                    method: QUORUM_LEASE.into(),
                    blocked: (r.ready_at.is_none() && !push.has_quorum()).then(|| {
                        "QuantaCenter does not reach enough members to revoke the lease".into()
                    }),
                    acks,
                    acks_needed: needed,
                    fenced_in_secs: r
                        .ready_at
                        .map(|t| t.saturating_duration_since(now).as_secs()),
                }
            } else {
                let cmd = mon.fence_cmd.contains_key(&h.id);
                let back = mon.answering.contains(&h.id);
                FenceView {
                    host_id: h.id.clone(),
                    method: match (back, cmd) {
                        (true, _) => QUORUM_LEASE,
                        (_, true) => FENCE_COMMAND,
                        _ => MANUAL,
                    }
                    .into(),
                    acks: vec![],
                    acks_needed: needed,
                    fenced_in_secs: None,
                    blocked: if back {
                        Some("the host answers again; waiting for its heartbeat".into())
                    } else {
                        (!cmd).then(|| "waiting for an admin's confirmation".into())
                    },
                }
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(n: usize) -> Vec<quorum::Member> {
        (0..n)
            .map(|i| quorum::Member {
                host_id: format!("h{i}"),
                peer_addr: format!("10.0.0.{i}:49151"),
                cert_sha256: format!("C{i}"),
            })
            .collect()
    }

    fn push(n: usize, revoked: &[&str], reachable: &[&str]) -> Push {
        Push {
            members: members(n),
            cluster_id: "c1".into(),
            revoked: revoked.iter().map(|s| s.to_string()).collect(),
            reachable: reachable.iter().map(|s| s.to_string()).collect(),
            without_watchdog: vec![],
        }
    }

    const HOLD: Duration = Duration::from_secs(15);

    #[test]
    fn method_needs_current_membership() {
        let m = members(3);
        let f = |id, m: &[quorum::Member], acked, cmd| method_for(id, m, "c1", acked, cmd);
        // Never acknowledged a member set: command if any, else manual.
        assert_eq!(f("h0", &m, None, false), Method::Manual);
        assert_eq!(f("h0", &m, None, true), Method::Command);
        // Acknowledged an older set.
        assert_eq!(f("h0", &m, Some("c0"), false), Method::Manual);
        // Acknowledged the current set.
        assert_eq!(f("h0", &m, Some("c1"), false), Method::QuorumLease);
        assert_eq!(f("h0", &m, Some("c1"), true), Method::QuorumLease);
        // Not a member, or a one-member cluster.
        assert_eq!(f("h9", &m, Some("c1"), false), Method::Manual);
        assert_eq!(f("h0", &members(1), Some("c1"), false), Method::Manual);
    }

    /// QuantaCenter was restarted with a shorter lease TTL while the host
    /// was gone: the host never heard of it.
    #[test]
    fn the_hold_covers_the_lease_the_host_really_has() {
        let mut h: Host = serde_json::from_value(serde_json::json!({
            "id": "h0", "name": "h0", "address": "https://h0:8443", "state": "fencing",
            "vcpus_total": 1, "vcpus_used": 0, "memory_mb": 1, "memory_used": 0,
            "pqc_capable": true, "created_at": "",
        }))
        .unwrap();
        assert_eq!(hold_for(&h, 10, 5), Duration::from_secs(15));
        h.cluster_acked_ttl_secs = Some(60);
        assert_eq!(hold_for(&h, 10, 5), Duration::from_secs(65));
        h.cluster_acked_ttl_secs = Some(5);
        assert_eq!(hold_for(&h, 10, 5), Duration::from_secs(15));
    }

    #[test]
    fn majority_side_fences_after_the_hold() {
        // QuantaCenter with h1 and h2; h0 is cut off.
        let t0 = Instant::now();
        let mut r = Revocation::new("c1");
        let p = push(3, &["h0"], &["h1", "h2"]);
        assert_eq!(r.record("h0", &p, HOLD, t0), Tally::Holding);
        assert_eq!(
            r.record("h0", &p, HOLD, t0 + Duration::from_secs(14)),
            Tally::Holding
        );
        assert_eq!(r.record("h0", &p, HOLD, t0 + HOLD), Tally::Fenced);
    }

    #[test]
    fn minority_side_never_fences() {
        // Split brain: QuantaCenter and h0 on one side, h1 and h2 on the
        // other. QuantaCenter sees h1 and h2 fail and tries to fence both;
        // only h0 can acknowledge, which is never enough.
        let t0 = Instant::now();
        for target in ["h1", "h2"] {
            let mut r = Revocation::new("c1");
            let p = push(3, &["h1", "h2"], &["h0"]);
            for s in [0, 60, 600, 6000] {
                assert_eq!(
                    r.record(target, &p, HOLD, t0 + Duration::from_secs(s)),
                    Tally::Waiting { acks: 1, needed: 2 }
                );
            }
        }
        // Five hosts, QuantaCenter with two of them: two acks of three.
        let mut r = Revocation::new("c1");
        let p = push(5, &["h4"], &["h0", "h1"]);
        assert_eq!(
            r.record("h4", &p, HOLD, t0),
            Tally::Waiting { acks: 2, needed: 3 }
        );
    }

    #[test]
    fn acks_accumulate_and_ignore_the_fenced_host_and_strangers() {
        let t0 = Instant::now();
        let mut r = Revocation::new("c1");
        // The host itself and a non-member do not count.
        let p = push(3, &["h0"], &["h0", "h1", "h9"]);
        assert_eq!(
            r.record("h0", &p, HOLD, t0),
            Tally::Waiting { acks: 1, needed: 2 }
        );
        // A push that does not revoke h0 is no acknowledgement.
        let p = push(3, &[], &["h2"]);
        assert_eq!(
            r.record("h0", &p, HOLD, t0),
            Tally::Waiting { acks: 1, needed: 2 }
        );
        // h2 takes a revoking push in a later round.
        let p = push(3, &["h0"], &["h2"]);
        assert_eq!(r.record("h0", &p, HOLD, t0), Tally::Holding);
        // The hold counts from the last needed acknowledgement.
        assert_eq!(r.record("h0", &p, HOLD, t0 + HOLD), Tally::Fenced);
    }

    #[test]
    fn member_set_change_invalidates_the_revocation() {
        let mut r = Revocation::new("c0");
        let p = push(3, &["h0"], &["h1", "h2"]);
        assert_eq!(r.record("h0", &p, HOLD, Instant::now()), Tally::Stale);
    }
}
