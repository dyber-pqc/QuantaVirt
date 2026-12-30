// ===========================================================================
// QuantaVirt Host Agent — Cluster Membership, Quorum Leases, Self-Fencing
// File: tools/quantavirt-agent/src/cluster.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// QuantaCenter restarts a failed host's HA VMs elsewhere. That is only safe
// if the failed host is certain not to be running them any more: a host that
// is merely cut off from the network (or whose agent died) must stop its HA
// VMs before anyone else starts them. This module gives each agent a quorum
// lease and kills the host's HA VMs when the lease lapses.
//
// Membership. QuantaCenter pushes the member list (PUT
// /api/v1/cluster/membership): every member's host id, lease address and
// certificate fingerprint, a `cluster_id` naming that member set, the lease
// TTL, the host ids it has revoked, and the HA-protected VMs on this host.
//
// Leases. Every `renew_interval` each agent asks every peer, over TLS 1.3
// with the hybrid X25519MLKEM768 key exchange only, both sides pinning
// certificates from the member list, to renew its lease. A peer grants
// unless the requester is unknown, from another member set, or revoked.
// A host holds its lease while it has grants from a majority of the members
// counting its own vote: it holds until
//     (send time of its k-th most recent peer grant) + TTL,  k = N/2,
// measured on its own CLOCK_BOOTTIME from *before* each request was sent.
//
// Fencing. To fence host X, QuantaCenter adds X to `revoked` on the other
// members and needs acknowledgements from at least N - majority(N) + 1 of
// them (`revocations_needed`). Any majority X could still collect intersects
// that set, and no revoking member grants X again, so X's lease ends at most
// TTL after the last acknowledgement; QuantaCenter waits TTL plus a margin
// before restarting X's VMs. A QuantaCenter in a minority partition cannot
// collect the acknowledgements, so it restarts nothing.
//
// Self-fence. When this host's lease lapses (held -> not held), the agent
// SIGKILLs its HA VMs, and it refuses to start an HA VM without a lease.
// The agent also writes its lease deadline and the HA VMs' PIDs to
// `[cluster] lease_file`; `quantavirt-agent --fence-watchdog`, a separate
// process, kills those QEMUs when the deadline passes, which covers the
// agent itself crashing or hanging. With `--hw-watchdog /dev/watchdog` the
// watchdog also stops petting the hardware watchdog (host reset) if it
// cannot kill them, or if it dies.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quantavirt_tls::hybrid::{self, Identity};
use quantavirt_tls::Fingerprint;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::controller::VmState;
use crate::state::AgentState;

/// First line of a lease request and of the lease file.
pub const LEASE_PROTOCOL: &str = "QVLEASE1";

/// Bounds for the timing QuantaCenter pushes.
const MIN_RENEW_MS: u64 = 200;
const MAX_TTL_MS: u64 = 600_000;

/// How often the agent re-evaluates its lease.
const EVALUATE_EVERY: Duration = Duration::from_millis(200);

/// Reason recorded on VMs killed by a self-fence.
pub const SELF_FENCE_REASON: &str = "self-fenced: this host lost its cluster quorum lease";

// ---------------------------------------------------------------------------
// Quorum arithmetic (QuantaCenter uses the same rules)
// ---------------------------------------------------------------------------

/// Votes needed out of `n` members.
pub fn majority(n: usize) -> usize {
    n / 2 + 1
}

/// Revocations (from members other than the fenced host) QuantaCenter must
/// collect before it may count on the fenced host's lease ending: enough
/// that every majority containing the fenced host includes a revoker.
pub fn revocations_needed(n: usize) -> usize {
    n - majority(n) + 1
}

/// When a lease backed by these peer grants ends. `grants` are the send
/// times (ns) of granted requests, `n` the member count (self included).
/// `None`: not enough grants for a majority. A single-member cluster
/// needs no peer and its lease never ends.
pub fn lease_deadline(n: usize, grants: &[u64], ttl_ns: u64) -> Option<u64> {
    if n == 0 {
        return None;
    }
    let need = majority(n) - 1;
    if need == 0 {
        return Some(u64::MAX);
    }
    let mut g = grants.to_vec();
    g.sort_unstable_by(|a, b| b.cmp(a));
    g.get(need - 1).map(|t| t.saturating_add(ttl_ns))
}

/// Nanoseconds on CLOCK_BOOTTIME: monotonic, keeps counting during suspend,
/// and the same clock for the agent and the fence watchdog.
#[cfg(target_os = "linux")]
pub fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes into the timespec we own.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

/// Elsewhere: a process-local monotonic clock (no fence watchdog there).
#[cfg(not(target_os = "linux"))]
pub fn now_ns() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_nanos() as u64
}

// ---------------------------------------------------------------------------
// Membership (as pushed by QuantaCenter)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MemberSpec {
    pub host_id: String,
    /// `host:port` of the member's lease listener.
    pub peer_addr: String,
    /// SHA-256 fingerprint of the member's agent certificate.
    pub cert_sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MembershipRequest {
    /// Names the member set; peers only grant leases within the same one.
    pub cluster_id: String,
    /// This host's id in `members`.
    pub self_host_id: String,
    pub lease_ttl_ms: u64,
    pub renew_interval_ms: u64,
    /// All members, this host included. Empty: leave the cluster.
    #[serde(default)]
    pub members: Vec<MemberSpec>,
    /// Members whose lease renewals this host must refuse.
    #[serde(default)]
    pub revoked: Vec<String>,
    /// HA-protected VMs QuantaCenter places on this host.
    #[serde(default)]
    pub ha_vms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
struct Member {
    host_id: String,
    host: String,
    port: u16,
    pin: Fingerprint,
}

#[derive(Debug, Clone)]
struct Active {
    cluster_id: String,
    self_id: String,
    ttl_ns: u64,
    renew: Duration,
    members: Vec<Member>,
    revoked: HashSet<String>,
    ha_vms: HashSet<String>,
}

impl Active {
    fn peers(&self) -> impl Iterator<Item = &Member> {
        self.members
            .iter()
            .filter(move |m| m.host_id != self.self_id)
    }
}

/// Split `host:port` (IPv6 as `[addr]:port`).
fn parse_peer_addr(addr: &str) -> Result<(String, u16), String> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| format!("peer address {addr:?} is not host:port"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| format!("peer address {addr:?} has an invalid port"))?;
    if port == 0 {
        return Err(format!("peer address {addr:?} has port 0"));
    }
    let host = crate::migration::validate_dest_host(host)?.to_string();
    Ok((host, port))
}

/// Check a pushed membership. `own` is this agent's certificate
/// fingerprint, which must be the one listed for `self_host_id`.
fn validate(req: &MembershipRequest, own: Fingerprint) -> Result<Option<Active>, String> {
    if req.members.is_empty() {
        return Ok(None);
    }
    if req.cluster_id.is_empty() || req.cluster_id.len() > 128 {
        return Err("invalid cluster_id".into());
    }
    if req.renew_interval_ms < MIN_RENEW_MS {
        return Err(format!("renew_interval_ms must be at least {MIN_RENEW_MS}"));
    }
    if req.lease_ttl_ms < 2 * req.renew_interval_ms || req.lease_ttl_ms > MAX_TTL_MS {
        return Err(format!(
            "lease_ttl_ms must be between 2 x renew_interval_ms and {MAX_TTL_MS}"
        ));
    }
    let mut members = Vec::new();
    let mut seen = HashSet::new();
    for m in &req.members {
        if m.host_id.is_empty() || !seen.insert(m.host_id.clone()) {
            return Err(format!("duplicate or empty member id {:?}", m.host_id));
        }
        let (host, port) = parse_peer_addr(&m.peer_addr)?;
        let pin = quantavirt_tls::parse_fingerprint(&m.cert_sha256)
            .map_err(|e| format!("member {}: {e}", m.host_id))?;
        members.push(Member {
            host_id: m.host_id.clone(),
            host,
            port,
            pin,
        });
    }
    let me = members
        .iter()
        .find(|m| m.host_id == req.self_host_id)
        .ok_or_else(|| format!("self_host_id {:?} is not a member", req.self_host_id))?;
    if me.pin != own {
        return Err(format!(
            "member {} is listed with certificate {}, but this agent's is {}",
            req.self_host_id,
            quantavirt_tls::format_fingerprint(&me.pin),
            quantavirt_tls::format_fingerprint(&own)
        ));
    }
    Ok(Some(Active {
        cluster_id: req.cluster_id.clone(),
        self_id: req.self_host_id.clone(),
        ttl_ns: req.lease_ttl_ms * 1_000_000,
        renew: Duration::from_millis(req.renew_interval_ms),
        members,
        revoked: req.revoked.iter().cloned().collect(),
        ha_vms: req.ha_vms.iter().cloned().collect(),
    }))
}

// ---------------------------------------------------------------------------
// Cluster state
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Inner {
    active: Option<Active>,
    /// Peer host id -> send time of our last request it granted.
    grants: HashMap<String, u64>,
    /// Peer host id -> when we last granted its request.
    granted_to: HashMap<String, u64>,
    /// Lease held at the last evaluation.
    held: bool,
    /// Deadline of the lease earned under the previous member set, kept
    /// when the set changes so that adding or removing a host does not
    /// self-fence everyone before the new set's grants arrive. It is never
    /// renewed and is capped at one TTL from the change.
    carry: Option<u64>,
    deadline: Option<u64>,
    /// The lease an earlier agent on this host held (from the lease file),
    /// while HA VMs it started still run and until QuantaCenter sends the
    /// membership: deadline and those VMs.
    inherited: Option<(u64, HashSet<String>)>,
    acceptor: Option<TlsAcceptor>,
    self_fenced_at: Option<String>,
    self_fenced_vms: Vec<String>,
}

pub struct Cluster {
    inner: Mutex<Inner>,
    identity: Option<Arc<Identity>>,
    lease_file: PathBuf,
    /// The HA VMs' QEMU PIDs last read from the VM table, for the lease
    /// file. Refreshed in the background so that a busy VM table never
    /// delays a renewal or the deadline the fence watchdog reads.
    lease_pids: Mutex<Vec<(String, u32)>>,
    refreshing_pids: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Serialize)]
pub struct PeerStatus {
    pub host_id: String,
    pub peer_addr: String,
    /// Age of the last grant this host got from the peer.
    pub last_grant_age_ms: Option<u64>,
    /// Age of the last grant this host gave the peer.
    pub granted_to_age_ms: Option<u64>,
    pub revoked: bool,
}

#[derive(Debug, Serialize)]
pub struct ClusterStatus {
    pub member: bool,
    pub cluster_id: Option<String>,
    pub self_host_id: Option<String>,
    pub members: usize,
    pub votes: usize,
    pub votes_needed: usize,
    pub holds_lease: bool,
    pub lease_remaining_ms: Option<u64>,
    pub lease_ttl_ms: Option<u64>,
    pub revoked: Vec<String>,
    pub ha_vms: Vec<String>,
    pub peers: Vec<PeerStatus>,
    pub self_fenced_at: Option<String>,
    pub self_fenced_vms: Vec<String>,
    /// The fence watchdog runs on this host. Without it, nothing kills the
    /// HA VMs of an agent that hangs when its lease ends.
    pub fence_watchdog: bool,
}

impl Cluster {
    pub fn new(identity: Option<Arc<Identity>>, lease_file: PathBuf) -> Self {
        Cluster {
            inner: Mutex::new(Inner::default()),
            identity,
            lease_file,
            lease_pids: Mutex::new(Vec::new()),
            refreshing_pids: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Install a membership pushed by QuantaCenter.
    pub fn set_membership(&self, req: &MembershipRequest) -> Result<ClusterStatus, String> {
        let identity = self.identity.clone().ok_or_else(|| {
            "this agent has no TLS certificate, so it cannot take part in a cluster".to_string()
        })?;
        let active = validate(req, identity.fingerprint())?;
        {
            let mut inner = self.lock();
            match active {
                None => {
                    if inner.active.is_some() {
                        tracing::warn!("Cluster: QuantaCenter removed this host from the cluster");
                    }
                    *inner = Inner::default();
                    drop(inner);
                    // Standalone: the watchdog has nothing to enforce.
                    if let Err(e) = write_lease_file(&self.lease_file, None, &[]) {
                        tracing::error!("Cluster: cannot write {}: {e}", self.lease_file.display());
                    }
                }
                Some(a) => {
                    let pins: Vec<Fingerprint> = a.peers().map(|m| m.pin).collect();
                    let same_set = inner.active.as_ref().is_some_and(|old| {
                        old.cluster_id == a.cluster_id && old.members == a.members
                    });
                    if !same_set {
                        tracing::info!(
                            "Cluster: member set {} ({} members, this host {}), lease TTL {} ms",
                            a.cluster_id,
                            a.members.len(),
                            a.self_id,
                            a.ttl_ns / 1_000_000
                        );
                        // Grants from another member set do not count, but
                        // the lease they earned runs out on its own.
                        let now = now_ns();
                        // So does the lease of the agent before this one.
                        // (One that has already run out stays where it is,
                        // for evaluate_loop to act on.)
                        inner.carry = match &inner.active {
                            Some(old) => current_deadline(&inner, old)
                                .map(|d| d.min(now.saturating_add(old.ttl_ns)))
                                .filter(|d| *d > now),
                            None => inner
                                .inherited
                                .take_if(|(d, _)| *d > now)
                                .map(|(d, _)| d.min(now.saturating_add(a.ttl_ns))),
                        };
                        if inner.carry.is_some() {
                            inner.held = true;
                        }
                        inner.grants.clear();
                        inner.granted_to.clear();
                        inner.acceptor = if pins.is_empty() {
                            None
                        } else {
                            Some(TlsAcceptor::from(Arc::new(hybrid::mutual_server_config(
                                &identity, pins,
                            )?)))
                        };
                    }
                    let old_revoked = inner.active.as_ref().map(|o| o.revoked.clone());
                    if old_revoked.as_ref() != Some(&a.revoked) && !a.revoked.is_empty() {
                        tracing::warn!(
                            "Cluster: QuantaCenter revoked the lease of {:?}",
                            a.revoked
                        );
                    }
                    inner.active = Some(a);
                }
            }
        }
        Ok(self.status())
    }

    /// Whether this host may start VM `id` now: an HA VM needs the lease.
    pub fn may_start(&self, id: &str) -> Result<(), String> {
        let inner = self.lock();
        if let Some(a) = &inner.active {
            if a.ha_vms.contains(id) && !lease_held(&inner, now_ns()) {
                return Err(format!(
                    "VM {id} is HA-protected and this host does not hold its cluster quorum \
                     lease (votes from a majority of {} members); refusing to start it",
                    a.members.len()
                ));
            }
        }
        Ok(())
    }

    pub fn status(&self) -> ClusterStatus {
        let fence_watchdog = watchdog_alive(&self.lease_file, now_ns());
        let inner = self.lock();
        let now = now_ns();
        let Some(a) = &inner.active else {
            return ClusterStatus {
                member: false,
                cluster_id: None,
                self_host_id: None,
                members: 0,
                votes: 0,
                votes_needed: 0,
                holds_lease: false,
                lease_remaining_ms: None,
                lease_ttl_ms: None,
                revoked: vec![],
                ha_vms: vec![],
                peers: vec![],
                self_fenced_at: inner.self_fenced_at.clone(),
                self_fenced_vms: inner.self_fenced_vms.clone(),
                fence_watchdog,
            };
        };
        let fresh = |t: &u64| now.saturating_sub(*t) < a.ttl_ns;
        let votes = 1 + inner.grants.values().filter(|t| fresh(t)).count();
        let deadline = current_deadline(&inner, a);
        let mut revoked: Vec<String> = a.revoked.iter().cloned().collect();
        revoked.sort();
        let mut ha_vms: Vec<String> = a.ha_vms.iter().cloned().collect();
        ha_vms.sort();
        ClusterStatus {
            member: true,
            cluster_id: Some(a.cluster_id.clone()),
            self_host_id: Some(a.self_id.clone()),
            members: a.members.len(),
            votes,
            votes_needed: majority(a.members.len()),
            holds_lease: deadline.is_some_and(|d| now < d),
            lease_remaining_ms: deadline.map(|d| {
                if d == u64::MAX {
                    u64::MAX / 1_000_000
                } else {
                    d.saturating_sub(now) / 1_000_000
                }
            }),
            lease_ttl_ms: Some(a.ttl_ns / 1_000_000),
            revoked,
            ha_vms,
            peers: a
                .peers()
                .map(|m| PeerStatus {
                    host_id: m.host_id.clone(),
                    peer_addr: format!("{}:{}", m.host, m.port),
                    last_grant_age_ms: inner
                        .grants
                        .get(&m.host_id)
                        .map(|t| now.saturating_sub(*t) / 1_000_000),
                    granted_to_age_ms: inner
                        .granted_to
                        .get(&m.host_id)
                        .map(|t| now.saturating_sub(*t) / 1_000_000),
                    revoked: a.revoked.contains(&m.host_id),
                })
                .collect(),
            self_fenced_at: inner.self_fenced_at.clone(),
            self_fenced_vms: inner.self_fenced_vms.clone(),
            fence_watchdog,
        }
    }

    /// Server side of one lease request from `peer_pin`: grant or refuse.
    fn decide(&self, peer_pin: &Fingerprint, cluster_id: &str) -> Result<(), String> {
        let mut inner = self.lock();
        let a = inner
            .active
            .as_ref()
            .ok_or("this host has no cluster membership")?;
        let peer = a
            .members
            .iter()
            .find(|m| &m.pin == peer_pin)
            .ok_or("certificate is not a cluster member")?;
        if peer.host_id == a.self_id {
            return Err("a host does not vote for itself over the network".into());
        }
        if a.cluster_id != cluster_id {
            return Err(format!(
                "member set {cluster_id} is not this host's ({})",
                a.cluster_id
            ));
        }
        if a.revoked.contains(&peer.host_id) {
            return Err(format!("{} is revoked by QuantaCenter", peer.host_id));
        }
        let id = peer.host_id.clone();
        inner.granted_to.insert(id, now_ns());
        Ok(())
    }
}

fn current_deadline(inner: &Inner, a: &Active) -> Option<u64> {
    let live: Vec<u64> = a
        .peers()
        .filter_map(|m| inner.grants.get(&m.host_id).copied())
        .collect();
    let own = lease_deadline(a.members.len(), &live, a.ttl_ns);
    match (own, inner.carry) {
        (Some(d), Some(c)) => Some(d.max(c)),
        (d, c) => d.or(c),
    }
}

fn lease_held(inner: &Inner, now: u64) -> bool {
    inner
        .active
        .as_ref()
        .and_then(|a| current_deadline(inner, a))
        .is_some_and(|d| now < d)
}

// ---------------------------------------------------------------------------
// Lease file (read by the fence watchdog)
// ---------------------------------------------------------------------------

/// Write the lease file atomically. `deadline` None: standalone, nothing
/// to enforce. `vms`: (vm id, QEMU pid) of the HA VMs running here.
pub fn write_lease_file(
    path: &Path,
    deadline: Option<u64>,
    vms: &[(String, u32)],
) -> std::io::Result<()> {
    let mut text = format!("{LEASE_PROTOCOL}\nclock boottime\n");
    match deadline {
        Some(d) => text.push_str(&format!("deadline_ns {d}\n")),
        None => text.push_str("deadline_ns none\n"),
    }
    for (id, pid) in vms {
        text.push_str(&format!("vm {id} {pid}\n"));
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

#[derive(Debug, PartialEq)]
pub struct LeaseFile {
    pub deadline: Option<u64>,
    pub vms: Vec<(String, u32)>,
}

pub fn parse_lease_file(text: &str) -> Result<LeaseFile, String> {
    let mut lines = text.lines();
    if lines.next() != Some(LEASE_PROTOCOL) {
        return Err("not a lease file".into());
    }
    let mut deadline = None;
    let mut have_deadline = false;
    let mut vms = Vec::new();
    for line in lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["clock", "boottime"] => {}
            ["clock", other] => return Err(format!("unknown clock {other}")),
            ["deadline_ns", "none"] => have_deadline = true,
            ["deadline_ns", d] => {
                deadline = Some(d.parse().map_err(|_| "bad deadline")?);
                have_deadline = true;
            }
            ["vm", id, pid] => vms.push((id.to_string(), pid.parse().map_err(|_| "bad pid")?)),
            [] => {}
            _ => return Err(format!("unexpected line {line:?}")),
        }
    }
    if !have_deadline {
        return Err("no deadline".into());
    }
    Ok(LeaseFile { deadline, vms })
}

/// The watchdog's sign of life, beside the lease file: the `CLOCK_BOOTTIME`
/// of its last pass. It is only reported (`fence_watchdog`), never relied on.
fn beat_path(lease_file: &Path) -> PathBuf {
    lease_file.with_extension("watchdog")
}

const BEAT_EVERY_NS: u64 = 1_000_000_000;
const BEAT_FRESH_NS: u64 = 5_000_000_000;

#[cfg(any(target_os = "linux", test))]
fn write_beat(lease_file: &Path, now: u64) -> std::io::Result<()> {
    if let Some(dir) = lease_file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let path = beat_path(lease_file);
    let tmp = lease_file.with_extension("watchdog-tmp");
    std::fs::write(&tmp, format!("{now}\n"))?;
    std::fs::rename(&tmp, path)
}

fn watchdog_alive(lease_file: &Path, now: u64) -> bool {
    std::fs::read_to_string(beat_path(lease_file))
        .ok()
        .and_then(|t| t.trim().parse::<u64>().ok())
        // A time ahead of the clock is from before the last boot.
        .is_some_and(|t| t <= now && now - t < BEAT_FRESH_NS)
}

// ---------------------------------------------------------------------------
// Network: lease listener and renewal
// ---------------------------------------------------------------------------

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Serve lease requests from peers.
pub async fn serve(state: Arc<AgentState>, listener: TcpListener) {
    loop {
        let (tcp, addr) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("Cluster listener: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(e) = tokio::time::timeout(REQUEST_TIMEOUT, answer(&st, tcp)).await {
                tracing::debug!("Cluster listener: request from {addr} timed out: {e}");
            }
        });
    }
}

async fn answer(state: &AgentState, tcp: TcpStream) {
    let acceptor = state.cluster.lock().acceptor.clone();
    let Some(acceptor) = acceptor else {
        return;
    };
    let _ = tcp.set_nodelay(true);
    let mut tls = match acceptor.accept(tcp).await {
        Ok(t) => t,
        Err(e) => {
            tracing::debug!("Cluster listener: handshake refused: {e}");
            return;
        }
    };
    if hybrid::require_hybrid(tls.get_ref().1).is_err() {
        return;
    }
    let Some(pin) = hybrid::peer_fingerprint(tls.get_ref().1) else {
        return;
    };
    let mut line = String::new();
    {
        let mut reader = BufReader::new((&mut tls).take(256));
        if reader.read_line(&mut line).await.is_err() {
            return;
        }
    }
    let reply = match line.trim().split_once(' ') {
        Some((LEASE_PROTOCOL, cluster_id)) => match state.cluster.decide(&pin, cluster_id) {
            Ok(()) => "GRANT\n".to_string(),
            Err(e) => format!("DENY {e}\n"),
        },
        _ => "DENY bad request\n".to_string(),
    };
    let _ = tls.write_all(reply.as_bytes()).await;
    let _ = tls.shutdown().await;
}

/// Ask one peer to renew; true if it granted.
async fn request_grant(identity: &Identity, peer: &Member, cluster_id: &str) -> Result<(), String> {
    let config = hybrid::mutual_client_config(identity, vec![peer.pin])?;
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect((peer.host.as_str(), peer.port))
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let mut tls = connector
        .connect(hybrid::peer_server_name(), tcp)
        .await
        .map_err(|e| format!("handshake: {e}"))?;
    hybrid::require_hybrid(tls.get_ref().1)?;
    tls.write_all(format!("{LEASE_PROTOCOL} {cluster_id}\n").as_bytes())
        .await
        .map_err(|e| format!("send: {e}"))?;
    let mut line = String::new();
    BufReader::new((&mut tls).take(512))
        .read_line(&mut line)
        .await
        .map_err(|e| format!("receive: {e}"))?;
    match line.trim() {
        "GRANT" => Ok(()),
        other => Err(other.to_string()),
    }
}

/// Renew this host's lease from its peers, forever.
pub async fn renew_loop(state: Arc<AgentState>) {
    let Some(identity) = state.cluster.identity.clone() else {
        return;
    };
    let mut last_err: HashMap<String, String> = HashMap::new();
    loop {
        let active = state.cluster.lock().active.clone();
        let Some(a) = active else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let round_start = tokio::time::Instant::now();
        let sent = now_ns();
        let mut tasks = Vec::new();
        for peer in a.peers().cloned() {
            let identity = identity.clone();
            let cid = a.cluster_id.clone();
            let timeout = a.renew;
            tasks.push(tokio::spawn(async move {
                let r = tokio::time::timeout(timeout, request_grant(&identity, &peer, &cid))
                    .await
                    .unwrap_or_else(|_| Err("timed out".into()));
                (peer.host_id, r)
            }));
        }
        for t in tasks {
            let Ok((peer, r)) = t.await else { continue };
            match r {
                Ok(()) => {
                    let mut inner = state.cluster.lock();
                    // Only if the member set did not change meanwhile.
                    if inner
                        .active
                        .as_ref()
                        .is_some_and(|cur| cur.cluster_id == a.cluster_id)
                    {
                        inner.grants.insert(peer.clone(), sent);
                    }
                    if last_err.remove(&peer).is_some() {
                        tracing::info!("Cluster: {peer} grants this host's lease again");
                    }
                }
                Err(e) => {
                    if last_err.get(&peer) != Some(&e) {
                        tracing::warn!("Cluster: lease renewal from {peer} failed: {e}");
                        last_err.insert(peer, e);
                    }
                }
            }
        }
        publish_lease(&state).await;
        let elapsed = round_start.elapsed();
        if elapsed < a.renew {
            tokio::time::sleep(a.renew - elapsed).await;
        }
    }
}

/// Write the current deadline and HA VM pids for the fence watchdog, if
/// the lease is held (a lapsed lease leaves the old, past deadline).
async fn publish_lease(state: &Arc<AgentState>) {
    let (deadline, ha_vms) = {
        let inner = state.cluster.lock();
        let Some(a) = &inner.active else { return };
        let d = current_deadline(&inner, a);
        (d, a.ha_vms.clone())
    };
    let Some(deadline) = deadline.filter(|d| now_ns() < *d) else {
        return;
    };
    // The new deadline goes out now, with the PIDs last read; the VM table
    // (whose lock a slow VM operation may hold) is read in the background
    // for the next write. A PID that is stale by then is harmless: the
    // watchdog checks a PID's command line before it kills.
    let vms = state
        .cluster
        .lease_pids
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if !state
        .cluster
        .refreshing_pids
        .swap(true, std::sync::atomic::Ordering::AcqRel)
    {
        let st = state.clone();
        tokio::spawn(async move {
            let reader = st.clone();
            let read = tokio::task::spawn_blocking(move || {
                reader
                    .vm_controller
                    .list_vms()
                    .into_iter()
                    .filter(|v| v.state == VmState::Running && ha_vms.contains(&v.id))
                    .filter_map(|v| v.pid.map(|p| (v.id, p)))
                    .collect::<Vec<_>>()
            })
            .await;
            if let Ok(pids) = read {
                *st.cluster
                    .lease_pids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = pids;
            }
            st.cluster
                .refreshing_pids
                .store(false, std::sync::atomic::Ordering::Release);
        });
    }
    if let Err(e) = write_lease_file(&state.cluster.lease_file, Some(deadline), &vms) {
        tracing::error!(
            "Cluster: cannot write lease file {}: {e}",
            state.cluster.lease_file.display()
        );
    }
}

/// Watch the lease; on held -> lost, kill the HA VMs (self-fence).
pub async fn evaluate_loop(state: Arc<AgentState>) {
    let mut ticker = tokio::time::interval(EVALUATE_EVERY);
    loop {
        ticker.tick().await;
        let inherited = state
            .cluster
            .lock()
            .inherited
            .take_if(|(end, _)| *end <= now_ns());
        if let Some((_, vms)) = inherited {
            self_fence(&state, vms).await;
        }
        let (lost, ha_vms) = {
            let mut inner = state.cluster.lock();
            let Some(a) = inner.active.clone() else {
                inner.held = false;
                continue;
            };
            let now = now_ns();
            let deadline = current_deadline(&inner, &a);
            let held = deadline.is_some_and(|d| now < d);
            let lost = inner.held && !held;
            if held && !inner.held {
                tracing::info!(
                    "Cluster: this host holds its quorum lease ({} members)",
                    a.members.len()
                );
            }
            inner.held = held;
            inner.deadline = deadline;
            (lost, a.ha_vms.clone())
        };
        if lost {
            self_fence(&state, ha_vms).await;
        }
    }
}

async fn self_fence(state: &Arc<AgentState>, ha_vms: HashSet<String>) {
    tracing::error!(
        "Cluster: LOST the quorum lease; self-fencing: killing HA VMs {:?}",
        ha_vms
    );
    // HA VMs that were running at the last lease-file write: the fence
    // watchdog acts on the same deadline and may have killed them first.
    let was_running: HashSet<String> = state
        .cluster
        .lease_pids
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(id, _)| id.clone())
        .collect();
    let st = state.clone();
    let killed: Vec<String> = tokio::task::spawn_blocking(move || {
        let mut killed = Vec::new();
        for id in ha_vms {
            let manager = &st.vm_controller.vm_manager;
            match manager.force_kill(&id, SELF_FENCE_REASON) {
                Ok(Some(pid)) => {
                    tracing::error!("Cluster: self-fence killed VM {id} (PID {pid})");
                    killed.push(id);
                }
                Ok(None) if was_running.contains(&id) => {
                    if manager.note_killed(&id, SELF_FENCE_REASON).is_ok() {
                        tracing::error!(
                            "Cluster: self-fence: VM {id} was already killed by the fence watchdog"
                        );
                        killed.push(id);
                    }
                }
                Ok(None) => {}
                Err(e) => tracing::debug!("Cluster: self-fence: VM {id}: {e}"),
            }
        }
        killed
    })
    .await
    .unwrap_or_default();
    let mut inner = state.cluster.lock();
    inner.self_fenced_at = Some(chrono::Utc::now().to_rfc3339());
    inner.self_fenced_vms = killed;
}

impl Cluster {
    /// Take over the lease of an earlier agent on this host whose HA VMs
    /// still run, as the lease file gives it: until it ends they may run, and
    /// then they must not, whether or not QuantaCenter is there to say so.
    fn inherit(&self, is_running: impl Fn(u32, &str) -> bool) {
        let Ok(text) = std::fs::read_to_string(&self.lease_file) else {
            return;
        };
        let Ok(LeaseFile {
            deadline: Some(deadline),
            vms,
        }) = parse_lease_file(&text)
        else {
            return;
        };
        // A QEMU that runs is from this boot, and so is the deadline's clock.
        let running: Vec<(String, u32)> = vms
            .into_iter()
            .filter(|(id, pid)| is_running(*pid, id))
            .collect();
        if running.is_empty() {
            return;
        }
        tracing::info!(
            "Cluster: {} HA VMs of an earlier agent run on; its lease ends in {} ms",
            running.len(),
            deadline.saturating_sub(now_ns()) / 1_000_000
        );
        self.lock().inherited =
            Some((deadline, running.iter().map(|(id, _)| id.clone()).collect()));
        *self.lease_pids.lock().unwrap_or_else(|e| e.into_inner()) = running;
    }
}

/// Bind the lease listener and start the cluster tasks. They get threads of
/// their own: a host whose lease is not renewed in time loses its HA VMs, so
/// nothing else in the agent may hold them up.
pub async fn start(state: Arc<AgentState>) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("cluster-lease")
        .enable_all()
        .build()?;
    let cfg = &state.config.cluster;
    let addr = (cfg.listen_host.clone(), cfg.port);
    let bound = rt.spawn(TcpListener::bind(addr)).await;
    let listener = match bound.map_err(std::io::Error::other).and_then(|r| r) {
        Ok(l) => l,
        Err(e) => {
            // Dropping a runtime in async code panics.
            rt.shutdown_background();
            anyhow::bail!(
                "cannot listen for cluster leases on {}:{}: {e}",
                cfg.listen_host,
                cfg.port
            );
        }
    };
    tracing::info!(
        "Cluster: lease listener on {}:{} (TLS 1.3, {} only, pinned peers)",
        cfg.listen_host,
        cfg.port,
        hybrid::REQUIRED_GROUP_NAME
    );
    #[cfg(target_os = "linux")]
    state.cluster.inherit(crate::vm_launcher::is_vm_qemu);
    rt.spawn(serve(state.clone(), listener));
    rt.spawn(renew_loop(state.clone()));
    rt.spawn(evaluate_loop(state));
    // These run as long as the process does.
    std::mem::forget(rt);
    Ok(())
}

// ---------------------------------------------------------------------------
// Fence watchdog (separate process: quantavirt-agent --fence-watchdog)
// ---------------------------------------------------------------------------

/// Run the fence watchdog until killed. Every 250 ms: once the lease
/// deadline in `lease_file` has passed, SIGKILL every listed QEMU still
/// running. With `hw_watchdog`, pet that device while the lease is valid or
/// every listed VM is dead; stop petting (host reset) if a VM survives.
#[cfg(target_os = "linux")]
pub fn run_watchdog(lease_file: &Path, hw_watchdog: Option<&Path>) -> anyhow::Result<()> {
    use crate::vm_launcher::is_vm_qemu;
    use std::io::Write;
    let mut hw = match hw_watchdog {
        Some(dev) => Some(
            std::fs::OpenOptions::new()
                .write(true)
                .open(dev)
                .map_err(|e| anyhow::anyhow!("cannot open {}: {e}", dev.display()))?,
        ),
        None => None,
    };
    tracing::info!(
        "Fence watchdog: enforcing {}{}",
        lease_file.display(),
        hw_watchdog
            .map(|d| format!(", hardware watchdog {}", d.display()))
            .unwrap_or_default()
    );
    let mut killed: HashSet<u32> = HashSet::new();
    let mut survivor_since: Option<u64> = None;
    let mut last_state = String::new();
    let mut last_beat = 0;
    loop {
        let now = now_ns();
        if now - last_beat >= BEAT_EVERY_NS {
            // Only reported to QuantaCenter; enforcing goes on without it.
            if let Err(e) = write_beat(lease_file, now) {
                if last_beat == 0 {
                    tracing::warn!(
                        "Fence watchdog: cannot write {}: {e}",
                        beat_path(lease_file).display()
                    );
                }
            }
            last_beat = now;
        }
        let lease = match std::fs::read_to_string(lease_file) {
            Ok(text) => parse_lease_file(&text).map_err(|e| e.to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(LeaseFile {
                deadline: None,
                vms: vec![],
            }),
            Err(e) => Err(e.to_string()),
        };
        let mut healthy = true;
        let state = match &lease {
            Err(e) => {
                // An unreadable lease file is treated as a lapsed lease
                // only for the hardware watchdog (keep petting: the file
                // may be mid-rename); VMs are left alone.
                format!("unreadable lease file: {e}")
            }
            Ok(LeaseFile { deadline: None, .. }) => "standalone".to_string(),
            Ok(LeaseFile {
                deadline: Some(d),
                vms,
            }) if now >= *d => {
                let mut alive = 0;
                for (id, pid) in vms {
                    if !is_vm_qemu(*pid, id) {
                        continue;
                    }
                    // SAFETY: plain kill(2) on a PID we just checked.
                    unsafe {
                        libc::kill(*pid as libc::pid_t, libc::SIGKILL);
                    }
                    if killed.insert(*pid) {
                        tracing::error!(
                            "Fence watchdog: lease expired {} ms ago; killed VM {id} (QEMU PID {pid})",
                            (now - d) / 1_000_000
                        );
                    }
                    alive += 1;
                }
                if alive > 0 {
                    let since = *survivor_since.get_or_insert(now);
                    if now - since > 5_000_000_000 {
                        healthy = false;
                    }
                } else {
                    survivor_since = None;
                }
                "expired".to_string()
            }
            Ok(_) => {
                killed.clear();
                survivor_since = None;
                "lease held".to_string()
            }
        };
        if state != last_state {
            tracing::info!("Fence watchdog: {state}");
            last_state = state;
        }
        if let Some(dev) = hw.as_mut() {
            if healthy {
                let _ = dev.write_all(b"\0");
                let _ = dev.flush();
            } else {
                tracing::error!("Fence watchdog: a fenced VM survives SIGKILL; letting the hardware watchdog reset the host");
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run_watchdog(_lease_file: &Path, _hw_watchdog: Option<&Path>) -> anyhow::Result<()> {
    anyhow::bail!("the fence watchdog is only supported on Linux")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    #[test]
    fn majority_and_revocations() {
        assert_eq!(majority(1), 1);
        assert_eq!(majority(2), 2);
        assert_eq!(majority(3), 2);
        assert_eq!(majority(4), 3);
        assert_eq!(majority(5), 3);
        assert_eq!(revocations_needed(2), 1);
        assert_eq!(revocations_needed(3), 2);
        assert_eq!(revocations_needed(4), 2);
        assert_eq!(revocations_needed(5), 3);
    }

    /// For every cluster size and every member, every majority the member
    /// could hold its lease with intersects every revoking set QuantaCenter
    /// accepts (drawn from the other members).
    #[test]
    fn revocation_sets_intersect_every_lease_majority() {
        for n in 1..=7usize {
            let x = 0usize; // fenced member
            let others: Vec<usize> = (1..n).collect();
            for lease_mask in 0u32..(1 << n) {
                let lease: Vec<usize> = (0..n).filter(|i| lease_mask & (1 << i) != 0).collect();
                if !lease.contains(&x) || lease.len() < majority(n) {
                    continue;
                }
                for rev_mask in 0u32..(1 << others.len()) {
                    let rev: Vec<usize> = others
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| rev_mask & (1 << i) != 0)
                        .map(|(_, m)| *m)
                        .collect();
                    if rev.len() < revocations_needed(n) {
                        continue;
                    }
                    assert!(
                        lease.iter().any(|m| rev.contains(m)),
                        "n={n} lease={lease:?} rev={rev:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn lease_deadline_uses_the_kth_most_recent_grant() {
        // Single member: no peer needed.
        assert_eq!(lease_deadline(1, &[], 10 * S), Some(u64::MAX));
        // Three members need one peer grant: the newest counts.
        assert_eq!(lease_deadline(3, &[], 10 * S), None);
        assert_eq!(lease_deadline(3, &[5 * S, 7 * S], 10 * S), Some(17 * S));
        // Five members need two peer grants: the second newest bounds it.
        assert_eq!(lease_deadline(5, &[9 * S], 10 * S), None);
        assert_eq!(lease_deadline(5, &[S, 9 * S, 4 * S], 10 * S), Some(14 * S));
        // Two members: the peer is required.
        assert_eq!(lease_deadline(2, &[], 10 * S), None);
        assert_eq!(lease_deadline(2, &[3 * S], 10 * S), Some(13 * S));
    }

    #[test]
    fn lease_file_round_trip() {
        let dir = tempfile_dir();
        let path = dir.join("lease");
        write_lease_file(
            &path,
            Some(42),
            &[("vm-a".into(), 100), ("vm-b".into(), 200)],
        )
        .unwrap();
        let parsed = parse_lease_file(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed.deadline, Some(42));
        assert_eq!(parsed.vms, vec![("vm-a".into(), 100), ("vm-b".into(), 200)]);
        write_lease_file(&path, None, &[]).unwrap();
        let parsed = parse_lease_file(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed.deadline, None);
        assert!(parse_lease_file("garbage\n").is_err());
        assert!(parse_lease_file("QVLEASE1\nclock boottime\n").is_err());
        assert!(parse_lease_file("QVLEASE1\nclock realtime\ndeadline_ns 1\n").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn watchdog_sign_of_life() {
        let dir = tempfile_dir();
        let lease = dir.join("ha").join("lease");
        assert!(!watchdog_alive(&lease, 10 * S), "never ran");
        write_beat(&lease, 10 * S).unwrap();
        assert!(watchdog_alive(&lease, 10 * S));
        assert!(watchdog_alive(&lease, 14 * S));
        assert!(!watchdog_alive(&lease, 15 * S), "stopped");
        assert!(!watchdog_alive(&lease, 3 * S), "from before a reboot");
        let _ = std::fs::remove_dir_all(dir);
    }

    fn tempfile_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "qv-cluster-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn identity() -> Identity {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Identity::from_pem(&cert.pem(), &key.serialize_pem()).unwrap()
    }

    fn fp(id: &Identity) -> String {
        quantavirt_tls::format_fingerprint(&id.fingerprint())
    }

    fn membership(ids: &[&Identity], me: usize, revoked: &[&str]) -> MembershipRequest {
        MembershipRequest {
            cluster_id: "c1".into(),
            self_host_id: format!("h{me}"),
            lease_ttl_ms: 2_000,
            renew_interval_ms: 200,
            members: ids
                .iter()
                .enumerate()
                .map(|(i, id)| MemberSpec {
                    host_id: format!("h{i}"),
                    peer_addr: format!("127.0.0.1:{}", 40000 + i),
                    cert_sha256: fp(id),
                })
                .collect(),
            revoked: revoked.iter().map(|s| s.to_string()).collect(),
            ha_vms: vec!["vm1".into()],
        }
    }

    #[test]
    fn membership_validation() {
        let (a, b) = (identity(), identity());
        let ok = membership(&[&a, &b], 0, &[]);
        assert!(validate(&ok, a.fingerprint()).unwrap().is_some());
        // Listed with someone else's certificate.
        assert!(validate(&ok, b.fingerprint()).is_err());
        // Not a member.
        let mut m = ok.clone();
        m.self_host_id = "h9".into();
        assert!(validate(&m, a.fingerprint()).is_err());
        // TTL shorter than two renewals.
        let mut m = ok.clone();
        m.lease_ttl_ms = 300;
        assert!(validate(&m, a.fingerprint()).is_err());
        // Bad address.
        let mut m = ok.clone();
        m.members[1].peer_addr = "10.0.0.1".into();
        assert!(validate(&m, a.fingerprint()).is_err());
        let mut m = ok.clone();
        m.members[1].peer_addr = "a b:1".into();
        assert!(validate(&m, a.fingerprint()).is_err());
        // Empty member list: leave the cluster.
        let mut m = ok;
        m.members.clear();
        assert!(validate(&m, a.fingerprint()).unwrap().is_none());
    }

    #[test]
    fn grants_follow_membership_and_revocation() {
        let (a, b, c) = (identity(), identity(), identity());
        let dir = tempfile_dir();
        let cluster = Cluster::new(Some(Arc::new(a.clone())), dir.join("lease"));
        cluster
            .set_membership(&membership(&[&a, &b, &c], 0, &[]))
            .unwrap();
        assert!(cluster.decide(&b.fingerprint(), "c1").is_ok());
        // Another member set.
        assert!(cluster.decide(&b.fingerprint(), "c2").is_err());
        // Not a member / self.
        assert!(cluster.decide(&identity().fingerprint(), "c1").is_err());
        assert!(cluster.decide(&a.fingerprint(), "c1").is_err());
        // Revoked.
        cluster
            .set_membership(&membership(&[&a, &b, &c], 0, &["h1"]))
            .unwrap();
        assert!(cluster.decide(&b.fingerprint(), "c1").is_err());
        assert!(cluster.decide(&c.fingerprint(), "c1").is_ok());
        // HA VM without a lease may not start; others may.
        assert!(cluster.may_start("vm1").is_err());
        assert!(cluster.may_start("vm2").is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn member_set_change_carries_the_lease_for_at_most_one_ttl() {
        let (a, b, c, d) = (identity(), identity(), identity(), identity());
        let dir = tempfile_dir();
        let cluster = Cluster::new(Some(Arc::new(a.clone())), dir.join("lease"));
        cluster
            .set_membership(&membership(&[&a, &b, &c], 0, &[]))
            .unwrap();
        // h0 holds the lease: one peer granted just now.
        let now = now_ns();
        cluster.lock().grants.insert("h1".into(), now);
        assert!(cluster.may_start("vm1").is_ok());
        // A fourth host joins: the old grants no longer count, but the
        // lease they earned does, until it runs out.
        let mut grown = membership(&[&a, &b, &c, &d], 0, &[]);
        grown.cluster_id = "c2".into();
        cluster.set_membership(&grown).unwrap();
        {
            let inner = cluster.lock();
            assert!(inner.grants.is_empty());
            let carry = inner.carry.expect("lease carried");
            assert!(carry <= now_ns() + 2_000_000_000);
            assert!(carry > now);
        }
        assert!(cluster.may_start("vm1").is_ok());
        // Once it has run out, the new set's majority is needed.
        cluster.lock().carry = Some(now_ns() - 1);
        assert!(cluster.may_start("vm1").is_err());
        // A host without a lease carries nothing.
        let mut again = grown.clone();
        again.cluster_id = "c3".into();
        cluster.set_membership(&again).unwrap();
        assert!(cluster.lock().carry.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_new_agent_inherits_the_lease_of_vms_that_still_run() {
        let (a, b, c) = (identity(), identity(), identity());
        let dir = tempfile_dir();
        let file = dir.join("lease");
        let vms = [("vm1".to_string(), 10), ("vm2".to_string(), 11)];
        let start = |deadline: u64, running: &[u32]| {
            write_lease_file(&file, Some(deadline), &vms).unwrap();
            let cluster = Cluster::new(Some(Arc::new(a.clone())), file.clone());
            cluster.inherit(|pid, _| running.contains(&pid));
            cluster
        };
        let join = |cluster: &Cluster| {
            cluster
                .set_membership(&membership(&[&a, &b, &c], 0, &[]))
                .unwrap()
        };

        // vm1 runs on: the lease goes on to its end, without new votes.
        let end = now_ns() + S;
        let cluster = start(end, &[10]);
        assert_eq!(cluster.lease_pids.lock().unwrap().len(), 1);
        assert!(join(&cluster).holds_lease);
        assert!(cluster.lock().held, "its end will be noticed");
        assert_eq!(cluster.lock().carry, Some(end));
        assert!(cluster.lock().inherited.is_none());

        // It has run out already: no lease, and the VM is still to be fenced.
        let cluster = start(now_ns() - 1, &[10]);
        assert!(!join(&cluster).holds_lease);
        let left = cluster.lock().inherited.clone().unwrap();
        assert!(left.1.contains("vm1") && !left.1.contains("vm2"));

        // Nothing runs (after a reboot the file's clock means nothing).
        let cluster = start(now_ns() + S, &[]);
        assert!(!join(&cluster).holds_lease);
        assert!(cluster.lock().inherited.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Three agents on loopback renew from each other over the real hybrid
    /// mTLS channel; a revoked peer is refused.
    #[tokio::test]
    async fn lease_requests_over_hybrid_tls() {
        let ids = [identity(), identity(), identity()];
        let mut listeners = Vec::new();
        for _ in 0..3 {
            listeners.push(TcpListener::bind(("127.0.0.1", 0)).await.unwrap());
        }
        let ports: Vec<u16> = listeners
            .iter()
            .map(|l| l.local_addr().unwrap().port())
            .collect();
        let mk = |me: usize, revoked: &[&str]| {
            let mut m = membership(&[&ids[0], &ids[1], &ids[2]], me, revoked);
            for (i, member) in m.members.iter_mut().enumerate() {
                member.peer_addr = format!("127.0.0.1:{}", ports[i]);
            }
            m
        };
        let dir = tempfile_dir();
        let clusters: Vec<Arc<Cluster>> = (0..3)
            .map(|i| {
                Arc::new(Cluster::new(
                    Some(Arc::new(ids[i].clone())),
                    dir.join(format!("lease{i}")),
                ))
            })
            .collect();
        // Host 2 has revoked host 0.
        clusters[0].set_membership(&mk(0, &[])).unwrap();
        clusters[1].set_membership(&mk(1, &[])).unwrap();
        clusters[2].set_membership(&mk(2, &["h0"])).unwrap();
        for (i, l) in listeners.into_iter().enumerate() {
            let c = clusters[i].clone();
            tokio::spawn(async move {
                loop {
                    let (tcp, _) = l.accept().await.unwrap();
                    let c = c.clone();
                    tokio::spawn(async move { answer_with(&c, tcp).await });
                }
            });
        }
        let a0 = clusters[0].lock().active.clone().unwrap();
        let peers: Vec<Member> = a0.peers().cloned().collect();
        let to_h1 = request_grant(&ids[0], &peers[0], "c1").await;
        let to_h2 = request_grant(&ids[0], &peers[1], "c1").await;
        assert!(to_h1.is_ok(), "{to_h1:?}");
        let err = to_h2.unwrap_err();
        assert!(err.contains("revoked"), "{err}");
        // Wrong member set.
        assert!(request_grant(&ids[0], &peers[0], "other").await.is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `answer` without an AgentState (the test drives a bare Cluster).
    async fn answer_with(cluster: &Cluster, tcp: TcpStream) {
        let acceptor = cluster.lock().acceptor.clone().unwrap();
        let mut tls = match acceptor.accept(tcp).await {
            Ok(t) => t,
            Err(_) => return,
        };
        let pin = hybrid::peer_fingerprint(tls.get_ref().1).unwrap();
        let mut line = String::new();
        BufReader::new((&mut tls).take(256))
            .read_line(&mut line)
            .await
            .unwrap();
        let reply = match line.trim().split_once(' ') {
            Some((LEASE_PROTOCOL, cid)) => match cluster.decide(&pin, cid) {
                Ok(()) => "GRANT\n".to_string(),
                Err(e) => format!("DENY {e}\n"),
            },
            _ => "DENY bad\n".to_string(),
        };
        tls.write_all(reply.as_bytes()).await.unwrap();
        let _ = tls.shutdown().await;
    }
}
