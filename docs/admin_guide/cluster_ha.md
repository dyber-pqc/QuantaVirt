# Cluster, High Availability and Live Migration

QuantaCenter runs VMs on several hosts, each with its own agent
(`quantavirt-agent`). This guide covers:

- cluster membership and the quorum lease;
- fencing, and the fence watchdog that enforces it;
- HA restart, with placement and anti-affinity;
- live migration: limits, bandwidth, convergence, progress, cancel;
- evacuation and maintenance mode.

> **How this has been tested.** CI runs it as three agents and QuantaCenter on
> a single GitHub Actions runner (`.github/workflows/multi-node.yml`). Each
> node is a network and mount namespace with its own QEMU (KVM, nested
> inside the runner's VM). That covers the protocols, timings and failure
> handling. It does not cover separate physical hosts, real network
> latency or loss, a real shared storage array, or power fencing. Treat it
> as unproven on a real multi-host cluster until you have tested it there.

## Requirements

- **Shared storage for VM disks.** Migration moves memory and device state.
  The destination must see the same disk files at the same paths: images
  and ISOs in `/var/lib/quantavirt/images`, on NFS or a cluster filesystem.
  Block migration of local disks is **not implemented**; a VM whose disk is
  only on its host's local storage cannot be live-migrated or HA-restarted.
- **TLS on every agent** (the default). An agent's TLS certificate is its
  identity in the cluster, and its migration and lease channels use the same
  certificate.
- **Network.** Between hosts, open:
  - the agent API port;
  - the lease port (`[cluster] port`, default 49151);
  - the migration port range (`[migration] port_min..port_max`, default
    49152-49215).
- **Clocks.** Leases are measured on each host's own monotonic clock
  (`CLOCK_BOOTTIME`). They do not depend on synchronized wall clocks, only
  on clocks running at roughly the same rate.

## Cluster membership and the quorum lease

QuantaCenter learns two things from each agent through
`GET /api/v1/migration/identity`: its certificate fingerprint and its lease
port. A host with both is a **cluster member**.

Every few seconds QuantaCenter pushes the membership to each live agent
(`PUT /api/v1/cluster/membership`). The push contains:

- the members (host id, `ip:port`, certificate fingerprint);
- the hosts whose lease is **revoked**;
- the HA VMs that host runs;
- the lease TTL and renew interval.

Each agent asks every other member for a lease grant once per renew
interval. The request travels over TLS 1.3, using only the hybrid
`X25519MLKEM768` key exchange, with mutual certificate pinning; there is no
classical fallback. A member grants unless one of these holds:

- the requester is not a member;
- the requester is revoked;
- the requester names a different member set.

A host **holds its lease** while a majority of the members, itself
included, granted it within the last TTL.

A host that **loses** its lease:

- kills its HA VMs at once (**self-fence**);
- refuses to start HA VMs (HTTP 409) until it holds the lease again.

Non-HA VMs are not touched.

`GET /api/v1/cluster/status` on an agent shows its lease, votes, peers and
any self-fence.

When the member set changes (a host is added, removed or re-addressed),
grants from the old set stop counting. The lease earned under the old set is
kept until it expires (at most one TTL), so adding a host does not fence the
cluster. The new set's grants arrive within a renew interval.

## Fencing

A host that stops sending heartbeats moves through these states:

- after `suspect_after_secs`: **suspect**;
- after `faulted_after_secs`: **faulted**.

A faulted host is then **fenced**: QuantaCenter makes sure it no longer runs
its HA VMs. Only then does it restart them anywhere else. It uses the first
of these methods that applies:

1. **Quorum lease** (`fence_method = quorum_lease`).

   This applies when the host is a member that acknowledged the current
   member set.

   - QuantaCenter revokes the host's lease on the other members.
   - It waits until `revocations_needed(N) = N - majority(N) + 1` of them
     took the revocation. No majority can then renew the host's lease.
   - It then waits `lease_ttl_secs + fence_margin_secs` more. By then the
     host has killed its HA VMs: the agent does this itself, or the fence
     watchdog does it if the agent is dead or hangs. If the TTL was lowered
     and the host never heard of it, the wait covers the longer TTL that the
     host still has.
2. **Fence command** (`fence_method = fence_command`). `[ha] fence_command`
   runs through `sh -c` with these variables set:
   - `QV_HOST_ID`
   - `QV_HOST_NAME`
   - `QV_HOST_ADDRESS`

   Exit status 0 means the host is powered off. A typical command is an
   IPMI or PDU power-off script. A failed command is retried every 30
   seconds, and a command that was running when QuantaCenter stopped is run
   again, so it must do no harm when the host is already off.
3. **Admin confirmation** (`fence_method = manual`). Power the host off,
   then call `POST /api/v1/ha/hosts/:id/confirm-fenced`
   (`quantavirt ha confirm-fenced <host>`).

QuantaCenter never assumes a host is fenced because time has passed.

**Split brain.** QuantaCenter can fence through the lease only when enough
members acknowledge the revocation, and that takes reaching a majority of
them. If QuantaCenter ends up in a minority partition, it therefore fences
nothing and restarts nothing.

Meanwhile:

- **Majority side:** hosts keep their leases and their VMs.
- **Minority side:** hosts lose their leases and self-fence their HA VMs.

`GET /api/v1/ha/status` reports `cluster.has_quorum`, the members
QuantaCenter reaches, and each fencing in progress with its acknowledgements
and what blocks it.

A faulted or fencing host can come back before its revocation took hold. If
it does, fencing is aborted and the host returns to service; nothing was
restarted. A host that answers QuantaCenter but whose heartbeat has not
arrived yet is given `suspect_after_secs` for it, so that hosts which return
together when a network split heals do not fence each other.

A fenced host that comes back is not put straight back in service.
QuantaCenter first stops and removes the VMs that were restarted elsewhere,
then sets the host online.

### When QuantaCenter restarts

VMs keep running and leases keep renewing while QuantaCenter is down;
nothing is fenced or restarted. It may stop, or be killed, at any moment.
When it starts again:

- **It takes up a fencing that was under way** (event `fence_resumed`). It
  revokes the lease again and waits the full time again, because it cannot
  know how much of the wait had passed. For this, QuantaCenter stores which
  member set each host is on. The record is cleared before a host is sent
  another set and written once the host answered, so it is never wrong,
  only sometimes missing. A host without one needs the fence command or an
  admin's confirmation, as before.
- **It does not blame hosts for its own absence.** Every host's last
  heartbeat is old by then. A host counts as suspect or faulted only after
  it was silent for `suspect_after_secs` or `faulted_after_secs` *while
  QuantaCenter was watching*. The same holds after QuantaCenter could not
  reach its database, or its machine was suspended.
- **It takes up unfinished migrations.** The agents finish a migration
  without QuantaCenter, so the VM may run on either host. QuantaCenter asks
  the source, and if that does not answer, the destination. Queued
  migrations run.
- **It finishes HA restarts.** A VM that was claimed for a host is started
  there; it is not claimed twice.

A VM whose migration is unfinished is never restarted by HA, since it might
be running on the destination. If neither host answers, QuantaCenter waits
(migration event `unresolved`) until one of them does, or until the
destination is fenced or removed.

### When the agent restarts

VMs outlive the agent. `systemctl restart quantavirt-agent`, a crash of the
agent or a package upgrade leaves them running, and the agent takes them back
when it starts: it finds each one by the record (`run.json`) in the VM's
directory. Consoles and backups that were open break off, and so does a live
migration to or from that host; the guest then runs on at the source.

- **HA VMs need the agent back before the lease ends** (`lease_ttl_secs`,
  minus the time since the last renewal). The new agent takes over what is
  left of the lease. If it comes too late, the fence watchdog has killed the
  host's HA VMs by then, and they restart as after any failure.
- `systemctl stop quantavirt-agent` leaves the VMs running **without
  management**. To take a host out of service, evacuate it first. The same
  goes for removing the package.
- When the host shuts down or reboots, its VMs are ended (not shut down
  cleanly by the guest). Stop or evacuate them first.

**The upgrade from 1.5.0 or older still ends the host's VMs**, because that
agent kept no records: evacuate each host before it.

### VMs that die on a healthy host

If an HA VM's QEMU crashes or is killed, or the host reboots faster than it is
declared failed, QuantaCenter starts the VM again on the same host (event
`vm_lost`). One that keeps dying is restarted after 10 s, then 20 s, and so on
up to 5 minutes. A guest that shuts itself down stays down. A VM without HA
stays down in both cases; the agent reports it as `lost`.

### The fence watchdog

If the agent hangs, or dies and leaves its QEMU processes behind, nothing
would kill them when the lease ends. The fence watchdog does. It is the same
program as the agent, run as a service of its own:

```
systemctl status quantavirt-fence-watchdog
```

The packages and `installer/linux/install.sh` install
`quantavirt-fence-watchdog.service`. Starting `quantavirt-agent` starts it;
stopping or restarting the agent does not stop it. On a host outside a
cluster it has nothing to do.

**Check that every host has one**: without it, a host whose agent hangs may
keep its HA VMs running after QuantaCenter restarted them elsewhere.
`cluster.without_watchdog` in `GET /api/v1/ha/status` (`quantavirt ha
status`) lists the members where it does not run, and QuantaCenter logs a
warning if such a host has HA VMs. It is a warning only: HA still fences
these hosts through the lease. If you run the agent without systemd, start
the watchdog yourself:

```
quantavirt-agent --config /etc/quantavirt/agent.toml --fence-watchdog
```

While the agent holds its lease, it writes a lease file
(`[cluster] lease_file`, default `/var/lib/quantavirt/ha/lease`). The file
contains the lease deadline on `CLOCK_BOOTTIME` and the PID of each HA VM's
QEMU.

Once the deadline passes, the watchdog SIGKILLs those QEMU processes.
Before each kill it checks `/proc/<pid>/cmdline`, so it does not kill a
reused PID.

With `--hw-watchdog`, it also pets the hardware watchdog device. If a
killed QEMU survives for 5 seconds, it stops petting, so the hardware
resets the host. The device also resets the host if the watchdog itself
stops, so this is off by default. To turn it on, run `systemctl edit
quantavirt-fence-watchdog` and enter:

```ini
[Service]
PrivateDevices=no
ExecStart=
ExecStart=/usr/bin/quantavirt-agent --config /etc/quantavirt/agent.toml --fence-watchdog --hw-watchdog /dev/watchdog
```

`--hw-watchdog` has not been tested on real hardware.

## HA restart

To protect a VM, enable HA on it:

```
quantavirt ha protect <vm> --priority 10 --anti-affinity db
```

The same call is `PUT /api/v1/ha/vms/:vm {"enabled": true, "priority": 10,
"anti_affinity_group": "db"}`.

When a host is fenced, QuantaCenter places its HA VMs that were meant to
run (state running, starting or `ha_pending`) on online hosts:

- the highest priority first, then the larger VM;
- only on hosts with enough free vCPUs and memory;
- never two VMs of the same anti-affinity group on one host. A VM that
  cannot be placed waits as `ha_pending`;
- a VM with a TPM only on its own host, because the TPM's state is there
  (see "VM TPMs" in the [security guide](security.md)). It waits as
  `ha_pending` until the host is back.

Each VM is claimed for its new host with a compare-and-swap on (VM, failed
host), so it restarts **exactly once** per failure (`ha_restarts` counts the
restarts). The new host learns that it guards the VM before the VM starts
there.

HA VMs that a host self-fenced are restarted in place. This happens once
the host holds its lease again and QuantaCenter reaches a majority.

`POST /api/v1/ha/simulate/:host` shows where a host's VMs would go if the
host failed. It changes nothing.

## Live migration

Use `quantavirt migrate start <vm> --to <host> [--max-bandwidth-mbps N]
[--downtime-limit-ms N] [--no-auto-converge] [--wait]`. The API equivalent
is `POST /api/v1/migrations/trigger`.

- **Transport.** QEMU's migration stream runs agent to agent through a
  TLS 1.3 tunnel that accepts only `X25519MLKEM768`, with mutual certificate
  pinning (see the [migration specification](../specifications/migration_spec.md)).
- **Limits.** Migrations queue under `[migration] max_concurrent` (whole
  cluster) and `max_per_host` (counting both source and destination).
- **Bandwidth and downtime.** `max_bandwidth_mbps` caps the stream and
  `downtime_limit_ms` bounds the switch-over pause. Both can be set per
  migration or in `[migration]`.
- **Convergence.** `auto_converge` (on by default) throttles the guest's
  vCPUs when it dirties memory faster than it can be copied. Postcopy is
  **not implemented**.
- **Progress.** `GET /api/v1/migrations/:id` (`quantavirt migrate status <id>
  --wait`) shows QEMU's `query-migrate`: bytes copied and remaining, rate,
  dirty-sync passes, throttle and downtime.
- **Cancel.** `POST /api/v1/migrations/:id/cancel` (`quantavirt migrate
  cancel <id>`). The VM keeps running on its source.

## Evacuation and maintenance

`quantavirt cluster evacuate <host> [--wait]`
(`POST /api/v1/hosts/:id/evacuate`) puts the host in maintenance, then moves
its VMs:

- running VMs live-migrate, under the migration limits;
- stopped VMs are reassigned;
- VMs with a TPM, running or stopped, are left behind.

Placement is the same as for HA restart. The answer lists the migrations,
the reassigned VMs, and the VMs left behind with the reason.

`quantavirt cluster maintenance <host> on|off` toggles maintenance without
moving anything. Maintenance does not override HA: a faulted, fencing or
fenced host cannot enter or leave it. A heartbeat never ends maintenance
either.

## Configuration

QuantaCenter (`quantacenter.toml`):

```toml
[ha]
enabled = true
check_interval_secs = 5
suspect_after_secs = 20
faulted_after_secs = 45
lease_ttl_secs = 30         # pushed to the agents
lease_renew_ms = 2000       # pushed to the agents; TTL >= 2 x renew
fence_margin_secs = 10      # waited on top of the TTL before restarting
max_concurrent_restarts = 4
# fence_command = "/usr/local/sbin/ipmi-off \"$QV_HOST_ADDRESS\""

[migration]
max_concurrent = 4
max_per_host = 2
# max_bandwidth_mbps = 1000
downtime_limit_ms = 300
auto_converge = true
timeout_secs = 1800
```

Agent (`agent.toml`):

```toml
[cluster]
enabled = true
listen_host = "0.0.0.0"     # lease listener
port = 49151
lease_file = "/var/lib/quantavirt/ha/lease"
```

The time from a host failing to its HA VMs restarting is roughly
`faulted_after_secs + lease_ttl_secs + fence_margin_secs` plus the boot
time. With the defaults that is about 85 seconds.

## Known limitations

- Block migration of local disks is not implemented; shared storage is
  required.
- Postcopy migration is not implemented.
- VMs with a TPM cannot be migrated or restarted on another host.
- Lease fencing kills only HA VMs on the fenced host. Non-HA VMs there keep
  running and are not restarted elsewhere.
- There is one QuantaCenter. VMs keep running and leases keep renewing
  without it, but nothing is fenced or restarted while it is down.
