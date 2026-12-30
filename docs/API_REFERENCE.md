# QuantaVirt REST API Reference

Base URL: `https://<server>:8443/api/v1`

All endpoints return JSON. Authenticated endpoints require a `Bearer` token
in the `Authorization` header unless noted otherwise.

---

## Table of Contents

- [Authentication](#authentication)
- [Hosts](#hosts)
- [Virtual Machines](#virtual-machines)
- [Snapshots](#snapshots)
- [Backups (QuantaProtect)](#backups-quantaprotect)
- [Templates](#templates)
- [Storage](#storage)
- [Networks](#networks)
- [Images](#images)
- [Monitoring and Metrics](#monitoring-and-metrics)
- [Migrations](#migrations)
- [High Availability](#high-availability)
- [Cluster](#cluster)
- [Users](#users)
- [Audit](#audit)
- [Error Responses](#error-responses)
- [Pagination](#pagination)

---

## Authentication

### Login

```
POST /api/v1/auth/login
```

**Request body:**
```json
{
  "username": "admin",
  "password": "quantavirt"
}
```

**Response (200):**
```json
{
  "token": "eyJhbGciOiJIUzI1NiIs...",
  "expires_in": 86400,
  "user": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "username": "admin",
    "role": "admin"
  }
}
```

### Refresh Token

```
POST /api/v1/auth/refresh
Authorization: Bearer <token>
```

**Response (200):**
```json
{
  "token": "eyJhbGciOiJIUzI1NiIs...",
  "expires_in": 86400
}
```

### Logout

```
POST /api/v1/auth/logout
Authorization: Bearer <token>
```

**Response (200):**
```json
{ "message": "Logged out" }
```

### Who Am I

```
GET /api/v1/auth/whoami
Authorization: Bearer <token>
```

**Response (200):**
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "admin",
  "role": "admin"
}
```

### API Key Authentication

Send an API key where a JWT would go:

```
GET /api/v1/vms
Authorization: Bearer qvk_a1b2c3d4e5f6...
```

Create one with `POST /api/v1/users/{id}/api-keys` (your own account, or
any account as an admin). The key is in the response once and is never
shown again:

```json
{ "name": "ci-deploy", "role": "viewer", "expires_in_days": 90 }
```

- `role` (optional): the highest role the key acts with: `viewer`,
  `operator` or `admin`. It defaults to your own role and cannot be higher.
  A key never acts above its owner's *current* role, so demoting a user also
  limits their keys.
- `expires_in_days` (optional, 1-3650): omit for a key that does not expire.

Give automation the lowest role that does the job, and an expiry.

---

## Hosts

### Register Host

```
POST /api/v1/hosts
Authorization: Bearer <token>   (admin)
```

**Request body:**
```json
{
  "name": "host-01",
  "address": "https://192.168.1.100:9443",
  "vcpus_total": 64,
  "memory_mb": 131072,
  "pqc_capable": true
}
```

**Response (201):** Host object.

Requires the admin role. QuantaCenter sends the agent token, VM operations
and disk passphrases to the address, so adding a host is as sensitive as
moving one. `address` must be the agent's `https://` URL (a trailing slash
is dropped). Use the address the agent reports in its heartbeats: see
Heartbeat below.

### List Hosts

```
GET /api/v1/hosts?page=1&per_page=25
Authorization: Bearer <token>
```

**Response (200):**
```json
{
  "items": [ { "id": "...", "name": "host-01", "status": "online", ... } ],
  "total": 3,
  "page": 1,
  "per_page": 25
}
```

### Get Host

```
GET /api/v1/hosts/:id
Authorization: Bearer <token>
```

### Heartbeat

```
POST /api/v1/hosts/heartbeat
Authorization: Bearer <agent token>
```

Sent by host agents, authenticated with the shared agent token
(`[agent] token`), not a user token.

**Request body:**
```json
{
  "node_name": "node-1",
  "address": "https://node-1:8443",
  "vcpus_total": 64, "vcpus_used": 12,
  "memory_mb": 262144, "memory_used": 65000,
  "pqc_capable": true, "version": "1.5.0"
}
```

A heartbeat with an unregistered `node_name` is refused with
`403 Forbidden`: an admin adds hosts with `POST /api/v1/hosts`. If
QuantaCenter sets `[agent] auto_register = true`, such a heartbeat registers
the host instead, provided its address is an `https://` URL. A heartbeat
for a registered host must report the address it is registered at. A different
address is refused with `409 Conflict`, and the refusal is recorded as a
`heartbeat_refused` event.

Every agent holds the same token, so a heartbeat doesn't prove which host
sent it. Letting one move a host would let any host redirect another
host's VM operations, and its VMs' disk passphrases, to itself.

### Change Host Address

```
PUT /api/v1/hosts/:id/address
Authorization: Bearer <token>   (admin)
```

```json
{ "address": "https://node-1.new.example:8443" }
```

Moves a host to a new agent address (an `https://` URL). Requires the
admin role; recorded as an `address_changed` event.

An agent listening on `0.0.0.0` (the default `[server] host`) reports the
local IP it detects. If that IP changes, as it can under DHCP, the host's
heartbeats are refused until an admin moves it. Give hosts a stable
address, or set `[server] host` to it.

### Host Agent Credentials

```
GET /api/v1/hosts/:id/agent-credentials
PUT /api/v1/hosts/:id/agent-credentials
Authorization: Bearer <token>   (admin)
```

```json
{ "agent_token": "<this host's agent [auth] token, 32+ chars>",
  "tls_pin": "AB:CD:...:EF" }
```

Sets this host's own agent token and the SHA-256 fingerprint of its agent's
TLS certificate.
- **Token:** QuantaCenter presents it, instead of the shared `[agent]
  token`, on every call to this host. It is also the only token accepted on
  this host's heartbeats.
- **Pin:** with a pin set, the agent is trusted by that fingerprint alone.

A `PUT` replaces both values; leave one out to clear it. Both calls answer
`{ "host_id", "has_agent_token", "tls_pin" }`, and the token itself is never
returned.

### Toggle Maintenance Mode

```
PUT /api/v1/hosts/:id/maintenance
Authorization: Bearer <token>
```

**Request body:**
```json
{ "enable": true }
```

Maintenance is entered from online, suspect, offline or registering, and
left only to online. A faulted, fencing or fenced host answers 409: HA
decides when it returns. Heartbeats do not end maintenance. To also move
the host's VMs away, use evacuation.

### Evacuate Host

```
POST /api/v1/hosts/:id/evacuate
Authorization: Bearer <token>
```

Puts the host in maintenance and moves its VMs to online hosts:

- running VMs by live migration, queued under the `[migration]` limits;
- stopped VMs by reassignment.

Placement respects free capacity and HA anti-affinity groups.

**Request body (optional):** migration options for the moves:

```json
{ "max_bandwidth_mbps": 1000, "downtime_limit_ms": 300, "auto_converge": true }
```

**Response (200):**
```json
{
  "host_id": "...",
  "state": "maintenance",
  "migrations": [ { "id": "...", "vm_id": "...", "state": "queued", "reason": "evacuation", "...": "..." } ],
  "reassigned": [ { "vm_id": "...", "reason": "<new host id>" } ],
  "unplaced": [ { "vm_id": "...", "reason": "no host outside anti-affinity group 'db' ..." } ]
}
```

A faulted, fencing or fenced host answers 409.

### Deregister Host

```
DELETE /api/v1/hosts/:id
Authorization: Bearer <token>
```

**Response (204):** No content.

---

## Virtual Machines

### Create VM

```
POST /api/v1/vms
Authorization: Bearer <token>
```

**Request body:**
```json
{
  "name": "web-server",
  "vcpus": 4,
  "memory_mb": 8192,
  "host_id": "optional-host-uuid",
  "os_type": "linux",
  "description": "Production web server",
  "disk_size_gb": 20,
  "encrypted_disk": false
}
```

If `host_id` is omitted, the scheduler automatically selects a host based on
available resources and DRS policy.

`encrypted_disk: true` (needs `disk_size_gb` and an unsealed vault) gives the
VM a qcow2 disk with LUKS encryption. QuantaCenter keeps its passphrase in the
vault and wraps it to each host's ML-KEM-768 key when the VM starts or
migrates there; see "Encrypted VM Disks" in `docs/admin_guide/security.md`.
The VM object then has `"encrypted_disk": true` and `disk_key_secret_id`.

`tpm_mode` gives the VM a TPM 2.0: `"simulator"` (a software TPM that the
host's agent runs, its state sealed to the host's ML-KEM-768 key) or
`"passthrough"` with `tpm_device` (a TPM of the host, e.g. `/dev/tpm0`).
Without it the VM has none. A VM with a TPM runs only on the host it was
placed on: starting it while that host is not online, and migrating it,
answer 409. See "VM TPMs" in `docs/admin_guide/security.md`.

**Response (201):** VM object.

### List VMs

```
GET /api/v1/vms?page=1&per_page=25
Authorization: Bearer <token>
```

### Get VM

```
GET /api/v1/vms/:id
Authorization: Bearer <token>
```

### Start VM

```
POST /api/v1/vms/:id/start
Authorization: Bearer <token>
```

**Response (200):** the VM object, `"state": "running"`.

The VM starts on its host if that host is online. Otherwise it starts on
the online host that placement picks (capacity, HA anti-affinity), and the
VM moves to that host. If the agent does not start the VM, the call fails
(502) and the VM stays stopped. One reason is an HA VM on a host without its
cluster quorum lease. 503 means no host can take the VM.

### Stop VM

```
POST /api/v1/vms/:id/stop
Authorization: Bearer <token>
```

**Response (200):**
```json
{ "id": "...", "status": "stopped" }
```

### Delete VM

```
DELETE /api/v1/vms/:id
Authorization: Bearer <token>
```

**Response (204):** No content.

### Clone VM

```
POST /api/v1/vms/:vm_id/clone
Authorization: Bearer <token>
```

**Request body:**
```json
{
  "name": "web-server-clone",
  "full_clone": true
}
```

---

## Snapshots

### Create Snapshot

```
POST /api/v1/vms/:vm_id/snapshots
Authorization: Bearer <token>
```

**Request body:**
```json
{
  "name": "before-upgrade",
  "description": "Snapshot before OS upgrade"
}
```

### List Snapshots

```
GET /api/v1/vms/:vm_id/snapshots
Authorization: Bearer <token>
```

### Restore Snapshot

```
POST /api/v1/snapshots/:id/restore
Authorization: Bearer <token>
```

### Delete Snapshot

```
DELETE /api/v1/snapshots/:id
Authorization: Bearer <token>
```

---

## Backups (QuantaProtect)

Backups are written to backup targets by QuantaCenter's backup scheduler.
Every request below about a backup or a VM needs a role in the VM's project
(viewer to read, member or above to act); a global admin may act on any VM.

### Backup Targets

```
POST   /api/v1/protect/targets        (admin)
GET    /api/v1/protect/targets
DELETE /api/v1/protect/targets/:id    (admin)
```

Targets hold storage credentials and paths on the QuantaCenter host, so
only admins add or remove them. Responses never contain an S3
`secret_access_key` stored in a target's config: it reads `<redacted>`.
Keep keys in the vault (`credential_id`) rather than in the config.

### Run a Backup

```
POST /api/v1/protect/jobs
{"vm_id": "...", "target_id": "...", "backup_type": "full" | "incremental"}
```

Queues a backup (202); the scheduler runs it on its next tick. A VM with an
encrypted disk is always backed up encrypted.

### List and Inspect Backups

```
GET /api/v1/protect/jobs                 recent backups (of VMs you can see)
GET /api/v1/protect/jobs/:id
GET /api/v1/protect/vms/:vm_id/backups
GET /api/v1/protect/backups/:id
DELETE /api/v1/protect/backups/:id
```

### Verify a Backup

```
POST /api/v1/protect/backups/:id/verify
```

Rebuilds the backup's disk from its chain on the target (the full and every
incremental up to it) and discards it. Every manifest is authenticated and
every layer's data must match its SHA3-256 before anything is decrypted or
decompressed.

```json
{"backup_id": "...", "valid": false, "errors": ["... checksum mismatch ..."]}
```

### Restore a Backup

```
POST /api/v1/protect/restore
{"backup_id": "..."}
```

Restores a completed backup onto its own VM (`target_vm_id`, if given, must
be that VM). The VM must be stopped (409 otherwise, or while a backup of it
is queued or running). Answers 202 with a job; the restore runs in the
background:

```
GET /api/v1/protect/restore/:job_id
```

```json
{"id": "...", "backup_id": "...", "target_vm_id": "...",
 "state": "running" | "completed" | "failed", "requested_by": "...",
 "started_at": "...", "finished_at": "...", "size_bytes": 4294967296,
 "bytes_written": 1203765248, "encrypted_disk": true, "error": null}
```

QuantaCenter rebuilds the disk as for verification and sends it to the VM's
host agent with its SHA-256. The agent writes it to a new image beside the
disk, encrypted with the VM's own passphrase if the disk is encrypted, and
replaces the disk only once the whole image has arrived and matches; a
failed restore leaves the disk as it was. The VM cannot be started while
its disk is being restored. The next backup after a restore is a full one.
Restore jobs live in QuantaCenter's memory and are forgotten on restart.

---

## Templates

### Create Template from VM

```
POST /api/v1/templates
Authorization: Bearer <token>
```

**Request body:**
```json
{
  "name": "ubuntu-24.04-base",
  "source_vm_id": "...",
  "description": "Base Ubuntu 24.04 template"
}
```

### List Templates

```
GET /api/v1/templates
Authorization: Bearer <token>
```

### Deploy VM from Template

```
POST /api/v1/templates/:id/deploy
Authorization: Bearer <token>
```

**Request body:**
```json
{
  "name": "new-vm-from-template",
  "vcpus": 2,
  "memory_mb": 4096
}
```

---

## Storage

### Create Disk

```
POST /api/v1/storage
Authorization: Bearer <token>
```

**Request body:**
```json
{
  "name": "data-disk-01",
  "size_bytes": 107374182400,
  "format": "qcow2",
  "host_id": "..."
}
```

**Response (201):** Disk object.

### List Disks

```
GET /api/v1/storage?page=1&per_page=25
Authorization: Bearer <token>
```

### Get Disk

```
GET /api/v1/storage/:id
Authorization: Bearer <token>
```

### Attach Disk to VM

```
POST /api/v1/storage/:id/attach
Authorization: Bearer <token>
```

**Request body:**
```json
{ "vm_id": "..." }
```

### Detach Disk from VM

```
POST /api/v1/storage/:id/detach
Authorization: Bearer <token>
```

### Delete Disk

```
DELETE /api/v1/storage/:id
Authorization: Bearer <token>
```

---

## Networks

### Create Network

```
POST /api/v1/networks
Authorization: Bearer <token>
```

**Request body:**
```json
{
  "name": "prod-vlan-100",
  "type": "vxlan",
  "vni": 100,
  "subnet": "10.0.100.0/24",
  "gateway": "10.0.100.1"
}
```

### List Networks

```
GET /api/v1/networks
Authorization: Bearer <token>
```

### Get Network

```
GET /api/v1/networks/:id
Authorization: Bearer <token>
```

### Attach VM to Network

```
POST /api/v1/networks/:id/attach
Authorization: Bearer <token>
```

**Request body:**
```json
{ "vm_id": "..." }
```

### Delete Network

```
DELETE /api/v1/networks/:id
Authorization: Bearer <token>
```

---

## Images

### Upload Image

```
POST /api/v1/images/upload
Authorization: Bearer <token>
Content-Type: multipart/form-data
```

Fields: `name` (optional display name) and `file` (the ISO, of any size).
Answers `201` with the image; use its `file_path` as a VM's `iso_path`. `507`
means that the image storage is full. An upload that fails or breaks off
leaves no file.

### List Images

```
GET /api/v1/images
Authorization: Bearer <token>
```

### Delete Image

```
DELETE /api/v1/images/:id
Authorization: Bearer <token>
```

---

## Monitoring and Metrics

### Prometheus Metrics

```
GET /metrics
```

No authentication required. Returns Prometheus-format metrics for scraping.

### Query Host Metrics

```
GET /api/v1/metrics/query?host=<host_id>&metric=cpu_usage&from=...&to=...
Authorization: Bearer <token>
```

### Host Metrics Summary

```
GET /api/v1/metrics/hosts/:id/summary
Authorization: Bearer <token>
```

**Response (200):**
```json
{
  "cpu_usage_pct": 45.2,
  "memory_used_mb": 65000,
  "memory_total_mb": 131072,
  "vm_count": 12,
  "uptime_secs": 864000
}
```

### List Alerts

```
GET /api/v1/metrics/alerts
Authorization: Bearer <token>
```

### Create Alert Rule

```
POST /api/v1/metrics/alerts
Authorization: Bearer <token>
```

**Request body:**
```json
{
  "name": "high-cpu",
  "metric": "cpu_usage_pct",
  "operator": "gt",
  "threshold": 90.0,
  "duration_secs": 300
}
```

### Firing Alerts

```
GET /api/v1/metrics/alerts/firing
Authorization: Bearer <token>
```

---

## Migrations

Live migration between agents. QEMU's stream is carried agent to agent
through a TLS 1.3 tunnel restricted to `X25519MLKEM768` with mutual
certificate pinning. Disks must be on shared storage. See
`docs/admin_guide/cluster_ha.md`.

### Start a Migration

```
POST /api/v1/migrations/trigger
Authorization: Bearer <token>
```

```json
{
  "vm_id": "...",
  "dst_host_id": "...",
  "max_bandwidth_mbps": 1000,
  "downtime_limit_ms": 300,
  "auto_converge": true
}
```

The last three fields are optional; unset ones come from `[migration]`.

The VM must be running and the destination online. A VM that already has a
migration under way answers 409.

**Response (202):** the migration record, `"state": "queued"`. It runs once
a slot is free under `[migration] max_concurrent` and, for both hosts,
`max_per_host`.

### List and Get Migrations

```
GET /api/v1/migrations
GET /api/v1/migrations/:id
Authorization: Bearer <token>
```

```json
{
  "id": "...", "vm_id": "...", "src_host": "...", "dst_host": "...",
  "state": "in_progress",
  "reason": "manual",
  "options": { "max_bandwidth_mbps": 1000, "downtime_limit_ms": 300, "auto_converge": true },
  "progress": {
    "status": "active",
    "ram": { "transferred": 734003200, "remaining": 52428800, "total": 1082130432,
             "mbps": 941.2, "dirty-sync-count": 3 },
    "cpu-throttle-percentage": 20
  },
  "started_at": "...", "updated_at": "...", "completed_at": null, "error": null
}
```

- `state` is `queued`, `in_progress`, `completed`, `failed` or `cancelled`.
- `progress` is QEMU's last `query-migrate` answer.
- `reason` is `manual` or `evacuation`.

### Cancel a Migration

```
POST /api/v1/migrations/:id/cancel
Authorization: Bearer <token>
```

Cancels a queued or running migration. The VM keeps running on its source,
and the waiting copy on the destination is stopped and removed. A migration
that is no longer running answers 409.

---

## High Availability

### HA Status

```
GET /api/v1/ha/status
Authorization: Bearer <token>
```

```json
{
  "enabled": true,
  "hosts_protected": 2, "vms_protected": 5, "hosts_faulted": 1, "hosts_fenced": 0,
  "lease_ttl_secs": 30, "fence_command": false,
  "cluster": {
    "cluster_id": "9f2c...", "members": ["h1", "h2", "h3"], "reachable": ["h2", "h3"],
    "majority": 2, "has_quorum": true, "without_watchdog": [],
    "fencing": [ { "host_id": "h1", "method": "quorum_lease", "acks": ["h2", "h3"],
                   "acks_needed": 2, "fenced_in_secs": 12, "blocked": null } ],
    "last_check": "..."
  }
}
```

`has_quorum` false means QuantaCenter reaches only a minority of the
members. It then fences and restarts nothing. `without_watchdog` lists the
reachable members where the fence watchdog does not run.

### VM HA Policy

```
GET /api/v1/ha/vms/:vm_id
PUT /api/v1/ha/vms/:vm_id
Authorization: Bearer <token>
```

```json
{ "enabled": true, "priority": 10, "anti_affinity_group": "db" }
```

HA VMs in the same `anti_affinity_group` are never placed on the same host
by HA restart, evacuation or start placement. The group is 1-64 characters
of `A-Z a-z 0-9 - _ .`; `""` removes it, and leaving the field out keeps it
unchanged.

### Confirm a Host Fenced

```
POST /api/v1/ha/hosts/:host_id/confirm-fenced
Authorization: Bearer <token>
```

An admin states that a faulted or fencing host is powered off. Its HA VMs
then restart elsewhere. Use this only when the host cannot be fenced
automatically, that is through the quorum lease or `[ha] fence_command`.

**Response (200):** the host, `"state": "fenced"`, `"fence_method": "manual"`.
A host in any other state answers 409.

### Simulate a Host Failure

```
POST /api/v1/ha/simulate/:host_id
Authorization: Bearer <token>
```

Shows where the host's VMs would restart (`would_recover`, `would_fail`,
`would_skip` for VMs without HA). Changes nothing.

### HA Events

```
GET /api/v1/ha/events
Authorization: Bearer <token>
```

These events are recorded:

- `host_faulted`, `host_fencing`, `host_fenced`, `fence_aborted`,
  `fence_resumed` (QuantaCenter restarted during a fencing), `host_rejoined`;
- `vm_lost` (an HA VM died on a healthy host, or was self-fenced there, and
  starts again in place);
- `vm_restart_claimed`, `vm_restarted`, `vm_unplaced`;
- `ha_blocked`, `fence_command_failed`.

---

## Cluster

### Cluster Health

```
GET /api/v1/cluster/health
Authorization: Bearer <token>
```

**Response (200):**
```json
{
  "status": "healthy",
  "hosts_online": 3,
  "hosts_total": 3,
  "vms_running": 42,
  "tls_enabled": true,
  "pqc_available": true,
  "version": "1.2.0"
}
```

### Cluster Events

```
GET /api/v1/cluster/events?page=1&per_page=50
Authorization: Bearer <token>
```

### Crypto Status

```
GET /api/v1/crypto/status
Authorization: Bearer <token>
```

**Response (200):**
```json
{
  "tls_enabled": true,
  "pqc_hybrid": true,
  "algorithms": ["ML-KEM-768", "ML-DSA-65", "X25519"],
  "quac100_detected": false
}
```

---

## Users

### List Users

```
GET /api/v1/users
Authorization: Bearer <token>
```

Requires `admin` role.

### Create User

```
POST /api/v1/users
Authorization: Bearer <token>
```

**Request body:**
```json
{
  "username": "operator1",
  "password": "secure-password",
  "role": "operator"
}
```

Roles: `admin`, `operator`, `viewer`.

### Delete User

```
DELETE /api/v1/users/:id
Authorization: Bearer <token>
```

---

## Audit

### Query Audit Log

```
GET /api/v1/audit?page=1&per_page=50&resource_type=vm
Authorization: Bearer <token>
```

Requires `admin` role.

**Response (200):**
```json
{
  "items": [
    {
      "id": "...",
      "timestamp": "2026-03-23T10:30:00Z",
      "user_id": "...",
      "action": "created",
      "resource_type": "vm",
      "resource_id": "...",
      "details": "host=host-01, vcpus=4, mem=8192MB"
    }
  ],
  "total": 156,
  "page": 1,
  "per_page": 50
}
```

---

## Error Responses

All errors follow a consistent format:

```json
{
  "error": "Human-readable error message"
}
```

### HTTP Status Codes

| Code | Meaning                                          |
|------|--------------------------------------------------|
| 200  | Success                                          |
| 201  | Resource created                                 |
| 204  | Deleted (no content)                             |
| 400  | Bad request (invalid input)                      |
| 401  | Unauthorized (missing or expired token)          |
| 403  | Forbidden (insufficient role)                    |
| 404  | Resource not found                               |
| 409  | Conflict (duplicate name, resource in use)       |
| 429  | Rate limited                                     |
| 500  | Internal server error                            |

---

## Pagination

List endpoints support cursor-based pagination:

| Parameter  | Type    | Default | Description            |
|------------|---------|---------|------------------------|
| `page`     | integer | 1       | Page number            |
| `per_page` | integer | 25      | Items per page (max 100) |

**Response envelope:**

```json
{
  "items": [...],
  "total": 150,
  "page": 1,
  "per_page": 25
}
```

---

## Rate Limiting

The API enforces per-user rate limits. When exceeded, the server responds
with `429 Too Many Requests` and includes:

```
Retry-After: 30
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1711180800
```

---

## OpenAPI Specification

The full OpenAPI 3.0 spec is available at:

```
GET /api/v1/openapi.json
```

No authentication required. Import into Swagger UI, Postman, or any
OpenAPI-compatible tool.
