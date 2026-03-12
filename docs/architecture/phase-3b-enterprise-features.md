# Phase 3B: Enterprise Features

**Status**: Planning
**Depends On**: Phase 3A (QuantaCenter MVP + Web UI + CLI Cluster Commands)
**Estimated Duration**: 6-10 months total (components can be parallelized)
**Author**: Dyber, Inc.

---

## Overview

Phase 3B builds enterprise-grade features on top of the QuantaCenter management plane
delivered in Phase 3A. These features transform QuantaVirt from a functional hypervisor
into a production-ready virtualization platform competitive with VMware vSphere, Proxmox VE,
and oVirt.

All 3B features communicate through the QuantaCenter REST API and share the same
PQC-TLS 1.3 transport, SQLite/PostgreSQL persistence, and Svelte Web UI established in 3A.

---

## 3B.1 — High Availability (HA)

**Effort**: 1-2 months
**Depends On**: 3A.1 (QuantaCenter), 2C.4 (migration pipeline)
**Priority**: Critical — required for any production deployment

### Problem
When a physical host crashes or becomes unreachable, all VMs on that host go down.
There is no automatic recovery.

### Solution
QuantaCenter monitors host heartbeats. When a host misses N consecutive heartbeats
(configurable, default 3 at 30s intervals = 90s detection), QuantaCenter declares
the host faulted and automatically restarts its VMs on surviving hosts.

### Architecture

```
QuantaCenter
  ├── HA Manager (new)
  │   ├── Heartbeat Monitor    ← watches host agent check-ins
  │   ├── Fence Coordinator    ← ensures faulted host is truly dead (IPMI/iLO)
  │   ├── Recovery Planner     ← picks target hosts for displaced VMs
  │   └── Recovery Executor    ← triggers cold migration / restart
  ├── Host Agent (3B prerequisite)
  │   ├── Heartbeat Sender     ← POST /api/v1/heartbeat every 30s
  │   ├── VM State Reporter    ← reports actual VM states
  │   └── Fence Agent          ← self-fence on split-brain detection
  └── Existing: Poller, Scheduler, DB
```

### Key Components

| Component | Location | Description |
|-----------|----------|-------------|
| `ha_manager.rs` | quantacenter/src/ha/ | Core HA state machine |
| `heartbeat.rs` | quantacenter/src/ha/ | Heartbeat tracking, timeout detection |
| `fence.rs` | quantacenter/src/ha/ | Fencing via IPMI, iLO, or agent self-fence |
| `recovery.rs` | quantacenter/src/ha/ | VM restart planning and execution |
| `ha_policy` DB table | migrations/ | Per-VM HA policy (enabled, priority, restart order) |

### HA States (per host)

```
online → suspect (1 missed heartbeat)
suspect → faulted (N missed heartbeats)
faulted → fencing (fence command sent)
fencing → fenced (confirmed isolated)
fenced → recovering (VMs being restarted)
recovering → recovered (all VMs restarted)
```

### HA States (per VM)

```
ha_protected → ha_relocating → ha_restarted
                            → ha_failed (no capacity on surviving hosts)
```

### Fencing Strategy
Fencing is critical to prevent split-brain (faulted host not actually dead, both
the original and recovery host running the same VM). Fencing order:
1. **Agent self-fence**: Ask host agent to shut down VMs and power off
2. **IPMI/iLO power off**: Hardware management interface
3. **Storage fence**: Revoke storage access (prevents data corruption)
4. **Assume fenced**: Admin override after timeout (manual confirmation)

### API Endpoints

```
PUT  /api/v1/vms/:id/ha          { enabled: true, priority: 1, restart_order: 1 }
GET  /api/v1/cluster/ha/status    → { enabled, hosts_protected, vms_protected }
GET  /api/v1/cluster/ha/events    → recent HA events (faults, recoveries)
POST /api/v1/cluster/ha/simulate  → test HA failover (dry run)
```

### GUI Changes
- Dashboard: HA status indicator (protected VMs / total VMs)
- VM detail: HA toggle, priority, restart order
- Events: HA events (host faulted, VM relocated, recovery complete)
- New page: `/ha` — HA overview, fencing status, recovery history

### Tests
- Unit: heartbeat timeout detection, recovery planning, fence state machine
- Integration: simulate host failure, verify VM restart on alternate host
- Chaos: kill host agent process, verify HA recovery

---

## 3B.2 — DRS (Distributed Resource Scheduler / Load Balancing)

**Effort**: 1-2 months
**Depends On**: 3A.1 (QuantaCenter), 2C.4 (live migration)
**Priority**: High — required for efficient multi-host utilization

### Problem
VMs are placed by the initial scheduler but never rebalanced. Over time, some hosts
become overloaded while others sit idle.

### Solution
A policy engine in QuantaCenter continuously monitors CPU/memory utilization per host,
identifies imbalances, and triggers live migrations to rebalance the cluster.

### Architecture

```
QuantaCenter
  ├── DRS Engine (new)
  │   ├── Metrics Collector    ← aggregates host metrics from poller
  │   ├── Imbalance Detector   ← identifies overloaded/underloaded hosts
  │   ├── Migration Planner    ← generates migration recommendations
  │   ├── Policy Engine        ← applies rules (affinity, anti-affinity, limits)
  │   └── Executor             ← triggers live migrations via existing pipeline
  └── Existing: Poller, Scheduler, Migration API
```

### Key Components

| Component | Location | Description |
|-----------|----------|-------------|
| `drs_engine.rs` | quantacenter/src/drs/ | Core DRS loop (runs every 5 min) |
| `metrics.rs` | quantacenter/src/drs/ | Metric aggregation and trend analysis |
| `planner.rs` | quantacenter/src/drs/ | Migration candidate selection (cost model) |
| `policy.rs` | quantacenter/src/drs/ | Affinity/anti-affinity rules, constraints |
| `drs_policy` DB table | migrations/ | Cluster DRS config and per-VM rules |

### DRS Modes

| Mode | Behavior |
|------|----------|
| `manual` | Generate recommendations only, admin approves |
| `semi-auto` | Auto-migrate if improvement > threshold, log all |
| `fully-auto` | Auto-migrate, only alert on failures |
| `disabled` | No DRS evaluation |

### Balancing Algorithm
1. Collect per-host CPU% and memory% (5-min rolling average)
2. Calculate cluster mean and standard deviation
3. Hosts > mean + 1 StdDev = overloaded, < mean - 1 StdDev = underloaded
4. For each VM on overloaded hosts, score migration benefit:
   - `benefit = (src_load - cluster_mean) * vm_resource_pct`
   - Filter by affinity/anti-affinity constraints
   - Filter by target host capacity
5. Execute top-N migrations (configurable max per cycle, default 2)

### API Endpoints

```
GET  /api/v1/cluster/drs/status        → { mode, last_run, recommendations }
PUT  /api/v1/cluster/drs/config        { mode, threshold, max_migrations }
GET  /api/v1/cluster/drs/recommendations → pending migration suggestions
POST /api/v1/cluster/drs/approve/:id   → approve a recommendation
POST /api/v1/cluster/drs/run           → trigger DRS evaluation now
PUT  /api/v1/vms/:id/affinity          { rules: [...] }
```

### GUI Changes
- Dashboard: DRS status, recent rebalancing events
- New page: `/drs` — mode selector, threshold config, recommendation list
- VM detail: Affinity/anti-affinity rules editor

---

## 3B.3 — Image Registry

**Effort**: 1 month
**Depends On**: 3A.1 (QuantaCenter)
**Priority**: Medium — quality of life for VM provisioning

### Problem
Creating VMs requires manually providing disk images. There's no central repository
for VM templates, ISOs, or base images.

### Solution
A built-in image registry in QuantaCenter with metadata DB, local file storage
(or S3-compatible backend), versioning, and access control.

### Architecture

```
QuantaCenter
  ├── Image Registry (new)
  │   ├── Metadata Store       ← name, version, format, size, checksum, tags
  │   ├── Storage Backend      ← local filesystem or S3 (pluggable)
  │   ├── Upload/Download API  ← multipart upload, range download
  │   └── Distribution         ← push images to hosts on demand
  └── Existing: Storage API, Host Agent
```

### Key Components

| Component | Location | Description |
|-----------|----------|-------------|
| `registry.rs` | quantacenter/src/registry/ | Image CRUD, versioning |
| `storage_backend.rs` | quantacenter/src/registry/ | Local FS / S3 adapter |
| `distribution.rs` | quantacenter/src/registry/ | Push images to hosts |
| `images` DB table | migrations/ | Image metadata |

### Image Types

| Type | Format | Use Case |
|------|--------|----------|
| `template` | qcow2 | Base OS template (clone to create VM) |
| `iso` | iso | Installation media |
| `snapshot` | qcow2 | Point-in-time VM state |
| `backup` | qcow2+metadata | Full VM backup (disk + config) |

### API Endpoints

```
GET    /api/v1/images                    → list images (filter by type, tag)
POST   /api/v1/images                    → upload image (multipart)
GET    /api/v1/images/:id                → image metadata
GET    /api/v1/images/:id/download       → download image data
DELETE /api/v1/images/:id                → delete image
POST   /api/v1/images/:id/clone          → clone template to new disk
PUT    /api/v1/images/:id/tags           → update tags
```

### GUI Changes
- New page: `/images` — image gallery with upload, search, tag filter
- VM creation: "From Template" dropdown (select image, auto-create disk)

---

## 3B.4 — Observability Platform

**Effort**: 1-2 months
**Depends On**: 3A.1 (QuantaCenter), 3A.2 (Web UI)
**Priority**: High — essential for production monitoring

### Problem
No multi-host metric aggregation, no time-series graphs, no alerting.
Operators fly blind beyond point-in-time snapshots.

### Solution
Metric collection pipeline in QuantaCenter with time-series storage,
dashboard graphs in the Web UI, and configurable alerting rules.

### Architecture

```
Host Agent → QuantaCenter Metrics Collector → Time-Series Store → Web UI Graphs
                                            → Alert Evaluator → Notifications
```

### Key Components

| Component | Location | Description |
|-----------|----------|-------------|
| `collector.rs` | quantacenter/src/metrics/ | Ingest metrics from host agents |
| `tsdb.rs` | quantacenter/src/metrics/ | Time-series storage (SQLite or embedded) |
| `query.rs` | quantacenter/src/metrics/ | PromQL-lite query engine |
| `alerts.rs` | quantacenter/src/metrics/ | Alert rule evaluation, notification dispatch |
| `metrics` DB table | migrations/ | Raw metric samples |
| `alert_rules` DB table | migrations/ | Alerting rules |

### Metrics Collected

| Metric | Source | Interval |
|--------|--------|----------|
| `host.cpu.usage_pct` | Host Agent | 30s |
| `host.memory.usage_pct` | Host Agent | 30s |
| `host.disk.read_mbps` | Host Agent | 30s |
| `host.disk.write_mbps` | Host Agent | 30s |
| `host.net.rx_mbps` | Host Agent | 30s |
| `host.net.tx_mbps` | Host Agent | 30s |
| `vm.cpu.usage_pct` | Host Agent | 30s |
| `vm.memory.usage_pct` | Host Agent | 30s |
| `quac100.utilization_pct` | Host Agent | 30s |
| `quac100.ops_sec` | Host Agent | 30s |
| `pqc.keygen_latency_us` | Host Agent | 60s |

### Alert Examples

```yaml
- name: host_cpu_high
  expr: host.cpu.usage_pct > 90
  for: 5m
  severity: warning
  notify: [webhook, email]

- name: host_offline
  expr: host.state == "offline"
  for: 0s
  severity: critical
  notify: [webhook, email, pagerduty]
```

### API Endpoints

```
GET  /api/v1/metrics/query    ?metric=host.cpu.usage_pct&host=node-01&range=1h
GET  /api/v1/metrics/hosts/:id/summary   → latest metrics for a host
GET  /api/v1/alerts                      → list alert rules
POST /api/v1/alerts                      → create alert rule
GET  /api/v1/alerts/firing               → currently firing alerts
```

### GUI Changes
- Dashboard: sparkline graphs for cluster CPU/memory/network
- Host detail: real-time CPU, memory, disk, network charts (Chart.js or uPlot)
- VM detail: per-VM CPU and memory graphs
- New page: `/alerts` — alert rules, firing alerts, notification config
- New component: `TimeSeriesChart.svelte`

---

## 3B.5 — Automation Engine (Infrastructure as Code)

**Effort**: 2-3 months
**Depends On**: 3A.1 (QuantaCenter), 3B.3 (Image Registry)
**Priority**: Medium — required for DevOps/cloud-native workflows

### Problem
All VM provisioning is manual (GUI or CLI one-at-a-time). No way to declare
desired state, deploy fleets, or integrate with CI/CD pipelines.

### Solution
YAML/TOML-based VM definitions (similar to docker-compose or Terraform).
QuantaCenter reconciles desired state with actual state. API tokens for
CI/CD integration.

### Template Format (YAML)

```yaml
# quantavirt-stack.yaml
version: "1"
stack: my-app
vms:
  - name: web-1
    template: ubuntu-24.04
    vcpus: 4
    memory_mb: 8192
    pqc_enabled: true
    network: vnet-prod
    disks:
      - name: root
        size_gb: 50
        from_template: ubuntu-24.04
      - name: data
        size_gb: 200
    cloud_init:
      hostname: web-1.prod
      ssh_keys: [ssh-ed25519 AAAA...]
    ha:
      enabled: true
      priority: 1
    affinity:
      anti_affinity_with: [web-2]  # don't co-locate

  - name: web-2
    template: ubuntu-24.04
    vcpus: 4
    memory_mb: 8192
    pqc_enabled: true
    network: vnet-prod
    disks:
      - name: root
        size_gb: 50
        from_template: ubuntu-24.04
```

### Key Components

| Component | Location | Description |
|-----------|----------|-------------|
| `engine.rs` | quantacenter/src/automation/ | Stack reconciliation loop |
| `parser.rs` | quantacenter/src/automation/ | YAML/TOML template parser |
| `differ.rs` | quantacenter/src/automation/ | Desired vs actual state diff |
| `executor.rs` | quantacenter/src/automation/ | Apply changes (create, update, delete) |
| `stacks` DB table | migrations/ | Stack definitions and state |
| `stack` CLI subcommand | quantavirt-cli/ | `quantavirt stack apply/status/destroy` |

### API Endpoints

```
POST /api/v1/stacks/apply     { yaml: "..." }   → apply stack (create/update)
GET  /api/v1/stacks                              → list stacks
GET  /api/v1/stacks/:name                        → stack status
DELETE /api/v1/stacks/:name                      → destroy stack
POST /api/v1/stacks/:name/plan                   → dry-run (show what would change)
```

### CLI Commands

```bash
quantavirt stack apply -f my-app.yaml        # create or update
quantavirt stack status my-app               # show current state
quantavirt stack plan -f my-app.yaml         # dry-run
quantavirt stack destroy my-app              # tear down
quantavirt stack list                        # list all stacks
```

---

## 3B.6 — Site Recovery (Disaster Recovery)

**Effort**: 1-2 months
**Depends On**: 3B.1 (HA), 2C.4 (async replication)
**Priority**: Low (build last) — requires HA and replication to be solid

### Problem
No orchestrated DR failover between sites. If the primary datacenter goes down,
manual intervention is needed to bring up VMs at the DR site.

### Solution
QuantaCenter-to-QuantaCenter replication with orchestrated failover.
Primary site replicates VM state and disk data to DR site asynchronously.
On failover, DR site brings up VMs automatically.

### Architecture

```
Primary Site                          DR Site
┌─────────────────┐                  ┌─────────────────┐
│  QuantaCenter   │ ──── PQC-TLS ──→│  QuantaCenter   │
│  (active)       │   replication    │  (standby)      │
│                 │                  │                 │
│  Host-1  Host-2 │                  │  Host-3  Host-4 │
│  VM-a    VM-b   │                  │  (standby VMs)  │
└─────────────────┘                  └─────────────────┘
         │                                    │
    ← normal operation →          ← activated on failover →
```

### Recovery Objectives

| Metric | Target | Notes |
|--------|--------|-------|
| RPO (Recovery Point Objective) | < 15 min | Async replication interval |
| RTO (Recovery Time Objective) | < 5 min | Automated failover time |

### Failover Modes

| Mode | Trigger | Description |
|------|---------|-------------|
| Planned | Admin-initiated | Graceful: stop VMs, final sync, start at DR |
| Unplanned | Primary unreachable | Activate last-known-good state at DR |
| Test | Admin-initiated | Non-disruptive: start DR copies, verify, tear down |

### API Endpoints

```
POST /api/v1/dr/pair           { remote_url, shared_secret }
GET  /api/v1/dr/status         → { paired, replication_lag, last_sync }
POST /api/v1/dr/failover       { mode: "planned" | "unplanned" }
POST /api/v1/dr/failback       → return to primary
POST /api/v1/dr/test           → non-disruptive test failover
```

---

## Implementation Order

```
Phase 3B.0: Host Agent (prerequisite for all 3B features)    ~2 weeks
  └── Lightweight daemon on each QuantaVirt node
  └── Heartbeat, VM state reporting, command execution
  └── Health endpoint for poller

Phase 3B.1: HA                                                ~6 weeks
  └── Heartbeat monitor, fencing, recovery planner

Phase 3B.4: Observability                                     ~6 weeks (parallel with 3B.1)
  └── Metrics collection, time-series storage, dashboard graphs

Phase 3B.2: DRS                                               ~6 weeks
  └── Metric-driven load balancing, policy engine

Phase 3B.3: Image Registry                                    ~4 weeks (parallel with 3B.2)
  └── Image upload/download, template cloning

Phase 3B.5: Automation Engine                                 ~8 weeks
  └── YAML templates, stack reconciliation, CLI

Phase 3B.6: Site Recovery                                     ~6 weeks (last)
  └── Cross-site replication, orchestrated failover
```

### Critical Path

```
3B.0 (Host Agent) → 3B.1 (HA) → 3B.6 (Site Recovery)
                  → 3B.4 (Observability) → 3B.2 (DRS)
                  → 3B.3 (Image Registry) → 3B.5 (Automation)
```

---

## Test Strategy

| Feature | Unit Tests | Integration Tests | Chaos Tests |
|---------|-----------|-------------------|-------------|
| 3B.1 HA | Heartbeat FSM, recovery planner | Simulate host failure | Kill host agent |
| 3B.2 DRS | Imbalance detection, planner | Trigger rebalance | Load spike |
| 3B.3 Images | Upload/download, versioning | Clone template to VM | Corrupt upload |
| 3B.4 Observability | Metric ingestion, queries | End-to-end pipeline | High cardinality |
| 3B.5 Automation | YAML parser, differ | Stack apply/destroy | Partial failure |
| 3B.6 Site Recovery | Replication state | Failover/failback | Network partition |

---

## Version Milestones

| Version | Content |
|---------|---------|
| v1.2.0 | Phase 3A complete (QuantaCenter + Web UI + CLI) |
| v1.3.0 | 3B.0 Host Agent + 3B.1 HA |
| v1.4.0 | 3B.4 Observability + 3B.2 DRS |
| v1.5.0 | 3B.3 Image Registry + 3B.5 Automation |
| v1.6.0 | 3B.6 Site Recovery |
| v2.0.0 | Enterprise GA (all 3B features stable) |
