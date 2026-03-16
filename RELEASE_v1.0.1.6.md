# v1.0.1.6 — Phase 3C: Platform Services

**QuantaSAN | QuantaNet | Guest Agent**

Phase 3C delivers three foundational platform services that transform QuantaVirt from a hypervisor into a complete virtualization platform. Distributed storage, software-defined networking, and guest agent integration — all with post-quantum cryptographic security.

---

## What's New

### QuantaSAN — Distributed Software-Defined Storage
Pool local disks across hosts into a shared, encrypted, replicated datastore.

- **Storage Pools**: Aggregate host disks into logical pools with capacity tracking
- **Volume Management**: Create, attach, detach, snapshot, and resize volumes across hosts
- **Erasure Coding**: Reed-Solomon (4+2, 8+3) for storage-efficient redundancy
- **Replication Engine**: Synchronous and asynchronous replication with write-ahead journal
- **iSCSI Target**: RFC 7143 block device presentation for VM connectivity
- **NVMe-oF Target**: High-performance NVMe over Fabrics (TCP/RDMA) path
- **PQC Encryption**: ML-KEM-768/1024 at-rest encryption with QUAC100 hardware acceleration
- **C Backend**: `san_backend.c` integrates with VirtIO-blk for transparent guest I/O

### QuantaNet — Software-Defined Networking
Overlay networking with micro-segmentation, distributed firewall, and encrypted tunnels.

- **Virtual Networks**: VXLAN (RFC 7348) and Geneve (RFC 8926) overlay isolation
- **IPAM**: Centralized IP address management with DHCP pool allocation
- **Security Groups**: Micro-segmentation with per-port firewall rule enforcement
- **Stateful Firewall**: 5-tuple connection tracking with TCP state machine
- **Flow Compiler**: High-level policies compiled to per-host flow tables (64K entries)
- **QoS Enforcement**: Token bucket rate limiting with per-port bandwidth control
- **PQC Fabric**: ML-KEM encrypted tunnel mesh with automatic key rotation (every 1M packets)
- **C Backend**: `sdn_backend.c` integrates with VirtIO-net for transparent guest networking

### Guest Agent — Host-Guest Communication
Lightweight in-VM daemon for lifecycle management and guest introspection.

- **Heartbeat**: Periodic guest OS info reporting (OS, hostname, IPs, memory, disk)
- **Graceful Shutdown/Reboot**: Clean OS shutdown via host request
- **Time Synchronization**: Host-to-guest clock sync
- **File Transfer**: Bidirectional host↔guest file copy
- **Command Execution**: In-guest command execution with stdout/stderr capture
- **Filesystem Freeze/Thaw**: Quiesce for crash-consistent snapshots
- **VirtIO Protocol**: Length-prefixed JSON over VirtIO Console Port 1
- **Packaging**: Debian (.deb), RPM (.rpm), Windows MSI (.msi), systemd service unit

---

## Architecture

```
QuantaCenter (Control Plane)
├── SAN Controller    — pool/volume metadata, placement, health monitoring
├── SDN Controller    — network/SG/rule CRUD, flow compilation, IPAM
└── Guest Agent API   — cluster-wide guest agent aggregation

Host Agent (Data Plane, per node)
├── SAN Agent         — block store, replication, iSCSI/NVMe-oF targets, encryption
├── SDN Agent         — virtual switch, overlay, firewall, QoS, PQC tunnel mesh
└── Guest Bridge      — per-VM message routing, agent registry

Hypervisor (C Integration)
├── san_backend.c     — VirtIO-blk ↔ SAN agent I/O path
└── sdn_backend.c     — VirtIO-net ↔ SDN agent packet path

Guest VM
└── quantavirt-guest-agent — heartbeat, shutdown, exec, file transfer, freeze/thaw
```

---

## Stats

| Component | Files | Lines of Code |
|-----------|-------|---------------|
| QuantaSAN | 16 | ~4,500 |
| QuantaNet | 16 | ~4,900 |
| Guest Agent | 29 | ~2,700 |
| **Total Phase 3C** | **61** | **~12,100** |

| Test Suite | Tests |
|------------|-------|
| QuantaCenter | 62 |
| Host Agent | 119 |
| Guest Agent | 15 |
| CLI | 47 |
| **Total** | **243** |

---

## API Endpoints Added

### QuantaSAN
| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/san/pools` | Create storage pool |
| `GET` | `/api/v1/san/pools` | List pools |
| `GET` | `/api/v1/san/pools/:id` | Pool details |
| `DELETE` | `/api/v1/san/pools/:id` | Remove pool |
| `POST` | `/api/v1/san/pools/:id/members` | Add host disk to pool |
| `GET` | `/api/v1/san/pools/:id/members` | List pool members |
| `POST` | `/api/v1/san/volumes` | Create volume |
| `GET` | `/api/v1/san/volumes` | List volumes |
| `GET` | `/api/v1/san/volumes/:id` | Volume details |
| `DELETE` | `/api/v1/san/volumes/:id` | Delete volume |
| `POST` | `/api/v1/san/volumes/:id/attach` | Attach volume to VM |
| `POST` | `/api/v1/san/volumes/:id/detach` | Detach volume from VM |
| `GET` | `/api/v1/san/volumes/:id/health` | Volume replica health |
| `GET` | `/api/v1/san/status` | Cluster storage health |

### QuantaNet
| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v1/sdn/networks` | Create virtual network |
| `GET` | `/api/v1/sdn/networks` | List networks |
| `GET` | `/api/v1/sdn/networks/:id` | Network details |
| `DELETE` | `/api/v1/sdn/networks/:id` | Delete network |
| `GET` | `/api/v1/sdn/networks/:id/ips` | List IP allocations |
| `POST` | `/api/v1/sdn/ports` | Assign VM NIC to network |
| `GET` | `/api/v1/sdn/ports` | List ports |
| `DELETE` | `/api/v1/sdn/ports/:id` | Remove port |
| `POST` | `/api/v1/sdn/security-groups` | Create security group |
| `GET` | `/api/v1/sdn/security-groups` | List security groups |
| `DELETE` | `/api/v1/sdn/security-groups/:id` | Delete security group |
| `POST` | `/api/v1/sdn/firewall-rules` | Add firewall rule |
| `DELETE` | `/api/v1/sdn/firewall-rules/:id` | Delete firewall rule |
| `GET` | `/api/v1/sdn/firewall-rules` | List rules (by SG) |
| `GET` | `/api/v1/sdn/tunnels` | Tunnel mesh status |
| `GET` | `/api/v1/sdn/status` | SDN health |

### Guest Agent
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/guest/agents` | List all guest agents |
| `GET` | `/api/v1/guest/agents/:vm_id` | Guest agent status |
| `GET` | `/api/v1/guest/vms/:vm_id/info` | Guest OS info |
| `POST` | `/api/v1/guest/vms/:vm_id/shutdown` | Graceful shutdown |
| `POST` | `/api/v1/guest/vms/:vm_id/exec` | Execute command |
| `POST` | `/api/v1/guest/vms/:vm_id/freeze` | Freeze filesystems |
| `POST` | `/api/v1/guest/vms/:vm_id/thaw` | Thaw filesystems |

---

## CLI Commands Added

```bash
# QuantaSAN
quantavirt san pool create --name <name>
quantavirt san pool list
quantavirt san pool delete --id <id>
quantavirt san volume create --name <name> --pool <pool> --size <size>
quantavirt san volume list
quantavirt san volume attach --volume <id> --vm <vm-id>
quantavirt san volume detach --volume <id>
quantavirt san status

# QuantaNet
quantavirt net create --name <name> --subnet <cidr> --vni <vni>
quantavirt net list
quantavirt net delete --id <id>
quantavirt net port add --network <id> --vm <vm-id>
quantavirt net sg create --name <name> --network <id>
quantavirt net sg add-rule --sg <id> --direction ingress --protocol tcp --port 80
quantavirt net status

# Guest Agent
quantavirt guest status
quantavirt guest info <vm-id>
quantavirt guest shutdown <vm-id>
quantavirt guest exec <vm-id> -- <command>
quantavirt guest freeze <vm-id>
quantavirt guest thaw <vm-id>
```

---

## GUI Panels Added

- **SAN Panel**: Pool/volume management, health dashboard, encryption status indicators
- **SDN Panel**: Network/security group management, firewall rule editor, tunnel status
- **Guest Panel**: VM guest OS info, agent status, graceful shutdown/reboot actions

---

## Packaging (Guest Agent)

| Platform | Package | Install Command |
|----------|---------|-----------------|
| Debian/Ubuntu | `quantavirt-guest-agent_1.0.0_amd64.deb` | `dpkg -i quantavirt-guest-agent_1.0.0_amd64.deb` |
| RHEL/Rocky | `quantavirt-guest-agent-1.0.0.x86_64.rpm` | `rpm -i quantavirt-guest-agent-1.0.0.x86_64.rpm` |
| Windows | `quantavirt-guest-agent-1.0.0-x64.msi` | `msiexec /i quantavirt-guest-agent-1.0.0-x64.msi /quiet` |

Build scripts: `packaging/guest-agent/build-linux.sh` and `packaging/guest-agent/build-windows.ps1`

---

## Cumulative Project Stats

| Metric | Value |
|--------|-------|
| Version | 1.0.1.6 |
| Total Lines | ~355K+ |
| C Source Files | 335+ |
| Rust Source Files | 60+ |
| Svelte/TS Components | 15+ |
| Test Count | 243 |
| Phase | 3C Complete |
