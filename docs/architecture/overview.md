# QuantaVirt System Architecture

## Overview

QuantaVirt is a Type 1 (bare-metal) hypervisor that integrates post-quantum
cryptography (PQC) directly into the virtualization layer. It runs on the host
hardware without a host operating system, providing near-native performance for
guest virtual machines while protecting all data in transit and at rest against
both classical and quantum computing threats.

## Layered Architecture

```
 +-----------------------------------------------------------+
 |                    Management Plane                        |
 |  +------------+  +------------+  +---------------------+  |
 |  |  REST API   |  |  gRPC API  |  |  Unix Socket API    |  |
 |  +------------+  +------------+  +---------------------+  |
 |  +------------+  +------------------+                      |
 |  | Rust CLI   |  | Tauri+Svelte GUI |                      |
 |  +------------+  +------------------+                      |
 +-----------------------------------------------------------+
 |                     Core Services                          |
 |  +-------------+  +--------------+  +------------------+   |
 |  | VM Manager  |  |  Scheduler   |  | Live Migration   |   |
 |  +-------------+  +--------------+  +------------------+   |
 |  +-------------+  +--------------+  +------------------+   |
 |  | Memory Mgr  |  | Device Model |  | Monitoring       |   |
 |  +-------------+  +--------------+  +------------------+   |
 +-----------------------------------------------------------+
 |                Security & Crypto Layer                     |
 |  +-------------+  +--------------+  +------------------+   |
 |  | PQC Engine  |  | RBAC / MAC   |  | Attestation      |   |
 |  +-------------+  +--------------+  +------------------+   |
 |  +-------------+  +--------------+  +------------------+   |
 |  | Audit Log   |  | Secure Boot  |  | VM Introspection |   |
 |  +-------------+  +--------------+  +------------------+   |
 +-----------------------------------------------------------+
 |              Device Emulation & Passthrough                |
 |  +------+  +------+  +-------+  +-------+  +-----------+ |
 |  | PCI  |  | PCIe |  |  USB  |  | NVMe  |  | VirtIO    | |
 |  +------+  +------+  +-------+  +-------+  +-----------+ |
 |  +------+  +--------+  +---------------------------+      |
 |  | AHCI |  | vSwitch |  |  IOMMU (VT-d / AMD-Vi)  |      |
 |  +------+  +--------+  +---------------------------+      |
 +-----------------------------------------------------------+
 |               PQC Hardware Acceleration                    |
 |  +---------------------------+  +----------------------+   |
 |  |  QUAC100 PCIe Accelerator |  |  QRNG Entropy Source |   |
 |  +---------------------------+  +----------------------+   |
 +-----------------------------------------------------------+
 |                  Hardware Platform                         |
 |  +-------------+  +--------------+  +------------------+   |
 |  | Intel VMX   |  |  AMD SVM     |  |  ARM64 (VHE)    |   |
 |  | VT-x / VT-d |  | AMD-Vi / SEV |  |  CCA / GIC     |   |
 |  +-------------+  +--------------+  +------------------+   |
 +-----------------------------------------------------------+
```

## Component Overview

| Component           | Description                                              | Language |
|---------------------|----------------------------------------------------------|----------|
| VM Manager          | Creates, destroys, pauses, resumes VMs; manages lifecycle| C        |
| Scheduler           | Credit-based, real-time, and NUMA-aware CPU scheduling   | C        |
| Memory Manager      | Buddy allocator, SLAB cache, EPT/NPT management         | C        |
| Device Model        | PCI/PCIe/USB/NVMe/AHCI/VirtIO emulation                 | C        |
| PQC Engine          | ML-KEM, ML-DSA, SLH-DSA implementation with QUAC100     | C        |
| Live Migration      | Precopy/postcopy migration over PQC-encrypted tunnels    | C        |
| RBAC/MAC            | Role-based and mandatory access control                  | C        |
| Attestation         | Remote attestation via SEV-SNP, TDX, ARM CCA             | C        |
| Monitoring          | Prometheus-compatible metrics exporter                   | C        |
| Audit Log           | Tamper-evident cryptographic audit trail                  | C        |
| REST API            | HTTP/JSON management interface                           | C        |
| gRPC API            | High-performance RPC management interface                | C        |
| CLI (`quantavirt`)  | Command-line management tool                             | Rust     |
| GUI                 | Tauri + Svelte desktop management application            | Rust/TS  |

## Data Flow: VM Creation

The following sequence describes the lifecycle of creating a new virtual machine
through the REST API.

```
  Client            REST API          VM Manager       Memory Mgr     PQC Engine
    |                  |                  |                |              |
    |  POST /v1/vms    |                  |                |              |
    |----------------->|                  |                |              |
    |                  | validate config  |                |              |
    |                  |----------------->|                |              |
    |                  |                  | alloc memory   |              |
    |                  |                  |--------------->|              |
    |                  |                  |                | setup EPT    |
    |                  |                  |                |------------->|
    |                  |                  |                |              |
    |                  |                  | init VCPU      |              |
    |                  |                  |-----+          |              |
    |                  |                  |     |          |              |
    |                  |                  |<----+          |              |
    |                  |                  |                |              |
    |                  |                  | attach devices |              |
    |                  |                  |-----+          |              |
    |                  |                  |     |          |              |
    |                  |                  |<----+          |              |
    |                  |                  |                |              |
    |                  |                  | gen VM keys    |              |
    |                  |                  |------------------------------>|
    |                  |                  |                |              |
    |                  |  201 Created     |                |              |
    |<-----------------|                  |                |              |
```

1. The client sends a VM configuration via `POST /v1/vms`.
2. The REST API validates the configuration schema and RBAC permissions.
3. The VM Manager allocates guest memory through the Memory Manager.
4. Extended Page Tables (EPT) or Nested Page Tables (NPT) are configured.
5. Virtual CPUs (VCPUs) are initialized with the appropriate VMX/SVM state.
6. Emulated and passthrough devices are attached.
7. The PQC Engine generates per-VM encryption keys using ML-KEM.
8. The VM enters the `Created` state and a 201 response is returned.

## Data Flow: PQC-Secured Live Migration

```
  Source Host         PQC Engine         Network          PQC Engine      Dest Host
      |                  |                  |                |              |
      | begin migration  |                  |                |              |
      |----------------->|                  |                |              |
      |                  | ML-KEM encaps    |                |              |
      |                  |----------------->|  key exchange  |              |
      |                  |                  |--------------->|              |
      |                  |                  |                | ML-KEM decaps|
      |                  |                  |<---------------|              |
      |                  | tunnel ready     |                |              |
      |<-----------------|                  |                |              |
      |                  |                  |                |              |
      | precopy pages    |                  |                |              |
      |---(encrypted)--->|====== PQC tunnel ===============>|------------->|
      |                  |                  |                |              |
      | stop-and-copy    |                  |                |              |
      |---(encrypted)--->|====== PQC tunnel ===============>|------------->|
      |                  |                  |                |              |
      |                  |                  |                |  resume VM   |
      |                  |                  |                |------------->|
```

1. Source host initiates migration and triggers a PQC key exchange.
2. ML-KEM key encapsulation establishes a shared secret.
3. A PQC-encrypted tunnel is created using the shared secret.
4. Memory pages are transferred iteratively (precopy) over the tunnel.
5. Dirty pages are re-sent until convergence.
6. The VM is paused, remaining state is sent (stop-and-copy).
7. The destination host resumes the VM.

## Build System

QuantaVirt uses a split build system:

- **C components** (hypervisor core, PQC engine, device models): CMake 3.20+
- **Rust components** (CLI, GUI shell): Cargo (edition 2021)
- **Target platforms**: x86_64 (primary), ARM64 (aarch64)

See [Building](../developer_guide/building.md) for detailed build instructions.

## Licensing

QuantaVirt is dual-licensed under the Apache License 2.0 and the GNU General
Public License v2 (GPLv2). You may choose either license. Copyright is held by
Dyber, Inc.

## Further Reading

- [PQC Architecture](pqc.md)
- [Virtualization Architecture](virtualization.md)
- [Memory Architecture](memory.md)
- [Security Architecture](security.md)
- [API Reference](../developer_guide/api_reference.md)
