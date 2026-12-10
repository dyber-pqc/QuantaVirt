# QuantaVirt Architecture Overview

This document describes the high-level architecture of the QuantaVirt
hypervisor platform.

---

## Table of Contents

- [Component Overview](#component-overview)
- [Component Diagram](#component-diagram)
- [Hypervisor Core](#hypervisor-core)
- [QuantaCenter Management Server](#quantacenter-management-server)
- [Host Agent](#host-agent)
- [Management GUI](#management-gui)
- [PQC Subsystem](#pqc-subsystem)
- [Boot Chain](#boot-chain)
- [Security Model](#security-model)
- [Storage Architecture](#storage-architecture)
- [Network Architecture](#network-architecture)
- [Migration](#migration)

---

## Component Overview

QuantaVirt is composed of four major components that work together to provide
a complete virtualization platform:

| Component            | Language   | Role                                      |
|----------------------|------------|-------------------------------------------|
| Hypervisor kernel    | C11 / ASM  | Bare-metal Type 1 hypervisor              |
| QuantaCenter         | Rust       | Centralized management server (REST API)  |
| quantavirt-agent     | Rust       | Per-host agent (VM lifecycle, metrics)    |
| quantavirt-gui       | Svelte/TS  | Web-based management dashboard (Tauri)    |
| quantavirt CLI       | Rust       | Command-line management tool              |

---

## Component Diagram

```
                    +------------------+
                    |  quantavirt-gui  |
                    |  (Tauri/Svelte)  |
                    +--------+---------+
                             |
                     HTTPS (PQC-TLS)
                             |
+----------------+   +------+--------+   +----------------+
| quantavirt CLI +---+ QuantaCenter  +---+ PostgreSQL/    |
|                |   | (REST API)    |   | SQLite DB      |
+----------------+   +------+--------+   +----------------+
                             |
                    HTTPS (PQC-TLS)
                             |
              +--------------+--------------+
              |              |              |
     +--------+---+  +------+-----+  +-----+------+
     |  Agent     |  |  Agent     |  |  Agent     |
     |  host-01   |  |  host-02   |  |  host-03   |
     +-----+------+  +-----+------+  +-----+------+
           |              |              |
     +-----+------+  +----+-------+  +--+--------+
     | Hypervisor |  | Hypervisor |  | Hypervisor |
     | (VMs)      |  | (VMs)      |  | (VMs)      |
     +------------+  +------------+  +------------+
```

---

## Hypervisor Core

The QuantaVirt hypervisor is a Type 1 (bare-metal) hypervisor that runs
directly on hardware without a host operating system.

### Supported Architectures

- **x86_64**: Intel VMX (VT-x) with EPT and AMD SVM with NPT
- **ARM64**: Planned support for ARMv8.4-A with Virtualization Host Extensions

### Key Modules

| Module       | Purpose                                                  |
|--------------|----------------------------------------------------------|
| `boot`       | Multiboot2 entry, GDT/IDT/TSS, memory init, SMP startup |
| `hypervisor` | VMX/SVM VMCS/VMCB management, vCPU scheduling, exits    |
| `devices`    | PCI bus emulation, VirtIO (console, blk, net), PIO/MMIO  |
| `pqc`        | ML-KEM, ML-DSA, SHA-3, QRNG, keystore                   |
| `security`   | SEV/SEV-SNP, TDX, CCA, side-channel mitigations         |
| `migration`  | Pre-copy live migration, state serialization             |
| `management` | gRPC/HTTP2 interface, config reload                      |

### vCPU Scheduling

Each VM is assigned one or more vCPUs. The hypervisor uses cooperative
scheduling with INIT/SIPI intercept for AP (Application Processor) startup.
vCPUs share Nested Page Tables (NPT on AMD, EPT on Intel) for memory
isolation.

### Device Emulation

Virtual devices are presented to guests via VirtIO:

- **VirtIO-console**: Serial console (PCI slot 1)
- **VirtIO-blk**: Block storage from disk images (PCI slot 2)
- **VirtIO-net**: Network with configurable MAC, sink-mode TX (PCI slot 3)

PIO requests are dispatched through a central handler; MMIO is decoded via
nested page fault intercepts.

---

## QuantaCenter Management Server

QuantaCenter is the centralized control plane, built in Rust with Axum.

### API Structure

```
/api/v1/
  auth/       Authentication (login, logout, refresh, OIDC)
  hosts/      Host registration, heartbeat, maintenance
  vms/        VM CRUD, start/stop, clone
  storage/    Disk management, attach/detach
  networks/   SDN overlay management (VXLAN, Geneve)
  migrations/ Live migration orchestration
  images/     ISO and disk image library
  templates/  VM templates and deployment
  snapshots/  Point-in-time VM snapshots
  metrics/    Time-series queries, alert rules
  cluster/    Health, events, status
  ha/         High availability configuration
  drs/        Dynamic Resource Scheduling
  dr/         Disaster recovery
  policies/   Policy engine rules
  secrets/    Encrypted secrets vault
  audit/      Audit log queries
  users/      User management (RBAC)
  crypto/     PQC status and key management
```

### RBAC Model

Three roles with layered access:

| Role       | Read  | Write (infra)  | Write (admin)  |
|------------|-------|----------------|----------------|
| `viewer`   | All   | No             | No             |
| `operator` | All   | Yes            | No             |
| `admin`    | All   | Yes            | Yes            |

Admin-only resources: HA, DRS, DR, policies, users, audit, auth providers.

### Scheduler

When a VM is created without a target host, the scheduler selects one based
on:

1. Available vCPU capacity
2. Free memory
3. DRS placement policy (spread, pack, affinity rules)
4. Maintenance mode exclusion

---

## Host Agent

The `quantavirt-agent` runs on each hypervisor host as root (requires direct
hardware and KVM access).

### Responsibilities

- Execute VM lifecycle commands from QuantaCenter (create, start, stop, migrate)
- Report periodic heartbeats with CPU, memory, and VM metrics
- Manage local storage (disk creation, snapshot, resize)
- Proxy guest agent communication (QEMU Guest Agent protocol)
- Serve per-host REST API for QuantaCenter proxied operations

### Communication

Agents connect to QuantaCenter over PQC-TLS (ML-KEM-768 hybrid key exchange
when QUAC100 is present, otherwise X25519 + classical TLS 1.3).

---

## Management GUI

The GUI is a Tauri desktop application with a Svelte frontend:

- **Dashboard**: Cluster overview, resource utilization gauges
- **Hosts**: Host list, status, maintenance toggle
- **Virtual Machines**: VM list, create/start/stop/delete, console viewer
- **Storage**: Disk management, image library
- **Networks**: SDN overlay configuration
- **Migrations**: Live migration status and history
- **Settings**: User management, TLS configuration, OIDC providers

---

## PQC Subsystem

QuantaVirt integrates post-quantum cryptography at multiple layers.

### Algorithms

| Algorithm   | Purpose              | Standard    |
|-------------|----------------------|-------------|
| ML-KEM-768  | Key encapsulation    | FIPS 203    |
| ML-DSA-65   | Digital signatures   | FIPS 204    |
| SHA-3 / SHAKE| Hashing             | FIPS 202    |
| XMSS        | Stateful signatures  | NIST SP 800-208 |

### QUAC100 Hardware Accelerator

The QUAC100 is a PCIe card providing:

- Hardware ML-KEM and ML-DSA acceleration
- Quantum Random Number Generator (QRNG)
- Tamper-resistant key storage
- Attestation support

Planned: the PQC subsystem is meant to offload to the QUAC100 via the
QuantaCore SDK. The driver is not functional yet (it does not build), so all
cryptography runs in software today.

### Secure Boot

The Multiboot2 boot path checks a signed boot manifest (QVSH v4, format in
`boot/include/boot/qvsig.h`) before memory init:

1. `tools/pqc-sign/pqc-keygen` makes an ML-DSA-65 key pair. The kernel build
   embeds the public key given by `-DQV_BOOT_PUBKEY`.
2. `tools/pqc-sign/sign-kernel --elf` writes the manifest: SHA3-512 of the
   hypervisor's loaded code, read-only data and `.data`, and where those
   ranges and the entry point are; the hypervisor command lines it may boot
   with (`--cmdline`, one per boot menu entry; only the empty one by
   default); each boot module's size, SHA3-512 and command-line hash in
   load order; and a security version. The manifest is signed with
   ML-DSA-65 and loaded as the last boot module.
3. The entry code hashes the hypervisor image before any C code runs, while
   `.data` is still as loaded (`pqc_boot_measure_image`). Then
   `pqc_verify_boot` checks the signature, that hash, that the signed
   layout is the kernel's own, the security version (`>= QV_MIN_SVN`), the
   hypervisor's command line, and every other module. A missing or unlisted
   module, an unlisted command line, or any mismatch halts the boot
   (`QV_SECURE_BOOT_ENFORCE`, on by default).

That check runs in the hypervisor itself, so on its own it cannot stop a
hypervisor binary modified to skip it. On UEFI systems a verifier runs
first: `boot/efi` builds `qvboot.efi`, a small UEFI application with the
same public key built in. With UEFI Secure Boot on, firmware checks
`qvboot.efi`'s Authenticode signature, and `qvboot` then checks everything
before the hypervisor runs:

- the manifest's ML-DSA-65 signature, then its security version and the
  hypervisor command line;
- each module, in the memory it is handed over in (so it cannot change
  between the check and the hand-off);
- the hypervisor ELF, trusting only the signed layout, not the ELF's own
  unsigned symbol table or program headers: the entry point must be the
  signed one, every non-zero byte the ELF loads must be inside a signed
  range, and the loaded memory must hash to the signed hash.

`qvboot` then builds a Multiboot2 information structure (command line,
modules, memory map, ACPI RSDP), exits boot services and enters the
hypervisor in 32-bit protected mode, where the hypervisor checks the
manifest again. `qvboot.cfg` on the EFI system partition names the files;
it is not trusted. Deployment: [Secure Boot Enablement](admin_guide/security.md#secure-boot-enablement).

The GRUB path (BIOS) has no verifier before the hypervisor unless GRUB
itself is signed and verifying. Firmware Secure Boot signatures are RSA or
ECDSA (what UEFI supports), so the first link of the UEFI chain is
classical; everything after it is ML-DSA-65.
ML-DSA is PQCA mldsa-native (FIPS 204, `third_party/pqca`); signatures are
3309 bytes and keys made by the earlier in-house implementation are not
valid with it.

### Keystore

The PQC keystore (`pqc/keystore/keystore.c`) manages:

- Key generation, storage, and rotation
- Key hierarchy (master key, VM keys, TLS keys)
- QUAC100 hardware key slots
- Zeroization on deletion

---

## Boot Chain

```
BIOS/UEFI
  |
  v
GRUB2 (loads multiboot2 ELF + modules)
  |
  v
entry.asm (32-bit -> 64-bit mode transition)
  |
  v
kernel_main()
  +-- PQC boot verify (ML-DSA-65 signature check)
  +-- init_memory (page allocator at 0x100000+)
  +-- init_gdt / init_tss
  +-- init_idt (256 interrupt vectors)
  +-- init_pit (timer @ 1000 Hz)
  +-- init_acpi (table parsing)
  +-- init_apic (LAPIC + I/O APIC)
  +-- init_smp (AP startup via INIT/SIPI)
  +-- quantavirt_main()
       +-- CPU feature detection (VMX/SVM)
       +-- Hypervisor initialization
       +-- Device emulation setup
       +-- Test suite execution
```

---

## Security Model

### Authentication and Authorization

- JWT tokens with configurable expiry (default 24 hours)
- API key alternative for service-to-service communication
- OIDC/SSO integration (Google, Azure AD, Okta)
- Per-request RBAC enforcement at middleware layer
- Audit logging of all state-changing operations

### Transport Security

- TLS 1.3 for all API communication
- PQC-hybrid key exchange (X25519 + ML-KEM-768) when available
- Certificate pinning for agent-to-server connections
- Self-signed certificates generated at install (replaceable with CA-signed)

### Confidential Computing

Support for hardware-based VM isolation:

| Technology | Vendor | Module                        |
|------------|--------|-------------------------------|
| SEV / SNP  | AMD    | `security/confidential_computing/sev.c`   |
| TDX        | Intel  | `security/confidential_computing/tdx.c`   |
| CCA        | ARM    | `security/confidential_computing/cca.c`   |

### Attestation

Remote attestation flow:

1. Agent collects platform measurements (TPM PCRs, SEV attestation report)
2. Measurements are signed with ML-DSA-65
3. QuantaCenter verifies attestation before admitting host to cluster
4. Periodic re-attestation at configurable intervals

### Secrets Vault

QuantaCenter includes an encrypted secrets vault (AES-256-GCM) for storing:

- Database credentials
- TLS private keys
- API tokens for external integrations
- VM-scoped secrets (injected via guest agent)

---

## Storage Architecture

### Local Storage

- QCOW2 disk images stored in `/var/lib/quantavirt/disks/`
- Thin provisioning with copy-on-write
- Snapshot support (internal QCOW2 snapshots)

### Shared Storage

| Protocol   | Use Case                        |
|------------|----------------------------------|
| iSCSI      | Traditional SAN connectivity     |
| NVMe-oF    | High-performance fabric storage  |
| NFS        | Shared image library             |

### Storage Operations

- Create, resize, and delete virtual disks
- Attach/detach disks to running VMs (hot-plug)
- Live storage migration between hosts
- Image upload/download for ISO and disk templates

---

## Network Architecture

### Virtual Networking

Each VM gets one or more VirtIO-net interfaces. The host agent manages:

- **Bridge mode**: VMs connect to a Linux bridge (direct L2 access)
- **NAT mode**: VMs behind host NAT (default for development)
- **SDN overlay**: VXLAN or Geneve tunnels between hosts

### SDN Overlay

```
  VM-A (host-01)              VM-B (host-02)
    |                            |
  VirtIO-net                  VirtIO-net
    |                            |
  br-qv100                    br-qv100
    |                            |
  VXLAN tunnel (VNI 100)  <-->  VXLAN tunnel
    |                            |
  eth0 (physical)             eth0 (physical)
```

- VXLAN encapsulation with configurable VNI
- Geneve support for metadata-rich overlays
- Distributed virtual router for inter-network routing
- Security groups (per-VM firewall rules) enforced at the bridge

### Network API

QuantaCenter manages the SDN control plane. Network creation, VM attachment,
and security group rules are pushed to host agents, which configure the
local datapath (Open vSwitch or Linux bridge + iptables/nftables).

---

## Migration

### Live Migration

QuantaVirt supports pre-copy live migration:

1. **Pre-copy phase**: Iteratively copy dirty memory pages to destination
2. **Stop-and-copy**: Pause VM, transfer final dirty pages + CPU state
3. **Resume**: Start VM on destination host

### Migration Security

- All migration traffic is encrypted with PQC-TLS
- VM state serialized with integrity checks (HMAC-SHA3)
- Source and destination hosts must pass attestation

### Migration API

Migrations are orchestrated by QuantaCenter:

```
POST /api/v1/migrations
{
  "vm_id": "...",
  "destination_host_id": "...",
  "max_downtime_ms": 100
}
```

QuantaCenter coordinates with both source and destination agents to execute
the migration, streaming progress updates via the events API.
