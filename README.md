# QuantaVirt Hypervisor

**An experimental Type 1 (bare-metal) hypervisor built around post-quantum cryptography**

[![Build](https://github.com/dyber-pqc/quantavirt/actions/workflows/build.yml/badge.svg)](https://github.com/dyber-pqc/quantavirt/actions/workflows/build.yml)
[![Tests](https://github.com/dyber-pqc/quantavirt/actions/workflows/test.yml/badge.svg)](https://github.com/dyber-pqc/quantavirt/actions/workflows/test.yml)
[![Lint](https://github.com/dyber-pqc/quantavirt/actions/workflows/lint.yml/badge.svg)](https://github.com/dyber-pqc/quantavirt/actions/workflows/lint.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20GPL--2.0-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.5.0-orange.svg)](CHANGELOG.md)

> **Dyber, Inc.** | [dyber.org](https://dyber.org) | [github.com/dyber-pqc/quantavirt](https://github.com/dyber-pqc/quantavirt)

---

## Overview

QuantaVirt is a hypervisor designed for the post-quantum era. Its kernel runs directly on bare metal (Type 1) with no host OS, and the project uses post-quantum algorithms (ML-KEM, ML-DSA) starting with a signed, enforced boot chain. A management plane (QuantaCenter, the host agent, CLI and GUI) runs VMs across a cluster.

> **Status: experimental.** QuantaVirt is a research hypervisor, not production
> infrastructure, and nothing in it is FIPS 140-3 validated. Today:
>
> - The bare-metal kernel boots on Intel VT-x and AMD-V, verifies its signed
>   boot manifest, runs its self-tests and one Linux guest from a RAM disk. CI
>   boots it under emulators (QEMU for SVM, Bochs for VMX); bare-metal results
>   are tracked in [docs/testing/HARDWARE_VALIDATION.md](docs/testing/HARDWARE_VALIDATION.md).
> - VMs managed through QuantaCenter and the host agent run on QEMU/KVM on a
>   Linux host.
> - ML-KEM, ML-DSA and SLH-DSA are the PQCA implementations (mlkem-native,
>   mldsa-native, slhdsa-c), checked in CI against NIST ACVP vectors. Nothing
>   is FIPS 140-3 validated.
> - Confidential computing (SEV-SNP, TDX, CCA), the QUAC 100 accelerator
>   driver, PQC live migration, and IOMMU/SR-IOV in the bare-metal kernel are
>   not functional yet.
>
> [Known Limitations](#known-limitations) has the full list.

PQC runs in software. Support for Dyber's QUAC 100 PCIe accelerator is planned; its driver is not functional yet.

![QuantaVirt architecture: QuantaCenter manages the bare-metal hypervisor (post-quantum crypto, device emulation, hypervisor core), which GRUB starts after verifying its ML-DSA-65 signed boot manifest](docs/diagrams/diagram-1.png)

<details>
<summary>📟 Plain-text version</summary>

```text
╔═══════════════════════════════════════════════════════════════╗
║ QuantaCenter Management                                       ║
║ GUI (Svelte/Tauri) / REST API / CLI / QuantaVNC / Metrics     ║
╚═══════════════════════════════════════════════════════════════╝
                                ┃  manages
                                ▼
╔═══════════════════════════════════════════════════════════════╗
║  QuantaVirt Hypervisor (bare metal, Type 1)                   ║
║                                                               ║
║  ╭──────────────────────────╮  ╭───────────────────────────╮  ║
║  │ Post-Quantum Crypto      │  │ Device Emulation          │  ║
║  │ ML-KEM (FIPS 203)        │  │ PCI/PCIe  IDE/ATAPI  NVMe │  ║
║  │ ML-DSA (FIPS 204)        │  │ VirtIO  AHCI  Network     │  ║
║  │ SLH-DSA (FIPS 205)       │  │ Serial  pflash  vTPM 2.0  │  ║
║  │ PQCA (liboqs optional)   │  │ ACPI  VGA                 │  ║
║  │ Self-tests (KAT);        │  │ Guest firmware:           │  ║
║  │ not FIPS 140-3 validated │  │ Dyber BIOS, UEFI/OVMF     │  ║
║  ╰──────────────────────────╯  ╰───────────────────────────╯  ║
║                                                               ║
║  ╭─────────────────────────────────────────────────────────╮  ║
║  │ Hypervisor Core                                         │  ║
║  │ VMX/SVM  Scheduling  Memory Mgmt  IOMMU  Interrupts     │  ║
║  │ x86_64 (Intel/AMD)  ARM64 (AArch64)                     │  ║
║  ├─────────────────────────────────────────────────────────┤  ║
║  │ Security: vTPM | Attestation                            │  ║
║  │ Confidential VMs (SEV-SNP, TDX, CCA): not functional    │  ║
║  ├─────────────────────────────────────────────────────────┤  ║
║  │ Networking: VXLAN | Geneve | VirtIO-net | SDN Overlay   │  ║
║  ├─────────────────────────────────────────────────────────┤  ║
║  │ Storage: iSCSI | NVMe-oF | VirtIO-blk | QCOW2           │  ║
║  ├─────────────────────────────────────────────────────────┤  ║
║  │ Migration: Precopy/Postcopy + PQC-Encrypted Tunnels     │  ║
║  ╰─────────────────────────────────────────────────────────╯  ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
                                ▲
                                ┃  boots, verifies
╔═══════════════════════════════════════════════════════════════╗
║ Boot: GRUB / Multiboot2                                       ║
║ Secure Boot: ML-DSA-65 signed boot manifest (enforced)        ║
╚═══════════════════════════════════════════════════════════════╝
```

</details>

<details>
<summary>🧜 Mermaid source</summary>

```mermaid
%%{init: {"theme":"base","themeVariables":{"fontFamily":"Segoe UI, Roboto, Helvetica Neue, Helvetica, Arial, sans-serif","primaryColor":"#2e1065","primaryTextColor":"#fdf4ff","primaryBorderColor":"#f0abfc","lineColor":"#22d3ee","textColor":"#fdf4ff","edgeLabelBackground":"#1e1b4b","clusterBkg":"#140b2e","clusterBorder":"#c084fc","titleColor":"#f5d0fe"},"flowchart":{"curve":"basis","padding":16,"nodeSpacing":45,"rankSpacing":70}}}%%
flowchart TB
  n0("🚀 <b>QuantaCenter Management</b><br/>GUI (Svelte/Tauri) / REST API / CLI / QuantaVNC / Metrics")
  subgraph n1["<b>QuantaVirt Hypervisor (bare metal, Type 1)</b>"]
    direction LR
    n2("🔐 <b>Post-Quantum Crypto</b><br/>ML-KEM (FIPS 203)<br/>ML-DSA (FIPS 204)<br/>SLH-DSA (FIPS 205)<br/>PQCA libraries (liboqs optional)<br/>Self-tests (KAT); not FIPS 140-3 validated")
    n3("🌐 <b>Device Emulation</b><br/>PCI/PCIe IDE/ATAPI NVMe<br/>VirtIO AHCI Network<br/>Serial pflash vTPM 2.0<br/>ACPI VGA<br/>Guest firmware: Dyber BIOS, UEFI/OVMF")
    n4("🔐 <b>Hypervisor Core</b><br/>VMX/SVM Scheduling Memory Mgmt IOMMU Interrupts<br/>x86_64 (Intel/AMD) ARM64 (AArch64)<br/>Security: vTPM | Attestation<br/>Confidential VMs (SEV-SNP, TDX, CCA): not functional<br/>Networking: VXLAN | Geneve | VirtIO-net | SDN Overlay<br/>Storage: iSCSI | NVMe-oF | VirtIO-blk | QCOW2<br/>Migration: Precopy/Postcopy + PQC-Encrypted Tunnels")
  end
  n5("🔐 <b>Boot: GRUB / Multiboot2</b><br/>Secure Boot: ML-DSA-65 signed boot manifest (enforced)")
  n0 -->|"manages"| n1
  n5 -->|"boots, verifies"| n1
  classDef leaf fill:#2e1065,stroke:#f0abfc,color:#fdf4ff,stroke-width:2px
  classDef info fill:transparent,stroke:#a855f7,color:#e9d5ff,stroke-dasharray:4 3
  classDef note fill:#1e1b4b,stroke:#f472b6,color:#fdf4ff,stroke-dasharray:2 2
  class n0,n2,n3,n4,n5 leaf
  style n1 fill:#140b2e,stroke:#c084fc,color:#f5d0fe,stroke-width:2px
  linkStyle 0 stroke:#22d3ee,stroke-width:2px,color:#fdf4ff
  linkStyle 1 stroke:#f472b6,stroke-width:2px,color:#fdf4ff
```

</details>

---

## Project Stats

| Category | Files | Lines |
|----------|-------|-------|
| C source (.c) | 407 | ~240K |
| C headers (.h) | 1,174 | ~592K |
| Rust (.rs) | 162 | ~69K |
| Assembly (.asm) | 22 | ~10K |
| Svelte/TypeScript | 81 | ~5K |
| Documentation | 40+ | ~8K |
| **Total** | **1,800+** | **~924K** |

---

## What QuantaVirt Can Do

### Boot and Run VMs
- **Linux guests**: The bare-metal kernel boots one Linux 6.x guest to userspace (RAM disk) on Intel VMX and AMD SVM
- **Windows guests**: As agent-managed QEMU/KVM VMs with OVMF
- **ISO boot**: Dyber BIOS with ATAPI CD-ROM reads ISOs via El Torito
- **Multi-vCPU**: Guest AP boot via INIT/SIPI; vCPUs are scheduled cooperatively on one physical CPU

### PQC-Secured Everything
- **Secure Boot**: An ML-DSA-65 signed boot manifest covers the hypervisor (code, data, layout and command line) and every boot module (contents and command line), with rollback protection. On UEFI, firmware Secure Boot checks the `qvboot.efi` loader, which verifies the manifest before the hypervisor runs; the hypervisor then verifies it again (on the GRUB/BIOS path only the hypervisor checks it)
- **Encrypted Migration**: Live migration between agents runs over TLS 1.3 using only the hybrid X25519 + ML-KEM-768 key exchange, with each agent pinning the other's certificate; QEMU never listens on the network. Disks must be on shared storage. (The bare-metal kernel's ML-KEM-768 + AES-256-GCM migration is still a self-test.)
- **VNC Console**: [QuantaVNC](https://github.com/dyber-pqc/QuantaVNC) — PQC-secured remote desktop (ML-KEM + ML-DSA hybrid)
- **Attestation**: *Prototype.* ML-DSA-65 signed boot reports, with an ephemeral key that is not hardware-rooted
- **PQC Tunnels**: ML-KEM-1024 encrypted overlay networking (*prototype*)
- **Self-tests**: Power-on self-test and zeroization code. This is *not* a FIPS 140-3 validated module, and its known-answer vectors are being replaced with ACVP vectors

### Enterprise Management (QuantaCenter)
- **REST API**: Full VM lifecycle over HTTPS (JWT auth, RBAC, audit logging)
- **Web GUI**: Svelte/Tauri desktop app with VM/host/storage management
- **CLI**: Complete `quantavirt` command-line tool for all operations
- **QuantaVNC**: PQC-secured remote console (ML-KEM-768 + ML-DSA hybrid VNC)
- **Prometheus Metrics**: 20+ gauges/counters for cluster monitoring
- **Grafana Dashboard**: Pre-built 17-panel dashboard
- **Multi-tenancy**: Projects, quotas, RBAC with admin/operator/viewer roles
- **OIDC SSO**: External identity provider integration

### Networking
- **VXLAN**: RFC 7348 overlay tunnels (UDP port 4789)
- **Geneve**: RFC 8926 with PQC TLV options for encrypted metadata
- **SDN**: Software-defined networking with flow rules, security groups, QoS
- **VirtIO-net**: Paravirtualized networking for guests

### Storage
- **iSCSI Target**: RFC 7143, up to 256 LUNs per target
- **NVMe-oF/TCP**: NVMe over Fabrics with 128 namespaces
- **VirtIO-blk**: Paravirtualized block devices
- **QCOW2**: Disk image creation, conversion, consistency checking
- **Snapshots**: VM snapshot creation, revert, and deletion

### Security
- **Confidential Computing**: *Not functional.* SEV-SNP is simulated, TDX is never initialized, ARM CCA is a stub
- **vTPM 2.0**: 24 SHA-256 PCR banks, CRB interface (*not yet attached to guests*)
- **Side-channel Mitigations**: Spectre v2, MDS/TAA, L1TF protections
- **VM Introspection**: EPT violation hooks for memory monitoring
- **Secrets Vault**: Encrypted key-value store with passphrase sealing

---

## Firmware

### Dyber BIOS (Legacy)
Custom 256KB BIOS ROM with Dyber branding. 8 assembly modules (~6,500 lines):

| Module | Function |
|--------|----------|
| `bios.asm` | POST routine, IVT/BDA setup, PIC/PIT init, A20 gate |
| `video.asm` | INT 0x10 — VGA text mode, cursor, scroll, teletype |
| `disk.asm` | INT 0x13 — IDE PIO, ATAPI CD-ROM, El Torito boot |
| `system.asm` | INT 0x15 — E820 memory map, extended memory, A20 |
| `keyboard.asm` | INT 0x16/0x09 — PS/2 keyboard with scancode tables |
| `timer.asm` | INT 0x1A/0x08 — PIT tick counter, RTC time/date |
| `boot.asm` | INT 0x19 — Boot device detection, F12 boot menu |
| `pci.asm` | INT 0x1A AX=B1xx — PCI BIOS, bus enumeration |

### UEFI/OVMF (Modern)
- OVMF firmware loader for Windows and modern Linux guests
- CFI pflash emulation (Intel 28F008) for UEFI variable store
- vTPM 2.0 emulation with CRB interface (not yet attached to guests)

---

## Kernel Boot Verification

QuantaVirt boots and runs all tests in QEMU:

```
PQC Secure Boot: ML-DSA-65 signature VALID
Memory: 127 MB usable, page allocator + heap + slab OK
CPU: AuthenticAMD, SVM available, 16 ASIDs
SVM: 11/11 guest tests PASSED
  - HLT, CPUID, VMMCALL, I/O port, loop, PCI discovery
  - MMIO decode, interrupt injection, VirtIO init
  - VirtIO balloon, VirtIO-net loopback
PQC Migration: ML-KEM-768 + AES-256-GCM PASSED
PQC Keystore: 9/9 tests PASSED
Dirty Page Tracking: 10/10 PASSED
PQC Tunnel: 9/9 PASSED
Health/Metrics: 39/39 PASSED
```

---

## Quick Start

### Install (Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/dyber-pqc/quantavirt/main/installer/linux/install.sh | sudo bash
```

The installer verifies the release's Sigstore signature and needs
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
installed; without it, it stops. Install cosign first, or pass
`--no-signature-check` to install without verifying.

### Install (Windows)

Download the MSI installer from [GitHub Releases](https://github.com/dyber-pqc/quantavirt/releases).

### Run QuantaCenter

```bash
# Start the management server
quantacenterd --config /etc/quantavirt/quantacenter.toml

# Access the GUI at https://localhost:8443
# Default credentials: admin / (shown during install)
```

### Create a VM

```bash
# Via CLI
quantavirt vm create --name myvm --cpus 4 --memory 8G
quantavirt vm start myvm

# Via API
curl -X POST https://localhost:8443/api/v1/vms \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"myvm","vcpus":4,"memory_mb":8192,"pqc_enabled":true}'
```

### Connect with QuantaVNC

```bash
# Build QuantaVNC (PQC-secured VNC client)
cd tools/quantavnc
cmake -B build -DENABLE_PQC=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel

# Connect to a VM console (ML-KEM-768 encrypted)
./build/vncviewer localhost:5900
```

### Boot the Hypervisor in QEMU

```bash
# AMD SVM (emulated)
qemu-system-x86_64 -machine q35 -cpu qemu64,+svm -m 128M \
  -cdrom build-kernel/quantavirt.iso -serial stdio -display none

# Intel VMX (requires KVM)
qemu-system-x86_64 -machine q35 -cpu host -enable-kvm -m 128M \
  -cdrom build-kernel/quantavirt.iso -serial stdio -display none

# Dyber BIOS with ISO
qemu-system-x86_64 -bios firmware/dyber-bios/bios.bin \
  -cdrom alpine-virt.iso -m 512M -serial stdio
```

---

## Building from Source

### Prerequisites

```bash
# Ubuntu/Debian
sudo apt install -y build-essential cmake nasm pkg-config libssl-dev git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Optional: QEMU, GUI dependencies
sudo apt install -y qemu-system-x86 nodejs npm
```

### Build Everything

```bash
# C hypervisor
cmake -B build -DCMAKE_BUILD_TYPE=Release -DENABLE_TESTS=ON
cmake --build build --parallel

# Rust tools (CLI, QuantaCenter, agent, keytool, img)
cargo build --workspace --release

# Dyber BIOS
cd firmware/dyber-bios && nasm -f bin -o bios.bin bios.asm

# GUI
cd tools/quantavirt-gui && npm install && npm run build
```

### Build Options

| Option | Default | Description |
|--------|---------|-------------|
| `CMAKE_BUILD_TYPE` | Release | `Release`, `Debug`, `RelWithDebInfo` |
| `ENABLE_TESTS` | ON | Build the test suite |
| `BUILD_KERNEL` | OFF | Build bootable kernel ELF |
| `WITH_QUAC100` | ON | QUAC100 accelerator support |
| `ENABLE_ASAN` | OFF | AddressSanitizer |

---

## QuantaCenter API

QuantaCenter is the management platform. Full API documentation: [docs/API_REFERENCE.md](docs/API_REFERENCE.md)

### Key Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/auth/login` | Authenticate, get JWT token |
| GET | `/api/v1/cluster/health` | Cluster health (DB, TLS, services) |
| GET | `/api/v1/hosts` | List hypervisor hosts (paginated) |
| POST | `/api/v1/hosts` | Register a host |
| GET | `/api/v1/vms` | List VMs (paginated) |
| POST | `/api/v1/vms` | Create a VM |
| POST | `/api/v1/vms/:id/start` | Start a VM |
| POST | `/api/v1/vms/:id/stop` | Stop a VM |
| GET | `/api/v1/storage/disks` | List disks |
| GET | `/metrics` | Prometheus metrics |
| GET | `/api/v1/crypto/status` | PQC subsystem status |

### Prometheus Metrics

20+ metrics exposed at `/metrics`:
- `quantacenter_hosts_total`, `quantacenter_hosts_online`
- `quantacenter_vms_total`, `quantacenter_vms_running`
- `quantacenter_vcpus_total`, `quantacenter_memory_total_mb`
- `quantacenter_storage_bytes`, `quantacenter_policies_active`
- `quantacenter_service_up{service="..."}` per background service

---

## PQC Subsystem

### Algorithms

| Algorithm | Specified in | Use case | Implementation |
|-----------|--------------|----------|----------------|
| ML-KEM-512/768/1024 | FIPS 203 | Migration key exchange, PQC tunnels, keystore | PQCA mlkem-native v2.1.0 |
| ML-DSA-44/65/87 | FIPS 204 | Secure boot, attestation, keystore | PQCA mldsa-native v2.1.0 |
| SLH-DSA (all 12 sets) | FIPS 205 | Keystore signatures | PQCA slhdsa-c |
| SHA3-256/512 | FIPS 202 | Hashing, key derivation | In-tree |
| SHAKE256 | FIPS 202 | Extensible output | In-tree |
| AES-256-GCM | FIPS 197 / SP 800-38D | Data encryption | In-tree; not constant-time |
| X25519, Ed25519 | RFC 7748 / RFC 8032 | Classical half of the hybrid KEM and signatures | In-tree (`pqc/algorithms/hybrid/curve25519.c`), RFC test vectors in CI |
| X25519+ML-KEM | Hybrid | TLS key exchange | Through the TLS library in the Rust tools |

The PQCA libraries are vendored unmodified in
[third_party/pqca](third_party/pqca/VENDOR.md) (portable C backends, pinned
commits). `tests/compliance/acvp` runs NIST ACVP-Server vectors for ML-KEM
keyGen/encap/decap, ML-DSA keyGen/sigGen/sigVer and SLH-DSA
keyGen/sigGen/sigVer through QuantaVirt's API as a blocking CI step.

### liboqs Integration

QuantaVirt includes an OQS adapter (`pqc/oqs/`) that uses [liboqs](https://github.com/open-quantum-safe/liboqs) reference implementations when available, falling back to built-in implementations when not installed.

### Self-tests and FIPS 140-3

QuantaVirt is **not** a FIPS 140-3 validated cryptographic module and has not
been submitted to the CMVP. Do not describe any build as FIPS validated or
FIPS compliant.

- The power-on self-tests check SHA-3/SHAKE against FIPS 202 values and
  ML-KEM-768/1024 and ML-DSA-65/87 against fixed-seed known answers
  (`pqc/fips/fips_kat.c`); integrity-check and zeroization code also exists.
- [docs/FIPS_140_3_SECURITY_POLICY.md](docs/FIPS_140_3_SECURITY_POLICY.md) is
  a draft for a possible future submission, not a validation.

---

## Guest Virtualization Tests

11 guest tests pass on both Intel VMX and AMD SVM:

| Test | Description | VMX | SVM |
|------|-------------|-----|-----|
| 1 | HLT exit handling | PASS | PASS |
| 2 | CPUID interception | PASS | PASS |
| 3 | VMMCALL hypercall | PASS | PASS |
| 4 | I/O port (debug output) | PASS | PASS |
| 5 | CPUID loop (5 iterations) | PASS | PASS |
| 6 | PCI bus enumeration | PASS | PASS |
| 7 | MMIO decode (EPT/NPT) | PASS | SKIP* |
| 8 | Interrupt injection | PASS | PASS |
| 9 | VirtIO console init | PASS | PASS |
| 10 | VirtIO balloon init | PASS | PASS |
| 11 | VirtIO-net loopback | PASS | PASS |

\*SVM MMIO requires NPT hardware (skipped on emulated CPUs).

---

## Commercial Packaging

| Format | Location | Description |
|--------|----------|-------------|
| Linux installer | `installer/linux/install.sh` | Universal installer (Debian/RHEL/SUSE) |
| systemd units | `installer/linux/*.service` | quantacenterd + quantavirt-agent |
| .deb / .rpm | `packaging/linux/` (nFPM) | quantacenterd, agent, CLI, systemd units and configs; built and install-tested in CI |
| Windows MSI | `installer/windows/quantavirt.wxs` | WiX installer definition |
| SBOM | `packaging/sbom/` | CycloneDX: Rust dependencies and vendored PQCA C libraries |

---

## Documentation

| Document | Description |
|----------|-------------|
| [Quick Start](docs/QUICK_START.md) | Get running in 5 minutes |
| [API Reference](docs/API_REFERENCE.md) | Complete REST API documentation |
| [Architecture](docs/ARCHITECTURE.md) | System design and component overview |
| [FIPS 140-3 Policy](docs/FIPS_140_3_SECURITY_POLICY.md) | Cryptographic module security policy |
| [Contributing](CONTRIBUTING.md) | How to contribute |
| [Security Policy](SECURITY.md) | Vulnerability reporting |
| [Roadmap](ROADMAP.md) | Planned features |
| [Changelog](CHANGELOG.md) | Release history |

---

## Roadmap

| Version | Status | Key Features |
|---------|--------|-------------|
| v1.0.0 | Complete | Core hypervisor, PQC crypto, 24/24 tests, CLI |
| v1.0.1.0 | Complete | Linux guest boot (VMX+SVM), VirtIO, multi-vCPU |
| v1.0.2.0 | Complete | QuantaCenter: auth, RBAC, pagination, Prometheus, Grafana |
| v1.0.2.3 | Complete | Dyber BIOS, IDE ATAPI, QuantaCenter host integration |
| v1.1.0 | Complete | liboqs integration, PQC-hybrid TLS, GUI polish |
| v1.2.0 | Complete | UEFI/OVMF, vTPM, VXLAN/Geneve, iSCSI/NVMe-oF, self-test framework, packaging |
| v1.3.1 | Complete | ISO boot, VM networking, QuantaVNC, noVNC, snapshots, HA failover, backup |
| **v1.4.0** | **Current** | **GPU passthrough, cloud-init, templates, firewall, Ceph, WebSocket VNC** |
| v2.0.0 | Planned | Vetted FIPS 203/204 implementations, bare-metal hardware validation, QUAC 100 driver; then production bare-metal deployment |

---

## CI/CD

Six GitHub Actions workflows:

| Workflow | What it checks |
|----------|---------------|
| **Build** | C (gcc-12 + clang-16) + Rust workspace |
| **Tests** | CTest (unit/integration/compliance) + Cargo tests |
| **Lint** | cargo fmt, cargo clippy, clang-format, shellcheck |
| **QuantaCenter CI** | FortressQL integration, quantacenter lint + build |
| **Security** | Fuzzing, ASan/UBSan, CodeQL, RustSec audit; boots under QEMU (AMD SVM) and Bochs (Intel VMX) with signed-boot negative tests; passthrough on emulated IOMMU and SR-IOV |
| **Packaging** | Builds the .deb and .rpm, installs them (Ubuntu runner, Fedora container) and starts the agent; builds the SBOM |
| **S3 Integration** | QuantaProtect backup, list, restore and retention against a real S3 server |
| **Release** | Tarball, .deb, .rpm and SBOM on tag push, with signed SHA256SUMS |

---

## Known Limitations

These capabilities are missing, partial, or not yet validated:

- **Hardware validation.** CI boots the kernel under emulators only (QEMU
  for AMD SVM, Bochs for Intel VMX). Bare-metal results, and what still needs
  physical hardware, are in
  [docs/testing/HARDWARE_VALIDATION.md](docs/testing/HARDWARE_VALIDATION.md).
- **The bare-metal kernel runs one guest.** It boots a single Linux guest
  from a RAM disk; there is no persistent disk, IOMMU or SR-IOV support in
  the kernel. Multi-VM workloads, storage and device passthrough run through
  the agent on QEMU/KVM.
- **PQC conformance.** ML-KEM, ML-DSA and SLH-DSA pass NIST ACVP vectors,
  but nothing is FIPS 140-3 validated, and the hardware RNG behind key
  generation has not been assessed as an entropy source (SP 800-90B).
- **Live migration** of agent-managed VMs copies memory and device state
  only: disks must be on shared storage (Ceph RBD, or the same path on a
  shared filesystem). The kernel's own PQC migration is a self-test.
- **VM TPMs** (agent-managed VMs) are tied to their host: no live migration,
  no HA restart elsewhere, and backups do not contain the TPM's state. See
  "VM TPMs" in the [security guide](docs/admin_guide/security.md).

- **Nested virtualization (nested VMX) is not implemented.** The VMX instruction
  intercepts (`VMXON`/`VMLAUNCH`/`VMREAD`/…) are present as a scaffold but disabled by
  default; running a hypervisor *inside* a QuantaVirt guest is not yet supported.
- **QUAC 100 support is not functional.** The driver does not build, so all
  post-quantum crypto, AEAD and random-number generation run in software.
- **x86_64 is the primary target.** AMD SVM and Intel VMX boot real guests.
  On ARM64 (aarch64), Linux 6.12 boots as an SMP guest of the hypervisor
  in CI, with up to 4 vCPUs:
  - each vCPU is pinned to its own physical CPU;
  - PSCI brings up the vCPUs;
  - the GICv3 distributor and redistributors are emulated;
  - the virtual timer and SGIs are delivered;
  - FP/SIMD registers switch lazily.

  Unit, boot and fuzz tests cover the EL2 code, as they do the x86 code.
  An SMMUv3 DMA passthrough test checks device isolation.

  All of it is tested only under QEMU's TCG emulation. The aarch64 code has
  not been run on ARM hardware.

  Not supported yet on aarch64:
  - more than one vCPU per physical CPU, when the guest runs Linux;
  - LPIs and the ITS;
  - a guest PMU, SVE and pointer authentication.

  The guest's console is a PL011 shared with the hypervisor.
- **Confidential computing is not functional.** SEV-SNP is simulated, TDX
  initialization never runs, and ARM CCA is a stub.

See [ROADMAP.md](ROADMAP.md) for where these are headed.

---

## License

QuantaVirt is dual-licensed under your choice of:

- **Apache License 2.0** ([LICENSE](LICENSE))
- **GNU General Public License v2.0** ([GPLv2-LICENSE](GPLv2-LICENSE))

Copyright (c) 2024-2026 Dyber, Inc.
