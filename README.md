# QuantaVirt Hypervisor

**A Type 1 (bare-metal) hypervisor with integrated Post-Quantum Cryptographic acceleration**

[![Build](https://github.com/dyber-pqc/quantavirt/actions/workflows/build.yml/badge.svg)](https://github.com/dyber-pqc/quantavirt/actions/workflows/build.yml)
[![Tests](https://github.com/dyber-pqc/quantavirt/actions/workflows/test.yml/badge.svg)](https://github.com/dyber-pqc/quantavirt/actions/workflows/test.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20GPL--2.0-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.0.1.0-orange.svg)](CHANGELOG.md)

> **Dyber, Inc.** | [dyber.org](https://dyber.org) | [github.com/dyber-pqc/quantavirt](https://github.com/dyber-pqc/quantavirt)

---

## Overview

QuantaVirt is a quantum-resistant hypervisor designed for the post-quantum era. It runs directly on bare metal (Type 1) with no host OS, providing hardware-level isolation for virtual machines while integrating NIST-standardized post-quantum cryptographic algorithms throughout the entire stack -- from secure boot to live VM migration.

The QUAC100 PCIe accelerator provides hardware-accelerated PQC operations and true quantum random number generation, ensuring cryptographic performance comparable to classical algorithms.

```
+--------------------------------------------------------------+
|                    Management & Tools                        |
|            CLI / GUI / REST API / gRPC / Metrics             |
+--------------------------------------------------------------+
|                                                              |
|  +---------------------+  +-------------------------------+  |
|  |  Post-Quantum Crypto |  |     Device Emulation         |  |
|  |  ML-KEM (FIPS 203)   |  |  PCI/PCIe  USB/xHCI  NVMe    |  |
|  |  ML-DSA (FIPS 204)   |  |  VirtIO    AHCI     Network  |  |
|  |  SLH-DSA             |  |  Serial    Graphics  TPM     |  |
|  |  QUAC100 Accelerator |  |  ACPI      Firmware          |  |
|  |  QRNG                |  +------------------------------+  |
|  +---------------------+                                     |
|                                                              |
|  +----------------------------------------------------------+|
|  |              Hypervisor Core (Bare Metal)              |  |
|  |  VMX/SVM  Scheduling  Memory Mgmt  IOMMU  Interrupts   |  |
|  |  x86_64 (Intel/AMD)         ARM64 (AArch64)            |  |
|  +----------------------------------------------------------+|
|  |  Security: SEV-SNP | TDX | CCA | Attestation | RBAC    |  |
|  +----------------------------------------------------------+|
|  |  Live Migration: Precopy/Postcopy + PQC Tunneling      |  |
|  +----------------------------------------------------------+|
|                                                              |
+-------------------------------------------------------------+|
|              Boot (UEFI / BIOS / Multiboot2)                 |
|         Secure Boot + Measured Boot + PQC Verification       |
+--------------------------------------------------------------+
```

## Kernel Boot Status

### Linux Guest Boot (VMX + SVM)

QuantaVirt boots a **real Linux 6.x kernel to userspace** on both **Intel VMX** and **AMD SVM**. The guest decompresses the kernel, calibrates timers, mounts initramfs, executes `/init`, and runs a BusyBox shell:

```
Decompressing Linux... Parsing ELF... done.
Booting the kernel.
[    0.000000] Linux version 6.x.x ...
[    0.000000] Command line: console=ttyS0 earlyprintk=serial,ttyS0,115200
...
[    0.300000] Run /init as init process
QuantaVirt Linux Guest - Hello World!
/ #
```

**VMX**: Tested with QEMU + KVM on Intel Core Ultra 9 285 (EPT, VPID, Unrestricted Guest).
**SVM**: CPUID masking (xAPIC, periodic timer), LAPIC timer emulation, guest VA translation for 64-bit MMIO decode.

### Guest Virtual Devices

Linux guests have access to emulated hardware and paravirtualized VirtIO devices:

| Device | Type | Description |
|--------|------|-------------|
| 16550A UART | PIO 0x3F8 (COM1) | Serial console, TX forwarded to host |
| 8259 PIC | PIO 0x20/0xA0 | Master + slave interrupt controller |
| PIT Timer | PIO 0x40 | Channel 0, IRQ0 generation |
| LAPIC | MMIO 0xFEE00000 | Timer (periodic/one-shot), EOI, SVR |
| IOAPIC | MMIO 0xFEC00000 | 24 redirection entries |
| VirtIO Console | PCI slot 1 | PIO transport at 0xC000-0xC2FF |
| VirtIO Block | PCI slot 2 | PIO transport at 0xD000-0xD3FF, serves raw disk image |
| VirtIO Network | PCI slot 3 | PIO transport at 0xE000-0xE3FF, sink mode TX |
| ACPI MADT | Guest 0xE0000 | LAPIC + IOAPIC + multi-CPU topology |

### Multi-vCPU Support

Guests boot with **2 vCPUs** via cooperative scheduling. The BSP runs until HLT, then runnable APs get CPU time. Guest INIT/SIPI IPIs are intercepted to manage AP lifecycle (DISABLED → WAIT_INIT → WAIT_SIPI → RUNNING → HALTED). ACPI MADT advertises SMP topology for guest OS discovery.

### Guest Virtualization Tests

9 guest tests pass on both Intel VMX and AMD SVM:

| Test | Description | VMX | SVM |
|------|-------------|-----|-----|
| 1 | Debug I/O (port 0xE9) | PASS | PASS |
| 2 | Port echo (IN/OUT) | PASS | PASS |
| 3 | CPUID interception | PASS | PASS |
| 4 | HLT exit handling | PASS | PASS |
| 5 | MSR read | PASS | PASS |
| 6 | PCI bus enumeration | PASS | PASS |
| 7 | MMIO instruction decode (EPT/NPT) | PASS | SKIP* |
| 8 | Interrupt injection (vector 0x30) | PASS | PASS |
| 9 | VirtIO initialization (full status dance) | PASS | PASS |

\*SVM MMIO test requires nested page tables (skipped on emulated CPUs without NPT).

## Features

### Core Hypervisor
- **Type 1 Architecture**: Direct hardware access with no host OS dependency
- **Multi-Architecture**: x86_64 (Intel VMX + AMD SVM) and ARM64 support
- **Advanced Scheduling**: CFS, FIFO, and round-robin with NUMA-aware placement
- **Memory Management**: EPT/NPT, buddy allocator, slab allocator, KSM, ballooning
- **IOMMU**: Intel VT-d and AMD-Vi for DMA remapping and device passthrough
- **Device Emulation**: PCI/PCIe, USB/xHCI, NVMe, AHCI, VirtIO, serial, graphics
- **Linux Guest Boot**: Boots Linux 6.x kernel to userspace on both VMX and SVM via bzImage direct boot
- **VirtIO Devices**: VirtIO console, VirtIO-blk (disk I/O from raw image), VirtIO-net (sink mode TX)
- **Guest Devices**: 16550A UART, 8259 PIC, PIT timer, LAPIC/IOAPIC, ACPI MADT
- **Multi-vCPU**: Cooperative SMP scheduling with INIT/SIPI intercept for guest AP boot
- **Hardware Passthrough**: PCIe device passthrough with IOMMU isolation

### Post-Quantum Cryptography
- **ML-KEM** (NIST FIPS 203): Key encapsulation for quantum-resistant key exchange
- **ML-DSA** (NIST FIPS 204): Digital signatures at security levels 2, 3, and 5
- **SLH-DSA**: Stateless hash-based signatures as a conservative fallback
- **Hybrid Schemes**: Combined X25519+ML-KEM and Ed25519+ML-DSA
- **QUAC100 Acceleration**: Hardware PQC offload via PCIe accelerator
- **QRNG**: True quantum random number generation

### Security
- **Confidential Computing**: AMD SEV-SNP, Intel TDX, ARM CCA support
- **Remote Attestation**: PQC-signed attestation quotes with TPM 2.0
- **Secure Boot**: PQC signature verification throughout the boot chain
- **Access Control**: Role-based (RBAC) and mandatory access control (MAC)
- **VM Introspection**: Runtime anomaly detection, memory monitoring, syscall analysis
- **Shadow Stack**: CET-based control-flow integrity enforcement

### Live Migration
- **PQC-Encrypted Tunnels**: All migration traffic secured with ML-KEM-1024 key exchange
- **Precopy/Postcopy**: Adaptive migration strategies with dirty page tracking
- **Transport Options**: TCP, RDMA, and dedicated PQC tunnel transports
- **Compression**: LZ4 compression with zero-page detection

### Management
- **REST API**: Full VM lifecycle management over HTTPS
- **gRPC API**: High-performance management interface
- **Prometheus Metrics**: Built-in monitoring, health checks, and alerting
- **CLI Tool**: `quantavirt` command-line interface (Rust)
- **Desktop GUI**: Native application built with Tauri + Svelte

## Project Stats

| Category | Files | Lines |
|----------|-------|-------|
| C source (.c) | 332 | ~202K |
| C headers (.h) | 112 | ~34K |
| Rust (.rs) | 14 | ~3K |
| Documentation | 35 | ~5K |
| **Total** | **493+** | **~244K** |

### Build & Test Status

- **Build**: Clean compilation (0 errors, 0 warnings, GCC 13.3)
- **Linux Guest Boot**: Boots Linux 6.x to userspace on VMX and SVM (BusyBox shell)
- **Kernel Guest Tests**: 9/9 VMX, 8/9 SVM (1 skipped)
- **VirtIO Devices**: Block (raw disk), Network (sink mode), Console
- **Multi-vCPU**: 2 vCPUs with cooperative scheduling
- **Test Suites**: 24/24 passing (100%)
  - 8 unit tests (80 sub-tests)
  - 5 integration tests (49 sub-tests)
  - 4 compliance/KAT tests (39 sub-tests)
  - 4 benchmarks (31 performance measurements)
  - 3 fuzz harnesses (24 sub-tests)
- **Libraries**: 7 static libraries (boot, hypervisor, devices, pqc, security, migration, management)

## Module Status

| Module | Status | Description |
|--------|--------|-------------|
| Boot/UEFI | Implemented | UEFI, BIOS, Multiboot2 with secure boot |
| Hypervisor Core | Implemented | VMX/SVM, scheduling, memory, IOMMU, interrupts |
| Device Emulation | Implemented | PCI/PCIe, USB, NVMe, AHCI, VirtIO, graphics, ACPI |
| PQC Algorithms | Implemented | ML-KEM, ML-DSA, SLH-DSA, QRNG, keystore |
| QUAC100 Driver | Implemented | PCIe, MMIO, IRQ, firmware, power management, diagnostics |
| Security | Implemented | SEV-SNP, TDX, CCA, attestation, RBAC, MAC, introspection |
| Management API | Implemented | REST, gRPC, Unix socket, config, logging, monitoring |
| Live Migration | Implemented | Precopy, postcopy, PQC tunnels, TCP/RDMA transports |
| CLI Tool | Implemented | VM, crypto, storage, network, system commands |
| Tests | Implemented | Unit, integration, compliance, benchmarks, fuzzing |
| Desktop GUI | In Progress | Tauri + Svelte dashboard (scaffolded) |

---

## Getting Started

### Platform Requirements

QuantaVirt is built for Linux. On Windows, use **WSL2 (Ubuntu)** for the full build toolchain:

| Platform | C Build | Rust CLI | QEMU Test |
|----------|---------|----------|-----------|
| Ubuntu/Debian (native or WSL2) | Full support | Full support | Full support |
| Fedora/RHEL | Full support | Full support | Full support |
| Arch Linux | Full support | Full support | Full support |
| macOS | Partial (cross-compile) | CLI only | No |
| Windows (native) | No | CLI only | No |

### Prerequisites

**On Ubuntu/Debian (or WSL2):**

```bash
# Core build tools
sudo apt update
sudo apt install -y build-essential cmake nasm gcc g++ \
    pkg-config libssl-dev git

# Rust toolchain
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source $HOME/.cargo/env

# Optional: QEMU for testing
sudo apt install -y qemu-system-x86

# Optional: Coverage & documentation tools
sudo apt install -y lcov doxygen grub-pc-bin xorriso
```

**On Fedora/RHEL:**

```bash
sudo dnf install -y gcc gcc-c++ cmake nasm openssl-devel \
    pkg-config git qemu-system-x86
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

**On Arch Linux:**

```bash
sudo pacman -S base-devel cmake nasm openssl git qemu-full rust
```

### Windows WSL2 Setup

If you're on Windows (like this project), here's how to set up WSL2:

```powershell
# In PowerShell (Admin) - install WSL2 with Ubuntu
wsl --install -d Ubuntu

# After restart, open Ubuntu from Start menu, then:
# (follow Ubuntu prerequisites above)
```

Then access your project from WSL2:

```bash
# Your H: drive is accessible at /mnt/h/ in WSL2
cd /mnt/h/quantavirt-main

# Or clone fresh:
git clone https://github.com/dyber-pqc/quantavirt.git
cd quantavirt
```

---

## Building

### Quick Build (Everything)

```bash
# From the project root
make build          # Build C hypervisor (CMake + Make)
make rust           # Build Rust CLI tools
```

### Step-by-Step Build

#### 1. Build the C Hypervisor

```bash
# Configure with CMake
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j$(nproc)
cd ..
```

#### 2. Build the Rust CLI

```bash
# Build the CLI tool
cd tools/quantavirt-cli
cargo build --release
cd ../..

# The binary is at: target/release/quantavirt
```

#### 3. Build with Debug + Sanitizers

```bash
mkdir -p build-debug && cd build-debug
cmake -DCMAKE_BUILD_TYPE=Debug -DENABLE_ASAN=ON ..
make -j$(nproc)
cd ..
```

### Build Options (CMake)

| Option | Default | Description |
|--------|---------|-------------|
| `CMAKE_BUILD_TYPE` | Release | `Release`, `Debug`, `RelWithDebInfo` |
| `ENABLE_TESTS` | ON | Build the test suite |
| `ENABLE_DEBUG` | OFF | Debug symbols and assertions |
| `ENABLE_ASAN` | OFF | AddressSanitizer for memory bugs |
| `WITH_QUAC100` | ON | QUAC100 accelerator support |
| `WITH_GUI` | ON | Tauri GUI application |

### Build the Hypervisor Kernel Directly (Make)

You can also build using the module-level Makefiles:

```bash
# Build the hypervisor kernel binary
cd hypervisor
make              # -> ../build/hypervisor/quantavirt.elf
make DEBUG=1      # -> Debug build with symbols
cd ..

# Build individual modules
cd pqc && make && cd ..
cd security && make && cd ..
cd migration && make && cd ..
cd management && make && cd ..
```

---

## Running Tests

### All Tests

```bash
# Run the full test suite (builds first if needed)
./scripts/testing/run_tests.sh --all --verbose

# Or via Make
make test
```

### Individual Test Categories

```bash
# Unit tests only
./scripts/testing/run_tests.sh --unit

# Integration tests
./scripts/testing/run_tests.sh --integration

# PQC compliance / NIST KAT vectors
./scripts/testing/run_tests.sh --compliance

# Via CMake/CTest (after building)
cd build
ctest --output-on-failure              # All tests
ctest -R unit                          # Unit tests only
ctest -R compliance                    # NIST compliance only
cd ..
```

### Rust Tests

```bash
# All Rust workspace tests
cargo test --workspace

# CLI tests only
cargo test -p quantavirt-cli

# With output
cargo test --workspace -- --nocapture
```

### Benchmarks

```bash
# Run performance benchmarks
./scripts/testing/benchmark.sh --all

# Specific benchmark categories
./scripts/testing/benchmark.sh --crypto       # PQC algorithm benchmarks
./scripts/testing/benchmark.sh --vmentry      # VM entry/exit latency

# Or build and run directly
cd build && make && cd ..
./build/tests/performance/bench_crypto
./build/tests/performance/bench_vmentry
```

### Code Coverage

```bash
# Generate coverage report
./scripts/testing/coverage.sh

# View HTML report
open coverage_report/index.html    # macOS
xdg-open coverage_report/index.html  # Linux
```

### Fuzzing

```bash
# Build and run fuzz tests
cd build && make && cd ..
./build/tests/fuzzing/fuzz_api
./build/tests/fuzzing/fuzz_devices
./build/tests/fuzzing/fuzz_vmexit
```

---

## Testing with QEMU

You can boot QuantaVirt in QEMU for development testing.

### Build the Bootable Kernel

```bash
# Build the multiboot ELF
mkdir -p build-kernel && cd build-kernel
cmake -DBUILD_KERNEL=ON -DCMAKE_BUILD_TYPE=Debug ..
make -j$(nproc) quantavirt-mb.elf
cd ..

# Create bootable ISO (requires grub-pc-bin, xorriso, mtools)
bash scripts/testing/create-test-iso.sh build-kernel
```

### Test AMD SVM (Emulated)

```bash
# QEMU with emulated SVM CPU
qemu-system-x86_64 \
    -machine q35 \
    -cpu qemu64,+svm \
    -m 128M \
    -cdrom build-kernel/quantavirt.iso \
    -serial stdio \
    -display none \
    -no-reboot

# Expected: 9 tests (8 PASS, 1 SKIP for MMIO/NPT)
```

### Test Intel VMX (KVM Nested — Linux host only)

```bash
# KVM with host CPU passthrough (requires Intel VT-x)
qemu-system-x86_64 \
    -machine q35 \
    -cpu host \
    -enable-kvm \
    -m 128M \
    -cdrom build-kernel/quantavirt.iso \
    -serial stdio \
    -display none \
    -no-reboot

# Expected: 9/9 tests PASS
```

### Test Linux Guest Boot (VMX + KVM)

```bash
# Build ISO with Linux kernel and initramfs as multiboot2 modules
bash scripts/testing/create-test-iso.sh build-kernel build-kernel/vmlinuz build-kernel/initrd.img build-kernel/vmlinux.bin

# Boot Linux guest on VMX (requires Intel VT-x + KVM)
qemu-system-x86_64 \
    -machine q35 \
    -cpu host \
    -enable-kvm \
    -m 1024M \
    -cdrom build-kernel/quantavirt.iso \
    -serial stdio \
    -display none \
    -no-reboot

# Boot Linux guest on SVM (emulated AMD)
qemu-system-x86_64 \
    -machine q35 \
    -cpu qemu64,+svm \
    -m 1024M \
    -cdrom build-kernel/quantavirt.iso \
    -serial stdio \
    -display none \
    -no-reboot

# Expected: Linux kernel boots, prints "QuantaVirt Linux Guest - Hello World!"
```

### Test SMP (Multiple CPUs)

```bash
qemu-system-x86_64 \
    -machine q35 \
    -cpu qemu64,+svm \
    -smp 4 \
    -m 128M \
    -cdrom build-kernel/quantavirt.iso \
    -serial stdio \
    -display none \
    -no-reboot

# Expected: 4 CPUs detected, all tests pass
```

### Windows (WSL2)

```powershell
# Build
wsl -d Ubuntu-24.04 -- bash -c "cd /mnt/h/quantavirt-main/build-kernel && make -j4 quantavirt-mb.elf"

# Create ISO
wsl -d Ubuntu-24.04 -- bash -c "cd /mnt/h/quantavirt-main && bash scripts/testing/create-test-iso.sh build-kernel"

# Test SVM
wsl -d Ubuntu-24.04 -- bash -c "cd /mnt/h/quantavirt-main && timeout 20 qemu-system-x86_64 -machine q35 -cpu qemu64,+svm -m 128M -cdrom build-kernel/quantavirt.iso -serial stdio -display none -no-reboot"

# Test VMX (requires Intel VT-x + nested KVM)
wsl -d Ubuntu-24.04 -- bash -c "cd /mnt/h/quantavirt-main && timeout 20 qemu-system-x86_64 -machine q35 -cpu host -enable-kvm -m 128M -cdrom build-kernel/quantavirt.iso -serial stdio -display none -no-reboot"
```

Press `Ctrl+A` then `X` to exit QEMU.

---

## Using the CLI

The `quantavirt` CLI manages VMs, crypto, storage, and networking:

```bash
# Build the CLI
cargo build --release -p quantavirt-cli
export PATH="$PWD/target/release:$PATH"

# Or run via cargo
cargo run -p quantavirt-cli -- --help
```

### VM Management

```bash
quantavirt vm list                              # List all VMs
quantavirt vm create --name myvm --cpus 4 --memory 8G --disk 100G
quantavirt vm start myvm                        # Start a VM
quantavirt vm stop myvm                         # Graceful shutdown
quantavirt vm info myvm                         # Detailed VM info
quantavirt vm console myvm                      # Attach to serial console
quantavirt vm snapshot create myvm --name snap1 # Create snapshot
quantavirt vm migrate myvm --dest 10.0.0.2      # Live migrate
```

### Cryptography

```bash
quantavirt crypto status                        # QUAC100 accelerator status
quantavirt crypto keygen --algo ml-kem-768      # Generate ML-KEM keypair
quantavirt crypto keygen --algo ml-dsa-65       # Generate ML-DSA keypair
quantavirt crypto benchmark                     # Benchmark crypto operations
quantavirt crypto list-keys                     # List stored keys
```

### Storage

```bash
quantavirt storage list                         # List storage pools
quantavirt storage create-pool --name fast --path /data/vms
quantavirt storage create-disk --pool fast --name disk1 --size 50G
quantavirt storage info disk1                   # Disk details
```

### Network

```bash
quantavirt network list                         # List networks
quantavirt network create --name internal --type nat --subnet 10.0.0.0/24
quantavirt network attach myvm --network internal
quantavirt network info internal                # Network details
```

### System

```bash
quantavirt system info                          # Hardware & hypervisor info
quantavirt system health                        # Health check
quantavirt system metrics                       # Prometheus metrics
quantavirt system version                       # Version info
```

### Output Formats

```bash
# Table output (default)
quantavirt vm list

# JSON output (for scripting)
quantavirt vm list --format json
quantavirt vm info myvm --format json | jq '.memory_mb'

# Verbose mode
quantavirt -v vm list
```

---

## Project Structure

```
quantavirt/
+-- boot/                  # Bootloader (UEFI, BIOS, Multiboot2)
|   +-- common/            #   Shared boot code (SVM, VMX init)
|   +-- uefi/              #   UEFI bootloader
|   +-- bios/              #   BIOS/legacy bootloader
|   +-- multiboot/         #   Multiboot2 compliant loader
|   +-- firmware/          #   Secure boot firmware
+-- hypervisor/            # Core hypervisor engine
|   +-- arch/x86_64/       #   x86_64 architecture support
|   |   +-- cpu/           #     CPU management, CPUID, FPU, SMP, topology
|   |   +-- interrupts/    #     IDT, IOAPIC, PIC, NMI, IRQ handlers
|   |   +-- mm/            #     Paging, TLB, MTRR, PAT, physical memory
|   |   +-- svm/           #     AMD SVM virtualization (10 files)
|   |   +-- vmx/           #     Intel VMX virtualization (17 files)
|   |   +-- entry.asm      #     Kernel entry point
|   |   +-- trampoline.asm #     AP startup trampoline
|   |   +-- linker.ld      #     Kernel linker script
|   +-- core/              #   Architecture-independent core
|       +-- vm/            #     VM lifecycle, vCPU, state machine, snapshots
|       +-- mm/            #     Guest memory, page alloc, slab, heap, KSM
|       +-- sched/         #     Scheduler, load balancer, NUMA
|       +-- iommu/         #     IOMMU framework (VT-d, AMD-Vi)
|       +-- irq/           #     IRQ management, MSI/MSI-X
|       +-- event/         #     Event system, eventfd, signals
|       +-- init/          #     Boot init, ACPI, command line
|       +-- time/          #     Timers and clock sources
|       +-- sync/          #     Spinlocks, atomics
|       +-- lib/           #     Linked list, utility macros
+-- pqc/                   # Post-quantum cryptography
|   +-- algorithms/        #   ML-KEM, ML-DSA, SLH-DSA implementations
|   |   +-- hybrid/        #   X25519+ML-KEM, Ed25519+ML-DSA hybrid schemes
|   +-- quac100/           #   QUAC100 PCIe accelerator driver
|   +-- rng/               #   Quantum RNG (QUAC100 QRNG + software fallback)
|   +-- keystore/          #   Key management (generation, storage, rotation)
+-- devices/               # Device emulation
|   +-- bus/pci/           #   PCI/PCIe bus emulation (1,271 lines)
|   +-- storage/           #   NVMe, AHCI, VirtIO-blk
|   +-- network/           #   E1000, VirtIO-net, vSwitch
|   +-- usb/               #   xHCI controller, USB devices
|   +-- display/           #   VGA, Bochs, VirtIO-gpu
|   +-- input/             #   PS/2 keyboard/mouse, VirtIO-input
|   +-- serial/            #   UART 16550A
|   +-- acpi/              #   ACPI tables, power management
|   +-- tpm/               #   TPM 2.0 emulation
+-- security/              # Security subsystem
|   +-- confidential_computing/  # SEV-SNP, TDX, CCA
|   +-- attestation/       #   Remote attestation, TPM quotes
|   +-- access_control/    #   RBAC, MAC, audit logging
|   +-- secure_boot/       #   Boot chain verification
|   +-- vm_isolation/      #   Shadow stack, memory isolation
|   +-- introspection/     #   Anomaly detection, memory/syscall monitoring
+-- migration/             # Live VM migration
|   +-- transport/         #   TCP, RDMA, PQC tunnel transports
|   +-- precopy.c          #   Pre-copy iterative migration
|   +-- postcopy.c         #   Post-copy demand paging
|   +-- dirty_tracking.c   #   Dirty page bitmap tracking
|   +-- compression.c      #   LZ4 compression engine
|   +-- pqc_migration.c    #   ML-KEM encrypted migration channel
+-- management/            # Management plane
|   +-- api/               #   REST, gRPC, Unix socket servers
|   +-- config/            #   JSON config parsing, VM/network/storage schemas
|   +-- logging/           #   Console, file, syslog logging
|   +-- monitoring/        #   Prometheus metrics, health checks, alerting
+-- tools/                 # User-facing tools
|   +-- quantavirt-cli/    #   Command-line interface (Rust/clap)
|   +-- quantavirt-gui/    #   Desktop GUI (Tauri + Svelte + Tailwind)
|   +-- quantavirt-img/    #   Disk image creation/conversion tool
|   +-- quantavirt-keytool/#   PQC key management tool
+-- tests/                 # Test suite
|   +-- unit/              #   8 unit test files
|   +-- integration/       #   5 integration tests
|   +-- compliance/        #   4 NIST KAT / FIPS compliance tests
|   +-- performance/       #   4 benchmark files (crypto, VM entry, memory, I/O)
|   +-- fuzzing/           #   3 fuzz harnesses (API, devices, VM exit)
+-- docs/                  # Documentation (25 files)
|   +-- architecture/      #   System design, PQC, virtualization, memory, security
|   +-- developer_guide/   #   Building, contributing, coding style, testing, API
|   +-- admin_guide/       #   Deployment, monitoring, networking, security, storage
|   +-- specifications/    #   Crypto spec, device spec, migration spec, VM spec
|   +-- user_guide/        #   Quickstart, installation, configuration, CLI, GUI
+-- scripts/               # Automation scripts
|   +-- ci/                #   Jenkinsfile, GitHub Actions configs
|   +-- install/           #   install.sh, uninstall.sh, upgrade.sh
|   +-- testing/           #   run_tests.sh, benchmark.sh, coverage.sh, qemu-test.sh
+-- packaging/             # Distribution packaging
|   +-- debian/            #   .deb package (control, rules, changelog)
|   +-- rpm/               #   .rpm spec file
|   +-- archlinux/         #   PKGBUILD
|   +-- docker/            #   Dockerfile, docker-compose.yml
|   +-- windows/           #   WiX installer (CLI tools only)
+-- include/               # Public C headers
+-- third_party/           # Third-party dependencies (liboqs, lz4, mbedtls, etc.)
+-- CMakeLists.txt         # Root CMake configuration
+-- Cargo.toml             # Root Rust workspace
+-- Makefile               # Top-level convenience Makefile
+-- Kconfig                # Kernel-style build configuration
```

---

## Documentation

### Architecture & Design

| Document | Description |
|----------|-------------|
| [Architecture Overview](docs/architecture/overview.md) | System design, component interactions, data flow |
| [PQC Design](docs/architecture/pqc.md) | Post-quantum cryptography integration strategy |
| [Virtualization](docs/architecture/virtualization.md) | VMX/SVM implementation, EPT/NPT, VMCS/VMCB |
| [Memory Architecture](docs/architecture/memory.md) | Host/guest memory management, page tables |
| [Security Architecture](docs/architecture/security.md) | Threat model, security boundaries, trust zones |

### Developer Guide

| Document | Description |
|----------|-------------|
| [Building](docs/developer_guide/building.md) | Detailed build instructions for all platforms |
| [Contributing](docs/developer_guide/contributing.md) | How to contribute (also see [CONTRIBUTING.md](CONTRIBUTING.md)) |
| [Coding Style](docs/developer_guide/coding_style.md) | C and Rust coding conventions |
| [Testing Guide](docs/developer_guide/testing.md) | Writing and running tests |
| [API Reference](docs/developer_guide/api_reference.md) | REST and gRPC API documentation |

### Admin Guide

| Document | Description |
|----------|-------------|
| [Deployment](docs/admin_guide/deployment.md) | Production installation and deployment |
| [Monitoring](docs/admin_guide/monitoring.md) | Prometheus metrics, Grafana dashboards |
| [Networking](docs/admin_guide/networking.md) | Virtual networking configuration |
| [Security Hardening](docs/admin_guide/security.md) | Security configuration and best practices |
| [Storage](docs/admin_guide/storage.md) | Storage pools, disk formats, backends |
| [Troubleshooting](docs/admin_guide/troubleshooting.md) | Common issues and solutions |

### Specifications

| Document | Description |
|----------|-------------|
| [Crypto Specification](docs/specifications/crypto_spec.md) | PQC algorithm parameters, key sizes, performance |
| [Device Specification](docs/specifications/device_spec.md) | Emulated device register maps and behavior |
| [Migration Specification](docs/specifications/migration_spec.md) | Wire protocol, state transfer format |
| [VM Specification](docs/specifications/vm_spec.md) | VM configuration format, lifecycle states |

### User Guide

| Document | Description |
|----------|-------------|
| [Quick Start](docs/user_guide/quickstart.md) | Get up and running in 5 minutes |
| [Installation](docs/user_guide/installation.md) | Full installation guide |
| [Configuration](docs/user_guide/configuration.md) | Configuration files and options |
| [CLI Reference](docs/user_guide/cli_reference.md) | Complete CLI command reference |
| [GUI Guide](docs/user_guide/gui_guide.md) | Desktop GUI usage guide |

---

## Linting & Code Quality

```bash
# C formatting (clang-format)
make format

# C linting
make lint

# Rust formatting
cd tools/quantavirt-cli && cargo fmt --check

# Rust linting (clippy)
cd tools/quantavirt-cli && cargo clippy -- -D warnings
```

---

## Packaging

### Debian/Ubuntu

```bash
cd packaging/debian
dpkg-buildpackage -us -uc
# Output: ../quantavirt_1.0.0.6-1_amd64.deb
```

### RPM (Fedora/RHEL)

```bash
rpmbuild -ba packaging/rpm/quantavirt.spec
```

### Docker

```bash
# Build environment
docker build -f packaging/docker/Dockerfile.build -t quantavirt-build .

# Development environment
docker-compose -f packaging/docker/docker-compose.yml up
```

### Arch Linux

```bash
cd packaging/archlinux
makepkg -si
```

---

## Contributing

We welcome contributions from the community! Please read our [Contributing Guide](CONTRIBUTING.md) before submitting pull requests.

**Key resources:**
- [Code of Conduct](CODE_OF_CONDUCT.md) -- Community standards
- [Security Policy](SECURITY.md) -- Vulnerability reporting
- [Roadmap](ROADMAP.md) -- Planned features and milestones
- [Changelog](CHANGELOG.md) -- Release history

**Areas looking for contributions:**
- ARM64 architecture support
- Additional device emulation (VirtIO-fs, VFIO)
- GUI dashboard features
- Performance optimization
- Documentation improvements
- NIST compliance testing

---

## Roadmap

| Version | Target | Key Features |
|---------|--------|-------------|
| v1.0.1.0 | **Current** | SVM Linux boot, VirtIO-blk/net, multi-vCPU cooperative scheduling |
| v1.0.0.9 | 2026-03-05 | PQC Secure Boot: ML-DSA-65 signature verification at boot |
| v1.0.0.8 | 2026-03-05 | Linux guest boot: boots Linux 6.x to userspace with BusyBox shell on VMX |
| v1.0.0.6 | 2026-03-04 | Virtual device emulation: PIO/MMIO dispatch, PCI bus, VirtIO console, interrupt injection, 9 guest tests |
| v1.0.0.5 | 2026-03-04 | Bare-metal kernel boot: CPU detection, SMP, AMD SVM (5 tests), Intel VMX (5 tests) |
| v1.0.0.2 | 2026-03-04 | Warning-free build (0 errors, 0 warnings), all 24/24 test suites passing |
| v1.0.0.1 | 2026-03-03 | Core hypervisor, PQC crypto, CLI, full test suite, 24/24 test suites passing |
| v1.1.0 | Q2 2026 | ARM64 support, external network connectivity (TAP/bridge), VFIO passthrough |
| v1.2.0 | Q3 2026 | Nested virtualization, bare-metal boot image |
| v1.3.0 | Q4 2026 | Production hardening, FIPS 140-3 validation |
| v2.0.0 | 2027 | Production-ready release with QUAC100 silicon support |

See [ROADMAP.md](ROADMAP.md) for the full roadmap.

---

## License

QuantaVirt is dual-licensed under your choice of:

- **Apache License 2.0** ([LICENSE](LICENSE))
- **GNU General Public License v2.0** ([GPLv2-LICENSE](GPLv2-LICENSE))

Copyright (c) 2024-2026 Dyber, Inc.

See [LICENSE](LICENSE) for full details.
