# Changelog

All notable changes to QuantaVirt will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.1] - 2026-03-25

### Added — Production-Ready Virtualization Platform

#### VM Management (End-to-End Working)
- Create VMs via GUI with ISO image, disk size, and boot order
- Agent auto-creates QCOW2 disk images via `qemu-img`
- QEMU launches with user-mode NAT networking + SSH port forwarding
- VNC console discovery with QuantaVNC (PQC ML-KEM-768) and noVNC browser viewer
- VM auto-assignment to online hosts when starting
- VM backup/restore with disk image + metadata sidecar files

#### QuantaVNC Integration
- PQC-secured VNC client (fork of TigerVNC) with ML-KEM-768 + ML-DSA
- Git submodule at `tools/quantavnc`
- noVNC browser console at `/novnc/vnc.html` with QuantaVirt dark theme

#### Enterprise Features
- HA failover: auto-restart VMs on offline hosts (90s detection)
- QMP snapshots: savevm/loadvm/delvm via QEMU monitor
- Live migration via QMP migrate command
- ISO library: upload ISOs via multipart, browse in GUI
- Real CPU/memory metrics from QEMU processes
- HTTPS auto-cert generation (self-signed on first run)
- RBAC effective permissions endpoint

#### Networking & Storage
- VXLAN overlay tunnels (RFC 7348, UDP port 4789)
- Geneve tunnels (RFC 8926) with PQC TLV options
- iSCSI target (RFC 7143, 256 LUNs)
- NVMe-oF/TCP target (128 namespaces)
- UEFI/OVMF firmware loader with pflash emulation
- vTPM 2.0 with CRB interface and 24 SHA-256 PCR banks

#### Security & Compliance
- liboqs adapter for NIST reference PQC implementations
- PQC-hybrid TLS (X25519+ML-KEM-768) via aws-lc-rs
- FIPS 140-3 module with KATs, integrity check, secure zeroization
- AMD SEV-SNP PSP mailbox, Intel TDX SEAMCALL, ARM CCA SMC interfaces

#### Packaging & Deployment
- Windows MSI installer build script (WiX v3/v4)
- Linux universal installer (Debian/RHEL/SUSE)
- systemd service units for quantacenterd + quantavirt-agent
- USB boot image and live ISO build scripts

### Fixed
- Dashboard "undefined" values for host counts
- DRS engine panic (i32/i64 deserialization)
- Events table BIGSERIAL column read as i64
- QEMU `-daemonize` removed on Windows
- `qemu-img` path resolution from QEMU install directory
- Heartbeat endpoint moved to public routes (no JWT needed)
- VM auto-registration with host agent before QEMU launch

---

## [1.0.1.0] - 2026-03-06

### Added — SVM Linux Boot, VirtIO-blk, VirtIO-net, Multi-vCPU

QuantaVirt now boots Linux on AMD SVM (doubling hardware support beyond Intel VMX),
provides VirtIO block and network devices to guests, and supports multi-vCPU SMP guests
with cooperative scheduling.

#### SVM Linux Boot
- CPUID masking for Linux guests: hide x2APIC (force xAPIC MMIO), TSC-Deadline (force periodic timer), SGX, XSAVE-related features
- LAPIC timer emulation via MSR writes (LVT Timer, Initial Count, Divide Config) with TSC-based countdown and periodic interrupt injection
- LAPIC MMIO region (0xFEE00000) intercept for timer register access in long mode
- Guest virtual address translation (`svm_translate_gva()`) — 4-level page table walk for MMIO instruction decode in 64-bit mode
- Quiet logging: suppress per-exit `kprintf` for Linux guests (millions of exits)
- Guest memory increased to 1GB for Linux kernel boot
- Linux 6.8.0-31-generic boots to userspace on SVM, prints "QuantaVirt Linux Guest - Hello World!"

#### VirtIO-blk Data Path (`boot/common/guest_virtio_blk.c`)
- PIO-based VirtIO block device at PCI slot 2 (vendor 0x1AF4, device 0x1042)
- BAR0 (common config) at 0xD000, BAR1 (ISR) at 0xD040, BAR2 (notify) at 0xD100, BAR3 (device config) at 0xD200
- Serves raw disk image loaded as multiboot2 module (in-memory)
- Virtqueue descriptor chain processing: read/write via memcpy to/from disk image
- Request types: VIRTIO_BLK_T_IN (read), VIRTIO_BLK_T_OUT (write), VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_GET_ID
- Feature negotiation: SIZE_MAX, SEG_MAX, BLK_SIZE, FLUSH
- Queue address snooping for virtqueue setup via common config PIO writes

#### VirtIO-net Data Path (`boot/common/guest_virtio_net.c`)
- PIO-based VirtIO network device at PCI slot 3 (vendor 0x1AF4, device 0x1041)
- BAR0 (common config) at 0xE000, BAR1 (ISR) at 0xE040, BAR2 (notify) at 0xE100, BAR3 (device config) at 0xE200
- Sink mode: TX packets counted and discarded, no RX traffic generated
- Device config: configurable MAC address (default 52:54:00:AA:01:00), link status up, MTU 1500
- Features: VIRTIO_NET_F_MAC, VIRTIO_NET_F_STATUS, VIRTIO_NET_F_MTU
- Linux guest sees `eth0`/`ens3` network interface with link up

#### Multi-vCPU Guest (`boot/common/guest_smp.c`)
- Cooperative multi-vCPU scheduling: BSP runs until HLT, then runnable APs get CPU time
- AP state machine: DISABLED → WAIT_INIT → WAIT_SIPI → RUNNING → HALTED
- LAPIC ICR interception: INIT IPI transitions AP to WAIT_SIPI, SIPI provides startup vector
- `svm_vcpu_create_ap()` creates AP vCPUs sharing BSP's nested page tables
- ACPI MADT reports 2 processors for guest SMP discovery
- SVM_EXIT_INIT handler absorbs INIT signal (prevents host reset)
- Guest loop with cooperative scheduling: AP yields on HLT, BSP checks for runnable APs

### Test Results
- **SVM (QEMU emulated): 8/9 PASSED, 1 SKIPPED** (MMIO test skipped, NPT unavailable)
- **VMX (Intel KVM): 9/9 PASSED** (all existing tests, regression verified)
- Multi-vCPU SMP boot requires real AMD hardware with NPT (cannot test in QEMU emulated SVM)

### New Files
- `boot/common/guest_virtio_blk.c` — VirtIO block device for guest disk access
- `boot/include/boot/guest_virtio_blk.h` — VirtIO-blk API header
- `boot/common/guest_virtio_net.c` — VirtIO network device (sink mode)
- `boot/include/boot/guest_virtio_net.h` — VirtIO-net API header
- `boot/common/guest_smp.c` — Multi-vCPU cooperative scheduling and AP lifecycle
- `boot/include/boot/guest_smp.h` — Guest SMP API header

### Modified Files
- `boot/common/vmexit.c` — CPUID masking, LAPIC timer MSR/MMIO, quiet logging, GVA translation, LAPIC ICR dispatch for SMP, SVM_EXIT_INIT handler, SMP-aware HLT
- `boot/include/boot/svm.h` — LAPIC timer fields in svm_vcpu_t, `svm_vcpu_create_ap()` declaration
- `boot/common/svm.c` — `svm_vcpu_create_ap()` for AP vCPU creation with shared NPT
- `boot/common/kernel_main.c` — SVM Linux boot with 1GB memory, disk module loading, VirtIO-blk/net init, multi-vCPU guest loop with cooperative scheduling
- `boot/common/vmx_guest_test.c` — VirtIO-net init in VMX Linux boot path
- `boot/common/device_init.c` — `device_get_pci_host()` accessor for VirtIO device registration
- `boot/include/boot/device_init.h` — `device_get_pci_host()` declaration
- `scripts/testing/create-test-iso.sh` — Optional disk image as 5th argument (multiboot2 module)

---

## [1.0.0.8] - 2026-03-05

### Added — Linux Guest Boot (VMX)

QuantaVirt boots a real Linux 6.x kernel to userspace. The guest decompresses the kernel,
calibrates timers, mounts initramfs, runs `/init`, and prints
`QuantaVirt Linux Guest - Hello World!` on serial console. BusyBox shell starts and the guest idles stably.

#### Linux Direct Boot (bzImage Protocol)
- Parse bzImage setup header from GRUB2 multiboot2 module
- Construct `struct boot_params` at guest physical 0x10000 with E820 memory map
- Kernel command line at 0x20000: `console=ttyS0 earlyprintk=serial,ttyS0,115200`
- Copy protected-mode kernel to 0x100000, initrd to high memory
- Enter guest in 32-bit protected mode with RSI pointing to boot_params

#### VMCS MSR Load/Store Areas
- Implemented VM-entry MSR-load, VM-exit MSR-store, and VM-exit MSR-load areas
- Proper save/restore of STAR, LSTAR, CSTAR, SFMASK, KERNEL_GS_BASE across VM transitions
- Enables SYSCALL/SYSRET — userspace BusyBox can make system calls without triple-faulting

#### CR Access Handling
- Full CR0/CR3/CR4 read/write emulation with GPR decode from exit qualification
- Long mode activation: set EFER.LMA when guest writes CR0 with PG=1 while EFER.LME=1
- Supports guest transition from protected mode → long mode

#### MSR Emulation Expansion
- IA32_APIC_BASE (0x1B), IA32_MISC_ENABLE (0x1A0), PAT (0x277), MTRR_DEF_TYPE (0x2FF)
- STAR/LSTAR/CSTAR/SFMASK (0xC0000081-84), KERNEL_GS_BASE (0xC0000102)
- IA32_TSC_DEADLINE (0x6E0), IA32_TSC_ADJUST (0x3B)
- Per-vCPU MSR storage fields in vmx_vcpu_t and svm_vcpu_t

#### Exception Reflection
- Re-inject #PF, #GP, #DF back to guest instead of aborting
- Set guest CR2 for page faults from exit_info_2/exit qualification
- Fatal handling only for unexpected triple faults

#### Guest 16550A UART (`boot/common/guest_uart.c`)
- Full register model: RBR/THR, IER, IIR/FCR, LCR, MCR, LSR, MSR, DLL/DLM
- TX writes forwarded to host serial via `kprintf()`
- LSR reports TX empty (0x60), supports divisor latch access via DLAB
- Registered at PIO 0x3F8 (COM1), 8 ports

#### Guest 8259 PIC (`boot/common/guest_pic.c`)
- Master (0x20-0x21) and slave (0xA0-0xA1) PIC emulation
- ICW1-ICW4 initialization sequence tracking
- IMR read/write, EOI handling (OCW2), IRR/ISR read (OCW3)
- `guest_pic_raise_irq()` / `guest_pic_get_vector()` for interrupt delivery
- Edge-triggered IRQ support with proper priority resolution

#### Guest PIT Timer (`boot/common/guest_pit.c`)
- PIO handler at 0x40-0x43 with channel 0 mode/command tracking
- TSC-based counter decrement for guest reads
- IRQ0 generation on tick expiry when guest is interruptible (RFLAGS.IF=1)
- Enables Linux `calibrate_delay()` to complete (BogoMIPS measurement)

#### Minimal LAPIC MMIO
- Registered at 0xFEE00000 with ID, Version, TPR, EOI, SVR, LVT, timer registers
- LAPIC timer in one-shot and periodic modes with TSC-based countdown
- EOI clears highest-priority ISR bit
- Supports Linux LAPIC timer calibration

#### Minimal IOAPIC MMIO
- Registered at 0xFEC00000 with IOREGSEL/IOWIN register access pattern
- ID, version, arbitration ID registers
- 24 redirection table entries (read/write)

#### Guest ACPI Tables (`boot/common/guest_acpi.c`)
- Builds RSDP → RSDT → MADT in guest memory at 0xE0000
- MADT: LAPIC at 0xFEE00000 (APIC ID 0), I/O APIC at 0xFEC00000
- Proper ACPI checksums for all tables

#### Guest Virtual Address Translation
- Walk guest page tables (PML4 → PDPT → PD → PT) for instruction decode
- Required for MMIO emulation when guest runs in long mode with paging enabled

#### CPUID Masking
- Mask x2APIC, PCID, TSC-Deadline, XSAVE, RDRAND, RDSEED, SMAP, SMEP
- Advertise APIC, MSR, TSC, PAT, PSE, PAE, SSE/SSE2/SSE3, LAHF
- Prevents guest from using features the hypervisor doesn't yet virtualize

#### ISA Port Stubs
- CMOS/RTC (0x70-0x71): basic time register reads
- POST code (0x80): absorb writes
- A20 gate (0x92): return 0x02
- PC speaker (0x61): return 0
- Reset (0xCF9): absorb
- DMA controller (0x00-0x0F): absorb
- PS/2 controller (0x60, 0x64): return not-ready status

#### HLT Interruptibility Fix
- Clear STI blocking (interruptibility state bit 0) after HLT in VMX
- Prevents invalid guest state on next VM entry after HLT instruction

### Test Results
- **VMX (Intel Core Ultra 9 285 via KVM): Linux boots to userspace**
  - Kernel decompression, calibration, initramfs mount, `/init` execution
  - `QuantaVirt Linux Guest - Hello World!` printed on serial
  - BusyBox shell starts, guest idles stably
  - All 9 existing guest tests still pass (regression verified)
- **SVM (QEMU emulated): 8/9 existing tests PASSED, 1 SKIPPED**
  - Linux guest boot on SVM pending (requires SVM-side CR/MSR/exception work)

### New Files
- `boot/common/linux_boot.c` — bzImage parser, boot_params construction, kernel/initrd loading
- `boot/include/boot/linux_boot.h` — Linux boot types and declarations
- `boot/common/guest_uart.c` — 16550A UART emulation for guest serial console
- `boot/common/guest_pic.c` — Virtual 8259 PIC (master + slave)
- `boot/common/guest_pit.c` — Virtual PIT timer with IRQ0 generation
- `boot/common/guest_acpi.c` — Minimal ACPI RSDP/MADT table builder for guest

### Modified Files
- `boot/common/vmx_guest_test.c` — VMCS MSR load/store areas, CR access, MSR expansion, CPUID masking, LAPIC timer, guest VA translation, HLT interruptibility fix, Linux guest run loop
- `boot/common/vmexit.c` — CR access handler, MSR expansion, exception reflection, interrupt window (VINTR)
- `boot/common/device_init.c` — UART/PIC/PIT/LAPIC/IOAPIC/ACPI registration, ISA port stubs
- `boot/common/kernel_main.c` — Linux guest boot path after existing tests
- `boot/include/boot/svm.h` — MSR storage fields in svm_vcpu_t
- `boot/include/boot/vmx.h` — MSR storage fields in vmx_vcpu_t (including msr_kernel_gs_base)

---

## [1.0.0.6] - 2026-03-04

### Added — Virtual Device Emulation (Phases 1–5)

#### Phase 1: PIO Dispatch Integration
- Routed guest IN/OUT instructions through existing PIO dispatch framework (`devices/common/pio.c`)
- Replaced hardcoded port switch in SVM (`vmexit.c`) and VMX (`vmx_guest_test.c`) exit handlers
- Registered debug port 0xE9 and COM1 0x3F8 as PIO regions
- New files: `boot/common/device_init.c`, `boot/include/boot/device_init.h`

#### Phase 2: PCI Bus Emulation
- Registered PCI host bridge with config space ports 0xCF8/0xCFC
- Guest can enumerate PCI bus, reads 0xFFFFFFFF for empty slots
- Added PCI discovery guest test (test 6) for both SVM and VMX

#### Phase 3: VirtIO Console via PIO BARs
- Registered virtio-console device at PCI bus 0, slot 1 (vendor 0x1AF4, device 0x1043)
- PIO-based BAR access: BAR0 (common config) at 0xC000, BAR1 (ISR) at 0xC040, BAR2 (notify) at 0xC100, BAR3 (device config) at 0xD100
- Guest discovers VirtIO device via PCI enumeration and reads VirtIO features

#### Phase 4: MMIO Instruction Decode + EPT/NPT Dispatch
- Minimal x86 instruction decoder for MMIO emulation (`boot/common/insn_decode.c`)
- Supports MOV r/m, MOV moffs, MOV imm, MOVZX, MOVSX with REX/operand-size/address-size prefixes
- EPT violation handler decodes faulting instruction, dispatches through `mmio_read()`/`mmio_write()`
- NPT fault handler for SVM (MMIO test skipped when NPT unavailable on emulated CPU)
- Fixed VMX segment limits for MMIO access: set G=1 (granularity) in access rights (0x8093) for big real mode
- MMIO test reads magic value 0xCAFEBABE from registered region at 0x00A00000

#### Phase 5: Interrupt Injection + End-to-End VirtIO
- PIO-based interrupt injection: guest writes vector to port 0xE8, hypervisor injects on next VM entry
- SVM injection via `vmcb->control.event_inj` with `SVM_EVTINJ_INTERRUPT()` macro
- VMX injection via `VMCS_ENTRY_INTR_INFO` (0x4016) with `VMX_INTR_INFO_INTERRUPT()` macro
- IRQ test guest: sets up IVT[0x30], STI, requests injection, ISR outputs 'I' via debug port
- VirtIO init test guest: performs full status dance (Reset → ACKNOWLEDGE → DRIVER → FEATURES_OK → DRIVER_OK)

### Test Results
- **VMX (Intel Core Ultra 9 285 via KVM): 9/9 PASSED**
  - Tests 1–6: Core virtualization
  - Test 7: MMIO decode via EPT violations
  - Test 8: Interrupt injection (vector 0x30)
  - Test 9: VirtIO initialization status dance
- **SVM (QEMU emulated): 8/9 PASSED, 1 SKIPPED**
  - Tests 1–6: Core virtualization
  - Test 7: MMIO decode — SKIPPED (NPT not available)
  - Test 8: Interrupt injection
  - Test 9: VirtIO initialization

### New Files
- `boot/common/device_init.c` — Device subsystem init, PCI/VirtIO wiring, guest test bytecodes
- `boot/include/boot/device_init.h` — Device init API declarations
- `boot/common/insn_decode.c` — x86 instruction decoder for MMIO emulation
- `boot/include/boot/insn_decode.h` — Instruction decoder header

### Modified Files
- `boot/common/vmexit.c` — PIO dispatch, MMIO via NPT, pending IRQ injection, HLT handler
- `boot/common/vmx_guest_test.c` — PIO dispatch, EPT violation MMIO, segment limits, tests 6–9
- `boot/common/guest_test.c` — Segment limits for MMIO, SVM tests 6–9
- `boot/common/kernel_main.c` — Added `device_init()` call after SMP init

---

## [1.0.0.5] - 2026-03-04

### Added — Bare-Metal Kernel Boot (AMD SVM + Intel VMX)
- CPU detection: vendor, family/model, feature flags (SVM/VMX/APIC/SSE/AVX)
- TSS/GDT setup for long mode with proper 64-bit descriptors
- IDT with 256 entries, exception handlers, debug port 0xE9 ISR dispatching
- PIT timer at 100Hz with IRQ0 tick counting
- ACPI table parsing (RSDP → RSDT → MADT) for APIC enumeration
- Local APIC initialization with timer calibration
- SMP boot via AP trampoline (real→protected→long mode), tested up to 4 CPUs
- AMD SVM: VMCB setup, VMRUN/VMEXIT loop, nested page tables, 5 guest tests
- Intel VMX: VMCS setup, VMLAUNCH/VMRESUME, EPT with identity mapping, 5 guest tests
- Guest tests: debug I/O, port echo, CPUID interception, HLT, MSR read

### Test Results
- SVM: 5/5 guest tests PASSED (QEMU with `-cpu qemu64,+svm`)
- VMX: 5/5 guest tests PASSED (KVM with `-cpu host -enable-kvm`)
- SMP: 4 CPUs booted and confirmed via APIC IDs

---

## [1.0.0.2] - 2026-03-04

### Build
- Clean compilation with GCC 13.3 on Linux/WSL2 (0 errors, **0 warnings**)
- Eliminated all 1,522 compiler warnings across 200+ source files
- 7 static libraries: boot, hypervisor, devices, pqc, security, migration, management
- 309 object files compiled from 332 C source files
- CMake build system verified on Ubuntu 24.04 / WSL2

### Test Results
- **24/24 test suites passing** (100% pass rate)
- 8 unit test suites: SVM, VMX, vCPU, MM, PQC, ML-DSA, ML-KEM, devices
- 5 integration tests: VM lifecycle, crypto flow, migration, networking, storage
- 4 compliance tests: FIPS validation, ML-DSA KAT, ML-KEM KAT, SLH-DSA KAT
- 4 benchmark suites: crypto, I/O, memory, VM entry/exit
- 3 fuzz harnesses: API, devices, VM exit handlers

### Fixed
- Eliminated all 1,522 compiler warnings (1,522 → 0) across 200+ files
- Fixed 669 printf format specifier warnings (`%llu`/`%llx` → `%lu`/`%lx` for `uint64_t` on x86_64 Linux where `uint64_t` is `unsigned long`)
- Fixed 151 implicit function declaration warnings (added missing `#include` directives for stdio.h, stdlib.h, string.h, alloca.h across 30+ files)
- Fixed 128 `__always_inline` macro redefinition warnings (added `#ifndef` guard in compiler.h)
- Fixed 300+ macro redefinition warnings across dual header hierarchies (boot/ vs hypervisor/)
  - Wrapped 150+ SVM macros in vmcb.h with `#ifndef` guards (VMCB layout, intercepts, exit codes, TLB, event injection, clean bits, I/O)
  - Wrapped EFER macros in vmcs_fields.h with `#ifndef` guards
  - Wrapped 22 MSR/VMX macros in boot/vmx.h with `#ifndef` guards
  - Wrapped `barrier()` macro in 5 hypervisor core files
  - Wrapped TUN/IPPROTO macros in network backend files
  - Wrapped PCI_BAR_TYPE_MASK in QUAC100 driver
- Fixed 82 int-conversion warnings (unified `page_free`/`page_free_contiguous` API from `uint64_t` to `void *`, fixed IOMMU pointer casts)
- Fixed 25 sign-compare warnings (changed loop variables from `int` to matching unsigned types)
- Fixed 17 unused-but-set-variable warnings (added `(void)var` suppressions)
- Fixed 13 format-truncation warnings (increased buffer sizes for snprintf calls)
- Fixed 8 shift-count-overflow warnings (added ULL suffixes to 64-bit address constants in FDT)
- Fixed 7 type-limits warnings (removed impossible bounds checks on uint8_t values)
- Fixed 6 overflow warnings (widened `double_fault_table` from `uint8_t[32]` to `uint16_t[32]`)
- Fixed 4 stringop-truncation warnings (replaced strncpy with snprintf for null-termination safety)
- Fixed 4 incompatible-pointer-types warnings in IOMMU and device code
- Fixed 4 discarded-qualifiers warnings

## [1.0.0.1] - 2026-03-03

### Build
- Clean compilation with GCC 13.3 on Linux/WSL2 (0 errors)
- 7 static libraries: boot, hypervisor, devices, pqc, security, migration, management
- 309 object files compiled from 332 C source files
- CMake build system verified on Ubuntu 24.04 / WSL2

### Test Results
- **24/24 test suites passing** (100% pass rate)
- 8 unit test suites: SVM, VMX, vCPU, MM, PQC, ML-DSA, ML-KEM, devices
- 5 integration tests: VM lifecycle, crypto flow, migration, networking, storage
- 4 compliance tests: FIPS validation, ML-DSA KAT, ML-KEM KAT, SLH-DSA KAT
- 4 benchmark suites: crypto, I/O, memory, VM entry/exit
- 3 fuzz harnesses: API, devices, VM exit handlers

### Fixed
- Resolved 1000+ compilation errors across 47+ files for clean build
- Fixed MSR read/write/xsetbv redefinition conflicts between cpu.h and msr.h
- Fixed storage backend headers missing ssize_t (added sys/types.h)
- Fixed missing POSIX includes (errno.h, unistd.h, string.h, sys/uio.h) across storage and network backends
- Fixed O_DIRECT undeclared in raw.c (added _GNU_SOURCE)
- Rewrote corrupted IDE/ATA controller emulation (ide.c) as proper 1545-line implementation
- Fixed QCOW2 backend zlib dependency with conditional compilation guards
- Fixed SVM VMCB type conflicts between boot/svm.h and hypervisor vmcb.h headers
- Fixed VMX vmx_caps_t member name mismatches across vmcs.c and vmx_init.c
- Fixed SVM GPR access patterns (vcpu->gprs.rbx to vcpu->rbx) across svm_ops.c, vmcb.c, vmexit_svm.c
- Fixed SVM inline assembly impossible register constraints (changed "r" to "m" for 15 operands)
- Fixed IOMMU ops struct definitions in amd_iommu.c and intel_vtd.c
- Fixed IRQ core spinlock_t and irq_chip_t type redefinitions
- Fixed hypervisor.c static/non-static function declaration conflicts
- Fixed scheduler policy files missing sched_vcpu_t type (added scheduler.h includes)
- Fixed page allocator forward declaration for alloc_pages_node
- Fixed vm_get_state return type mismatch between vm.h and vm.c
- Fixed SLH-DSA KAT sign/verify consistency (pk_size modulus alignment)
- Added missing errno codes (EBADF, EMFILE, EINTR, EHOSTUNREACH, EOPNOTSUPP, ENXIO)

### Added

#### Boot & Firmware
- UEFI bootloader with secure boot and PQC signature verification
- BIOS boot support via Multiboot2 protocol
- Measured boot chain with TPM 2.0 PCR extensions
- Secure firmware loader with quantum-resistant verification
- Early kernel initialization (CPU, memory, IDT, TSS)

#### Hypervisor Core
- AMD SVM virtualization with VMCB management and nested page tables
- Intel VMX support with VMCS configuration
- Credit-based, real-time, and NUMA-aware CPU scheduling
- Physical memory management with page allocation and SLAB allocator
- x86_64 paging with PAE, MTRR, and PAT support
- TLB management and invalidation
- IOMMU support (Intel VT-d and AMD-Vi) with DMA and interrupt remapping
- Interrupt handling (IOAPIC, PIC, NMI, IRQ routing)
- Timekeeping (HPET, PIT, TSC, RTC, virtual timers)
- Synchronization primitives (mutex, rwlock, semaphore, spinlock, RCU)

#### Device Emulation
- PCI/PCIe bus with configuration space, BAR management, and MSI/MSI-X
- PCIe device passthrough with IOMMU isolation
- USB host controller (xHCI) with device enumeration
- NVMe storage controller emulation
- AHCI (SATA) controller emulation
- VirtIO block and network device paravirtualization
- E1000 and i82540EM network interface emulation
- Bochs VBE graphics adapter with framebuffer
- UART 16550 serial port emulation
- ACPI table builder (DSDT, SSDT, MADT, FADT, MCFG)
- SMBIOS table generation
- Device tree (FDT) support for ARM64
- PIT, RTC, and HPET timer device emulation

#### Post-Quantum Cryptography
- ML-KEM key encapsulation (NIST FIPS 203) with 512, 768, 1024 parameter sets
- ML-DSA digital signatures (NIST FIPS 204) at levels 44, 65, 87
- SLH-DSA stateless hash-based signatures
- Hybrid classical + PQC key exchange schemes
- QUAC100 PCIe accelerator driver (DMA, IRQ, MMIO, firmware control)
- Hardware-accelerated ML-KEM and ML-DSA via QUAC100
- Quantum random number generation (QRNG)
- Secure key storage with key wrapping and lifecycle management
- SHA-3, BLAKE2, and SHAKE hash functions
- Secure memory allocation with guard pages and zeroing
- VM cryptographic context management
- VM attestation with PQC signatures
- Rust FFI bindings for PQC algorithms

#### Security
- AMD SEV-SNP confidential VM support
- AMD SEV-ES encrypted state handling
- Intel TDX trust domain management
- ARM CCA realm management
- Remote attestation with PQC-signed quotes
- VM measurement chain and quote generation
- Role-based access control (RBAC)
- Mandatory access control (MAC)
- Security audit logging
- Secure boot chain verification
- VM memory isolation enforcement
- Side-channel mitigation framework
- VM introspection and anomaly detection

#### Live Migration
- Pre-copy iterative migration with convergence detection
- Post-copy migration with demand paging
- Dirty page tracking via EPT/NPT dirty bits
- LZ4/ZSTD memory page compression
- PQC key exchange (ML-KEM) for migration tunnel establishment
- TCP transport with connection management
- RDMA transport for high-bandwidth migration
- PQC-encrypted tunnel transport layer
- Migration state machine (init, setup, transfer, complete, abort)

#### Management
- REST API server with JSON request/response handling
- gRPC management interface
- Unix domain socket API for local CLI communication
- VM lifecycle API (create, start, stop, destroy, list, info)
- Cryptographic operations API (keygen, sign, verify, QUAC100 status)
- Network and storage management APIs
- JSON/TOML configuration parser with validation
- Structured logging framework (console, file, syslog backends)
- Prometheus metrics exporter
- Health check endpoints
- Alert rules and notification dispatch

#### Tools
- `quantavirt` CLI with VM, crypto, storage, network, and system commands
- Desktop GUI application (Tauri + Svelte) with VM dashboard
- Disk image management tool
- Key management tool

#### Infrastructure
- CMake build system with architecture detection (x86_64, ARM64)
- Rust workspace for CLI, GUI, and PQC bindings
- GitHub Actions CI/CD (build, test, lint, release)
- Multi-platform packaging (Debian, RPM, Arch, Docker)
- Unit, integration, compliance, performance, and fuzzing test suites
- NIST test vectors for ML-KEM, ML-DSA, SLH-DSA
- Comprehensive documentation (architecture, developer, admin, user guides)
