# Virtualization Architecture

## Overview

QuantaVirt supports hardware-assisted virtualization on three architectures:
Intel VT-x (VMX), AMD-V (SVM), and ARM64 (VHE/EL2). The hypervisor runs at
the highest privilege level on each platform and provides a consistent VM
management interface regardless of the underlying hardware.

## Platform Support

| Feature              | Intel VT-x         | AMD-V (SVM)        | ARM64 (VHE)       |
|----------------------|---------------------|--------------------|--------------------|
| CPU virtualization   | VMX root/non-root   | Host/guest modes   | EL2 host mode     |
| Nested paging        | EPT                 | NPT (RVI)          | Stage-2 tables    |
| IOMMU                | VT-d                | AMD-Vi             | ARM SMMU          |
| Interrupt remapping  | Posted interrupts   | AVIC               | GICv3/v4 + ITS    |
| Confidential compute | TDX                 | SEV-SNP            | CCA Realms        |
| Detection            | CPUID.1:ECX.VMX     | CPUID 0x8000000A   | ID_AA64MMFR1_EL1  |

## VM Lifecycle State Diagram

```
                          +----------+
              create      |          |   destroy
         +--------------->| Created  |<--------------+
         |                |          |                |
         |                +----+-----+                |
         |                     |                      |
         |                     | start                |
         |                     v                      |
         |                +----------+                |
         |                |          |                |
         |        +------>| Running  |-----+          |
         |        |       |          |     |          |
         |        |       +----+-----+     |          |
         |        |            |           |          |
         |    resume      pause|      shutdown/crash  |
         |        |            v           |          |
         |        |       +----------+     |          |
         |        +-------| Paused   |     |          |
         |                +----------+     |          |
         |                                 v          |
         |                           +----------+    |
         +---------------------------| Stopped  |----+
                                     +----------+
                                          |
                                     migrate|
                                          v
                                   +-----------+
                                   | Migrating |
                                   +-----------+
```

**States**:
- **Created**: VM configuration validated, resources allocated, not yet booted.
- **Running**: VCPUs actively executing on host CPUs.
- **Paused**: VCPUs halted, memory preserved, devices quiesced.
- **Stopped**: VM shut down cleanly or crashed; resources retained for restart.
- **Migrating**: VM is being transferred to another host.

## CPU Scheduling

QuantaVirt provides three scheduling algorithms, selectable per VM.

### Credit Scheduler (Default)

A proportional fair-share scheduler. Each VCPU receives credits at a rate
proportional to its configured weight. Credits are consumed as the VCPU
executes. VCPUs with exhausted credits are preempted in favor of those with
remaining credits.

| Parameter   | Default | Range      | Description                          |
|-------------|---------|------------|--------------------------------------|
| weight      | 256     | 1--65535   | Proportional CPU share               |
| cap         | 0       | 0--100    | Maximum CPU % (0 = unlimited)         |
| timeslice   | 30 ms   | 1--100 ms | Scheduling quantum                   |

### Real-Time Scheduler

Provides deterministic latency guarantees using earliest-deadline-first (EDF)
scheduling. Intended for latency-sensitive workloads such as NFV and real-time
control systems.

| Parameter   | Default | Range        | Description                        |
|-------------|---------|--------------|-------------------------------------|
| period      | 10 ms   | 1--1000 ms   | Scheduling period                  |
| budget      | 5 ms    | 1--period    | CPU time per period                |
| priority    | 0       | 0--99        | Static priority (higher = first)   |

### NUMA-Aware Scheduling

The NUMA-aware policy pins VCPUs to physical cores within the same NUMA node
as the VM's memory allocation. This eliminates cross-node memory latency.

| Parameter       | Default | Description                              |
|-----------------|---------|------------------------------------------|
| numa_node       | auto    | Target NUMA node (auto = best fit)       |
| strict_pinning  | false   | Disallow migration across nodes          |
| memory_local    | true    | Allocate memory on the VCPU's node       |

## Memory Virtualization

### Extended Page Tables (EPT) / Nested Page Tables (NPT)

QuantaVirt uses hardware-assisted second-level address translation to map
guest physical addresses (GPA) to host physical addresses (HPA).

```
  Guest Virtual Addr ----[guest page tables]----> Guest Physical Addr
                                                         |
                                          [EPT / NPT tables]
                                                         |
                                                         v
                                                  Host Physical Addr
```

EPT/NPT violations trigger VM exits that the hypervisor handles by:
1. Checking if the access is to a valid guest memory slot.
2. Allocating a host page and mapping it in the EPT/NPT.
3. Returning to the guest with the mapping in place.

See [Memory Architecture](memory.md) for detailed memory management.

## VM Exit Handling

| Exit Reason            | Handler Action                                     |
|------------------------|----------------------------------------------------|
| EPT/NPT violation     | Map guest page, track dirty pages                  |
| I/O port access        | Route to emulated device model                    |
| MSR access             | Emulate or pass through MSR read/write            |
| CPUID                  | Return filtered/emulated CPUID leaves             |
| HLT                    | Yield VCPU, deschedule until interrupt            |
| External interrupt     | Inject into guest or handle in hypervisor         |
| VMCALL / hypercall     | Process paravirtual request                       |
| Control register write | Validate and apply guest CR0/CR3/CR4 changes      |
| XSETBV                 | Validate XCR0 write for extended state            |
| INIT/SIPI              | Emulate AP startup sequence                       |
| Triple fault           | Crash VM, log register dump                       |
| Preemption timer       | Invoke scheduler for VCPU timeslice expiry        |

## Nested Virtualization (Intel VMX)

A guest hypervisor (L1) can run its own guests (L2) on the Intel VMX path
the hypervisor boots (`boot/common/vmx_guest_test.c`). AMD nested SVM is not
implemented yet.

```
   L2 ──exit──> L0 ──reflect?──> L1 (its VMCS12 exit handler)
                 │                 │
                 │ no: handled     │ VMRESUME
                 v on VMCS02       v
   L2 <──────── L0 <────────────── L1 VMX instruction exits
```

| Structure | Owner | Where |
|-----------|-------|-------|
| VMCS01 | L0, runs L1 | the vCPU's own VMCS |
| VMCS12 | L1, describes L2 | L1 memory; cached by L0 while current |
| VMCS02 | L0, runs L2 | built from VMCS01 + VMCS12 on every L1 VMLAUNCH/VMRESUME |
| EPT12 | L1 | L1 memory, L2 GPA → L1 GPA |
| EPT02 | L0 | shadow of EPT12 × EPT01, L2 GPA → HPA, 4 KiB pages |

Code:

- `boot/common/vmx_nested_core.c`: the architectural rules, with no
  hardware or memory access, compiled by the host unit test
  `tests/unit/test_vmx_nested.c`: the VMCS12 layout and VMREAD/VMWRITE,
  the capability MSRs, the VM-entry checks, the VMCS02 control merge, the
  L2-exit routing decision, the VM-exit host-state load and the EPT12 ×
  EPT01 composition.
- `boot/common/vmx_nested.c`: decodes L1's VMX instructions and their
  memory operands, builds and enters VMCS02, reflects L2 exits and keeps
  EPT02.
- `hypervisor/arch/x86_64/vmx/nested.c` only serves the struct-vcpu exit
  dispatcher, which no booted configuration uses, and raises #UD.

### What L1 sees

Nested VMX is off unless `nvmx_enable()` turns it on for a vCPU. Today only
the boot self-test (VMX Test 13) does; Linux guests are not offered VMX.
With it on:

- CPUID.1:ECX.VMX is set (it is cleared for every other guest),
  IA32_FEATURE_CONTROL reads 5 (locked, VMX outside SMX) and CR4.VMXE may
  be set.
- The capability MSRs describe what is emulated, not the host CPU:
  revision `0x4E565831`, 4 KiB VMCS, WB; pin-based external-interrupt and
  NMI exiting; the primary controls listed in `nvmx_caps_build()` (HLT,
  INVLPG, MWAIT, RDPMC, RDTSC, CR3/CR8 load/store, MOV-DR, I/O and MSR
  bitmaps, MONITOR, PAUSE, interrupt window, TSC offsetting); secondary
  EPT, VPID and unrestricted guest when L0 has them; exit host-address-space
  size, acknowledge interrupt, save/load EFER; entry IA-32e mode and load
  EFER; 4-level EPT with WB/UC, 2 MiB and 1 GiB pages, single-context and
  global INVEPT; INVVPID of every type. The TRUE_* MSRs, VMFUNC and
  PROCBASED_CTLS3 raise #GP, so the default-1 controls are fixed at 1.
  Only the active activity state is supported, and VMWRITE to read-only
  fields is not.

### VMX instructions

VMXON, VMXOFF, VMCLEAR, VMPTRLD, VMPTRST, VMREAD, VMWRITE, VMLAUNCH,
VMRESUME, INVEPT, INVVPID and VMCALL (in VMX root operation: VMfailValid 1)
are emulated with their #UD/#GP checks and VMsucceed, VMfailInvalid and
VMfailValid with the architectural error numbers (2, 3, 4, 5, 7, 8, 9, 10,
11, 12, 13, 15, 26, 28). Memory operands are decoded from the VM-exit
instruction information and read or written through L1's 4-level paging
page by page: a translation failure injects #PF, an operand outside guest
RAM #GP. L1 running 32-bit or PAE paging cannot use memory operands (#GP).
VMCS12 is cached while current and written back on VMCLEAR, on VMPTRLD of
another VMCS and on VMXOFF.

### VM entry and exit

VMLAUNCH/VMRESUME check VMCS12 (listed in `vmx_nested_core.c`):

- controls (error 7): reserved and unsupported bits against the reported
  capabilities, secondary controls only with "activate secondary
  controls", unrestricted guest only with EPT, EPTP (memory type, 4-level
  walk, no A/D, address width), VPID non-zero, CR3-target count, I/O and
  MSR bitmap alignment and width, event injection (type, vector, error
  code, instruction length), and zero MSR-load/store counts;
- host state (error 8): CR0/CR4 fixed bits, CR3 width, canonical bases and
  RIP, selectors (RPL/TI, CS and TR non-zero), host address-space size
  against L1's mode, host EFER when loaded;
- guest state (a VM-entry-failure exit, reason 33 with bit 31): CR0/CR4
  fixed bits (PE/PG relaxed by unrestricted guest), IA-32e mode
  consistency, CR3 and DR7, EFER when loaded, RFLAGS, activity and
  interruptibility state, pending debug exceptions, VMCS link pointer,
  CS/SS/TR/LDTR access rights, canonical bases, RIP, GDTR/IDTR limits.

Not checked: the full segment-register matrix (types, S, DPL against RPL,
limit against G for every register) and the PDPTEs. The processor checks
VMCS02 again when L0 enters it; a failure there reaches L1 as a VMfail or a
VM-entry-failure exit.

VMCS02 keeps L0's controls and adds the exits L1 asked for: every I/O port
and MSR access exits (L1's bitmaps are read on the exit), HLT always exits,
VMCS02 owns every CR0/CR4 bit (L2 reads L1's read shadow for the bits L1
owns), the exception bitmaps are combined, TSC offsets add up, and L2 runs
on EPT02 (or EPT01 when L1 does not use EPT) with its own VPID. An L2 exit
goes to L1 when its controls ask for it: VMCS02 guest state is copied back
to VMCS12, the exit information recorded, and L1's host state loaded into
VMCS01. Otherwise L0 handles it on VMCS02 and resumes L2, re-injecting an
event whose delivery the exit interrupted.

### Nested EPT

EPT02 starts empty. An EPT violation in L2 walks EPT12 in L1 memory and
then EPT01; when both allow the access, EPT02 gets a 4 KiB entry with the
intersection of their permissions and EPT01's memory type. When EPT12 does
not allow it, the EPT violation is reflected to L1 with EPT12's permissions
in the exit qualification; an EPT12 misconfiguration is reflected as one.
An EPT12 page that maps to an L1 address that is not RAM (L2 MMIO through
L1) is not supported and stops the guest. INVEPT (single-context for the
shadowed EPTP12, or global) and a new EPTP12 drop EPT02; INVVPID, an
entry with VPID off in VMCS12, or a different VPID12 flush L2's VPID.

### Not emulated

VMCS shadowing, the VM-entry/exit MSR-load and -store areas of VMCS12,
activity states other than active, the VMX-preemption timer, posted
interrupts, APIC virtualization, PML, VMFUNC, EPT A/D bits, execute-only
EPT, L2 running VMX itself, SMM dual-monitor treatment, and nested VMX for
SMP guests or Linux guests.

### Testing

- `tests/unit/test_vmx_nested.c` (host): field encodings and slots,
  VMREAD/VMWRITE errors, capability MSRs, the instruction and VM-entry
  checks, the control merge, exit routing with L1 I/O and MSR bitmaps, the
  host-state load and EPT12 × EPT01 composition (4 KiB/2 MiB/1 GiB pages,
  permissions, misconfigurations, L1 MMIO).
- VMX Test 13 (`boot/common/vmx_nested_guest.asm`), run under Bochs in CI
  (`security.yml`, job `vmx-bochs`): a 64-bit L1 hypervisor checks the VMX
  instructions' results and error numbers, launches a real-mode L2 on
  EPT12 and handles the five exits reflected to it (VM-entry failure,
  CPUID, HLT, EPT violation, HLT), remapping an EPT12 page under INVEPT and
  running INVVPID in between.

Nested VMX has not been run on real VT-x hardware; Bochs' VMX emulation is
the only processor it has met.

## Device Passthrough

QuantaVirt supports assigning physical PCI/PCIe devices directly to VMs using
IOMMU-based isolation (VT-d / AMD-Vi / ARM SMMU).

```
  Guest VM
     |
     | (DMA via IOMMU)
     v
  +-------+      +-----------+      +-----------------+
  | Guest |----->|   IOMMU   |----->| Physical Device |
  | Driver|      | (VT-d /   |      | (GPU, NIC, etc) |
  |       |      |  AMD-Vi)  |      |                 |
  +-------+      +-----------+      +-----------------+
```

**Requirements**:
- IOMMU must be enabled in BIOS/UEFI and kernel command line.
- The device must be unbound from the host driver.
- Interrupt remapping must be available for MSI/MSI-X passthrough.
- For live migration, passthrough devices must be detached first.

**Passthrough flow**:
1. Unbind device from host driver (e.g., `quantavirt device unbind 0000:03:00.0`).
2. Assign device to VFIO group.
3. Attach device to VM configuration with IOMMU group ID.
4. Guest boots and loads its own driver for the device.

## VCPU Initialization

Each VCPU is initialized with the following state on VM start:

| Register / State     | Initial Value                                      |
|----------------------|----------------------------------------------------|
| RIP                  | Reset vector (0xFFFFFFF0) or kernel entry point   |
| CR0                  | PE=1, PG=1 (if 64-bit boot)                      |
| CR4                  | PAE, OSFXSR, OSXMMEXCPT as required               |
| EFER                 | LME=1, LMA=1 (64-bit mode)                       |
| CS                   | Long mode code segment                             |
| VMCS/VMCB            | Configured per platform with exit controls set    |

## Further Reading

- [Memory Architecture](memory.md)
- [Device Specification](../specifications/device_spec.md)
- [VM Specification](../specifications/vm_spec.md)
