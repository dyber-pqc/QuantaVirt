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

### Turning it on

Nested VMX is off unless `nvmx_enable()` turns it on for a vCPU:

- The Linux guest the booted hypervisor runs (`vmx_run_linux_guest()`) gets
  it only when the hypervisor's command line has `nested_vmx=1`. The
  command line is part of the signed boot manifest
  (`tools/pqc-sign/sign-kernel --cmdline`; `create-test-iso.sh` takes it
  from `QV_HV_CMDLINE`), so the opt-in is per boot image, and the booted
  hypervisor runs one guest. Without it the guest sees no VMX and VMX
  instructions raise #UD.
- The boot self-tests (VMX Tests 13-28) turn it on for their own vCPUs.

What has been run with a Linux guest: on CI's Intel runners (job `kvm-hw`,
real VT-x under KVM) the runner's own Linux kernel boots as the guest with
`nested_vmx=1` and reads IA32_FEATURE_CONTROL and the VMX capability MSRs,
which Linux does only when CPUID reports VMX; the job checks the
hypervisor's log of those reads. Under the runner's KVM that guest boots
too slowly to reach user space in CI time (its timer interrupts arrive far
below their programmed rate), so no Linux guest has loaded kvm-intel or run
an L2 here. The run loop's nested-VMX handling for the Linux guest (L2
exits, VMX instructions, and L1's interrupts delivered as
external-interrupt exits from L2) is the same code the self-tests run with
their own L1. On AMD the Linux guest runs on SVM, where nested
virtualization is not implemented: `nested_vmx=1` does nothing there.

### What L1 sees

- CPUID.1:ECX.VMX is set (it is cleared for every other guest),
  IA32_FEATURE_CONTROL reads 5 (locked, VMX outside SMX) and CR4.VMXE may
  be set.
- The capability MSRs describe what is emulated, not the host CPU
  (`nvmx_caps_build()`), and IA32_VMX_BASIC bit 55 announces the TRUE_*
  MSRs:
  - revision `0x4E565831`, 4 KiB VMCS, WB;
  - pin-based: external-interrupt and NMI exiting, virtual NMIs, the
    VMX-preemption timer (when L0's processor has them);
  - primary: HLT, INVLPG, MWAIT, MONITOR, PAUSE, RDPMC, RDTSC, CR3 and CR8
    load/store, MOV-DR, I/O and MSR bitmaps, interrupt and NMI window, TSC
    offsetting, TPR shadow; CR3-load/store exiting may be 0
    (TRUE_PROCBASED_CTLS);
  - secondary: EPT, VPID and unrestricted guest when L0 has them, VMCS
    shadowing, virtualize APIC accesses; with EPT, virtualize x2APIC mode,
    and APIC-register virtualization and virtual-interrupt delivery when
    L0 has them;
  - pin-based also: process posted interrupts, with virtual-interrupt
    delivery;
  - exit: host address-space size, acknowledge interrupt, save/load EFER
    and PAT, save the preemption timer value; "save debug controls" may be
    0 (TRUE_EXIT_CTLS);
  - entry: IA-32e mode, load EFER and PAT; "load debug controls" may be 0
    (TRUE_ENTRY_CTLS);
  - IA32_VMX_MISC: the preemption-timer rate, the HLT activity state (when
    L0 has it), 4 CR3 targets, MSR lists of up to 512 entries;
  - IA32_VMX_EPT_VPID_CAP: 4-level EPT with WB/UC, 2 MiB and 1 GiB pages,
    single-context and global INVEPT, INVVPID of every type, and EPT
    accessed/dirty flags and execute-only pages when L0's processor has
    them.

  VMFUNC and PROCBASED_CTLS3 raise #GP. VMWRITE to read-only fields is not
  reported.

### VMX instructions

VMXON, VMXOFF, VMCLEAR, VMPTRLD, VMPTRST, VMREAD, VMWRITE, VMLAUNCH,
VMRESUME, INVEPT, INVVPID and VMCALL (in VMX root operation: VMfailValid 1)
are emulated with their #UD/#GP checks and VMsucceed, VMfailInvalid and
VMfailValid with the architectural error numbers. Memory operands are
decoded from the VM-exit instruction information and read or written
through L1's 4-level paging page by page: a translation failure injects
#PF, an operand outside guest RAM #GP. VMCS12 is cached while current and
written back on VMCLEAR, on VMPTRLD of another VMCS and on VMXOFF.

In L2, a VMX instruction is a VM exit to L1 with its exit qualification
and instruction information (Test 20), which is what L1 needs to run L3
itself. QuantaVirt does not run an L3 in its tests.

### VMCS shadowing

VMCS02 never uses the processor's VMCS shadowing: every VMREAD/VMWRITE in
L2 exits to L0, which applies L1's VMREAD/VMWRITE bitmaps
(`nvmx_shadow_route()`): a set bit, or a field encoding above bit 14,
exits to L1; otherwise L0 performs the access on the shadow VMCS named by
VMCS12's link pointer, in L1 memory, and writes back only that field (a
link pointer of ~0 gives VMfailInvalid). VMPTRLD takes a region with the
shadow-VMCS indicator only when shadowing is offered, and VMLAUNCH or
VMRESUME of a shadow VMCS fails.

### VM entry and exit

VMLAUNCH/VMRESUME check VMCS12 against the SDM's VM-entry checks; the full
list is in the header of `boot/common/vmx_nested_core.c`, and each check
function cites its SDM sections:

- controls (VMfailValid 7): allowed-0/allowed-1 settings, bitmaps, TPR
  shadow and APIC-virtualization dependencies, virtual NMIs, VPID, EPTP,
  the preemption timer, MSR-area alignment and width, event injection;
- host state (VMfailValid 8): CR0/CR4 fixed bits, CR3, EFER and PAT,
  SYSENTER, selectors, canonical bases, the address-space size rules;
- guest state (a VM-entry-failure exit, reason 33 with bit 31, and the
  SDM's exit qualification): control and debug registers, MSRs, the full
  segment-register rules (types, S, P, DPL against RPL and SS, limit
  against granularity, virtual-8086 and real mode), descriptor tables,
  RIP and RFLAGS, activity and interruptibility state, pending debug
  exceptions, the VMCS link pointer, and the PDPTEs of a PAE guest.

The VM-entry MSR-load area is loaded after the guest state; a bad entry
fails the entry with exit reason 34 and the entry's index (1-based) as
the qualification. On a VM exit to L1 the VM-exit MSR-store area receives
L2's values and the VM-exit MSR-load area is loaded; a failure there is a
VMX abort (L1's VMCS12 abort indicator, and L1 shuts down).

VMCS02 keeps L0's controls and adds the exits L1 asked for: every I/O port
and MSR access exits (L1's bitmaps are read on the exit), VMCS02 owns
every CR0/CR4 bit (L2 reads L1's read shadow for the bits L1 owns), the
exception bitmaps are combined, TSC offsets add up, and L2 runs on EPT02
(or EPT01 when L1 does not use EPT) with its own VPID. An L2 exit goes to
L1 when its controls ask for it: VMCS02 guest state is copied back to
VMCS12, the exit information recorded, and L1's host state loaded into
VMCS01. Otherwise L0 handles it on VMCS02 and resumes L2, re-injecting an
event whose delivery the exit interrupted. An interrupt L0 has for L1
while L2 runs is an external-interrupt exit to L1 (with the vector when
L1 acknowledges interrupts on exit).

The VMX-preemption timer runs on VMCS02's real timer: VMCS02 gets the
nearer of L1's deadline and L0's own, and when L1's expires the exit is
reflected to L1, with the remaining value saved into VMCS12 when L1 asked
for it.

### APIC virtualization

With the TPR shadow, VMCS02 uses the host address of L1's virtual-APIC
page and L1's TPR threshold, so L2's CR8 and TPR accesses update L1's page
in hardware; TPR-below-threshold exits go to L1. With "virtualize APIC
accesses", EPT02 maps a page of L0's own wherever EPT12 maps L1's
APIC-access page, and the processor's APIC-access exits go to L1 (without
EPT12, L1's page is used directly, or L0's page with APIC-access exits
made from the EPT violation when L1's page is not RAM).

The advanced controls are offered only with EPT (they need the APIC-access
page), and APIC-register virtualization, virtual-interrupt delivery and
posted interrupts only when L0's processor has virtual-interrupt delivery:

- **APIC-register virtualization** and **virtual-interrupt delivery** run
  in hardware: VMCS02 gets them from VMCS12, with L1's virtual-APIC page.
  L0 copies the guest interrupt status (RVI/SVI) and the four EOI-exit
  bitmaps from VMCS12 into VMCS02 at every L2 entry and the status back on
  every L2 exit, so the processor evaluates and delivers L2's pending
  virtual interrupts at VM entry, virtualizes its EOIs and PPR, and raises
  the EOI-induced (45) and APIC-write (56) exits, which go to L1.
- **Virtualize x2APIC mode** is emulated: VMCS02 has no MSR bitmap of its
  own, so L2's RDMSR/WRMSR of 800H-8FFH exit to L0, and when L1's MSR
  bitmap does not intercept them L0 applies the SDM's rules on L1's
  virtual-APIC page (`nvmx_x2apic_msr()`): TPR reads and writes, the
  readable registers with APIC-register virtualization, and with
  virtual-interrupt delivery the EOI (SVI update and EOI-induced exit) and
  the self-IPI (VIRR and RVI). Reserved bits raise #GP in L2; a TPR write
  below the threshold is a TPR-below-threshold exit to L1. Any other x2APIC
  MSR goes to L0's own handling of L1's APIC.
- **Posted interrupts** are emulated: when an interrupt for L1 arrives
  while L2 runs and its vector is VMCS12's notification vector, L0 does
  what the processor does on a notification (`nvmx_pi_process()`): clear
  ON in L1's posted-interrupt descriptor, move its PIR into VIRR on L1's
  virtual-APIC page, raise RVI, and resume L2, which then gets the
  interrupt by virtual-interrupt delivery. The notification can come from
  the same vCPU or from another vCPU of L1 (Test 28). Other vectors are
  external-interrupt exits to L1 as before.

Not offered: page-modification logging (PML) and VM functions (VMFUNC,
EPTP switching). PML would need L0 to log the guest-physical addresses of
L2's writes into L1's PML buffer as it sets dirty flags in EPT12, and to
raise the PML-full exit; VMFUNC would need L0 to intercept and decode it in
L2 and validate L1's EPTP list. Neither is implemented, so their control
bits and the VM-function controls stay 0.

### Nested EPT

EPT02 starts empty. An EPT violation in L2 walks EPT12 in L1 memory and
then EPT01; when both allow the access, EPT02 gets a 4 KiB entry with the
intersection of their permissions and EPT01's memory type. When EPT12 does
not allow it, the EPT violation is reflected to L1 with EPT12's
permissions in the exit qualification; an EPT12 misconfiguration is
reflected as an EPT misconfiguration (exit 49). An EPT12 page that maps to
an L1 address L0 emulates (MMIO) is handled by L0's device model: the
instruction is fetched from L2 memory through EPT12 and the access goes to
the L1 address. With EPTP12 bit 6, L0 sets the accessed and dirty flags in
EPT12 as it walks it; execute-only EPT12 pages are execute-only in EPT02.
INVEPT (single-context for the shadowed EPTP12, or global) and a new
EPTP12 drop EPT02; INVVPID, an entry with VPID off in VMCS12, or a
different VPID12 flush L2's VPID.

### SMP L1

Each vCPU has its own VMCS02, EPT02 and VPID02. The VMCS12 cache is shared
by the vCPUs of one VM (keyed on the VM and the VMCS pointer): VMPTRLD of
a VMCS current on another vCPU sees its latest VMWRITEs, and VMCLEAR on
any vCPU writes it back and marks it clear for all. INVEPT and INVVPID
are local to the logical processor that runs them, architecturally as on
real processors, so they drop only that vCPU's EPT02 and VPID02; L1
hypervisors already send them on every CPU that may hold the
translations. The booted hypervisor runs one physical CPU, so the vCPUs
of an SMP L1 take turns (Test 23).

### Not emulated

PML, VMFUNC, activity states other than active and HLT, VMWRITE to read-only fields, SMM dual-monitor treatment,
and AMD nested SVM.

### Testing

- `tests/unit/test_vmx_nested.c` (host): field encodings and slots,
  VMREAD/VMWRITE errors, capability MSRs, the instruction and VM-entry
  checks, the control merge, exit routing with L1 I/O and MSR bitmaps,
  shadow-VMCS routing, the MSR areas, the host-state load and EPT12 ×
  EPT01 composition (4 KiB/2 MiB/1 GiB pages, permissions,
  misconfigurations, L1 MMIO, A/D flags, execute-only).
- Boot self-tests (`boot/common/vmx_nested_guest.asm`, a 64-bit L1
  hypervisor; required in CI): Test 13 (VMX instructions and error numbers,
  a real-mode L2 on EPT12, five reflected exits, INVEPT/INVVPID), 14 (MSR
  areas), 15 (preemption timer), 16 (EPT A/D), 17 (execute-only), 18 (L2
  MMIO through EPT12), 19 (EPT12 misconfiguration), 20 (VMX instructions
  in L2), 21 (VMCS shadowing), 22 (TPR shadow and APIC-access
  virtualization), 23 (two vCPUs of one L1 sharing a VMCS12), 24
  (APIC-register virtualization), 25 (virtual-interrupt delivery and the
  EOI-induced exit), 26 (virtualize x2APIC mode), 27 (posted interrupts)
  and 28 (posted interrupts sent from another vCPU of L1).
- They run under Bochs on every CI run (`security.yml`, job `vmx-bochs`),
  and on real VT-x under KVM (job `kvm-hw`) when the runner is an Intel
  machine: QEMU with `-enable-kvm -cpu host` on the runner's processor,
  through the runner's KVM nesting. That is real VT-x hardware under KVM
  and the cloud's hypervisor, not bare metal. On an AMD runner the job runs
  the SVM self-tests instead; on a runner without KVM it is skipped.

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
