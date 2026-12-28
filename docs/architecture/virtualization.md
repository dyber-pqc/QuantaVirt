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
the hypervisor boots (`boot/common/vmx_guest_test.c`). AMD nested SVM is
described in [its own section](#nested-virtualization-amd-svm).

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
hypervisor's log of those reads. The guest then boots to an initramfs
(`scripts/testing/make-kvm-initrd.sh`), loads its own kvm-intel on the
emulated VMX, and runs `scripts/testing/kvm-l2-test.c`: a KVM guest (L2)
in real mode that writes 0x42 to port 0x10 and halts. The test checks
both exits and L2's registers and prints `QV-KVM-L2-PASS`, which the job
requires. Three things kept that from working before, all fixed:
- the guest's LAPIC timer dropped interrupts and ran 4x fast;
- the guest's self-IPIs (ICR writes) were ignored, so SRCU grace periods,
  which wait on `irq_work`, never ended, and `synchronize_srcu()` hung
  (in `acpi_button` at boot, in KVM's memslot updates later);
- L1's own timer interrupt was pending again at every VMRESUME, because
  L1's exit handling under the runner's KVM outlasts its tick. Every
  entry to L2 then turned straight into an external-interrupt exit. The
  Linux guest's vCPU now gives L2 a slice after each VMLAUNCH/VMRESUME
  (`nvmx_set_l2_slice()`): L1's interrupts wait until L2's next exit, or
  about 2M TSC cycles on the VMX-preemption timer. The self-tests keep
  exact delivery.

The job also fails if the guest logs an "unchecked MSR access error" (an
MSR Linux reads or writes with plain `rdmsr`/`wrmsr`, not expecting a
fault, that the hypervisor refused). It also fails if the guest's XCR0 or XSAVE size disagrees with its CPUID
(`KVM_HW_LINUX_FORBIDDEN`). The guest's MSR policy (`vmx_guest_rdmsr()`,
`vmx_guest_wrmsr()`) emulates what every Intel CPU has (IA32_PLATFORM_ID
reads 0; IA32_DEBUGCTL takes BTF and bus-lock detection, drops LBR and
refuses the rest, `gcp_debugctl_write()`). It refuses the MSRs of
features the guest's CPUID does not offer (SPEC_CTRL, TSX_CTRL,
AMX and XFD, MPX, Intel PT, WAITPKG, PDCM), as hardware without them and KVM do. The
guest's own kvm-intel probes those with `rdmsr_safe()`, and the
hypervisor logs the first 32 refusals as `[LINUX] RDMSR MSR ... not
allowed`. CPUID 0DH reports the XSAVE sizes for the guest's own XCR0
(`gcp_xsave_size()`), not for the one loaded at the exit.

Linux's uncore PMU driver picks its MSRs by CPU model and skips the
uncore only when CPUID reports a hypervisor, which the guest's CPUID
does not. So the uncore PMON MSRs that driver uses on the guest's model
read 0 and ignore writes (`gcp_uncore_pmon_msr()`, an explicit table of
ranges per CPUID family/model; no uncore counting is virtualized):

| Model (family 6) | Ranges |
|---|---|
| Ice Lake-SP 6AH, Ice Lake-D 6CH | 703H-70AH (UBox), 710H-71AH (PCU), A40H-A5BH + 0/20H/40H/90H/B0H/D0H (M2PCIe, IRP, IIO of 6 stacks), AA0H-AA7H + 0/10H/20H/90H/A0H/B0H (IIO free-running), E00H-EFBH, F0AH-FE9H, B60H-BB3H (CHA 0-39) |

Zero is what an idle, reset unit returns. At boot Linux only writes the box
controls and reads nothing back. It counts ICX's CHAs from a PCI device
the guest does not have, so it registers none. Sapphire, Emerald and
Granite Rapids have no entry: Linux finds their uncore through a PCI
discovery table (device 09A7H) the guest does not have, and stops before
any MSR access. Other models keep #GP. The guest's LAPIC keeps an in-service register: its EOI ends
the highest vector the LAPIC delivered. The PIC's interrupts come as
ExtINT and are ended at the PIC.

On AMD the Linux guest runs on SVM: `nested_vmx=1` does nothing there;
`nested_svm=1` offers SVM instead.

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

PML, VMFUNC (see "APIC virtualization" above for why), activity states
other than active and HLT, VMWRITE to read-only fields and SMM
dual-monitor treatment.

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
  and 28 (posted interrupts sent from another vCPU of L1). Before Tests
  25-28 let L2 take a virtual interrupt, L2 writes its stack page (which
  also holds its IVT), so that page is in EPT02 when the delivery pushes.
  Bochs records a stale event, not the interrupt, in the IDT-vectoring
  information of an EPT violation taken during virtual-interrupt delivery.
  Real VT-x records the interrupt, and L0 delivers it again after the
  EPT02 fill (`nv_redeliver()`).
- They run under Bochs on every CI run (`security.yml`, job `vmx-bochs`),
  and on real VT-x under KVM (job `kvm-hw`) when the runner is an Intel
  machine: QEMU with `-enable-kvm -cpu host` on the runner's processor,
  through the runner's KVM nesting. That is real VT-x hardware under KVM
  and the cloud's hypervisor, not bare metal. On an AMD runner the job runs
  the SVM self-tests instead; on a runner without KVM it is skipped.
- What VT-x the runner's KVM exposes depends on the runner. On Xeon
  6975P-C runners it has everything the tests use. On Xeon Platinum 8573C
  runners it has no EPT A/D bits, no execute-only EPT and no APIC
  virtualization: the hypervisor does not offer those to L1, and Tests 16,
  17, 22 and 24-28 skip. `kvm-hw-boot.sh` requires each of those tests
  only when the runner's `/proc/cpuinfo` VMX flags (and
  `kvm_intel.enable_apicv`) show the feature (`KVM_HW_VMX_GATED` in
  `security.yml`). Elsewhere it accepts PASSED or SKIPPED, never FAILED.

## Nested Virtualization (AMD SVM)

A guest hypervisor (L1) can run its own guests (L2) on the AMD SVM path the
hypervisor boots (`boot/common/svm.c`, `boot/common/vmexit.c`), following
the AMD APM vol. 2 ch. 15. It is tested under QEMU's emulated SVM (TCG) and
on real AMD-V under KVM in CI, not on bare-metal AMD hardware.

```
   L2 ──#VMEXIT──> L0 ──L1 intercepts it?──> L1 (#VMEXIT in VMCB12, L1 state from hsave)
                    │                           │
                    │ no: handled on VMCB02     │ VMRUN
                    v                           v
   L2 <─────────── L0 <───────────────────── L1 SVM instruction exits
```

| Structure | Owner | Where |
|-----------|-------|-------|
| VMCB01 | L0, runs L1 | the vCPU's own VMCB |
| VMCB12 | L1, describes L2 | L1 memory, at the rAX of L1's VMRUN |
| VMCB02 | L0, runs L2 | built from VMCB01 + VMCB12 on every L1 VMRUN |
| hsave | L0 | L1's state at VMRUN, kept by L0 (L1's VM_HSAVE_PA page is not written) |
| NPT12 | L1 | L1 memory, L2 GPA → L1 GPA |
| NPT02 | L0 | shadow of NPT12 × NPT01, L2 GPA → HPA, 4 KiB pages |

Code:

- `boot/common/svm_nested_core.c`: the architectural rules, with no
  hardware or memory access, compiled by the host unit test
  `tests/unit/test_svm_nested.c`: CPUID and the SVM MSRs, the VMRUN
  consistency checks, the VMCB02 build and intercept merge, which L2 exits
  go to L1 (with L1's I/O and MSR permission maps), the #VMEXIT record and
  host-state load, VMLOAD/VMSAVE, the TLB flush decision and the NPT12 walk.
- `boot/common/svm_nested.c`: emulates L1's SVM instructions, builds and
  enters VMCB02, reflects L2 exits, keeps NPT02 and moves events between
  the levels. Its hooks are in `svm_vmrun()` (before entry) and
  `svm_handle_exit()` (first).

### Turning it on

Nested SVM is off unless `nsvm_enable()` turns it on for a vCPU, and needs
NPT on the host (L0 runs L1 with nested paging):

- The Linux guest (`kernel_main.c`, SVM path) gets it only when the
  hypervisor's signed command line has `nested_svm=1`
  (`QV_HV_CMDLINE="nested_svm=1"` in `create-test-iso.sh`). The vCPUs the
  Linux guest's SMP bring-up creates inherit it. Without it the guest sees
  no SVM, EFER.SVME stays 0, VM_CR and VM_HSAVE_PA raise #GP (SVM Test 13
  checks this) and the SVM instructions raise #UD.
- The boot self-tests (SVM Tests 15-16) turn it on for their own vCPUs.

What has been run with a Linux guest: on CI's AMD runners (job `kvm-hw`)
the runner's own Linux kernel boots as the guest with `nested_svm=1`, and
the job checks the hypervisor's log of the answers to that guest's CPUID
reads: SVM reported in 8000_0001h, and the revision, ASIDs and features in
8000_000Ah. Linux reads both leaves at boot either way and uses SVM only
from kvm-amd, so this shows what the guest is offered, not that it used
it. As on Intel, the guest is too slow under the runner's KVM to reach
user space in CI time, so no Linux guest has loaded kvm-amd or run an L2
here. QEMU gets 4 GiB there: the SVM Linux guest has 1 GiB of RAM.

### What L1 sees

- CPUID 8000_0001h:ECX.SVM (bit 2) is set; SKINIT (bit 12) is always
  clear. Leaf 8000_000Ah gives the host's SVM revision and ASID count and
  the features below; with nested SVM off the leaf is all zeros.
- EFER.SVME can be set and read back; L0's own SVME, always set while the
  guest runs, is never shown. Clearing it while in L2 is not possible
  (L1 is not running then).
- VM_CR (C001_0114h): LOCK and SVMDIS read 0; L1 may set them. With LOCK
  set, LOCK and SVMDIS are read-only; setting SVMDIS while EFER.SVME is set
  raises #GP, and setting EFER.SVME while SVMDIS is set raises #GP.
- VM_HSAVE_PA (C001_0117h): a 4 KiB-aligned address below the physical
  address width, else #GP.

Features in leaf 8000_000Ah:EDX:

| Feature | Offered | Why |
|---------|---------|-----|
| NP (nested paging) | yes | NPT02 shadows NPT12 × NPT01 |
| NRIP save | if L0's CPU has it | copied from VMCB02; QEMU TCG has none |
| VMCB clean bits | yes | VMCB02 is rebuilt on every VMRUN, which the hints allow |
| Flush by ASID | yes | every L1 ASID runs on VMCB02's one ASID |
| Decode assists | yes | the processor's when it has them, else L0 decodes the L2 instruction |
| LBR virtualization | no | LBR MSRs are not context-switched |
| Pause filter, threshold | no | PAUSE is not intercepted |
| TSC ratio | no | TSC_RATIO MSR not emulated |
| SVM lock | no | VM_CR LOCK is emulated, the SVM_KEY MSR is not |
| AVIC | no | L2 would need a virtual APIC backed by L1's AVIC pages |
| Virtual VMLOAD/VMSAVE | yes | L2's VMLOAD/VMSAVE emulated on VMCB02 at an address through NPT12 |
| Virtual GIF | yes | L2's STGI/CLGI emulated on VMCB12's V_GIF |
| vNMI | yes | injected by L0, V_NMI_MASK tracked through L2's IRET |
| GMET | no | not emulated |

### SVM instructions

- VMRUN: rAX (32 bits unless L1 is in 64-bit mode) must be 4 KiB aligned
  and in L1 RAM, else #GP. L0 saves L1's state, then makes the APM's
  consistency checks on VMCB12: EFER.SVME, CR0.CD/NW, CR0/CR3/CR4/EFER
  reserved bits, DR6/DR7 upper halves, long-mode combinations (EFER.LME
  with CR0.PG needs CR4.PAE and CR0.PE, CS.L with CS.D is illegal), the
  VMRUN intercept, ASID 0, IOPM/MSRPM and nested CR3 below the physical
  width, SEV/SEV-ES not requested, and an illegal EVENTINJ type or
  vector. A failed check writes
  VMEXIT_INVALID (-1) in VMCB12 and continues L1 after VMRUN; the log names
  the check. Nested paging from an L1 that is not in long mode is refused
  the same way.
- VMLOAD/VMSAVE: FS, GS, TR, LDTR (with hidden state), KernelGsBase, STAR,
  LSTAR, CSTAR, SFMASK and SYSENTER_CS/ESP/EIP, between L1 (or L2) and the
  VMCB at rAX.
- STGI/CLGI set L1's GIF. With GIF clear L0 delivers nothing to L1. VMRUN
  sets it; #VMEXIT clears it.
- INVLPGA invalidates the page in VMCB02's ASID (rCX names L1's ASID, all of
  which share it).
- VMMCALL: L0's hypercall from L1; from L2 it exits to L1 if intercepted,
  else #UD.
- SKINIT raises #UD (not advertised).
- In L2, an SVM instruction L1 intercepts exits to L1; one it does not
  intercept raises #UD in L2 (L2 cannot run an L3), except STGI and CLGI
  with virtual GIF (below).

### VMRUN and #VMEXIT

VMCB02 takes:

- intercepts: CR/DR read and write intercepts from L1 only (L0 needs none
  with nested paging); exceptions and instruction intercepts are L1's OR
  L0's, plus I/O and MSR always (L0 decides per port and MSR);
- an I/O permission map of L0's (all ports); an MSR permission map merged
  from L1's MSRPM and L0's (an MSR is passed through only when both pass
  it);
- TSC offset: L0's plus L1's;
- V_TPR, V_IRQ, V_INTR_PRIO/VECTOR, V_IGN_TPR from VMCB12, with
  V_INTR_MASKING set (L1's interrupts never reach L2 directly);
- EVENTINJ from VMCB12; guest state from VMCB12, EFER.SVME forced on; PAT
  from VMCB12 when L1 uses nested paging, else L1's.

Each L2 exit goes to L1 when L1 asked for it: the CR/DR/exception bitmaps,
the instruction intercepts, L1's IOPM (every byte of the access) and
MSRPM, #NPF when L1 uses nested paging, and VMRUN always. Physical
interrupts, NMI, SMI and INIT stay with L0. Everything else L0 handles on
VMCB02 and resumes L2, re-injecting an event whose delivery the exit
interrupted.

A #VMEXIT writes EXITCODE, EXITINFO1/2, EXITINTINFO, the interrupt shadow,
NRIP (when offered), the instruction bytes (decode assists), V_TPR/V_IRQ,
V_GIF and L2's state into VMCB12, then restores L1 from what VMRUN saved,
with CPL 0, DR7 0x400 and GIF clear, as the APM describes.

Events:

- From L1 to L2: EVENTINJ. If its delivery causes an exit, EXITINTINFO
  carries it to L1 (or back to L2 when L0 handles that exit).
- From L0 to L2: an exception L0 raises while L2 runs (for example #GP from
  an MSR L0 refuses) becomes a #VMEXIT to L1 when L1 intercepts the vector,
  with the error code in EXITINFO1 and CR2 in EXITINFO2 for #PF.
- L1's own interrupts while L2 runs: when L1 intercepts INTR (the normal
  setup) the next entry is a #VMEXIT(INTR) to L1, which takes the interrupt
  after STGI. Without the intercept L0 delivers it at L2 exit.

### Decode assists

With decode assists (AMD APM vol. 2, "Decode Assists") an exit gives L1 what it would otherwise
decode from the L2 instruction itself. When L0's processor has them the
processor's information in VMCB02 is passed on. Otherwise (QEMU TCG, and
KVM, which does not offer them to its guests) L0 reads up to 15 bytes at
L2's CS:RIP, through L2's paging (32-bit, PAE or long mode) and NPT12, and
decodes them as the exit is reflected:

| Exit | EXITINFO1 / bytes |
|------|-------------------|
| CR read/write, CR0 selective write | bit 63 set for MOV CRx with the GPR in bits 3:0 (REX.B included); 0 for CLTS, LMSW, SMSW |
| DR read/write | bit 63 and the GPR |
| INTn | the vector |
| INVLPG | the linear address of the operand: ModRM/SIB, 16/32/64-bit addressing, RIP-relative, segment overrides and bases (FS/GS only in 64-bit mode) |
| INVLPGA | rAX, at the address size |
| #PF intercept, #NPF | number of bytes fetched and the bytes, none for a fault on an instruction fetch |

Bytes that do not decode as the instruction of that exit (the guest
changed its code or paging on another vCPU) leave EXITINFO1 as the
processor gave it, and are logged.

### Virtual GIF

With V_GIF_ENABLE in VMCB12, STGI and CLGI that L2 runs and L1 does not
intercept set and clear VMCB12's V_GIF instead of raising #UD, with the
same checks as in L1 (#UD without EFER.SVME or outside protected mode, #GP
above CPL 0). While V_GIF is clear L2 takes no virtual interrupt: L0
keeps VMCB12's V_IRQ out of VMCB02 until STGI, and writes it and V_GIF
back on #VMEXIT. VMCB02 does not use the processor's own vGIF, so it
works the same on hosts without it. Physical interrupts and L1's EVENTINJ
are not affected, as on the processor.

### Virtual VMLOAD/VMSAVE

With the enable bit in VMCB12 (offset 0B8h bit 1) and nested paging on,
VMLOAD and VMSAVE that L2 runs and L1 does not intercept move the state
between L2 and an L2 address instead of exiting to L1 or raising #UD. L0
checks them as in L1 (#UD, #GP above CPL 0 or for a misaligned or too
high rAX), translates rAX through NPT12 (accessed and, for VMSAVE, dirty
bits set there) and does the copy on VMCB02. A fault in NPT12 is a #NPF
to L1 at that address. A save area outside L1 RAM raises #GP (L0 does
not emulate it as MMIO). Without nested paging in VMCB12 the bit is
ignored, as on the processor.

### Virtual NMI

With V_NMI_ENABLE in VMCB12, L1 makes an NMI pending for L2 with V_NMI.
L2 takes it when V_NMI_MASK is clear and V_GIF set: L0 injects it through
VMCB02's EVENTINJ and sets the mask; an NMI L1 injects itself with
EVENTINJ sets it too. While the mask is set L0 intercepts L2's IRET, and
the mask ends once L2 has run past that IRET (its RIP moved). An NMI that
waits for that IRET is taken right after it: L0 single-steps the IRET
(TF set, #DB intercepted, L2's DR6 kept). V_NMI and V_NMI_MASK go back to
VMCB12 on #VMEXIT. Limits of the emulation:

- An NMI blocked by another event L0 is injecting, or by an interrupt
  shadow, is taken at L2's next exit, not after the next instruction.
- An IRET that faults ends the mask too (RIP moved), as KVM does without
  vNMI.
- When L2 single-steps itself across that IRET, L0 does not step it; the
  waiting NMI is taken at the next exit.

### Nested paging

NPT02 is built on demand from #NPF exits: L0 walks NPT12 (4-level, 4 KiB,
2 MiB and 1 GiB pages, reserved bits, NX, user bit on every level as the
APM requires) for the L2 address and sets its accessed and dirty bits.

- Not present or a permission fault in NPT12: #NPF to L1, with the APM's
  EXITINFO1 bits (present, write, user, reserved, fetch, final/table walk)
  and the L2 address in EXITINFO2.
- An L1 address in RAM: a 4 KiB page in NPT02, writable only once written
  or already dirty in NPT12 (so dirty bits stay exact), no-execute when
  NPT12 forbids it.
- An L1 address outside RAM: L0's MMIO emulation, so L2 reaches L0's
  devices through L1's NPT12.

Any non-zero TLB_CONTROL, a new nested CR3 or a change of NP enable
flushes VMCB02's ASID and drops NPT02 (NPT12 may have changed); an ASID
change flushes only. INVLPGA flushes one page.
Without nested paging in L1, L2 runs on L1's NPT01.

### SMP L1

Each vCPU has its own nested state: EFER.SVME, VM_CR, VM_HSAVE_PA, GIF,
VMCB02, NPT02, MSR permission map and ASID. A VMCB12 is read at VMRUN and
written at #VMEXIT, so nothing is cached across vCPUs. The booted
hypervisor runs one physical CPU, so the vCPUs take turns (Test 16
alternates them exit by exit).

### Not emulated

LBR virtualization, pause filtering, TSC ratio, the SVM lock key, AVIC,
GMET (all reported absent in CPUID), SKINIT, L1's VM_HSAVE_PA page as a
store (L0 keeps the host state itself), a third level (SVM instructions
in L2 that L1 does not intercept raise #UD, except STGI/CLGI on virtual
GIF and VMLOAD/VMSAVE when virtualized), nested paging for an L1 outside
long mode, and VMCB clean bits as a cache (VMCB02 is always rebuilt).

### Testing

- `tests/unit/test_svm_nested.c` (host, 408 checks): CPUID and the SVM
  MSRs, instruction prechecks, EVENTINJ validity, every VMRUN consistency
  check, the VMCB02 build, exit routing through IOPM and MSRPM, the flush
  decision, the #VMEXIT record and host load, VMLOAD/VMSAVE, the NPT12
  walk with A/D bits and #NPF EXITINFO1, the decode-assist decoder (MOV
  CR/DR with REX and LOCK, CLTS/LMSW/SMSW, INTn, INVLPG in 16-, 32- and
  64-bit addressing, INVLPGA, cut and mismatched bytes), virtual GIF,
  virtual VMLOAD/VMSAVE, vNMI (injection, the IRET intercept and step,
  blocking by V_GIF, events and shadows; the VMCB bit positions), and
  the MSR passthrough list.
- Boot self-tests (`boot/common/svm_nested_guest.asm`, required in CI):
  - Test 15: a 64-bit L1 hypervisor checks CPUID, EFER.SVME, VM_CR,
    VM_HSAVE_PA and the #UD/#GP rules, gets VMEXIT_INVALID for four illegal
    VMCB12s, uses VMSAVE/VMLOAD and INVLPGA, then runs a 32-bit L2 (paging
    on, one 4 MiB identity page) on NPT12 that takes, in order: CPUID, OUT through L1's IOPM, RDMSR through
    L1's MSRPM, a #GP from L0 that L1 intercepts, #NPF for an unmapped page,
    a remap with TLB_CONTROL, an injected interrupt whose delivery faults
    (EXITINTINFO), V_IRQ held by V_TPR and then taken, #UD, VMLOAD and
    VMRUN in L2, and MMIO to L0's test device through NPT12. Exits L1 does
    not intercept (port 0x80, APIC_BASE, INT3) stay with L0 or L2. Then
    decode assists (MOV CR3, MOV from CR0, SMSW, MOV DR7, INT 0x42, INVLPG
    with SIB and displacement, and the instruction bytes of a #PF and a
    #NPF), virtual GIF (L2's CLGI holds a V_IRQ until its STGI), virtual
    VMSAVE/VMLOAD of KernelGsBase at an L2 address (one faulting in NPT12
    first), and vNMI: an NMI made pending while L2's handler runs waits
    for the handler's IRET, then runs it again, never nested.
  - Test 16: one L1 on two vCPUs at once, each with its own VMCB12, hsave
    and ASID, alternated exit by exit for 24 VMRUN/#VMEXIT rounds each.
- They run under QEMU's emulated SVM (TCG, `-cpu qemu64,+svm,+npt`) on
  every CI run (`security.yml`, job `boot-smoke`, 256M/1G/6G), and on real
  AMD-V under KVM (job `kvm-hw`) when the runner is an AMD machine: QEMU
  with `-enable-kvm -cpu host` through the runner's KVM nesting, which is
  real hardware under KVM and the cloud's hypervisor, not bare metal. On an
  Intel runner the job logs a notice that the SVM checks did not run.
- QEMU's TCG applies no nested translation to a guest with paging off
  (CR0.PG clear): such an L2 would run on L0's physical memory there, so
  Test 15's L2 has paging on. Real AMD-V translates both.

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
