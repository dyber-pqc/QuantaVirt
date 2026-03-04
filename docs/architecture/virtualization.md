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
