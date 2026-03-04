# Memory Architecture

## Overview

QuantaVirt manages physical memory using a combination of a buddy allocator
for large allocations, a SLAB allocator for fixed-size kernel objects, and
NUMA-aware policies to optimize locality. Guest memory is mapped through
EPT (Intel) or NPT (AMD) second-level page tables.

## Physical Memory Allocator

### Buddy Allocator

The buddy allocator manages free physical pages in power-of-two blocks
(orders 0 through 10, covering 4 KiB to 4 MiB).

```
  Order 0:  4 KiB   (single page)
  Order 1:  8 KiB   (2 pages)
  Order 2:  16 KiB  (4 pages)
  ...
  Order 9:  2 MiB   (512 pages, large page)
  Order 10: 4 MiB   (1024 pages)
```

**Allocation**: Find the smallest free block that satisfies the request. If
the block is larger than needed, split it recursively and place the unused
buddy on the appropriate free list.

**Deallocation**: Free the block and attempt to coalesce with its buddy. If
the buddy is also free, merge them into a larger block and repeat upward.

### SLAB Allocator

The SLAB allocator provides efficient allocation of frequently used fixed-size
objects (VCPU structures, page table entries, device state blocks).

| SLAB Cache Name    | Object Size | Objects/Slab | Purpose                  |
|--------------------|-------------|--------------|--------------------------|
| vcpu_cache         | 4,096 bytes | 8            | VCPU state structures    |
| pte_cache          | 64 bytes    | 512          | Page table entries       |
| device_cache       | 2,048 bytes | 16           | Device model state       |
| migration_cache    | 8,192 bytes | 4            | Migration page buffers   |
| crypto_ctx_cache   | 1,024 bytes | 32           | PQC operation contexts   |

### NUMA Topology

On multi-socket systems, memory is partitioned by NUMA node. Each node
maintains its own buddy allocator free lists.

```
  +------------------+      +------------------+
  | NUMA Node 0      |      | NUMA Node 1      |
  | +------+ +-----+ |      | +------+ +-----+ |
  | | CPUs | | RAM  | |      | | CPUs | | RAM  | |
  | | 0-23 | | 64G | |      | | 24-47| | 64G | |
  | +------+ +-----+ |      | +------+ +-----+ |
  +--------+---------+      +--------+---------+
           |                          |
           +---- QPI / UPI link ------+
```

**NUMA allocation policy**:
- **Local-first**: Allocate from the VCPU's home node. Fall back to remote
  nodes only if the local node is exhausted.
- **Interleave**: Spread allocations across nodes (used for shared hypervisor
  data structures).
- **Strict**: Fail the allocation rather than use a remote node.

## Guest Memory Slots

Each VM's memory is organized as a set of memory slots, each mapping a range
of guest physical addresses to host physical pages.

| Slot Field     | Description                                          |
|----------------|------------------------------------------------------|
| base_gpa       | Starting guest physical address                      |
| size           | Size of the memory region in bytes                   |
| host_vaddr     | Host virtual address of the backing memory           |
| flags          | Read-only, log-dirty, no-exec, encrypted             |
| numa_node      | Preferred NUMA node for backing pages                |

Slots are registered with the EPT/NPT subsystem at VM creation and can be
modified at runtime (e.g., for memory hotplug or balloon operations).

## EPT / NPT Configuration

### EPT (Intel)

EPT uses a 4-level page table (PML4 -> PDPT -> PD -> PT) to translate guest
physical addresses to host physical addresses.

| EPT Level | Entry Maps  | Large Page Support |
|-----------|-------------|---------------------|
| PML4      | 512 GiB     | No                  |
| PDPT      | 1 GiB       | Yes (1 GiB pages)  |
| PD        | 2 MiB       | Yes (2 MiB pages)  |
| PT        | 4 KiB       | N/A (leaf)         |

### NPT (AMD)

NPT uses the same 4-level structure as the standard x86-64 page tables,
mapping guest physical to host physical addresses. Large page support
mirrors EPT.

**Optimization**: QuantaVirt uses 2 MiB large pages for the majority of guest
RAM to reduce TLB pressure. 1 GiB pages are used when the guest memory slot
is aligned and large enough.

## Dirty Page Tracking

Dirty page tracking is essential for live migration and snapshot operations.

**Hardware-assisted (Intel PML)**:
Intel Page Modification Logging writes dirty GPA entries to a PML log buffer
automatically on each EPT modification. The hypervisor drains the PML buffer
periodically.

**Software-based fallback**:
EPT/NPT entries are marked read-only. Write faults trigger a VM exit; the
hypervisor records the dirty page and re-enables write access.

| Method         | Overhead   | Granularity | Platform        |
|----------------|------------|-------------|-----------------|
| Intel PML      | Very low   | 4 KiB      | Intel (Broadwell+)|
| Software dirty | Moderate   | 4 KiB      | All platforms   |

## MMIO Regions

Memory-mapped I/O regions are handled by trapping EPT/NPT violations in
specific guest physical address ranges and routing the access to the
appropriate device model.

| MMIO Region          | GPA Range                 | Device             |
|----------------------|---------------------------|--------------------|
| Local APIC           | 0xFEE00000 - 0xFEE00FFF  | APIC emulation     |
| IOAPIC               | 0xFEC00000 - 0xFEC00FFF  | IOAPIC emulation   |
| PCI config (ECAM)    | 0xE0000000 - 0xEFFFFFFF  | PCI configuration  |
| VirtIO MMIO          | Per-device assignment     | VirtIO backends    |
| QUAC100 BAR          | PCI BAR mapped            | QUAC100 passthrough|

## Secure Memory for Cryptography

Cryptographic key material requires special memory protections.

| Protection           | Mechanism                                        |
|----------------------|--------------------------------------------------|
| No swapping          | Pages pinned (mlock equivalent)                  |
| No core dumps        | Excluded from crash dump regions                 |
| Access control       | EPT/NPT entries restrict to PQC engine only     |
| Zeroization          | Constant-time zeroing on deallocation            |
| Cache isolation      | Cache line flush after use (CLFLUSH/DC CIVAC)    |

Secure memory is allocated from a dedicated pool sized at boot (default:
16 MiB). The pool is partitioned per NUMA node when available.

## Further Reading

- [Virtualization Architecture](virtualization.md)
- [Security Architecture](security.md)
- [Migration Specification](../specifications/migration_spec.md)
