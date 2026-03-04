# Device Specification

## Overview

QuantaVirt emulates a range of standard hardware devices for guest VMs and
supports PCI/PCIe passthrough for direct device assignment. This document
specifies the supported devices, emulation details, and configuration.

## Supported Devices

| Device Type      | Model              | Emulation Type  | Purpose              |
|------------------|--------------------|-----------------|----------------------|
| Serial port      | 16550A UART        | Full emulation  | Console, debug       |
| Interrupt ctrl   | Local APIC + IOAPIC| Full emulation  | Interrupt delivery   |
| Timer            | HPET, PIT, LAPIC   | Full emulation  | Timekeeping          |
| RTC              | MC146818           | Full emulation  | Real-time clock      |
| PCI host bridge  | i440FX / Q35       | Full emulation  | PCI bus root         |
| VGA              | Bochs VBE          | Full emulation  | Display output       |
| Block (IDE)      | PIIX4 IDE          | Full emulation  | Legacy disk          |
| Block (AHCI)     | ICH9 AHCI          | Full emulation  | SATA disk            |
| Block (VirtIO)   | VirtIO-blk         | Paravirtual     | High-perf disk       |
| Block (NVMe)     | NVMe 1.4           | Full emulation  | NVMe disk            |
| Network          | e1000              | Full emulation  | Compatibility NIC    |
| Network          | rtl8139            | Full emulation  | Legacy NIC           |
| Network (VirtIO) | VirtIO-net         | Paravirtual     | High-perf NIC        |
| USB controller   | xHCI (USB 3.0)     | Full emulation  | USB device host      |
| USB device       | USB tablet/keyboard| Full emulation  | Input devices        |
| Console (VirtIO) | VirtIO-console     | Paravirtual     | Guest serial console |
| RNG (VirtIO)     | VirtIO-rng         | Paravirtual     | Guest entropy        |
| Balloon (VirtIO) | VirtIO-balloon     | Paravirtual     | Memory management    |
| PQC accelerator  | QUAC100            | Passthrough     | PQC crypto offload   |
| GPU              | (passthrough only) | Passthrough     | Graphics, compute    |

## PCI Configuration Space Layout

QuantaVirt presents a standard PCI Type 0 configuration header for each
emulated device.

| Offset | Size | Field                  | Description                     |
|--------|------|------------------------|---------------------------------|
| 0x00   | 2    | Vendor ID              | Device vendor identifier        |
| 0x02   | 2    | Device ID              | Device identifier               |
| 0x04   | 2    | Command                | I/O, memory, bus master enables |
| 0x06   | 2    | Status                 | Device status flags             |
| 0x08   | 1    | Revision ID            | Device revision                 |
| 0x09   | 3    | Class Code             | Device class/subclass/prog IF   |
| 0x0C   | 1    | Cache Line Size        | System cache line size          |
| 0x0D   | 1    | Latency Timer          | PCI latency timer               |
| 0x0E   | 1    | Header Type            | 0x00 for endpoint devices       |
| 0x10   | 24   | BAR 0-5                | Base Address Registers          |
| 0x2C   | 2    | Subsystem Vendor ID    | Subsystem vendor                |
| 0x2E   | 2    | Subsystem ID           | Subsystem identifier            |
| 0x34   | 1    | Capabilities Pointer   | First capability offset         |
| 0x3C   | 1    | Interrupt Line         | IRQ line                        |
| 0x3D   | 1    | Interrupt Pin          | Interrupt pin (INTA-INTD)       |

### PCI Capabilities Emulated

| Capability    | ID   | Description                                |
|---------------|------|--------------------------------------------|
| MSI           | 0x05 | Message Signaled Interrupts                |
| MSI-X         | 0x11 | Extended Message Signaled Interrupts       |
| PCIe          | 0x10 | PCI Express capability                     |
| Power Mgmt    | 0x01 | PCI Power Management                      |
| Vendor-specific| 0x09| QUAC100 vendor extensions                  |

## VirtIO Device Types

VirtIO devices follow the VirtIO 1.2 specification. Each device uses MMIO
or PCI transport.

| VirtIO Type ID | Device           | Virtqueues | Description            |
|----------------|------------------|------------|------------------------|
| 1              | Network          | 3+         | RX, TX, control        |
| 2              | Block            | 1+         | Request queue           |
| 3              | Console          | 2+         | RX, TX per port        |
| 4              | Entropy source   | 1          | Random data request    |
| 5              | Memory balloon   | 3          | Inflate, deflate, stats|
| 16             | GPU              | 2          | Control, cursor        |
| 26             | Filesystem       | 1+         | Request queue           |

### VirtIO Feature Negotiation

Each VirtIO device advertises feature bits. The guest driver negotiates
features during initialization:

1. Device presents available features in `device_feature` register.
2. Guest writes accepted features to `driver_feature` register.
3. Guest sets `FEATURES_OK` status bit.
4. Device validates the feature combination.

## ACPI Table Formats

QuantaVirt generates the following ACPI tables for the guest:

| Table | Description                          | Generated By        |
|-------|--------------------------------------|---------------------|
| RSDP  | Root System Description Pointer      | Firmware builder    |
| RSDT  | Root System Description Table        | Firmware builder    |
| XSDT  | Extended SDT (64-bit pointers)       | Firmware builder    |
| FADT  | Fixed ACPI Description Table         | Platform setup      |
| MADT  | Multiple APIC Description Table      | VCPU/APIC config    |
| DSDT  | Differentiated System Description    | Device enumeration  |
| SSDT  | Secondary SDT (PCI hotplug, etc.)    | Device model        |
| MCFG  | PCI Express ECAM configuration       | PCI subsystem       |
| SRAT  | System Resource Affinity Table       | NUMA topology       |
| SLIT  | System Locality Information Table    | NUMA distances      |
| HPET  | High Precision Event Timer table     | Timer subsystem     |

### MADT Structure

The MADT describes the interrupt controller topology for the guest:

| Entry Type         | ID   | Content                                |
|--------------------|------|----------------------------------------|
| Local APIC         | 0x00 | One per VCPU, APIC ID and flags       |
| I/O APIC           | 0x01 | I/O APIC base address and GSI base    |
| Interrupt Override  | 0x02 | IRQ source overrides (ISA to GSI)     |
| Local APIC NMI     | 0x04 | NMI wiring for each VCPU             |
| x2APIC             | 0x09 | Extended APIC entries (>255 VCPUs)    |

## Device Passthrough Requirements

| Requirement            | Description                                    |
|------------------------|------------------------------------------------|
| IOMMU enabled          | VT-d / AMD-Vi / SMMU must be active           |
| IOMMU group isolation  | All devices in the group must be assigned      |
| Driver unbinding       | Host driver must be unbound (bind to vfio-pci) |
| Interrupt remapping    | Required for MSI/MSI-X passthrough             |
| ACS support            | PCIe Access Control Services for isolation     |
| No active users        | Device must not be in use by the host          |

### IOMMU Group Assignment

```bash
# List IOMMU groups
quantavirt system iommu-groups

# Example output:
# Group 0: 0000:00:00.0 Host bridge
# Group 1: 0000:00:02.0 VGA
# Group 12: 0000:03:00.0 Network controller
# Group 15: 0000:81:00.0 QUAC100 PQC Accelerator
```

All devices in an IOMMU group must be assigned to the same VM or remain
on the host. Partial group assignment is not supported due to hardware
isolation constraints.

## Further Reading

- [Virtualization Architecture](../architecture/virtualization.md)
- [VM Specification](vm_spec.md)
- [Storage Guide](../admin_guide/storage.md)
