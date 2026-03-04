# VM Configuration Specification

## Overview

Each QuantaVirt virtual machine is defined by a JSON configuration document.
This specification describes the schema, required and optional fields, and
provides annotated examples.

## Configuration Schema

### Top-Level Fields

| Field         | Type     | Required | Default  | Description                  |
|---------------|----------|----------|----------|------------------------------|
| name          | string   | Yes      | --       | Unique VM name (a-z, 0-9, -)|
| vcpus         | integer  | Yes      | --       | Number of virtual CPUs       |
| memory_mib    | integer  | Yes      | --       | Memory in MiB                |
| cpu_topology  | object   | No       | auto     | Socket/core/thread layout    |
| scheduler     | object   | No       | credit   | CPU scheduling policy        |
| disks         | array    | No       | []       | Block device attachments     |
| network       | object   | No       | null     | Network interface config     |
| pqc           | object   | No       | defaults | PQC encryption settings      |
| numa          | object   | No       | auto     | NUMA affinity configuration  |
| devices       | array    | No       | []       | Additional device attachments|
| boot          | object   | No       | disk     | Boot configuration           |
| firmware      | string   | No       | "uefi"   | Firmware type (uefi, bios)   |
| confidential  | object   | No       | null     | Confidential computing       |
| metadata      | object   | No       | {}       | User-defined key-value pairs |

### cpu_topology

| Field    | Type    | Required | Default | Description                    |
|----------|---------|----------|---------|--------------------------------|
| sockets  | integer | No       | 1       | Number of sockets              |
| cores    | integer | No       | vcpus   | Cores per socket               |
| threads  | integer | No       | 1       | Threads per core (1 or 2)      |

Constraint: `sockets * cores * threads` must equal `vcpus`.

### scheduler

| Field     | Type    | Required | Default  | Description                   |
|-----------|---------|----------|----------|-------------------------------|
| type      | string  | No       | "credit" | "credit", "rt", "numa"        |
| weight    | integer | No       | 256      | Credit scheduler weight        |
| cap       | integer | No       | 0        | CPU cap percentage (credit)    |
| period_ms | integer | No       | 10       | RT scheduler period            |
| budget_ms | integer | No       | 5        | RT scheduler budget            |
| priority  | integer | No       | 0        | RT scheduler priority          |
| numa_node | string  | No       | "auto"   | NUMA node or "auto"            |
| strict    | boolean | No       | false    | Strict NUMA pinning            |

### disks (array element)

| Field      | Type    | Required | Default      | Description               |
|------------|---------|----------|--------------|---------------------------|
| path       | string  | Yes      | --           | Path to disk image        |
| format     | string  | No       | "auto"       | "raw", "qcow2", "auto"   |
| driver     | string  | No       | "virtio-blk" | "virtio-blk", "ahci", "nvme"|
| readonly   | boolean | No       | false        | Read-only attachment      |
| boot_index | integer | No       | null         | Boot priority (0 = first) |
| cache_mode | string  | No       | "writeback"  | "none", "writethrough", "writeback"|
| discard    | boolean | No       | false        | Enable TRIM/UNMAP support |
| num_queues | integer | No       | 1            | I/O queues (VirtIO)       |
| throttle   | object  | No       | null         | I/O throttling settings   |

### network

| Field    | Type    | Required | Default      | Description               |
|----------|---------|----------|--------------|---------------------------|
| type     | string  | No       | "nat"        | "nat", "bridge", "isolated"|
| bridge   | string  | No       | null         | Bridge name (bridge type) |
| model    | string  | No       | "virtio-net" | NIC model                 |
| mac      | string  | No       | "auto"       | MAC address or "auto"     |
| vlan     | integer | No       | null         | VLAN tag                  |
| switch   | string  | No       | "default"    | Virtual switch name       |

### pqc

| Field       | Type    | Required | Default      | Description              |
|-------------|---------|----------|--------------|--------------------------|
| algorithm   | string  | No       | "ML-KEM-768" | Key encapsulation algorithm|
| encryption  | boolean | No       | true         | Encrypt VM memory at rest|
| sign_algo   | string  | No       | "ML-DSA-65"  | Signature algorithm      |
| use_quac100 | boolean | No       | true         | Use hardware accelerator |

### confidential

| Field      | Type    | Required | Default | Description                  |
|------------|---------|----------|---------|------------------------------|
| technology | string  | Yes      | --      | "sev-snp", "tdx", "cca"     |
| policy     | object  | No       | default | Technology-specific policy   |

### boot

| Field      | Type    | Required | Default | Description                  |
|------------|---------|----------|---------|------------------------------|
| type       | string  | No       | "disk"  | "disk", "cdrom", "network", "kernel"|
| kernel     | string  | No       | null    | Direct kernel boot path      |
| initrd     | string  | No       | null    | Initrd path (with kernel)    |
| cmdline    | string  | No       | ""      | Kernel command line           |

### devices (array element)

| Field    | Type    | Required | Default | Description                    |
|----------|---------|----------|---------|--------------------------------|
| type     | string  | Yes      | --      | "pci-passthrough", "usb", "serial"|
| address  | string  | No       | null    | PCI BDF address (passthrough)  |
| model    | string  | No       | null    | Device model name              |

## Example Configuration

### Standard Linux VM

```json
{
  "name": "web-server-01",
  "vcpus": 4,
  "memory_mib": 8192,
  "cpu_topology": {
    "sockets": 1,
    "cores": 4,
    "threads": 1
  },
  "scheduler": {
    "type": "credit",
    "weight": 512
  },
  "disks": [
    {
      "path": "/var/lib/quantavirt/images/ubuntu-22.04.qcow2",
      "format": "qcow2",
      "driver": "virtio-blk",
      "boot_index": 0,
      "cache_mode": "writeback"
    },
    {
      "path": "/var/lib/quantavirt/images/data-vol.raw",
      "format": "raw",
      "driver": "virtio-blk",
      "num_queues": 4
    }
  ],
  "network": {
    "type": "bridge",
    "bridge": "qvbr0",
    "model": "virtio-net",
    "mac": "52:54:00:12:34:56"
  },
  "pqc": {
    "algorithm": "ML-KEM-768",
    "encryption": true,
    "sign_algo": "ML-DSA-65",
    "use_quac100": true
  },
  "firmware": "uefi",
  "metadata": {
    "environment": "production",
    "team": "platform"
  }
}
```

### Confidential VM with SEV-SNP

```json
{
  "name": "secure-enclave-01",
  "vcpus": 2,
  "memory_mib": 4096,
  "disks": [
    {
      "path": "/var/lib/quantavirt/images/secure.qcow2",
      "format": "qcow2"
    }
  ],
  "confidential": {
    "technology": "sev-snp",
    "policy": {
      "min_firmware_version": "1.55",
      "debug_allowed": false,
      "migration_allowed": false
    }
  },
  "pqc": {
    "algorithm": "ML-KEM-1024",
    "encryption": true
  }
}
```

### Real-Time VM with NUMA Pinning

```json
{
  "name": "rt-control-01",
  "vcpus": 2,
  "memory_mib": 2048,
  "scheduler": {
    "type": "rt",
    "period_ms": 10,
    "budget_ms": 8,
    "priority": 50
  },
  "numa": {
    "node": 0,
    "strict": true
  },
  "disks": [
    {
      "path": "/var/lib/quantavirt/images/rtos.raw",
      "format": "raw",
      "driver": "virtio-blk"
    }
  ],
  "boot": {
    "type": "kernel",
    "kernel": "/var/lib/quantavirt/kernels/rt-kernel",
    "cmdline": "console=ttyS0 isolcpus=0-1"
  }
}
```

## Validation

Validate a configuration file before creating a VM:

```bash
quantavirt vm validate --config vm-config.json
```

The validator checks:
- Required fields are present with correct types.
- CPU topology constraint (`sockets * cores * threads == vcpus`).
- Disk image paths exist and are readable.
- Network switch exists.
- PQC algorithm names are valid.
- Confidential computing hardware is available.

## Further Reading

- [Virtualization Architecture](../architecture/virtualization.md)
- [Device Specification](device_spec.md)
- [CLI Reference](../user_guide/cli_reference.md)
