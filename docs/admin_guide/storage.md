# Storage Guide

## Overview

QuantaVirt supports multiple disk image formats and storage backends. VMs can
use emulated block devices (VirtIO-blk, AHCI/SATA) or passthrough NVMe
devices for maximum performance.

## Disk Image Formats

| Format  | Features                              | Recommended Use        |
|---------|---------------------------------------|------------------------|
| raw     | No overhead, direct block access      | High-performance I/O   |
| qcow2   | Copy-on-write, snapshots, compression | General purpose        |

### Creating Disk Images

```bash
# Create a 50 GiB raw image
quantavirt storage image create --format raw --size 50G \
  --output /var/lib/quantavirt/images/disk.raw

# Create a 50 GiB qcow2 image with lazy allocation
quantavirt storage image create --format qcow2 --size 50G \
  --output /var/lib/quantavirt/images/disk.qcow2

# Convert between formats
quantavirt storage image convert \
  --input /var/lib/quantavirt/images/disk.qcow2 \
  --output /var/lib/quantavirt/images/disk.raw \
  --format raw
```

### Image Information

```bash
quantavirt storage image info /var/lib/quantavirt/images/disk.qcow2
```

Output:
```
Format:      qcow2
Virtual size: 50 GiB
Actual size:  2.3 GiB
Cluster size: 64 KiB
Snapshots:   2
Encrypted:   yes (AES-256-GCM, ML-KEM-768 wrapped key)
```

## Storage Backends

| Backend          | Description                                     |
|------------------|-------------------------------------------------|
| Local file       | Disk images stored on local filesystem           |
| NFS              | Shared storage via NFS mount                    |
| iSCSI            | Block storage via iSCSI target                  |
| Ceph RBD         | Distributed block storage via Ceph              |

Configure the default storage path:

```toml
[storage]
default_path = "/var/lib/quantavirt/images"
```

## NVMe Passthrough

For workloads requiring maximum storage performance, physical NVMe devices
can be passed through directly to VMs using IOMMU.

```bash
# Identify the NVMe device
lspci -nn | grep NVMe
# Example: 0000:04:00.0 Non-Volatile memory controller [0108]: ...

# Unbind from host driver
quantavirt device unbind 0000:04:00.0

# Attach to VM
quantavirt vm device attach <vm-id> \
  --type pci-passthrough \
  --address 0000:04:00.0
```

The guest VM will see the NVMe device as a native PCIe device and can use
its own NVMe driver for full performance.

## VirtIO-blk Configuration

VirtIO-blk is the recommended virtual block device for most workloads. It
provides high performance with lower overhead than full device emulation.

```bash
# Attach a VirtIO-blk disk to a VM
quantavirt vm disk add <vm-id> \
  --path /var/lib/quantavirt/images/data.qcow2 \
  --driver virtio-blk \
  --readonly false
```

### VirtIO-blk Tuning

| Parameter          | Default | Description                          |
|--------------------|---------|--------------------------------------|
| num_queues         | 1       | I/O queues (set to VCPU count)       |
| queue_size         | 256     | Entries per queue                    |
| cache_mode         | writeback | none, writethrough, writeback      |
| discard            | false   | Enable TRIM/UNMAP support            |

Configure in the VM specification:

```json
{
  "disks": [{
    "path": "/var/lib/quantavirt/images/data.qcow2",
    "driver": "virtio-blk",
    "num_queues": 4,
    "queue_size": 512,
    "cache_mode": "writeback",
    "discard": true
  }]
}
```

## Snapshot Management

Snapshots are supported for qcow2 images. They capture the disk state at a
point in time.

```bash
# Create a snapshot
quantavirt vm snapshot create <vm-id> --name "before-upgrade"

# List snapshots
quantavirt vm snapshot list <vm-id>

# Restore a snapshot (VM must be stopped)
quantavirt vm snapshot restore <vm-id> --name "before-upgrade"

# Delete a snapshot
quantavirt vm snapshot delete <vm-id> --name "before-upgrade"
```

### Snapshot Details

| Field         | Description                                    |
|---------------|------------------------------------------------|
| name          | User-defined snapshot name                     |
| created_at    | Timestamp of creation                          |
| vm_state      | Whether VM state (memory) is included          |
| disk_size     | Additional disk space used by the snapshot      |

## I/O Throttling

Limit disk I/O to prevent a single VM from saturating the storage backend.

```bash
quantavirt vm disk throttle <vm-id> --disk <disk-id> \
  --read-iops 5000 \
  --write-iops 3000 \
  --read-bps 200M \
  --write-bps 100M
```

| Parameter    | Description                    | Default    |
|--------------|--------------------------------|------------|
| read-iops    | Max read IOPS                  | Unlimited  |
| write-iops   | Max write IOPS                 | Unlimited  |
| read-bps     | Max read bandwidth             | Unlimited  |
| write-bps    | Max write bandwidth            | Unlimited  |
| burst-iops   | Burst IOPS allowance           | 2x limit   |
| burst-length | Burst duration in seconds      | 5          |

## Further Reading

- [Device Specification](../specifications/device_spec.md)
- [VM Specification](../specifications/vm_spec.md)
- [Troubleshooting](troubleshooting.md)
