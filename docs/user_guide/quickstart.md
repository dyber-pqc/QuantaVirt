# Quickstart Guide

Get a VM running on QuantaVirt in 5 minutes.

## Prerequisites

- QuantaVirt installed and running (see [Installation](installation.md))
- A disk image (e.g., Ubuntu cloud image)
- An API token created during initial setup

## Step 1: Verify QuantaVirt is Running

```bash
quantavirt system status
```

Expected output:
```
QuantaVirt Hypervisor v1.0.0
Status:     running
Uptime:     2h 15m
VMs:        0 running / 0 total
QUAC100:    online
CPU:        Intel Xeon 8490H (VMX enabled)
Memory:     128 GiB total / 126 GiB available
```

## Step 2: Download a Disk Image

```bash
# Download an Ubuntu cloud image
curl -L -o /var/lib/quantavirt/images/ubuntu-22.04.qcow2 \
  https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img
```

## Step 3: Create a VM

```bash
quantavirt vm create \
  --name my-first-vm \
  --vcpus 2 \
  --memory 2048 \
  --disk /var/lib/quantavirt/images/ubuntu-22.04.qcow2 \
  --network nat
```

Output:
```
VM created: vm-a1b2c3d4
  Name:     my-first-vm
  VCPUs:    2
  Memory:   2048 MiB
  State:    created
```

## Step 4: Start the VM

```bash
quantavirt vm start my-first-vm
```

Output:
```
VM 'my-first-vm' started
  State:    running
  Console:  quantavirt vm console my-first-vm
```

## Step 5: Connect to the Console

```bash
quantavirt vm console my-first-vm
```

This opens a serial console to the VM. You will see the guest boot log and
eventually a login prompt. Press `Ctrl+]` to disconnect from the console
without stopping the VM.

## Step 6: Check VM Status

```bash
quantavirt vm list
```

Output:
```
ID            NAME           STATE    VCPUS  MEMORY   UPTIME
vm-a1b2c3d4   my-first-vm    running  2      2048 MiB 3m 22s
```

## Step 7: Stop the VM

```bash
quantavirt vm stop my-first-vm
```

To force-stop an unresponsive VM:
```bash
quantavirt vm stop my-first-vm --force
```

## What's Next

- [CLI Reference](cli_reference.md) -- full command reference
- [Configuration](configuration.md) -- customize VM and system settings
- [GUI Guide](gui_guide.md) -- manage VMs with the graphical interface
- [Networking](../admin_guide/networking.md) -- configure VM networking
- [Storage](../admin_guide/storage.md) -- disk image management
