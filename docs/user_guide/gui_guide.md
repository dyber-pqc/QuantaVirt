# GUI Guide

## Overview

QuantaVirt includes a desktop management application built with Tauri (Rust
backend) and Svelte (TypeScript frontend). The GUI provides a visual interface
for all common hypervisor management tasks.

## Installation

The GUI is distributed as a standalone desktop application.

```bash
# Debian/Ubuntu
sudo apt install quantavirt-gui

# Fedora/RHEL
sudo dnf install quantavirt-gui

# Or build from source
cd gui
npm install
cargo tauri build
```

Launch the application from your desktop environment or via command line:
```bash
quantavirt-gui
```

## Connecting to a Hypervisor

On first launch, the GUI prompts for connection details:

- **Host**: Hypervisor address (e.g., `https://localhost:8443`)
- **API Token**: Bearer token for authentication
- **TLS CA**: CA certificate for TLS verification (optional for self-signed)

Multiple hypervisors can be saved as named connections for quick switching.

## Dashboard

The dashboard provides an at-a-glance overview of the hypervisor:

- **Host status**: CPU, memory, and storage utilization gauges.
- **VM summary**: Count of running, stopped, and paused VMs.
- **QUAC100 status**: Hardware accelerator health and key store usage.
- **Recent activity**: Timeline of recent VM lifecycle events.
- **Alerts**: Active warnings (high temperature, resource exhaustion).

## VM Management

### VM List View

The VM list displays all virtual machines with sortable columns:

| Column   | Description                              |
|----------|------------------------------------------|
| Name     | VM display name                          |
| State    | Running, stopped, paused, migrating      |
| VCPUs    | Allocated virtual CPUs                   |
| Memory   | Allocated memory                         |
| Uptime   | Time since last start                    |
| Actions  | Start, stop, pause, console, migrate     |

### Creating a VM

1. Click **New VM** in the toolbar.
2. Fill in the VM configuration form:
   - Name, VCPUs, memory.
   - Select or upload a disk image.
   - Choose a network switch and NIC model.
   - Configure PQC settings (algorithm, hardware acceleration).
   - Optionally choose a TPM 2.0: a software TPM, or a TPM of the host.
3. Click **Create** to provision the VM.
4. Click **Start** to boot the VM.

### VM Console

Click the **Console** button on a running VM to open an in-app serial
console. The console supports text input and output, with scrollback
history.

### VM Details Panel

Select a VM to view its detail panel, which shows:

- Configuration (CPU, memory, disks, NICs).
- Performance graphs (CPU usage, memory, disk I/O, network I/O).
- Snapshot list with create/restore/delete actions.
- Event log for the selected VM.

## Crypto Status

The Crypto panel displays:

- **QUAC100 hardware status**: Firmware version, temperature, key slot
  occupancy.
- **Key inventory**: List of managed keys with algorithm, creation date,
  and last rotation.
- **PQC algorithm configuration**: Currently active algorithms for KEM,
  signatures, and root keys.
- **Benchmark results**: Run on-demand benchmarks and view throughput
  charts.

## Monitoring

The Monitoring panel provides real-time charts and historical data:

- **Host metrics**: CPU, memory, disk, and network utilization over time.
- **Per-VM metrics**: Select a VM to view its resource consumption.
- **Migration history**: Timeline of past migrations with downtime and
  duration.
- **Crypto operations**: Operations per second and latency charts.

Charts support configurable time ranges (1 hour, 6 hours, 24 hours, 7 days).

## Settings

The Settings panel allows configuration of:

- **Connection profiles**: Manage saved hypervisor connections.
- **Default VM settings**: Set default VCPUs, memory, network, and PQC
  algorithm for new VMs.
- **Appearance**: Light and dark theme selection.
- **Notifications**: Configure desktop notifications for VM events and
  alerts.
- **Updates**: Check for GUI application updates.

## Keyboard Shortcuts

| Shortcut       | Action                                |
|----------------|---------------------------------------|
| `Ctrl+N`       | Create new VM                         |
| `Ctrl+R`       | Refresh VM list                       |
| `Ctrl+,`       | Open settings                         |
| `Ctrl+K`       | Quick search (VMs, commands)          |
| `Escape`       | Close panel / dialog                  |

## Further Reading

- [CLI Reference](cli_reference.md) -- command-line alternative
- [Quickstart](quickstart.md) -- getting started tutorial
- [Configuration](configuration.md) -- hypervisor settings
