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
cd tools/quantavirt-gui
npm ci
npx tauri build
```

Launch the application from your desktop environment or via command line:
```bash
quantavirt-gui
```

## Connecting to QuantaCenter

The app manages hosts and VMs through QuantaCenter. Its login page asks for:

- **Server**: QuantaCenter's address, `https://localhost:8443` at first. A
  bare name or IP address means HTTPS on port 8443. Plain `http://` is
  accepted only for this computer, because it would show your password to the
  network.
- **Username** and **Password**: a QuantaCenter user. For the first login see
  [Quick Start](../QUICK_START.md#3-access-the-management-gui).

The app remembers the address and keeps you logged in until the login expires
(24 hours by default), you log out, or you change the address, here or under
**Settings**.

### Trusting the server's certificate

QuantaCenter usually has a self-signed certificate. The first time you sign in,
the app shows the certificate's SHA-256 fingerprint and does not send your
password yet. Compare it with the one QuantaCenter logs when it starts:

```bash
journalctl -u quantacenterd | grep "certificate SHA-256 fingerprint"
```

If they match, choose **It matches: trust this certificate and sign in**. From
then on the app accepts only that certificate for that address. If it changes,
the app refuses to connect and says so: either QuantaCenter's certificate was
replaced, or someone is impersonating it. Certificates from a public CA are
accepted without asking. For one from a private CA, trust its fingerprint as
above, and again after each renewal.

Connections use TLS 1.3 with the X25519MLKEM768 key exchange, like the CLI's.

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

Select a running VM and click **Console** to see its screen and use its
keyboard and mouse. You need the operator role for the VM.

- The screen is scaled to the window. All keys go to the VM, Escape included;
  the buttons above the screen are the app's own.
- **Ctrl+Alt+Del** sends that key combination, which your own computer would
  otherwise catch.
- **Close** ends the connection; the VM keeps running. If the connection
  breaks or the VM stops, the console says so and offers **Reconnect**.

The connection goes through QuantaCenter to the VM's host. In the desktop app
it uses the same TLS and trusted certificate as everything else, and opens no
port on your computer. The web GUI has the same console; each connection there
is authorized by a ticket that works once, within 30 seconds.

### VM Details Panel

Select a VM to view its detail panel, which shows:

- Configuration (CPU, memory, disks, NICs).
- Performance graphs (CPU usage, memory, disk I/O, network I/O).
- Snapshot list with create/restore/delete actions.
- Event log for the selected VM.

## Images

### Uploading an ISO

1. Open **Images** and click **Upload ISO**.
2. Choose the file and, if you like, another name for it.
3. Click **Upload**. You need the operator role.

You can look at other panels meanwhile; **Images** shows the progress and has
**Cancel upload**. Closing the app, reloading it or logging out also cancels
it. An upload that did not finish leaves nothing on the server.

QuantaCenter keeps uploaded ISOs in `/var/lib/quantavirt/images` on its own
machine, and **Create VM** lists them under **ISO Image**. A host can only use
one if it sees the same file at the same path: either it is the same machine,
or the directory is on [storage they share](../admin_guide/cluster_ha.md).

Deleting an image removes it from the list, not the file from that directory.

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

- **Server URL**: QuantaCenter's address. Changing it logs you out.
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
