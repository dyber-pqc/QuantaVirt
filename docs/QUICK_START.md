# QuantaVirt Quick Start Guide

Get a QuantaVirt cluster running in under 10 minutes.

## System Requirements

### Hardware
- **CPU**: x86_64 with VT-x/AMD-V (Intel VMX or AMD SVM)
- **RAM**: 4 GB minimum (8 GB recommended for management server)
- **Disk**: 20 GB free for QuantaVirt + storage for VM images
- **Optional**: QUAC100 PCIe card for hardware PQC acceleration

### Supported Operating Systems
- Ubuntu 22.04 / 24.04 LTS
- RHEL 8 / 9, CentOS Stream 9, Rocky Linux 9
- SUSE Linux Enterprise Server 15 SP5+
- Windows Server 2022 (management server only)

### Prerequisites
- Root / administrator access
- Network connectivity for package downloads
- KVM kernel module loaded (`modprobe kvm_intel` or `modprobe kvm_amd`)

---

## 1. Install QuantaVirt

### Linux (one-line install)

```bash
curl -fsSL https://get.dyber.org/quantavirt | sudo bash
```

To specify a version or skip optional steps:

```bash
sudo bash install.sh --version 1.2.0 --skip-db
```

The installer verifies the release's Sigstore signature and needs
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
installed; without it, it stops. Install cosign first, or pass
`--no-signature-check` to install without verifying.

### RPM-based distributions

```bash
sudo dnf install quantavirt-cli quantavirt-server quantavirt-agent
```

### Windows (MSI)

Download `quantavirt-1.2.0.msi` from the
[releases page](https://github.com/dyber-pqc/quantavirt/releases) and
run the installer. Select the features you need (Core, Management, Tools).

---

## 2. Initial Setup

### Verify services are running

```bash
systemctl status quantacenterd
systemctl status quantavirt-agent
```

### Check the configuration

The installer generates a default config at `/etc/quantavirt/quantacenter.toml`.
Review and adjust database URL, bind address, and TLS settings as needed.

### Set up the database

QuantaCenter uses SQLite by default. For production clusters, switch to
PostgreSQL:

```bash
# Install PostgreSQL
sudo apt install postgresql

# Create database and user
sudo -u postgres createuser quantavirt
sudo -u postgres createdb -O quantavirt quantavirt

# Update /etc/quantavirt/quantacenter.toml:
#   [database]
#   url = "postgres://quantavirt@localhost/quantavirt"

sudo systemctl restart quantacenterd
```

### TLS certificates

The installer generates a self-signed certificate. For production, replace
with certificates from your CA:

```bash
sudo cp your-cert.pem /etc/quantavirt/tls/server.crt
sudo cp your-key.pem  /etc/quantavirt/tls/server.key
sudo chown quantavirt:quantavirt /etc/quantavirt/tls/server.*
sudo systemctl restart quantacenterd
```

---

## 3. Access the Management GUI

Open your browser and navigate to:

```
https://<server-ip>:8443
```

Log in as `admin`. On its first start QuantaCenter creates that user with a
random password and writes it to `initial-admin-password` in its working
directory (`/var/lib/quantavirt` under the systemd unit), readable only by
the service account; it is never written to the log:

```bash
sudo cat /var/lib/quantavirt/initial-admin-password
```

**Change the password immediately** after first login, then delete the file.
After five failed logins a username is locked for 30 seconds, doubling with
each further failure up to 15 minutes.

```bash
quantavirt user passwd admin
```

---

## 4. Register a Host

Register the local machine as a hypervisor host:

```bash
quantavirt host add \
  --name "host-01" \
  --address "https://192.168.1.100:9443"
```

Or via the GUI: navigate to **Hosts > Add Host** and fill in the details.

Verify the host is online:

```bash
quantavirt host list
```

---

## 5. Create Your First VM

### Via CLI

```bash
quantavirt vm create \
  --name "test-vm" \
  --vcpus 2 \
  --memory 2048 \
  --disk 20G
```

### Via GUI

1. Navigate to **Virtual Machines > Create VM**
2. Enter a name, select vCPU count and memory
3. Configure storage (create a new disk or attach existing)
4. Click **Create**

---

## 6. Boot an ISO

Attach an ISO image and start the VM:

```bash
# Upload an ISO
quantavirt image upload --file ubuntu-24.04-server.iso

# Attach ISO to VM
quantavirt vm attach-iso test-vm --image ubuntu-24.04-server.iso

# Start the VM
quantavirt vm start test-vm
```

Access the VM console:

```bash
quantavirt vm console test-vm
```

Or use the GUI console viewer: click on the VM, then **Console**.

---

## 7. Monitor Your Cluster

### CLI

```bash
# Cluster health
quantavirt cluster health

# Host metrics
quantavirt host stats host-01

# VM status
quantavirt vm list
```

### Prometheus metrics

QuantaCenter exposes metrics at:

```
https://<server-ip>:8443/metrics
```

---

## Troubleshooting

### Services fail to start

```bash
# Check logs
journalctl -u quantacenterd -f
journalctl -u quantavirt-agent -f

# Or check log files
tail -f /var/log/quantavirt/quantacenterd.log
```

### KVM not available

```bash
# Verify KVM is loaded
lsmod | grep kvm

# Load the module
sudo modprobe kvm_intel   # Intel
sudo modprobe kvm_amd     # AMD

# Check hardware support
egrep -c '(vmx|svm)' /proc/cpuinfo
```

### Cannot connect to GUI

- Verify the service is running: `systemctl status quantacenterd`
- Check firewall rules: port 8443 must be open
- Verify TLS certificates are valid and readable

### Database errors

```bash
# Reset SQLite database
sudo systemctl stop quantacenterd
sudo rm /var/lib/quantavirt/quantacenter.db
sudo systemctl start quantacenterd
```

---

## Next Steps

- Read the [API Reference](API_REFERENCE.md) for programmatic access
- Review the [Architecture Guide](ARCHITECTURE.md) for system design details
- Configure HA and DRS in the admin panel for production deployments
- Set up PQC-TLS with ML-KEM for quantum-resistant encryption
- Join the community: [github.com/dyber-pqc/quantavirt](https://github.com/dyber-pqc/quantavirt)
