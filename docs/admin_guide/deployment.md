# Deployment Guide

## System Requirements

### Hardware

| Component     | Minimum              | Recommended                      |
|---------------|----------------------|----------------------------------|
| CPU           | x86_64 with VT-x/AMD-V | Xeon / EPYC with VT-d/AMD-Vi  |
| RAM           | 8 GiB                | 64 GiB+ (ECC recommended)       |
| Storage       | 50 GiB               | NVMe SSD, 500 GiB+              |
| Network       | 1 GbE                | 10 GbE+ (for live migration)    |
| QUAC100       | Optional             | Recommended for production       |

### CPU Feature Requirements

- Hardware virtualization: Intel VT-x (VMX) or AMD-V (SVM)
- IOMMU: Intel VT-d or AMD-Vi (for device passthrough)
- SLAT: EPT (Intel) or NPT/RVI (AMD)
- AES-NI: Required for AES-256-GCM
- AVX2: Recommended for software PQC performance

Enable virtualization and IOMMU in the BIOS/UEFI settings before installing
QuantaVirt.

## Installation from Packages

### Debian / Ubuntu

```bash
# Add the QuantaVirt repository
curl -fsSL https://repo.dyber.io/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/quantavirt.gpg
echo "deb [signed-by=/usr/share/keyrings/quantavirt.gpg] https://repo.dyber.io/debian stable main" \
  | sudo tee /etc/apt/sources.list.d/quantavirt.list

sudo apt update
sudo apt install quantavirt quantavirt-cli
```

### RPM (Fedora / RHEL / CentOS)

```bash
sudo dnf config-manager --add-repo https://repo.dyber.io/rpm/quantavirt.repo
sudo dnf install quantavirt quantavirt-cli
```

### Docker (Development / Testing)

For development and testing, a containerized build environment is available:

```bash
docker pull dyber/quantavirt-dev:latest
docker run --privileged -v /dev/kvm:/dev/kvm \
  -p 8443:8443 -p 8444:8444 \
  dyber/quantavirt-dev:latest
```

Note: Production deployments should use bare-metal installation, not Docker.

## Manual Build and Install

```bash
git clone https://github.com/dyber-inc/quantavirt.git
cd quantavirt
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
sudo make install
```

This installs:
- `/usr/sbin/quantavirt-hv` -- hypervisor binary
- `/usr/bin/quantavirt` -- CLI tool
- `/etc/quantavirt/` -- configuration directory
- `/usr/lib/systemd/system/quantavirt.service` -- systemd unit

## UEFI Setup

QuantaVirt requires UEFI firmware with the following settings enabled:

| BIOS Setting              | Required Value     |
|---------------------------|--------------------|
| Intel VT-x / AMD SVM      | Enabled           |
| Intel VT-d / AMD-Vi       | Enabled           |
| Intel EPT / AMD NPT       | Enabled (auto)    |
| Secure Boot               | Enabled (optional but recommended)|
| SR-IOV                     | Enabled (for NIC passthrough)|

## QUAC100 Driver Installation

If the QUAC100 PCIe accelerator card is installed:

```bash
# Install the QUAC100 kernel module
sudo apt install quantavirt-quac100-dkms   # Debian/Ubuntu
sudo dnf install quantavirt-quac100-dkms   # Fedora/RHEL

# Verify detection
sudo quantavirt system quac100-status
```

Expected output:
```
QUAC100 PCIe Accelerator
  Firmware:    v2.1.0
  PCIe:        Gen4 x4 (slot 0000:81:00.0)
  Key slots:   0/256 used
  QRNG:        online (128 MiB/s)
  Temperature: 38 C
```

## First Boot

1. Enable and start the QuantaVirt service:
   ```bash
   sudo systemctl enable quantavirt
   sudo systemctl start quantavirt
   ```

2. Verify the hypervisor is running:
   ```bash
   quantavirt system status
   ```

3. Create an admin API token:
   ```bash
   quantavirt system token create --role admin --name "admin-token"
   ```

4. Test the API:
   ```bash
   curl -k -H "Authorization: Bearer <token>" https://localhost:8443/v1/health
   ```

5. Create your first VM (see [Quickstart](../user_guide/quickstart.md)).

## Directory Layout

| Path                              | Purpose                          |
|-----------------------------------|----------------------------------|
| `/etc/quantavirt/`                | Configuration files              |
| `/etc/quantavirt/quantavirt.toml` | Main configuration               |
| `/var/lib/quantavirt/`            | VM disk images and state         |
| `/var/lib/quantavirt/images/`     | Disk image storage               |
| `/var/log/quantavirt/`            | Log files                        |
| `/var/run/quantavirt/`            | Runtime state, Unix socket       |

## Further Reading

- [Configuration](../user_guide/configuration.md)
- [Security Hardening](security.md)
- [Monitoring](monitoring.md)
- [Cluster, HA and Live Migration](cluster_ha.md)
