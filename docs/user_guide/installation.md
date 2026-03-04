# Installation Guide

## Prerequisites

Before installing QuantaVirt, ensure your system meets the following
requirements:

- **CPU**: x86_64 with Intel VT-x or AMD-V (hardware virtualization)
- **RAM**: 8 GiB minimum (64 GiB+ recommended)
- **Storage**: 50 GiB free disk space
- **OS**: Linux kernel 5.15+ (for installation host)
- **BIOS/UEFI**: Virtualization and IOMMU enabled

Verify hardware virtualization support:
```bash
# Intel
grep -c vmx /proc/cpuinfo

# AMD
grep -c svm /proc/cpuinfo
```

A non-zero result confirms hardware virtualization is available.

## Ubuntu 22.04 / 24.04

```bash
# Add the QuantaVirt repository signing key
curl -fsSL https://repo.dyber.io/gpg.key | sudo gpg --dearmor \
  -o /usr/share/keyrings/quantavirt.gpg

# Add the repository
echo "deb [signed-by=/usr/share/keyrings/quantavirt.gpg] \
  https://repo.dyber.io/debian stable main" \
  | sudo tee /etc/apt/sources.list.d/quantavirt.list

# Install QuantaVirt
sudo apt update
sudo apt install quantavirt quantavirt-cli

# (Optional) Install QUAC100 driver
sudo apt install quantavirt-quac100-dkms

# Enable and start the service
sudo systemctl enable --now quantavirt
```

## Fedora 39+ / RHEL 9+

```bash
# Add the QuantaVirt repository
sudo dnf config-manager --add-repo \
  https://repo.dyber.io/rpm/quantavirt.repo

# Install QuantaVirt
sudo dnf install quantavirt quantavirt-cli

# (Optional) Install QUAC100 driver
sudo dnf install quantavirt-quac100-dkms

# Enable and start the service
sudo systemctl enable --now quantavirt
```

## Arch Linux

```bash
# Install from the AUR
yay -S quantavirt quantavirt-cli

# (Optional) Install QUAC100 driver
yay -S quantavirt-quac100-dkms

# Enable and start the service
sudo systemctl enable --now quantavirt
```

## Docker (Development Only)

For development and testing, QuantaVirt provides a container image. This is
**not recommended for production** as it runs inside a host OS rather than
bare-metal.

```bash
docker pull dyber/quantavirt-dev:latest

docker run -d \
  --name quantavirt \
  --privileged \
  -v /dev/kvm:/dev/kvm \
  -p 8443:8443 \
  -p 8444:8444 \
  -v /var/lib/quantavirt:/var/lib/quantavirt \
  dyber/quantavirt-dev:latest
```

Access the CLI inside the container:
```bash
docker exec -it quantavirt quantavirt system status
```

## Building from Source

See the [Building Guide](../developer_guide/building.md) for instructions on
compiling QuantaVirt from source.

## Verify Installation

After installation, verify that QuantaVirt is running correctly:

```bash
# Check service status
sudo systemctl status quantavirt

# Check hypervisor version
quantavirt --version

# Run system diagnostics
quantavirt system status

# Verify virtualization support
quantavirt system check-virt
```

Expected output from `quantavirt system check-virt`:
```
Virtualization: Intel VT-x (VMX)
EPT support:    yes
IOMMU:          Intel VT-d (enabled)
QUAC100:        detected (firmware v2.1.0)
CPU features:   AES-NI AVX2 RDRAND RDSEED
Result:         PASS - system is ready
```

## Initial Setup

After installation, create an initial admin token:

```bash
sudo quantavirt system token create --role admin --name "initial-admin"
```

Save the displayed token securely. It is required for all API and CLI
operations.

## Uninstallation

### Debian/Ubuntu
```bash
sudo systemctl stop quantavirt
sudo apt remove --purge quantavirt quantavirt-cli quantavirt-quac100-dkms
```

### Fedora/RHEL
```bash
sudo systemctl stop quantavirt
sudo dnf remove quantavirt quantavirt-cli quantavirt-quac100-dkms
```

Data in `/var/lib/quantavirt/` (disk images, VM state) is preserved after
uninstallation. Remove it manually if no longer needed.

## Further Reading

- [Quickstart](quickstart.md)
- [Configuration](configuration.md)
- [Deployment Guide](../admin_guide/deployment.md)
