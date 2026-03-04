# Troubleshooting Guide

## Common Issues

| Symptom                            | Likely Cause                        | Solution                                         |
|------------------------------------|-------------------------------------|--------------------------------------------------|
| Hypervisor fails to start          | VT-x/SVM not enabled in BIOS       | Enable virtualization in UEFI/BIOS settings      |
| Hypervisor fails to start          | IOMMU not enabled                   | Enable VT-d / AMD-Vi in BIOS                    |
| VM won't start: "no memory"       | Insufficient host RAM               | Free memory or reduce VM allocation              |
| VM won't start: "VMCS error"      | Another hypervisor running          | Disable conflicting hypervisor (Hyper-V, KVM)    |
| VM won't start: "invalid config"  | Malformed VM JSON specification     | Validate config with `quantavirt vm validate`    |
| VM crashes on boot                 | Missing or corrupt disk image       | Verify image: `quantavirt storage image info`    |
| VM crashes: triple fault           | Guest kernel panic or bad firmware   | Check guest serial console output                |
| Network: VM has no connectivity    | Switch not started or misconfigured | Check: `quantavirt network switch list`          |
| Network: no DHCP lease             | DHCP server not running on switch   | Restart switch: `quantavirt network switch restart`|
| Network: bridge mode not working   | Host NIC not added to bridge        | Verify: `ip link show qvbr0`                    |
| Storage: disk I/O errors           | Disk image on failing storage       | Check dmesg for hardware errors                  |
| Storage: snapshot fails            | Image format is raw (not qcow2)     | Convert to qcow2 for snapshot support            |
| QUAC100 not detected               | Driver not loaded or PCIe issue     | Check: `lspci | grep QUAC` and load DKMS module |
| QUAC100 firmware mismatch          | Outdated firmware                   | Update: `quantavirt system quac100-update`       |
| PQC operation fails                | QUAC100 key store full              | Rotate or destroy unused keys                    |
| API returns 401                    | Invalid or expired token            | Create a new token with `quantavirt system token create`|
| API returns 403                    | Insufficient RBAC permissions       | Use a token with the required role               |
| Migration fails: tunnel error      | Network connectivity between hosts  | Verify hosts can reach each other on port 8444   |
| Migration fails: timeout           | Large VM or slow network            | Increase timeout or use faster network           |
| Migration fails: PQC handshake     | Algorithm mismatch between hosts    | Ensure both hosts use the same PQC configuration |
| High CPU usage on host             | VM exit storm (I/O intensive guest) | Use VirtIO drivers; reduce emulated device count |

## Debug Logging

Enable verbose logging to diagnose issues:

```bash
# Set log level to debug (temporary, until restart)
quantavirt system log-level debug

# Set log level persistently in configuration
# Edit /etc/quantavirt/quantavirt.toml:
# [logging]
# level = "debug"

# Follow logs in real time
journalctl -u quantavirt -f

# Or read the log file directly
tail -f /var/log/quantavirt/quantavirt.log
```

### Log Level Reference

| Level   | Content                                              |
|---------|------------------------------------------------------|
| error   | Unrecoverable errors only                            |
| warn    | Warnings and errors                                  |
| info    | Normal operational events (default)                  |
| debug   | Detailed diagnostic information                      |
| trace   | Maximum verbosity, per-VM-exit logging               |

**Warning**: `trace` level generates extremely high log volume and may impact
performance. Use only for short-duration debugging sessions.

## Core Dump Analysis

If the hypervisor crashes, a core dump is written to
`/var/lib/quantavirt/crash/`.

```bash
# List crash dumps
ls -la /var/lib/quantavirt/crash/

# Analyze with gdb
gdb /usr/sbin/quantavirt-hv /var/lib/quantavirt/crash/core.<pid>

# Inside gdb:
(gdb) bt         # backtrace
(gdb) info threads
(gdb) thread apply all bt
```

### Crash Dump Contents

| Component         | Included | Notes                                |
|-------------------|----------|--------------------------------------|
| Hypervisor state  | Yes      | Full register and memory dump        |
| VM state          | Yes      | VCPU registers, partial memory map   |
| PQC key material  | No       | Excluded for security                |
| QUAC100 registers | Yes      | Hardware state at crash time         |

## Diagnostic Commands

```bash
# Overall system status
quantavirt system status

# Detailed hardware information
quantavirt system info --verbose

# Check virtualization support
quantavirt system check-virt

# Verify IOMMU groups
quantavirt system iommu-groups

# QUAC100 diagnostics
quantavirt system quac100-status --verbose

# List all VMs with state
quantavirt vm list --all

# Dump VM configuration
quantavirt vm inspect <vm-id>

# Check VM console output (last boot)
quantavirt vm console-log <vm-id>
```

## Getting Help

If the troubleshooting steps above do not resolve your issue:

1. **Search existing issues**: Check the GitHub issue tracker for similar
   reports.
2. **Collect diagnostics**: Run `quantavirt system diag-bundle` to generate
   a diagnostic archive (PQC keys and VM data are automatically excluded).
3. **File a bug report**: Open a GitHub issue with:
   - QuantaVirt version (`quantavirt --version`)
   - Hardware details (CPU model, QUAC100 firmware version)
   - Steps to reproduce
   - Relevant log excerpts
   - Diagnostic bundle (if applicable)
4. **Community support**: Post in GitHub Discussions for questions and advice.
5. **Commercial support**: Contact Dyber, Inc. at support@dyber.io for
   enterprise support contracts.

## Further Reading

- [Deployment](deployment.md)
- [Monitoring](monitoring.md)
- [Networking](networking.md)
