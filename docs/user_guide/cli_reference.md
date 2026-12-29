# CLI Reference

## Overview

The `quantavirt` CLI is the primary command-line tool for managing the
QuantaVirt hypervisor. It communicates with the hypervisor via REST API
or Unix socket.

## Global Flags

| Flag                | Short | Default                           | Description             |
|---------------------|-------|-----------------------------------|-------------------------|
| `--api-url`         | `-u`  | `https://localhost:8443`          | API endpoint URL        |
| `--token`           | `-t`  | `$QUANTAVIRT_TOKEN`               | API bearer token        |
| `--socket`          | `-s`  | `/var/run/quantavirt/qv.sock`     | Unix socket path        |
| `--output`          | `-o`  | `table`                           | Output format (table, json, yaml)|
| `--verbose`         | `-v`  | false                             | Verbose output          |
| `--tls-pin`         |       | `$QUANTAVIRT_TLS_PIN`             | Trust the server certificate with this SHA-256 fingerprint (repeat or comma-separate) |
| `--ca-cert`         |       | `$QUANTAVIRT_CA_CERT`             | PEM file of CA certificates to trust, in addition to the system roots |
| `--insecure`        |       | false (`$QUANTAVIRT_INSECURE`)    | Do not verify the server certificate (testing only) |
| `--demo`            |       | false (`$QUANTAVIRT_DEMO`)        | Show sample data when the API cannot be reached, instead of failing |

### Trusting QuantaCenter's certificate

The CLI verifies the server's TLS certificate. QuantaCenter generates a
self-signed certificate by default, which normal verification rejects; pin it
instead of turning verification off:

```bash
# 1. See the certificate the server presents
quantavirt --api-url https://center.example:8443 tls fingerprint
# 2. Compare it with the line QuantaCenter logs at startup:
#    "TLS certificate SHA-256 fingerprint: AB:CD:..."
# 3. Pin it
export QUANTAVIRT_TLS_PIN=AB:CD:...
```

If QuantaCenter uses a certificate from your own CA, pass that CA with
`--ca-cert` instead. Host agents take the same settings in the `[center]`
section of `quantavirt-agent.toml` (`tls_pin`, `ca_cert`).

When a request fails, commands exit with an error. Earlier versions printed
sample data (and reported writes as successful) whenever the API could not be
reached; that now needs `--demo`.

## quantavirt vm

Manage virtual machines.

### vm create

Create a new virtual machine.

```bash
quantavirt vm create \
  --name <name> \
  --vcpus <count> \
  --memory <mib> \
  --disk <path> \
  [--disk-format <raw|qcow2>] \
  [--network <nat|bridge|isolated>] \
  [--bridge <bridge-name>] \
  [--mac <mac-address>] \
  [--scheduler <credit|rt|numa>] \
  [--pqc-algorithm <algorithm>] \
  [--firmware <uefi|bios>] \
  [--tpm <simulator|passthrough>] \
  [--tpm-device <device>] \
  [--config <json-file>]
```

Example:
```bash
quantavirt vm create --name webserver --vcpus 4 --memory 8192 \
  --disk /var/lib/quantavirt/images/ubuntu.qcow2 --network bridge --bridge qvbr0
```

`--tpm simulator` gives the VM a software TPM 2.0 whose state is sealed to the
host's key. `--tpm passthrough --tpm-device /dev/tpm0` gives it the host's TPM.
A VM with a TPM cannot be moved to another host.

### vm list

List all virtual machines.

```bash
quantavirt vm list [--all] [--state <running|stopped|paused>]
```

### vm start

Start a stopped or created VM.

```bash
quantavirt vm start <name-or-id>
```

### vm stop

Stop a running VM.

```bash
quantavirt vm stop <name-or-id> [--force] [--timeout <seconds>]
```

### vm pause / resume

```bash
quantavirt vm pause <name-or-id>
quantavirt vm resume <name-or-id>
```

### vm destroy

Destroy a VM and release all resources.

```bash
quantavirt vm destroy <name-or-id> [--force]
```

### vm console

Connect to the VM serial console.

```bash
quantavirt vm console <name-or-id>
```

Press `Ctrl+]` to detach.

### vm console-log

View the VM's serial console output history.

```bash
quantavirt vm console-log <name-or-id> [--lines <count>]
```

### vm inspect

Show detailed VM configuration and state.

```bash
quantavirt vm inspect <name-or-id>
```

### vm validate

Validate a VM configuration file without creating the VM.

```bash
quantavirt vm validate --config <json-file>
```

### vm migrate

Live-migrate a VM to another host.

```bash
quantavirt vm migrate <name-or-id> \
  --dest <host:port> \
  [--max-downtime <ms>] \
  [--compression <lz4|zstd|none>] \
  [--postcopy]
```

### vm snapshot

Manage VM snapshots.

```bash
quantavirt vm snapshot create <vm> --name <snapshot-name>
quantavirt vm snapshot list <vm>
quantavirt vm snapshot restore <vm> --name <snapshot-name>
quantavirt vm snapshot delete <vm> --name <snapshot-name>
```

### vm disk

Manage VM disk attachments.

```bash
quantavirt vm disk add <vm> --path <image-path> [--driver virtio-blk] [--readonly]
quantavirt vm disk list <vm>
quantavirt vm disk remove <vm> --disk <disk-id>
quantavirt vm disk throttle <vm> --disk <disk-id> --read-iops <n> --write-iops <n>
```

### vm nic

Manage VM network interfaces.

```bash
quantavirt vm nic add <vm> --switch <switch> [--model virtio-net] [--mac auto]
quantavirt vm nic list <vm>
quantavirt vm nic remove <vm> --nic <nic-id>
quantavirt vm nic update <vm> --nic <nic-id> [--vlan <id>]
```

### vm device

Manage PCI passthrough devices.

```bash
quantavirt vm device attach <vm> --type pci-passthrough --address <bdf>
quantavirt vm device list <vm>
quantavirt vm device detach <vm> --device <device-id>
```

## quantavirt crypto

Manage PQC cryptographic operations.

```bash
# Show QUAC100 and PQC engine status
quantavirt crypto status

# List managed keys
quantavirt crypto keys list

# Generate a new key
quantavirt crypto keys generate --algorithm ML-KEM-768 --name <key-name>

# Rotate a key
quantavirt crypto keys rotate --name <key-name>

# Destroy a key
quantavirt crypto keys destroy --name <key-name>

# Run PQC benchmark
quantavirt crypto benchmark [--iterations <n>] [--algorithm <name>]
```

## quantavirt storage

Manage disk images.

```bash
# Create a new disk image
quantavirt storage image create --format <raw|qcow2> --size <size> --output <path>

# Show image information
quantavirt storage image info <path>

# Convert image format
quantavirt storage image convert --input <path> --output <path> --format <format>

# List images in default storage path
quantavirt storage image list
```

## quantavirt network

Manage virtual networking.

```bash
# List virtual switches
quantavirt network switch list

# Create a virtual switch
quantavirt network switch create --name <name> --type <nat|bridge|isolated> [options]

# Delete a virtual switch
quantavirt network switch delete --name <name>

# Restart a virtual switch
quantavirt network switch restart --name <name>

# Manage port forwarding (NAT switches)
quantavirt network forward add --switch <name> --protocol <tcp|udp> \
  --host-port <port> --vm-ip <ip> --vm-port <port>
quantavirt network forward list --switch <name>
quantavirt network forward remove --switch <name> --rule-id <id>

# Capture network traffic
quantavirt network capture --switch <name> --duration <seconds> --output <file>
```

## quantavirt system

System-level management commands.

```bash
# Show system status
quantavirt system status

# Show detailed system information
quantavirt system info [--verbose]

# Check virtualization support
quantavirt system check-virt

# List IOMMU groups
quantavirt system iommu-groups

# QUAC100 management
quantavirt system quac100-status [--verbose]
quantavirt system quac100-update --firmware <path>

# API token management
quantavirt system token create --role <role> --name <name> [--expires <duration>]
quantavirt system token list
quantavirt system token revoke --id <token-id>

# Log level management
quantavirt system log-level <error|warn|info|debug|trace>

# Reload configuration
quantavirt system reload

# Generate diagnostic bundle
quantavirt system diag-bundle [--output <path>]

# Secure boot
quantavirt system secureboot verify
quantavirt system secureboot enroll-key --key <path>

# Attestation
quantavirt system attestation baseline create --output <path>
quantavirt system attestation verify --host <host> --baseline <path>

# Audit log
quantavirt system audit verify --log <path>

# Unbind device from host driver (for passthrough)
quantavirt device unbind <pci-address>
```

## Exit Codes

| Code | Meaning                                              |
|------|------------------------------------------------------|
| 0    | Success                                              |
| 1    | General error                                        |
| 2    | Invalid arguments or usage                           |
| 3    | Authentication failure                               |
| 4    | Resource not found                                   |
| 5    | Permission denied                                    |
| 6    | Conflict (e.g., VM already running)                  |
| 7    | Server error                                         |

## Further Reading

- [Quickstart](quickstart.md)
- [API Reference](../developer_guide/api_reference.md)
- [Configuration](configuration.md)
