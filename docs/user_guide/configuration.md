# Configuration Guide

## Overview

QuantaVirt is configured through a TOML file located at
`/etc/quantavirt/quantavirt.toml`. This file controls global hypervisor
settings, default VM parameters, PQC algorithm selection, networking, and
logging.

## Configuration File Location

| Path                              | Purpose                          |
|-----------------------------------|----------------------------------|
| `/etc/quantavirt/quantavirt.toml` | Main configuration file          |
| `/etc/quantavirt/tls/`            | TLS certificates and keys        |
| `/etc/quantavirt/attestation/`    | Attestation baselines            |

Reload the configuration without restarting:
```bash
quantavirt system reload
```

## Global Settings

```toml
[global]
# Hostname for identification in multi-host setups
hostname = "hypervisor-01"

# Maximum number of VMs allowed on this host
max_vms = 128

# Maximum VCPUs per VM
max_vcpus_per_vm = 64

# Maximum memory per VM (MiB)
max_memory_per_vm_mib = 131072

# Data directory for VM images and state
data_dir = "/var/lib/quantavirt"

# PID file location
pid_file = "/var/run/quantavirt/quantavirt.pid"
```

## API Settings

```toml
[api]
# REST API listen address and port
rest_listen = "0.0.0.0:8443"

# gRPC API listen address and port
grpc_listen = "0.0.0.0:8444"

# Unix socket path for local management
unix_socket = "/var/run/quantavirt/qv.sock"

# Enable or disable specific interfaces
rest_enabled = true
grpc_enabled = true
unix_enabled = true

[api.tls]
enabled = true
cert_file = "/etc/quantavirt/tls/server.pem"
key_file = "/etc/quantavirt/tls/server-key.pem"
ca_file = "/etc/quantavirt/tls/ca.pem"
client_auth = "required"
min_version = "1.3"
```

## VM Defaults

These defaults apply to any VM that does not explicitly set these fields.

```toml
[vm_defaults]
firmware = "uefi"
scheduler = "credit"
scheduler_weight = 256
disk_driver = "virtio-blk"
disk_cache = "writeback"
nic_model = "virtio-net"
network_type = "nat"
network_switch = "default"
```

## PQC Algorithm Selection

```toml
[pqc]
# Key encapsulation for live migration and tunnels
kem_algorithm = "ML-KEM-768"

# Digital signatures for attestation and API tokens
sign_algorithm = "ML-DSA-65"

# Firmware and root trust anchor signatures
firmware_sign_algorithm = "ML-DSA-87"

# Root key algorithm (long-lived)
root_key_algorithm = "SLH-DSA-SHA2-256s"

# Enable QUAC100 hardware acceleration (if available)
use_quac100 = true

# Fallback to software if QUAC100 is not detected
software_fallback = true

# Key rotation interval for session keys
key_rotation_interval = "1h"

# Key rotation data threshold
key_rotation_data_threshold = "1GiB"

[pqc.qrng]
# Use QUAC100 QRNG for entropy
enabled = true
# Seed host CSPRNG from QRNG
seed_host_rng = true
# Seed guest VirtIO-RNG from QRNG
seed_guest_rng = true
```

## Logging Configuration

```toml
[logging]
# Log level: error, warn, info, debug, trace
level = "info"

# Log output destinations
file = "/var/log/quantavirt/quantavirt.log"
stdout = false

# Log format: "json" or "text"
format = "json"

# Maximum log file size before rotation
max_file_size_mb = 100

# Number of rotated log files to keep
rotation_count = 10

# Per-module log level overrides
[logging.modules]
pqc = "info"
migration = "info"
scheduler = "warn"
device = "warn"
api = "info"
```

## Network Configuration

```toml
# Default NAT switch (created automatically)
[network.switches.default]
type = "nat"
subnet = "10.0.0.0/24"
gateway = "10.0.0.1"
dhcp_start = "10.0.0.2"
dhcp_end = "10.0.0.254"
dns = ["8.8.8.8", "8.8.4.4"]

# Optional bridge switch
[network.switches.lan]
type = "bridge"
interface = "eth0"

# Optional isolated switch
[network.switches.internal]
type = "isolated"
subnet = "192.168.100.0/24"
```

## Storage Configuration

```toml
[storage]
# Default path for disk images
default_path = "/var/lib/quantavirt/images"

# Default disk image format for new images
default_format = "qcow2"

# Enable TRIM/discard passthrough by default
default_discard = false
```

## Monitoring Configuration

```toml
[monitoring]
# Prometheus metrics endpoint
prometheus_enabled = true

# Health check endpoints
health_check_enabled = true

# Metrics collection interval
collection_interval = "15s"
```

## Audit Configuration

```toml
[audit]
enabled = true
log_file = "/var/log/quantavirt/audit.log"
sign_entries = true
max_file_size_mb = 100
rotation_count = 10
```

## Migration Configuration

```toml
[migration]
# Default maximum downtime during migration (ms)
max_downtime_ms = 300

# Compression algorithm for page transfer
compression = "lz4"

# Maximum bandwidth for migration (0 = unlimited)
bandwidth_limit_mbps = 0

# Maximum precopy iterations before stop-and-copy
max_iterations = 30

# Enable postcopy as a fallback
postcopy_enabled = false
```

## Environment Variables

Configuration values can be overridden with environment variables using the
prefix `QUANTAVIRT_`:

| Variable                        | Overrides                    |
|---------------------------------|------------------------------|
| `QUANTAVIRT_LOG_LEVEL`          | `logging.level`              |
| `QUANTAVIRT_REST_LISTEN`        | `api.rest_listen`            |
| `QUANTAVIRT_GRPC_LISTEN`        | `api.grpc_listen`            |
| `QUANTAVIRT_DATA_DIR`           | `global.data_dir`            |
| `QUANTAVIRT_PQC_KEM`            | `pqc.kem_algorithm`          |
| `QUANTAVIRT_PQC_SIGN`           | `pqc.sign_algorithm`         |

## Further Reading

- [Deployment Guide](../admin_guide/deployment.md)
- [Security Hardening](../admin_guide/security.md)
- [VM Specification](../specifications/vm_spec.md)
