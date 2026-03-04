# Security Hardening Guide

## Overview

This guide provides a checklist and procedures for hardening a QuantaVirt
deployment. Follow these steps before exposing the hypervisor to production
workloads.

## Security Hardening Checklist

| Item                                     | Priority | Status |
|------------------------------------------|----------|--------|
| Enable UEFI Secure Boot                  | Critical | [ ]    |
| Install QUAC100 with latest firmware     | High     | [ ]    |
| Configure TLS for REST/gRPC APIs         | Critical | [ ]    |
| Create per-user API tokens with least privilege | Critical | [ ] |
| Enable audit logging                     | Critical | [ ]    |
| Enable mandatory access control labels   | High     | [ ]    |
| Configure firewall rules for API ports   | Critical | [ ]    |
| Enable SEV-SNP / TDX for sensitive VMs   | High     | [ ]    |
| Set up remote attestation verification   | High     | [ ]    |
| Rotate default keys                      | Critical | [ ]    |
| Disable unused API interfaces            | Medium   | [ ]    |
| Enable log forwarding to SIEM            | High     | [ ]    |

## TLS Configuration for APIs

### Generate PQC TLS Certificates

QuantaVirt uses ML-KEM for key exchange and ML-DSA for certificate signing
in its TLS implementation.

```bash
# Generate a self-signed CA certificate
quantavirt crypto ca create \
  --algorithm ML-DSA-65 \
  --subject "CN=QuantaVirt CA" \
  --output /etc/quantavirt/tls/ca.pem

# Generate a server certificate
quantavirt crypto cert create \
  --ca /etc/quantavirt/tls/ca.pem \
  --algorithm ML-DSA-65 \
  --subject "CN=hypervisor-01.example.com" \
  --san "DNS:hypervisor-01.example.com,IP:192.168.1.10" \
  --output /etc/quantavirt/tls/server.pem \
  --key-output /etc/quantavirt/tls/server-key.pem
```

### Configure TLS in quantavirt.toml

```toml
[api.tls]
enabled = true
cert_file = "/etc/quantavirt/tls/server.pem"
key_file = "/etc/quantavirt/tls/server-key.pem"
ca_file = "/etc/quantavirt/tls/ca.pem"
client_auth = "required"   # "none", "optional", "required"
min_version = "1.3"
```

## RBAC Configuration

### Default Roles

| Role     | VM Lifecycle | Crypto Ops | Security Config | Audit Read | Metrics |
|----------|-------------|------------|-----------------|------------|---------|
| admin    | Full        | Full       | Full            | Yes        | Yes     |
| operator | Full        | Read-only  | None            | No         | Yes     |
| viewer   | Read-only   | Read-only  | None            | No         | Yes     |
| auditor  | None        | None       | None            | Yes        | Yes     |

### Create Scoped API Tokens

```bash
# Create an operator token limited to specific VMs
quantavirt system token create \
  --role operator \
  --name "ci-deploy" \
  --scope "vm:web-*" \
  --expires 90d

# Create a viewer token for monitoring
quantavirt system token create \
  --role viewer \
  --name "grafana-reader" \
  --expires 365d
```

### Custom Roles

Define custom roles in the configuration:

```toml
[[rbac.roles]]
name = "migration-operator"
permissions = [
  "vm.list", "vm.get", "vm.migrate",
  "crypto.status",
  "metrics.read"
]
```

## Audit Log Setup

### Enable Audit Logging

```toml
[audit]
enabled = true
log_file = "/var/log/quantavirt/audit.log"
sign_entries = true              # Sign each entry with ML-DSA-44
max_file_size_mb = 100
rotation_count = 10
```

### Audit Events Captured

| Event Category      | Examples                                       |
|---------------------|------------------------------------------------|
| Authentication      | Token creation, login attempts, failures       |
| VM lifecycle        | Create, start, stop, destroy, migrate          |
| Crypto operations   | Key generation, rotation, destruction          |
| Security config     | RBAC changes, policy updates                   |
| System changes      | Service start/stop, configuration reload       |

### Verify Audit Log Integrity

```bash
quantavirt system audit verify --log /var/log/quantavirt/audit.log
```

This verifies the ML-DSA-44 signature chain on each log entry and reports
any tampering.

## Secure Boot Enablement

1. Enable UEFI Secure Boot in BIOS settings.
2. Enroll the QuantaVirt signing key:
   ```bash
   quantavirt system secureboot enroll-key \
     --key /etc/quantavirt/keys/platform-key.der
   ```
3. Verify the boot chain:
   ```bash
   quantavirt system secureboot verify
   ```

The secure boot chain verifies: UEFI firmware -> hypervisor binary ->
loaded modules. See [Security Architecture](../architecture/security.md)
for the full boot chain diagram.

## Attestation Verification

### Set Up a Verification Policy

```bash
# Record the current platform measurements as the reference baseline
quantavirt system attestation baseline create \
  --output /etc/quantavirt/attestation/baseline.json

# Verify a remote host against the baseline
quantavirt system attestation verify \
  --host hypervisor-02.example.com \
  --baseline /etc/quantavirt/attestation/baseline.json
```

### Automated Attestation

Configure periodic attestation checks:

```toml
[attestation]
enabled = true
interval_minutes = 60
baseline_file = "/etc/quantavirt/attestation/baseline.json"
on_failure = "alert"   # "alert", "quarantine", "shutdown"
```

## Firewall Rules

Restrict API access to management networks:

```bash
# Allow API access only from management subnet
iptables -A INPUT -p tcp --dport 8443 -s 10.0.0.0/24 -j ACCEPT
iptables -A INPUT -p tcp --dport 8443 -j DROP
iptables -A INPUT -p tcp --dport 8444 -s 10.0.0.0/24 -j ACCEPT
iptables -A INPUT -p tcp --dport 8444 -j DROP
```

## Further Reading

- [Security Architecture](../architecture/security.md)
- [PQC Architecture](../architecture/pqc.md)
- [Monitoring](monitoring.md)
