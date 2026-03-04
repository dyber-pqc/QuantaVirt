# Security Policy

## Reporting a Vulnerability

The QuantaVirt team takes security seriously. If you discover a security vulnerability in QuantaVirt, please report it responsibly.

### How to Report

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please email security reports to: **security@dyber.org**

Include the following in your report:

- Description of the vulnerability
- Steps to reproduce the issue
- Affected versions
- Potential impact assessment
- Any suggested mitigations (optional)

### Response Timeline

| Stage | Timeframe |
|-------|-----------|
| Acknowledgment | Within 48 hours |
| Initial assessment | Within 5 business days |
| Fix development | Depends on severity |
| Public disclosure | After fix is released |

### Severity Classification

| Severity | Description | Example |
|----------|-------------|---------|
| Critical | Remote code execution, VM escape | Guest-to-host escape via device emulation |
| High | Privilege escalation, crypto bypass | PQC key extraction, attestation forgery |
| Medium | Information disclosure, DoS | Side-channel leaks, memory exhaustion |
| Low | Minor issues, hardening gaps | Missing input validation in management API |

### Scope

The following components are in scope for security reports:

- Hypervisor core (VM isolation, memory management, scheduling)
- PQC implementations (ML-KEM, ML-DSA, SLH-DSA)
- QUAC100 accelerator driver
- Device emulation (PCI, USB, storage, network)
- Secure boot chain
- Attestation and confidential computing
- Live migration encryption
- Management APIs (REST, gRPC, Unix socket)
- CLI and GUI tools

### Out of Scope

- Third-party dependencies (report to upstream maintainers)
- Issues in development/testing configurations only
- Social engineering attacks

### Recognition

We maintain a security acknowledgments page for responsible disclosures. Reporters will be credited unless they prefer to remain anonymous.

### PGP Key

For encrypted communications, our PGP key is available at:
- `https://dyber.org/.well-known/security.txt`

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x | Yes (current development) |

## Security Design

QuantaVirt's security architecture is documented in [docs/architecture/security.md](docs/architecture/security.md). Key design principles:

1. **Defense in depth**: Multiple isolation layers (hardware, hypervisor, cryptographic)
2. **Quantum resistance**: All cryptographic operations use NIST-standardized PQC algorithms
3. **Least privilege**: Components operate with minimal required permissions
4. **Measured boot**: Every stage of the boot chain is measured and verified
5. **Secure defaults**: Security features are enabled by default, not opt-in
