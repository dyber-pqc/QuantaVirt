# Post-Quantum Cryptography Architecture

## Overview

QuantaVirt integrates NIST-standardized post-quantum cryptographic algorithms
at the hypervisor level, ensuring that all inter-host communication, VM
encryption, and attestation protocols resist attacks from both classical and
quantum computers. Cryptographic operations are accelerated by the QUAC100
PCIe hardware accelerator.

## Algorithm Selection

### Key Encapsulation -- ML-KEM (FIPS 203)

ML-KEM (Module-Lattice-Based Key Encapsulation Mechanism) is used for key
exchange during live migration, API TLS sessions, and inter-host tunnels.

| Parameter Set | Security Level | Public Key  | Ciphertext | Shared Secret | Use Case               |
|---------------|----------------|-------------|------------|---------------|------------------------|
| ML-KEM-512   | NIST Level 1   | 800 bytes   | 768 bytes  | 32 bytes      | Internal key exchange  |
| ML-KEM-768   | NIST Level 3   | 1,184 bytes | 1,088 bytes| 32 bytes      | Migration tunnels      |
| ML-KEM-1024  | NIST Level 5   | 1,568 bytes | 1,568 bytes| 32 bytes      | Cross-datacenter       |

### Digital Signatures -- ML-DSA (FIPS 204)

ML-DSA (Module-Lattice-Based Digital Signature Algorithm) is used for
firmware signing, attestation reports, and API authentication tokens.

| Parameter Set | Security Level | Public Key   | Signature   | Use Case              |
|---------------|----------------|--------------|-----------  |-----------------------|
| ML-DSA-44     | NIST Level 2   | 1,312 bytes  | 2,420 bytes | API token signing     |
| ML-DSA-65     | NIST Level 3   | 1,952 bytes  | 3,309 bytes | Attestation reports   |
| ML-DSA-87     | NIST Level 5   | 2,592 bytes  | 4,627 bytes | Firmware verification |

### Stateless Hash-Based Signatures -- SLH-DSA

SLH-DSA provides a conservative fallback signature scheme based purely on
hash functions, used for long-lived root keys and firmware trust anchors.

| Parameter Set       | Security Level | Public Key | Signature   | Use Case          |
|---------------------|----------------|------------|-------------|-------------------|
| SLH-DSA-SHA2-128s   | NIST Level 1   | 32 bytes   | 7,856 bytes | Root key backup   |
| SLH-DSA-SHA2-192f   | NIST Level 3   | 48 bytes   | 35,664 bytes| Platform signing  |
| SLH-DSA-SHA2-256s   | NIST Level 5   | 64 bytes   | 29,792 bytes| Trust anchors     |

## QUAC100 PCIe Accelerator

The QUAC100 is a dedicated PQC hardware accelerator exposed as a PCIe device.
It offloads lattice-based cryptographic operations from the host CPU.

```
 +---------------------------------------------------------------+
 |                      QUAC100 PCIe Card                        |
 |  +------------------+  +------------------+  +-----------+    |
 |  | ML-KEM Engine    |  | ML-DSA Engine    |  | QRNG Core |    |
 |  | (encaps/decaps)  |  | (sign/verify)    |  | (entropy) |    |
 |  +--------+---------+  +--------+---------+  +-----+-----+    |
 |           |                     |                   |          |
 |  +--------+---------------------+-------------------+------+  |
 |  |              Internal Bus / DMA Controller              |  |
 |  +----------------------------+----------------------------+  |
 |                               |                               |
 +-------------------------------+-------------------------------+
                                 |
                          PCIe Gen4 x4
                                 |
                        Host PCIe Root Complex
```

### QUAC100 Capabilities

| Feature              | Description                                        |
|----------------------|----------------------------------------------------|
| ML-KEM offload       | Hardware encapsulation/decapsulation for all levels|
| ML-DSA offload       | Hardware sign/verify for all parameter sets         |
| QRNG                 | Quantum random number generator, 1 Gbps entropy    |
| DMA transfers        | Zero-copy key material transfer to host memory     |
| Key storage          | On-chip secure key store for 256 keys              |
| Firmware update      | Signed firmware updates via ML-DSA-87              |

## Integration Points

| Integration Point    | Algorithm     | Purpose                                |
|----------------------|---------------|----------------------------------------|
| Live migration       | ML-KEM-768   | Establish encrypted tunnel             |
| API TLS termination  | ML-KEM-768   | Post-quantum TLS handshake             |
| VM disk encryption   | ML-KEM-512   | Wrap AES-256 disk encryption keys      |
| Attestation signing  | ML-DSA-65    | Sign attestation evidence              |
| Firmware boot chain  | ML-DSA-87    | Verify hypervisor and module integrity |
| Root trust anchor    | SLH-DSA-256s | Long-lived platform identity key       |
| Entropy seeding      | QRNG         | Seed host and guest RNG pools          |
| Audit log integrity  | ML-DSA-44    | Sign audit log entries                 |

## Key Lifecycle

1. **Generation**: Keys are generated using QRNG entropy via the QUAC100. If
   QUAC100 is unavailable, the kernel CSPRNG is used with RDRAND/RDSEED
   seeding.
2. **Storage**: Active keys reside in the QUAC100 on-chip key store. Backup
   copies are wrapped with a key-encrypting key and stored on disk.
3. **Rotation**: Session keys rotate every 1 hour or 1 GiB transferred
   (whichever comes first). Long-lived keys rotate on administrator command.
4. **Revocation**: Revoked keys are added to a local revocation list. Remote
   hosts are notified via the gRPC management channel.
5. **Destruction**: Key material is zeroized in hardware registers and memory
   using constant-time memset. QUAC100 key slots are hardware-cleared.

## Performance: Hardware vs. Software

Benchmarks measured on a dual-socket Xeon 8490H with QUAC100 rev2 installed.

| Operation              | Software (ops/sec) | QUAC100 (ops/sec) | Speedup |
|------------------------|--------------------|--------------------|---------|
| ML-KEM-768 keygen      | 18,200             | 245,000            | 13.5x   |
| ML-KEM-768 encaps      | 22,400             | 310,000            | 13.8x   |
| ML-KEM-768 decaps      | 24,100             | 320,000            | 13.3x   |
| ML-DSA-65 keygen       | 4,800              | 78,000             | 16.3x   |
| ML-DSA-65 sign         | 6,500              | 95,000             | 14.6x   |
| ML-DSA-65 verify       | 12,300             | 180,000            | 14.6x   |
| QRNG entropy (MiB/s)   | N/A (CPU RNG)     | 128                | --      |

## Fallback Behavior

When the QUAC100 accelerator is not present, QuantaVirt operates in software-
only mode. All PQC algorithms use optimized AVX2/NEON implementations. The
system logs a warning at boot:

```
[WARN] quac100: hardware accelerator not detected, using software PQC
```

Software-only mode is fully functional but has higher CPU overhead for
cryptographic operations. It is recommended for development and testing
environments but not for production workloads with high migration frequency.

## Further Reading

- [Crypto Specification](../specifications/crypto_spec.md)
- [Security Architecture](security.md)
- [Migration Specification](../specifications/migration_spec.md)
