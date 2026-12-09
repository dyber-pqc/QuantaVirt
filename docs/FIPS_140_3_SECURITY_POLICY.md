# FIPS 140-3 Security Policy (draft)

> **Draft, not a validation.** QuantaVirt is not a FIPS 140-3 validated
> module and has not been submitted to the CMVP. This document is a draft
> for a possible future submission. ML-KEM, ML-DSA and SLH-DSA are the PQCA
> implementations and pass NIST ACVP vectors, but the module boundary,
> entropy source (SP 800-90B) and operational environment have not been
> assessed, so the module as built today could not be validated. Do not cite
> this document as evidence of FIPS compliance.

## QuantaVirt PQC Cryptographic Module

| Field              | Value                                        |
|--------------------|----------------------------------------------|
| Module Name        | QuantaVirt PQC Cryptographic Module           |
| Module Version     | 1.0                                          |
| Module Type        | Software                                     |
| FIPS 140-3 Level   | Level 1                                      |
| Vendor             | Dyber, Inc. (dyber.org)                      |
| Hardware Platform  | General-purpose x86_64 / ARM64               |
| Operating System   | Linux (kernel 5.15+), QuantaVirt bare-metal   |

---

## 1. Module Overview

The QuantaVirt PQC Cryptographic Module provides post-quantum and classical
cryptographic services to the QuantaVirt Type 1 hypervisor.  It implements
NIST-approved post-quantum algorithms (ML-KEM, ML-DSA) alongside classical
primitives (SHA-3, AES-256-GCM) to protect virtual machine memory encryption
keys, live migration tunnels, secure boot chains, and remote attestation.

The module is implemented in C11 and is designed to operate both in a
Linux userspace environment and in QuantaVirt's bare-metal kernel mode.

---

## 2. Cryptographic Boundary

The cryptographic boundary encompasses all source files under the `pqc/`
directory of the QuantaVirt repository, including:

| Component               | Directory / Files                          |
|-------------------------|--------------------------------------------|
| ML-KEM (FIPS 203)       | `pqc/algorithms/mlkem/`                    |
| ML-DSA (FIPS 204)       | `pqc/algorithms/mldsa/`                    |
| SHA-3 / SHAKE (FIPS 202)| `pqc/crypto/sha3.c`, `pqc/include/pqc/sha3.h` |
| AES-256-GCM             | `pqc/crypto/aes_gcm.c`                    |
| Key Derivation (KDF)    | `pqc/crypto/kdf.c`                         |
| QRNG / CSPRNG           | `pqc/rng/`                                 |
| Key Store               | `pqc/keystore/`                            |
| Secure Memory           | `pqc/keystore/secure_memory.c`             |
| FIPS Self-Tests          | `pqc/fips/`                                |
| OQS Adapter (optional)  | `pqc/oqs/`                                 |
| QUAC100 HAL (optional)  | `pqc/quac100/`                             |

All code outside the `pqc/` directory is outside the cryptographic boundary.

---

## 3. Approved Algorithms

| Algorithm         | Standard  | Security Level | Use in QuantaVirt              |
|-------------------|-----------|----------------|--------------------------------|
| ML-KEM-768        | FIPS 203  | 3 (~AES-192)   | VM key encapsulation, migration|
| ML-KEM-1024       | FIPS 203  | 5 (~AES-256)   | High-security key exchange     |
| ML-DSA-65         | FIPS 204  | 3              | Secure boot, attestation       |
| ML-DSA-87         | FIPS 204  | 5              | Certificate signing            |
| SHA3-256          | FIPS 202  | 128-bit        | Hashing, KDF, integrity        |
| SHA3-512          | FIPS 202  | 256-bit        | Key derivation, boot hash      |
| SHAKE256          | FIPS 202  | 256-bit        | XOF for ML-KEM/ML-DSA, PRF    |
| AES-256-GCM       | FIPS 197/SP 800-38D | 256-bit | Migration tunnel encryption    |

---

## 4. Roles and Authentication

### 4.1 Crypto Officer

The Crypto Officer role is assumed by the QuantaVirt administrator (root or
equivalent).  The Crypto Officer is responsible for:

- Module initialization (`fips_module_init()`)
- Module shutdown and zeroization (`fips_module_shutdown()`)
- Key generation and key management operations
- Monitoring module status and self-test results
- Configuration of approved-mode enforcement

**Authentication**: Identity-based authentication via the QuantaVirt
management API (mTLS with ML-DSA-65 certificates).

### 4.2 User

The User role is assumed by any virtual machine or hypervisor component that
consumes cryptographic services.  Users can:

- Request encryption / decryption
- Request key encapsulation / decapsulation
- Request signature generation / verification
- Request hashing and key derivation
- Query module operational status

**Authentication**: Implicit -- only authenticated management-plane entities
can invoke crypto services through the hypervisor API.

---

## 5. Services

| Service                  | Algorithm(s)        | Role(s)          |
|--------------------------|---------------------|------------------|
| Key Generation           | ML-KEM, ML-DSA      | Crypto Officer   |
| Key Encapsulation        | ML-KEM-768/1024     | User             |
| Key Decapsulation        | ML-KEM-768/1024     | User             |
| Digital Signature        | ML-DSA-65/87        | User             |
| Signature Verification   | ML-DSA-65/87        | User             |
| Hashing                  | SHA3-256/512, SHAKE256 | User          |
| Authenticated Encryption | AES-256-GCM         | User             |
| Random Number Generation | QRNG / CSPRNG       | User             |
| Self-Test (on-demand)    | All                 | Crypto Officer   |
| Zeroization              | N/A                 | Crypto Officer   |
| Status Query             | N/A                 | User             |

---

## 6. Self-Tests

### 6.1 Power-On Self-Tests (POST)

The module runs the following Known Answer Tests (KATs) during
`fips_module_init()`, before any cryptographic service is available:

| Test                  | Type              | Description                              |
|-----------------------|-------------------|------------------------------------------|
| SHA3-256 KAT          | Known Answer      | NIST FIPS 202 vector for "abc"           |
| SHA3-512 KAT          | Known Answer      | NIST FIPS 202 vector for "abc"           |
| SHAKE256 KAT          | Known Answer      | NIST FIPS 202 vector for "abc"           |
| ML-KEM-768 KAT        | Roundtrip         | keygen + encaps + decaps, ss match       |
| ML-KEM-1024 KAT       | Roundtrip         | keygen + encaps + decaps, ss match       |
| ML-DSA-65 KAT         | Roundtrip         | keygen + sign + verify + corrupt reject  |
| ML-DSA-87 KAT         | Roundtrip         | keygen + sign + verify + corrupt reject  |
| Module Integrity       | HMAC-SHA3-256     | Code section hash comparison             |

If any POST fails, the module enters the ERROR state and all cryptographic
operations return `-EACCES`.  The module cannot leave the ERROR state
without a full restart.

### 6.2 Conditional Self-Tests

- **Pairwise consistency test**: After every ML-DSA key generation, the
  module signs and verifies a test message with the new keypair.
- **Continuous RNG test**: Every pair of consecutive random outputs is
  compared; identical outputs trigger an immediate ERROR state.

### 6.3 On-Demand Self-Test

The Crypto Officer may run `fips_module_self_test()` at any time to
re-execute all KATs without restarting the module.

---

## 7. Module State Machine

```
    INIT  --->  SELFTEST  --->  OK (Operational)
                   |
                   +---------->  ERROR (Locked)

    OK  --->  SHUTDOWN (via fips_module_shutdown)
```

- **INIT**: Module loaded but not tested.  No crypto available.
- **SELFTEST**: POST running.  No crypto available.
- **OK**: All tests passed.  Crypto services available.
- **ERROR**: A self-test failed.  All crypto calls return `-EACCES`.
- **SHUTDOWN**: Module zeroized.  No crypto available.

---

## 8. Physical Security

Not applicable.  This is a FIPS 140-3 Level 1 software-only module.
No physical security mechanisms are claimed.

---

## 9. Operational Environment

| Property              | Value                                      |
|-----------------------|--------------------------------------------|
| Processor             | x86_64 (Intel/AMD), ARM64 (AArch64)       |
| Operating System      | Linux 5.15+ or QuantaVirt bare-metal kernel|
| Compiler              | GCC 12+ or Clang 15+ with C11 support     |
| Memory Model          | Single-operator mode (one operator per module instance) |

The module operates in a single-operator environment as defined by
FIPS 140-3 Section 7.7.  Each hypervisor instance maintains its own
independent module state.

---

## 10. Key Management

### 10.1 Key Storage

All cryptographic keys are stored in the QuantaVirt Key Store
(`pqc/keystore/`), which provides:

- Locked memory (mlock) to prevent swapping to disk
- Guard pages to detect buffer overflows
- Canary values for corruption detection
- Hardware encryption when available (QUAC100)

### 10.2 Key Zeroization

The `fips_zeroize()` function:

1. Overwrites all registered key buffers with `0xFF` (defense-in-depth).
2. Overwrites all registered key buffers with `0x00`.
3. Verifies each buffer reads back as all zeros.
4. Uses `volatile` pointer casts to prevent compiler optimization.

Zeroization is invoked automatically during `fips_module_shutdown()` and
may be called explicitly by the Crypto Officer.

### 10.3 Critical Security Parameters (CSPs)

| CSP                     | Type         | Storage           | Zeroization |
|-------------------------|--------------|-------------------|-------------|
| ML-KEM secret keys      | Private key  | Secure memory     | Yes         |
| ML-DSA secret keys      | Private key  | Secure memory     | Yes         |
| AES-256-GCM keys        | Symmetric    | Secure memory     | Yes         |
| Shared secrets (KEM)    | Symmetric    | Secure memory     | Yes         |
| Session keys             | Symmetric    | Secure memory     | Yes         |
| HMAC integrity key       | Symmetric    | Compiled-in       | N/A         |

---

## 11. Mitigation of Other Attacks

| Attack                  | Mitigation                                    |
|-------------------------|-----------------------------------------------|
| Timing side-channels    | Constant-time comparison (`secure_compare`)   |
| Compiler optimization   | Volatile zeroization, no dead-store elimination|
| Memory disclosure       | Guard pages, mlock, no-dump flags             |
| Power analysis          | N/A (software module)                         |
| Fault injection         | N/A (software module)                         |

---

## 12. Document History

| Version | Date       | Description                                   |
|---------|------------|-----------------------------------------------|
| 1.0     | 2024-12-01 | Initial security policy                       |
