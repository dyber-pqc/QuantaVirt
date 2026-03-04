# Cryptographic Specification

## Overview

This document specifies the post-quantum cryptographic algorithms, parameters,
and interfaces used by QuantaVirt. All algorithms conform to the NIST
post-quantum cryptography standards.

## Standards References

| Standard  | Title                                              | Algorithm |
|-----------|----------------------------------------------------|-----------|
| FIPS 203  | Module-Lattice-Based Key-Encapsulation Mechanism   | ML-KEM    |
| FIPS 204  | Module-Lattice-Based Digital Signature Algorithm   | ML-DSA    |
| FIPS 205  | Stateless Hash-Based Digital Signature Algorithm   | SLH-DSA   |

## ML-KEM Parameters (FIPS 203)

| Parameter       | ML-KEM-512     | ML-KEM-768     | ML-KEM-1024    |
|-----------------|----------------|----------------|----------------|
| Security level  | NIST Level 1   | NIST Level 3   | NIST Level 5   |
| n               | 256            | 256            | 256            |
| k               | 2              | 3              | 4              |
| q               | 3329           | 3329           | 3329           |
| eta_1           | 3              | 2              | 2              |
| eta_2           | 2              | 2              | 2              |
| d_u             | 10             | 10             | 11             |
| d_v             | 4              | 4              | 5              |
| Public key size | 800 bytes      | 1,184 bytes    | 1,568 bytes    |
| Secret key size | 1,632 bytes    | 2,400 bytes    | 3,168 bytes    |
| Ciphertext size | 768 bytes      | 1,088 bytes    | 1,568 bytes    |
| Shared secret   | 32 bytes       | 32 bytes       | 32 bytes       |

## ML-DSA Parameters (FIPS 204)

| Parameter       | ML-DSA-44      | ML-DSA-65      | ML-DSA-87      |
|-----------------|----------------|----------------|----------------|
| Security level  | NIST Level 2   | NIST Level 3   | NIST Level 5   |
| n               | 256            | 256            | 256            |
| q               | 8380417        | 8380417        | 8380417        |
| k               | 4              | 6              | 8              |
| l               | 4              | 5              | 7              |
| eta             | 2              | 4              | 2              |
| tau             | 39             | 49             | 60             |
| gamma_1         | 2^17           | 2^19           | 2^19           |
| gamma_2         | (q-1)/88       | (q-1)/32       | (q-1)/32       |
| Public key size | 1,312 bytes    | 1,952 bytes    | 2,592 bytes    |
| Secret key size | 2,560 bytes    | 4,032 bytes    | 4,896 bytes    |
| Signature size  | 2,420 bytes    | 3,309 bytes    | 4,627 bytes    |

## SLH-DSA Parameters (FIPS 205)

| Parameter            | SHA2-128s   | SHA2-192f   | SHA2-256s   |
|----------------------|-------------|-------------|-------------|
| Security level       | Level 1     | Level 3     | Level 5     |
| Hash function        | SHA-256     | SHA-256     | SHA-256     |
| n (bytes)            | 16          | 24          | 32          |
| h (tree height)      | 63          | 66          | 64          |
| d (layers)           | 7           | 22          | 8           |
| FORS trees (k)       | 14          | 33          | 22          |
| FORS height (a)      | 12          | 6           | 14          |
| Public key size      | 32 bytes    | 48 bytes    | 64 bytes    |
| Secret key size      | 64 bytes    | 96 bytes    | 128 bytes   |
| Signature size       | 7,856 bytes | 35,664 bytes| 29,792 bytes|

## Key Sizes Summary

| Algorithm         | Public Key | Secret Key | Ciphertext/Sig | Total Wire |
|-------------------|------------|------------|----------------|------------|
| ML-KEM-512        | 800 B      | 1,632 B    | 768 B          | 1,568 B    |
| ML-KEM-768        | 1,184 B    | 2,400 B    | 1,088 B        | 2,272 B    |
| ML-KEM-1024       | 1,568 B    | 3,168 B    | 1,568 B        | 3,136 B    |
| ML-DSA-44         | 1,312 B    | 2,560 B    | 2,420 B        | 3,732 B    |
| ML-DSA-65         | 1,952 B    | 4,032 B    | 3,309 B        | 5,261 B    |
| ML-DSA-87         | 2,592 B    | 4,896 B    | 4,627 B        | 7,219 B    |

## Performance Targets

Minimum performance requirements for production deployment (measured on a
single core of a modern x86_64 CPU with AVX2).

| Operation              | Software Target | QUAC100 Target |
|------------------------|-----------------|----------------|
| ML-KEM-768 keygen      | 15,000 ops/s    | 200,000 ops/s  |
| ML-KEM-768 encaps      | 18,000 ops/s    | 250,000 ops/s  |
| ML-KEM-768 decaps      | 20,000 ops/s    | 260,000 ops/s  |
| ML-DSA-65 keygen       | 3,500 ops/s     | 60,000 ops/s   |
| ML-DSA-65 sign         | 5,000 ops/s     | 75,000 ops/s   |
| ML-DSA-65 verify       | 10,000 ops/s    | 150,000 ops/s  |
| SLH-DSA-256s sign      | 5 ops/s         | N/A (CPU only) |
| SLH-DSA-256s verify    | 150 ops/s       | N/A (CPU only) |

## QUAC100 Register Interface Summary

The QUAC100 is mapped via a PCIe BAR. Key registers:

| Offset   | Name              | Width  | Access | Description                 |
|----------|-------------------|--------|--------|-----------------------------|
| 0x0000   | QV_STATUS         | 32-bit | RO     | Device status and version   |
| 0x0004   | QV_CONTROL        | 32-bit | RW     | Control register            |
| 0x0008   | QV_INTR_STATUS    | 32-bit | RW1C   | Interrupt status            |
| 0x000C   | QV_INTR_MASK      | 32-bit | RW     | Interrupt mask              |
| 0x0010   | QV_CMD            | 32-bit | WO     | Command submission          |
| 0x0014   | QV_CMD_STATUS     | 32-bit | RO     | Command completion status   |
| 0x0020   | QV_KEY_SLOT       | 32-bit | RW     | Key slot selector           |
| 0x0100   | QV_DMA_SRC        | 64-bit | RW     | DMA source address          |
| 0x0108   | QV_DMA_DST        | 64-bit | RW     | DMA destination address     |
| 0x0110   | QV_DMA_LEN        | 32-bit | RW     | DMA transfer length         |
| 0x0114   | QV_DMA_CTRL       | 32-bit | RW     | DMA control and status      |
| 0x0200   | QV_QRNG_DATA      | 32-bit | RO     | QRNG entropy output         |
| 0x0204   | QV_QRNG_STATUS    | 32-bit | RO     | QRNG health status          |
| 0x1000   | QV_TEMP           | 32-bit | RO     | Die temperature (0.1 C)     |

### Command Codes (QV_CMD)

| Code   | Command             | Description                         |
|--------|---------------------|-------------------------------------|
| 0x01   | KEM_KEYGEN          | Generate ML-KEM keypair             |
| 0x02   | KEM_ENCAPS          | Encapsulate (produce ciphertext)    |
| 0x03   | KEM_DECAPS          | Decapsulate (recover shared secret) |
| 0x04   | DSA_KEYGEN          | Generate ML-DSA keypair             |
| 0x05   | DSA_SIGN            | Sign a message digest               |
| 0x06   | DSA_VERIFY          | Verify a signature                  |
| 0x10   | KEY_STORE           | Store key in on-chip slot           |
| 0x11   | KEY_LOAD            | Load key from on-chip slot          |
| 0x12   | KEY_DESTROY         | Zeroize a key slot                  |
| 0x20   | QRNG_FILL           | Fill buffer with entropy            |
| 0xF0   | SELF_TEST           | Run built-in self-test              |

## Test Vector Format

Test vectors are stored as JSON files in `tests/vectors/`:

```json
{
  "algorithm": "ML-KEM-768",
  "operation": "encaps",
  "vectors": [
    {
      "seed": "<hex-encoded seed>",
      "public_key": "<hex-encoded public key>",
      "ciphertext": "<hex-encoded expected ciphertext>",
      "shared_secret": "<hex-encoded expected shared secret>"
    }
  ]
}
```

Vectors are sourced from the NIST PQC reference implementations and verified
against multiple independent implementations.

## Further Reading

- [PQC Architecture](../architecture/pqc.md)
- [Security Architecture](../architecture/security.md)
- [Migration Specification](migration_spec.md)
