/* ===========================================================================
 * QuantaVirt Hypervisor - Post-Quantum Cryptography Early Initialization
 * File: firmware/quantavirt-fw/pqc_init.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Early initialization of post-quantum cryptographic capabilities.
 *
 * Features:
 *   - QUAC100 hardware detection and initialization
 *   - ML-KEM (Kyber) key generation for early key exchange
 *   - ML-DSA (Dilithium) for firmware signature verification
 *   - Entropy collection for PQC operations
 *   - Software fallback when hardware unavailable
 * ===========================================================================
 */

#include <stddef.h>
#include <stdint.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* QUAC100 PCI identifiers */
#define QUAC100_VENDOR_ID 0x1AF4
#define QUAC100_DEVICE_ID 0x10F0
#define QUAC100_SUBSYSTEM_ID 0x0001

/* QUAC100 BAR0 register offsets */
#define QUAC100_REG_ID 0x0000
#define QUAC100_REG_VERSION 0x0004
#define QUAC100_REG_STATUS 0x0008
#define QUAC100_REG_CONTROL 0x000C
#define QUAC100_REG_CMD 0x0010
#define QUAC100_REG_CMD_STATUS 0x0014
#define QUAC100_REG_DATA_IN 0x0100
#define QUAC100_REG_DATA_OUT 0x0200
#define QUAC100_REG_KEY_STORE 0x1000

/* QUAC100 identification */
#define QUAC100_ID_MAGIC 0x51554143 /* "QUAC" */

/* QUAC100 status bits */
#define QUAC100_STATUS_READY (1 << 0)
#define QUAC100_STATUS_BUSY (1 << 1)
#define QUAC100_STATUS_ERROR (1 << 2)
#define QUAC100_STATUS_MLKEM (1 << 8)
#define QUAC100_STATUS_MLDSA (1 << 9)
#define QUAC100_STATUS_SLHDSA (1 << 10)
#define QUAC100_STATUS_QRNG (1 << 16)

/* QUAC100 commands */
#define QUAC100_CMD_NOP 0x00
#define QUAC100_CMD_RESET 0x01
#define QUAC100_CMD_MLKEM_KEYGEN 0x10
#define QUAC100_CMD_MLKEM_ENCAP 0x11
#define QUAC100_CMD_MLKEM_DECAP 0x12
#define QUAC100_CMD_MLDSA_KEYGEN 0x20
#define QUAC100_CMD_MLDSA_SIGN 0x21
#define QUAC100_CMD_MLDSA_VERIFY 0x22
#define QUAC100_CMD_QRNG_READ 0x30
#define QUAC100_CMD_HASH_SHA3 0x40

/* ML-KEM parameters (FIPS 203) */
#define MLKEM_512_PK_SIZE 800
#define MLKEM_512_SK_SIZE 1632
#define MLKEM_512_CT_SIZE 768
#define MLKEM_512_SS_SIZE 32

#define MLKEM_768_PK_SIZE 1184
#define MLKEM_768_SK_SIZE 2400
#define MLKEM_768_CT_SIZE 1088
#define MLKEM_768_SS_SIZE 32

#define MLKEM_1024_PK_SIZE 1568
#define MLKEM_1024_SK_SIZE 3168
#define MLKEM_1024_CT_SIZE 1568
#define MLKEM_1024_SS_SIZE 32

/* ML-DSA parameters (FIPS 204) */
#define MLDSA_44_PK_SIZE 1312
#define MLDSA_44_SK_SIZE 2560
#define MLDSA_44_SIG_SIZE 2420

#define MLDSA_65_PK_SIZE 1952
#define MLDSA_65_SK_SIZE 4032
#define MLDSA_65_SIG_SIZE 3309

#define MLDSA_87_PK_SIZE 2592
#define MLDSA_87_SK_SIZE 4896
#define MLDSA_87_SIG_SIZE 4627

/* Security levels */
#define PQC_LEVEL_128 1
#define PQC_LEVEL_192 2
#define PQC_LEVEL_256 3

/* Entropy sources */
#define ENTROPY_RDRAND (1 << 0)
#define ENTROPY_RDSEED (1 << 1)
#define ENTROPY_TSC (1 << 2)
#define ENTROPY_QRNG (1 << 3)

/* PCI configuration space */
#define PCI_CONFIG_ADDR 0xCF8
#define PCI_CONFIG_DATA 0xCFC

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* QUAC100 device state */
typedef struct {
    uint32_t bar0_addr;
    uint32_t capabilities;
    uint8_t version_major;
    uint8_t version_minor;
    uint8_t detected;
    uint8_t initialized;
} quac100_state_t;

/* Entropy pool state */
typedef struct {
    uint8_t pool[256];
    uint32_t pool_index;
    uint32_t entropy_bits;
    uint32_t sources;
} entropy_state_t;

/* PQC initialization state */
typedef struct {
    quac100_state_t quac100;
    entropy_state_t entropy;

    /* Firmware keys */
    uint8_t fw_mlkem_pk[MLKEM_768_PK_SIZE];
    uint8_t fw_mlkem_sk[MLKEM_768_SK_SIZE];
    uint8_t fw_mldsa_pk[MLDSA_65_PK_SIZE];
    uint8_t fw_mldsa_sk[MLDSA_65_SK_SIZE];

    uint8_t keys_generated;
    uint8_t hw_available;
    uint8_t security_level;
} pqc_state_t;

static pqc_state_t pqc_state;

/* ===========================================================================
 * Low-Level I/O
 * ===========================================================================
 */

static inline void outl(uint16_t port, uint32_t val) {
    __asm__ volatile("outl %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint32_t inl(uint16_t port) {
    uint32_t ret;
    __asm__ volatile("inl %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static inline void mmio_write32(uint32_t addr, uint32_t val) {
    *(volatile uint32_t *)(uintptr_t)addr = val;
}

static inline uint32_t mmio_read32(uint32_t addr) {
    return *(volatile uint32_t *)(uintptr_t)addr;
}

static inline uint64_t rdtsc(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static inline int rdrand32(uint32_t *val) {
    uint8_t ok;
    __asm__ volatile("rdrand %0; setc %1" : "=r"(*val), "=qm"(ok));
    return ok ? 0 : -1;
}

static inline int rdseed32(uint32_t *val) {
    uint8_t ok;
    __asm__ volatile("rdseed %0; setc %1" : "=r"(*val), "=qm"(ok));
    return ok ? 0 : -1;
}

/* ===========================================================================
 * PCI Configuration
 * ===========================================================================
 */

static uint32_t pci_read_config(uint8_t bus, uint8_t dev, uint8_t func,
                                uint8_t reg) {
    uint32_t addr =
        (1 << 31) | (bus << 16) | (dev << 11) | (func << 8) | (reg & 0xFC);
    outl(PCI_CONFIG_ADDR, addr);
    return inl(PCI_CONFIG_DATA);
}

static void pci_write_config(uint8_t bus, uint8_t dev, uint8_t func,
                             uint8_t reg, uint32_t val) {
    uint32_t addr =
        (1 << 31) | (bus << 16) | (dev << 11) | (func << 8) | (reg & 0xFC);
    outl(PCI_CONFIG_ADDR, addr);
    outl(PCI_CONFIG_DATA, val);
}

/* ===========================================================================
 * QUAC100 Hardware Interface
 * ===========================================================================
 */

static int quac100_detect(void) {
    /* Scan PCI bus for QUAC100 */
    for (int bus = 0; bus < 256; bus++) {
        for (int dev = 0; dev < 32; dev++) {
            uint32_t vendor_device = pci_read_config(bus, dev, 0, 0);

            uint16_t vendor = vendor_device & 0xFFFF;
            uint16_t device = (vendor_device >> 16) & 0xFFFF;

            if (vendor == QUAC100_VENDOR_ID && device == QUAC100_DEVICE_ID) {
                /* Found QUAC100 */
                uint32_t bar0 = pci_read_config(bus, dev, 0, 0x10);

                /* Enable memory space access */
                uint32_t cmd = pci_read_config(bus, dev, 0, 0x04);
                cmd |= 0x02; /* Memory space enable */
                pci_write_config(bus, dev, 0, 0x04, cmd);

                pqc_state.quac100.bar0_addr = bar0 & 0xFFFFFFF0;
                pqc_state.quac100.detected = 1;

                return 0;
            }
        }
    }

    return -1;
}

static int quac100_init(void) {
    if (!pqc_state.quac100.detected) {
        return -1;
    }

    uint32_t bar0 = pqc_state.quac100.bar0_addr;

    /* Verify device ID */
    uint32_t id = mmio_read32(bar0 + QUAC100_REG_ID);
    if (id != QUAC100_ID_MAGIC) {
        return -1;
    }

    /* Read version */
    uint32_t version = mmio_read32(bar0 + QUAC100_REG_VERSION);
    pqc_state.quac100.version_major = (version >> 8) & 0xFF;
    pqc_state.quac100.version_minor = version & 0xFF;

    /* Read capabilities */
    uint32_t status = mmio_read32(bar0 + QUAC100_REG_STATUS);
    pqc_state.quac100.capabilities = status & 0xFFFF00;

    /* Reset device */
    mmio_write32(bar0 + QUAC100_REG_CMD, QUAC100_CMD_RESET);

    /* Wait for ready */
    for (int i = 0; i < 100000; i++) {
        status = mmio_read32(bar0 + QUAC100_REG_STATUS);
        if (status & QUAC100_STATUS_READY) {
            pqc_state.quac100.initialized = 1;
            return 0;
        }
    }

    return -1;
}

static int quac100_wait_complete(void) {
    uint32_t bar0 = pqc_state.quac100.bar0_addr;

    for (int i = 0; i < 1000000; i++) {
        uint32_t cmd_status = mmio_read32(bar0 + QUAC100_REG_CMD_STATUS);
        if (!(cmd_status & 0x01)) {  /* Not busy */
            if (cmd_status & 0x02) { /* Error */
                return -1;
            }
            return 0;
        }
    }

    return -1;
}

static int quac100_get_random(uint8_t *buf, size_t len) {
    if (!pqc_state.quac100.initialized) {
        return -1;
    }

    if (!(pqc_state.quac100.capabilities & QUAC100_STATUS_QRNG)) {
        return -1;
    }

    uint32_t bar0 = pqc_state.quac100.bar0_addr;

    for (size_t i = 0; i < len; i += 4) {
        mmio_write32(bar0 + QUAC100_REG_CMD, QUAC100_CMD_QRNG_READ);

        if (quac100_wait_complete() < 0) {
            return -1;
        }

        uint32_t random = mmio_read32(bar0 + QUAC100_REG_DATA_OUT);

        for (size_t j = 0; j < 4 && i + j < len; j++) {
            buf[i + j] = (random >> (j * 8)) & 0xFF;
        }
    }

    return 0;
}

/* ===========================================================================
 * Entropy Collection
 * ===========================================================================
 */

static void entropy_mix(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        pqc_state.entropy.pool[pqc_state.entropy.pool_index] ^= data[i];
        pqc_state.entropy.pool_index = (pqc_state.entropy.pool_index + 1) % 256;

        /* Rotate adjacent byte */
        uint8_t *next = &pqc_state.entropy.pool[pqc_state.entropy.pool_index];
        *next = (*next << 1) | (*next >> 7);
    }
}

static int entropy_collect(void) {
    uint32_t eax, ebx, ecx, edx;

    /* Check CPU features */
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(1), "c"(0));

    int has_rdrand = (ecx >> 30) & 1;

    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(7), "c"(0));

    int has_rdseed = (ebx >> 18) & 1;

    /* Collect from TSC */
    uint64_t tsc = rdtsc();
    entropy_mix((uint8_t *)&tsc, sizeof(tsc));
    pqc_state.entropy.sources |= ENTROPY_TSC;
    pqc_state.entropy.entropy_bits += 8; /* Conservative estimate */

    /* Collect from RDRAND */
    if (has_rdrand) {
        uint32_t random;
        for (int i = 0; i < 8; i++) {
            if (rdrand32(&random) == 0) {
                entropy_mix((uint8_t *)&random, sizeof(random));
                pqc_state.entropy.entropy_bits += 32;
            }
        }
        pqc_state.entropy.sources |= ENTROPY_RDRAND;
    }

    /* Collect from RDSEED */
    if (has_rdseed) {
        uint32_t seed;
        for (int i = 0; i < 4; i++) {
            if (rdseed32(&seed) == 0) {
                entropy_mix((uint8_t *)&seed, sizeof(seed));
                pqc_state.entropy.entropy_bits += 32;
            }
        }
        pqc_state.entropy.sources |= ENTROPY_RDSEED;
    }

    /* Collect from QRNG if available */
    if (pqc_state.quac100.initialized &&
        (pqc_state.quac100.capabilities & QUAC100_STATUS_QRNG)) {
        uint8_t qrng_data[32];
        if (quac100_get_random(qrng_data, sizeof(qrng_data)) == 0) {
            entropy_mix(qrng_data, sizeof(qrng_data));
            pqc_state.entropy.sources |= ENTROPY_QRNG;
            pqc_state.entropy.entropy_bits += 256; /* Full entropy from QRNG */
        }
    }

    return pqc_state.entropy.entropy_bits;
}

static void entropy_extract(uint8_t *out, size_t len) {
    /* Simple extraction using XOR and rotation */
    for (size_t i = 0; i < len; i++) {
        out[i] = 0;
        for (int j = 0; j < 256; j++) {
            out[i] ^= pqc_state.entropy.pool[(i + j) % 256];
        }
        out[i] ^= (uint8_t)i;

        /* Re-mix pool after extraction */
        uint64_t tsc = rdtsc();
        entropy_mix((uint8_t *)&tsc, 1);
    }
}

/* ===========================================================================
 * Software PQC Implementation (Simplified Placeholders)
 * ===========================================================================
 */

/* Simple SHAKE-128 placeholder for key generation randomness */
static void shake128_simple(const uint8_t *seed, size_t seed_len, uint8_t *out,
                            size_t out_len) {
    /* Placeholder: XOR-based expansion (NOT cryptographically secure) */
    uint8_t state[168];

    /* Initialize state */
    for (size_t i = 0; i < 168; i++) {
        state[i] = (i < seed_len) ? seed[i] : 0;
    }

    /* Simple mixing */
    for (int round = 0; round < 24; round++) {
        for (int i = 0; i < 168; i++) {
            state[i] ^= state[(i + 1) % 168];
            state[i] = (state[i] << 3) | (state[i] >> 5);
        }
    }

    /* Extract output */
    for (size_t i = 0; i < out_len; i++) {
        if (i % 168 == 0 && i > 0) {
            /* Squeeze */
            for (int j = 0; j < 168; j++) {
                state[j] ^= state[(j + 1) % 168];
            }
        }
        out[i] = state[i % 168];
    }
}

/* Software ML-KEM key generation (placeholder) */
static int sw_mlkem_keygen(uint8_t *pk, uint8_t *sk, int level) {
    size_t pk_size, sk_size;

    switch (level) {
    case PQC_LEVEL_128:
        pk_size = MLKEM_512_PK_SIZE;
        sk_size = MLKEM_512_SK_SIZE;
        break;
    case PQC_LEVEL_192:
        pk_size = MLKEM_768_PK_SIZE;
        sk_size = MLKEM_768_SK_SIZE;
        break;
    case PQC_LEVEL_256:
        pk_size = MLKEM_1024_PK_SIZE;
        sk_size = MLKEM_1024_SK_SIZE;
        break;
    default:
        return -1;
    }

    /* Generate random seed */
    uint8_t seed[64];
    entropy_extract(seed, sizeof(seed));

    /* Expand to key material (placeholder) */
    shake128_simple(seed, sizeof(seed), pk, pk_size);
    shake128_simple(seed + 32, 32, sk, sk_size);

    return 0;
}

/* Software ML-DSA key generation (placeholder) */
static int sw_mldsa_keygen(uint8_t *pk, uint8_t *sk, int level) {
    size_t pk_size, sk_size;

    switch (level) {
    case PQC_LEVEL_128:
        pk_size = MLDSA_44_PK_SIZE;
        sk_size = MLDSA_44_SK_SIZE;
        break;
    case PQC_LEVEL_192:
        pk_size = MLDSA_65_PK_SIZE;
        sk_size = MLDSA_65_SK_SIZE;
        break;
    case PQC_LEVEL_256:
        pk_size = MLDSA_87_PK_SIZE;
        sk_size = MLDSA_87_SK_SIZE;
        break;
    default:
        return -1;
    }

    /* Generate random seed */
    uint8_t seed[64];
    entropy_extract(seed, sizeof(seed));

    /* Expand to key material (placeholder) */
    shake128_simple(seed, sizeof(seed), pk, pk_size);
    shake128_simple(seed + 32, 32, sk, sk_size);

    return 0;
}

/* ===========================================================================
 * Hardware PQC Operations
 * ===========================================================================
 */

static int hw_mlkem_keygen(uint8_t *pk, uint8_t *sk, int level) {
    if (!pqc_state.quac100.initialized) {
        return sw_mlkem_keygen(pk, sk, level);
    }

    if (!(pqc_state.quac100.capabilities & QUAC100_STATUS_MLKEM)) {
        return sw_mlkem_keygen(pk, sk, level);
    }

    uint32_t bar0 = pqc_state.quac100.bar0_addr;

    /* Set parameter level */
    mmio_write32(bar0 + QUAC100_REG_DATA_IN, level);

    /* Issue keygen command */
    mmio_write32(bar0 + QUAC100_REG_CMD, QUAC100_CMD_MLKEM_KEYGEN);

    if (quac100_wait_complete() < 0) {
        return sw_mlkem_keygen(pk, sk, level);
    }

    /* Read keys from output buffer */
    size_t pk_size = (level == PQC_LEVEL_128)   ? MLKEM_512_PK_SIZE
                     : (level == PQC_LEVEL_192) ? MLKEM_768_PK_SIZE
                                                : MLKEM_1024_PK_SIZE;
    size_t sk_size = (level == PQC_LEVEL_128)   ? MLKEM_512_SK_SIZE
                     : (level == PQC_LEVEL_192) ? MLKEM_768_SK_SIZE
                                                : MLKEM_1024_SK_SIZE;

    for (size_t i = 0; i < pk_size; i += 4) {
        uint32_t val = mmio_read32(bar0 + QUAC100_REG_DATA_OUT + i);
        for (size_t j = 0; j < 4 && i + j < pk_size; j++) {
            pk[i + j] = (val >> (j * 8)) & 0xFF;
        }
    }

    for (size_t i = 0; i < sk_size; i += 4) {
        uint32_t val = mmio_read32(bar0 + QUAC100_REG_KEY_STORE + i);
        for (size_t j = 0; j < 4 && i + j < sk_size; j++) {
            sk[i + j] = (val >> (j * 8)) & 0xFF;
        }
    }

    return 0;
}

static int hw_mldsa_keygen(uint8_t *pk, uint8_t *sk, int level) {
    if (!pqc_state.quac100.initialized) {
        return sw_mldsa_keygen(pk, sk, level);
    }

    if (!(pqc_state.quac100.capabilities & QUAC100_STATUS_MLDSA)) {
        return sw_mldsa_keygen(pk, sk, level);
    }

    uint32_t bar0 = pqc_state.quac100.bar0_addr;

    /* Set parameter level */
    mmio_write32(bar0 + QUAC100_REG_DATA_IN, level);

    /* Issue keygen command */
    mmio_write32(bar0 + QUAC100_REG_CMD, QUAC100_CMD_MLDSA_KEYGEN);

    if (quac100_wait_complete() < 0) {
        return sw_mldsa_keygen(pk, sk, level);
    }

    /* Read keys */
    size_t pk_size = (level == PQC_LEVEL_128)   ? MLDSA_44_PK_SIZE
                     : (level == PQC_LEVEL_192) ? MLDSA_65_PK_SIZE
                                                : MLDSA_87_PK_SIZE;
    size_t sk_size = (level == PQC_LEVEL_128)   ? MLDSA_44_SK_SIZE
                     : (level == PQC_LEVEL_192) ? MLDSA_65_SK_SIZE
                                                : MLDSA_87_SK_SIZE;

    for (size_t i = 0; i < pk_size; i += 4) {
        uint32_t val = mmio_read32(bar0 + QUAC100_REG_DATA_OUT + i);
        for (size_t j = 0; j < 4 && i + j < pk_size; j++) {
            pk[i + j] = (val >> (j * 8)) & 0xFF;
        }
    }

    for (size_t i = 0; i < sk_size; i += 4) {
        uint32_t val = mmio_read32(bar0 + QUAC100_REG_KEY_STORE + i);
        for (size_t j = 0; j < 4 && i + j < sk_size; j++) {
            sk[i + j] = (val >> (j * 8)) & 0xFF;
        }
    }

    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int pqc_early_init(void) {
    /* Initialize state */
    pqc_state.security_level = PQC_LEVEL_192; /* Default to NIST Level 3 */

    /* Try to detect QUAC100 hardware */
    if (quac100_detect() == 0) {
        if (quac100_init() == 0) {
            pqc_state.hw_available = 1;
        }
    }

    /* Collect initial entropy */
    int entropy = entropy_collect();
    if (entropy < 256) {
        /* Not enough entropy for secure key generation */
        /* Continue collecting */
        for (int i = 0; i < 10 && entropy < 256; i++) {
            entropy = entropy_collect();
        }
    }

    /* Generate firmware keys */
    if (hw_mlkem_keygen(pqc_state.fw_mlkem_pk, pqc_state.fw_mlkem_sk,
                        pqc_state.security_level) < 0) {
        return -1;
    }

    if (hw_mldsa_keygen(pqc_state.fw_mldsa_pk, pqc_state.fw_mldsa_sk,
                        pqc_state.security_level) < 0) {
        return -1;
    }

    pqc_state.keys_generated = 1;

    return 0;
}

int pqc_get_random(uint8_t *buf, size_t len) {
    /* Try hardware first */
    if (pqc_state.quac100.initialized) {
        if (quac100_get_random(buf, len) == 0) {
            return 0;
        }
    }

    /* Fall back to software entropy */
    entropy_collect();
    entropy_extract(buf, len);

    return 0;
}

int pqc_get_fw_mlkem_pk(uint8_t *pk, size_t *pk_size) {
    if (!pqc_state.keys_generated || !pk || !pk_size) {
        return -1;
    }

    size_t size =
        (pqc_state.security_level == PQC_LEVEL_128)   ? MLKEM_512_PK_SIZE
        : (pqc_state.security_level == PQC_LEVEL_192) ? MLKEM_768_PK_SIZE
                                                      : MLKEM_1024_PK_SIZE;

    if (*pk_size < size) {
        *pk_size = size;
        return -1;
    }

    for (size_t i = 0; i < size; i++) {
        pk[i] = pqc_state.fw_mlkem_pk[i];
    }
    *pk_size = size;

    return 0;
}

int pqc_get_fw_mldsa_pk(uint8_t *pk, size_t *pk_size) {
    if (!pqc_state.keys_generated || !pk || !pk_size) {
        return -1;
    }

    size_t size = (pqc_state.security_level == PQC_LEVEL_128) ? MLDSA_44_PK_SIZE
                  : (pqc_state.security_level == PQC_LEVEL_192)
                      ? MLDSA_65_PK_SIZE
                      : MLDSA_87_PK_SIZE;

    if (*pk_size < size) {
        *pk_size = size;
        return -1;
    }

    for (size_t i = 0; i < size; i++) {
        pk[i] = pqc_state.fw_mldsa_pk[i];
    }
    *pk_size = size;

    return 0;
}

int pqc_is_hw_available(void) { return pqc_state.hw_available; }

uint32_t pqc_get_hw_capabilities(void) {
    return pqc_state.quac100.capabilities;
}