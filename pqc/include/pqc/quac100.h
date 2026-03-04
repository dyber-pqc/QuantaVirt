/* ===========================================================================
 * QuantaVirt Hypervisor - QUAC100 PQC Accelerator Driver Interface
 * File: pqc/include/pqc/quac100.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Hardware abstraction layer for the QUAC100 Post-Quantum Cryptographic
 * Accelerator. Provides hardware-accelerated cryptographic operations for:
 *
 * - ML-KEM key generation, encapsulation, decapsulation
 * - ML-DSA key generation, signing, verification
 * - True Quantum Random Number Generation (QRNG)
 * - Secure key storage with hardware protection
 *
 * The QUAC100 is a PCIe card that offloads PQC operations from the CPU,
 * providing significant performance improvements and enhanced security
 * through hardware key isolation.
 *
 * When QUAC100 is not available, the software implementation is used.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_QUAC100_H
#define QUANTAVIRT_PQC_QUAC100_H

/*
 * Use project types if already included, otherwise pull in boot/types.h.
 */
#if defined(QUANTAVIRT_TYPES_H) || defined(QUANTAVIRT_BOOT_TYPES_H)
/* Types already provided */
#else
#include <boot/types.h>
#endif
#include "crypto.h"
#include "mlkem.h"
#include "mldsa.h"

/* ===========================================================================
 * QUAC100 Hardware Constants
 * ===========================================================================
 */

/* PCIe Identification */
#define QUAC100_VENDOR_ID           0x1DB7      /* Dyber, Inc. */
#define QUAC100_DEVICE_ID           0x0100      /* QUAC100 Gen 1 */
#define QUAC100_DEVICE_ID_GEN2      0x0200      /* QUAC100 Gen 2 (future) */

/* PCIe Configuration */
#define QUAC100_BAR0_SIZE           (64 * 1024)     /* 64KB MMIO */
#define QUAC100_BAR2_SIZE           (1024 * 1024)   /* 1MB DMA region */

/* Hardware Capabilities */
#define QUAC100_MAX_PENDING_OPS     256         /* Max concurrent operations */
#define QUAC100_CMD_RING_SIZE       512         /* Command ring entries */
#define QUAC100_RESP_RING_SIZE      512         /* Response ring entries */

/* ===========================================================================
 * QUAC100 Register Map (BAR0)
 * ===========================================================================
 */

/* Control/Status Registers */
#define QUAC100_REG_VERSION         0x0000      /* Hardware version (RO) */
#define QUAC100_REG_STATUS          0x0004      /* Device status (RO) */
#define QUAC100_REG_CONTROL         0x0008      /* Device control (RW) */
#define QUAC100_REG_INT_STATUS      0x000C      /* Interrupt status (R/W1C) */
#define QUAC100_REG_INT_ENABLE      0x0010      /* Interrupt enable (RW) */
#define QUAC100_REG_INT_MASK        0x0014      /* Interrupt mask (RW) */

/* Capability Registers */
#define QUAC100_REG_CAPS            0x0020      /* Capabilities (RO) */
#define QUAC100_REG_CAPS_EXT        0x0024      /* Extended capabilities (RO) */
#define QUAC100_REG_MAX_OPS         0x0028      /* Max operations/sec (RO) */
#define QUAC100_REG_KEY_SLOTS       0x002C      /* Number of key slots (RO) */

/* Command Ring Registers */
#define QUAC100_REG_CMD_BASE_LO     0x0100      /* Command ring base (low) */
#define QUAC100_REG_CMD_BASE_HI     0x0104      /* Command ring base (high) */
#define QUAC100_REG_CMD_SIZE        0x0108      /* Command ring size */
#define QUAC100_REG_CMD_HEAD        0x010C      /* Command ring head (HW) */
#define QUAC100_REG_CMD_TAIL        0x0110      /* Command ring tail (SW) */
#define QUAC100_REG_CMD_DOORBELL    0x0114      /* Command doorbell */

/* Response Ring Registers */
#define QUAC100_REG_RESP_BASE_LO    0x0120      /* Response ring base (low) */
#define QUAC100_REG_RESP_BASE_HI    0x0124      /* Response ring base (high) */
#define QUAC100_REG_RESP_SIZE       0x0128      /* Response ring size */
#define QUAC100_REG_RESP_HEAD       0x012C      /* Response ring head (SW) */
#define QUAC100_REG_RESP_TAIL       0x0130      /* Response ring tail (HW) */

/* QRNG Registers */
#define QUAC100_REG_QRNG_STATUS     0x0200      /* QRNG status */
#define QUAC100_REG_QRNG_DATA       0x0204      /* QRNG data (32-bit) */
#define QUAC100_REG_QRNG_CTRL       0x0208      /* QRNG control */
#define QUAC100_REG_QRNG_HEALTH     0x020C      /* QRNG health status */

/* Key Storage Registers */
#define QUAC100_REG_KEYSTORE_STATUS 0x0300      /* Keystore status */
#define QUAC100_REG_KEYSTORE_CTRL   0x0304      /* Keystore control */

/* Performance Counters */
#define QUAC100_REG_PERF_MLKEM      0x0400      /* ML-KEM operations count */
#define QUAC100_REG_PERF_MLDSA      0x0404      /* ML-DSA operations count */
#define QUAC100_REG_PERF_QRNG       0x0408      /* QRNG bytes generated */
#define QUAC100_REG_PERF_ERRORS     0x040C      /* Error count */

/* ===========================================================================
 * Register Bit Definitions
 * ===========================================================================
 */

/* STATUS register bits */
#define QUAC100_STATUS_READY        (1 << 0)    /* Device ready */
#define QUAC100_STATUS_BUSY         (1 << 1)    /* Device busy */
#define QUAC100_STATUS_ERROR        (1 << 2)    /* Error condition */
#define QUAC100_STATUS_QRNG_READY   (1 << 4)    /* QRNG ready */
#define QUAC100_STATUS_KEYSTORE_OK  (1 << 5)    /* Keystore initialized */
#define QUAC100_STATUS_TEMP_WARN    (1 << 8)    /* Temperature warning */
#define QUAC100_STATUS_TEMP_CRIT    (1 << 9)    /* Temperature critical */

/* CONTROL register bits */
#define QUAC100_CTRL_ENABLE         (1 << 0)    /* Enable device */
#define QUAC100_CTRL_RESET          (1 << 1)    /* Soft reset */
#define QUAC100_CTRL_INT_ENABLE     (1 << 2)    /* Global interrupt enable */
#define QUAC100_CTRL_DMA_ENABLE     (1 << 3)    /* DMA enable */
#define QUAC100_CTRL_QRNG_ENABLE    (1 << 4)    /* QRNG enable */

/* CAPS register bits */
#define QUAC100_CAP_MLKEM_512       (1 << 0)    /* ML-KEM-512 supported */
#define QUAC100_CAP_MLKEM_768       (1 << 1)    /* ML-KEM-768 supported */
#define QUAC100_CAP_MLKEM_1024      (1 << 2)    /* ML-KEM-1024 supported */
#define QUAC100_CAP_MLDSA_44        (1 << 4)    /* ML-DSA-44 supported */
#define QUAC100_CAP_MLDSA_65        (1 << 5)    /* ML-DSA-65 supported */
#define QUAC100_CAP_MLDSA_87        (1 << 6)    /* ML-DSA-87 supported */
#define QUAC100_CAP_SLHDSA          (1 << 8)    /* SLH-DSA supported */
#define QUAC100_CAP_QRNG            (1 << 12)   /* QRNG available */
#define QUAC100_CAP_KEYSTORE        (1 << 13)   /* Hardware keystore */
#define QUAC100_CAP_AES_ACCEL       (1 << 14)   /* AES acceleration */
#define QUAC100_CAP_SHA3_ACCEL      (1 << 15)   /* SHA3 acceleration */

/* Interrupt bits */
#define QUAC100_INT_CMD_COMPLETE    (1 << 0)    /* Command completed */
#define QUAC100_INT_ERROR           (1 << 1)    /* Error occurred */
#define QUAC100_INT_QRNG_READY      (1 << 2)    /* QRNG data available */
#define QUAC100_INT_TEMP_WARN       (1 << 4)    /* Temperature warning */
#define QUAC100_INT_TEMP_CRIT       (1 << 5)    /* Temperature critical */

/* ===========================================================================
 * Command Opcodes
 * ===========================================================================
 */

typedef enum {
    /* ML-KEM operations */
    QUAC100_OP_MLKEM_KEYGEN         = 0x0100,
    QUAC100_OP_MLKEM_ENCAPS         = 0x0101,
    QUAC100_OP_MLKEM_DECAPS         = 0x0102,

    /* ML-DSA operations */
    QUAC100_OP_MLDSA_KEYGEN         = 0x0200,
    QUAC100_OP_MLDSA_SIGN           = 0x0201,
    QUAC100_OP_MLDSA_VERIFY         = 0x0202,

    /* SLH-DSA operations */
    QUAC100_OP_SLHDSA_KEYGEN        = 0x0300,
    QUAC100_OP_SLHDSA_SIGN          = 0x0301,
    QUAC100_OP_SLHDSA_VERIFY        = 0x0302,

    /* QRNG operations */
    QUAC100_OP_QRNG_GET             = 0x0400,
    QUAC100_OP_QRNG_RESEED          = 0x0401,

    /* Key storage operations */
    QUAC100_OP_KEY_STORE            = 0x0500,
    QUAC100_OP_KEY_LOAD             = 0x0501,
    QUAC100_OP_KEY_DELETE           = 0x0502,
    QUAC100_OP_KEY_LIST             = 0x0503,

    /* Hash operations (if accelerated) */
    QUAC100_OP_SHA3_256             = 0x0600,
    QUAC100_OP_SHA3_512             = 0x0601,
    QUAC100_OP_SHAKE128             = 0x0602,
    QUAC100_OP_SHAKE256             = 0x0603,

    /* AES operations (if accelerated) */
    QUAC100_OP_AES_GCM_ENCRYPT      = 0x0700,
    QUAC100_OP_AES_GCM_DECRYPT      = 0x0701,

    /* Management operations */
    QUAC100_OP_GET_STATUS           = 0x0F00,
    QUAC100_OP_SELF_TEST            = 0x0F01,
    QUAC100_OP_ZEROIZE              = 0x0F02,
} quac100_opcode_t;

/* ===========================================================================
 * Command/Response Structures
 * ===========================================================================
 */

/**
 * Command descriptor (in command ring)
 */
typedef struct __attribute__((packed)) {
    uint16_t opcode;                /* Operation code */
    uint16_t flags;                 /* Operation flags */
    uint32_t request_id;            /* Unique request ID */
    uint64_t input_addr;            /* DMA address of input data */
    uint32_t input_len;             /* Input data length */
    uint64_t output_addr;           /* DMA address for output */
    uint32_t output_len;            /* Expected output length */
    uint32_t param1;                /* Operation-specific parameter */
    uint32_t param2;                /* Operation-specific parameter */
    uint32_t key_slot;              /* Key slot (for key operations) */
    uint32_t reserved[2];           /* Reserved for future use */
} quac100_cmd_t;

/**
 * Response descriptor (in response ring)
 */
typedef struct __attribute__((packed)) {
    uint32_t request_id;            /* Matching request ID */
    uint32_t status;                /* Operation status */
    uint32_t output_len;            /* Actual output length */
    uint32_t error_code;            /* Error code (if status != 0) */
    uint64_t timestamp;             /* Completion timestamp */
    uint32_t reserved[4];           /* Reserved */
} quac100_resp_t;

/* Response status codes */
#define QUAC100_RESP_SUCCESS        0x0000
#define QUAC100_RESP_ERROR          0x0001
#define QUAC100_RESP_INVALID_OP     0x0002
#define QUAC100_RESP_INVALID_PARAM  0x0003
#define QUAC100_RESP_DMA_ERROR      0x0004
#define QUAC100_RESP_KEY_NOT_FOUND  0x0005
#define QUAC100_RESP_KEY_SLOT_FULL  0x0006
#define QUAC100_RESP_VERIFY_FAIL    0x0007
#define QUAC100_RESP_QRNG_FAIL      0x0008
#define QUAC100_RESP_BUSY           0x0009
#define QUAC100_RESP_TIMEOUT        0x000A

/* Command flags */
#define QUAC100_FLAG_ASYNC          (1 << 0)    /* Asynchronous operation */
#define QUAC100_FLAG_USE_KEYSLOT    (1 << 1)    /* Use hardware key slot */
#define QUAC100_FLAG_NO_OUTPUT      (1 << 2)    /* No output expected */

/* ===========================================================================
 * Key Slot Management
 * ===========================================================================
 */

/* Key slot types */
typedef enum {
    QUAC100_KEY_NONE        = 0,
    QUAC100_KEY_MLKEM_SK    = 1,    /* ML-KEM secret key */
    QUAC100_KEY_MLKEM_PK    = 2,    /* ML-KEM public key */
    QUAC100_KEY_MLDSA_SK    = 3,    /* ML-DSA secret key */
    QUAC100_KEY_MLDSA_PK    = 4,    /* ML-DSA public key */
    QUAC100_KEY_AES256      = 5,    /* AES-256 key */
    QUAC100_KEY_MASTER      = 6,    /* Master key (never exported) */
} quac100_key_type_t;

/**
 * Key slot information
 */
typedef struct {
    uint32_t slot_id;               /* Slot index */
    quac100_key_type_t type;        /* Key type */
    uint32_t algorithm;             /* Algorithm variant */
    uint32_t flags;                 /* Key flags */
    uint64_t created;               /* Creation timestamp */
    uint64_t last_used;             /* Last use timestamp */
    uint32_t use_count;             /* Number of uses */
    uint8_t key_id[32];             /* Key identifier (hash) */
} quac100_key_slot_t;

/* Key flags */
#define QUAC100_KEY_FLAG_EXPORTABLE     (1 << 0)
#define QUAC100_KEY_FLAG_PERSISTENT     (1 << 1)
#define QUAC100_KEY_FLAG_SIGN_ONLY      (1 << 2)
#define QUAC100_KEY_FLAG_DECRYPT_ONLY   (1 << 3)

/* ===========================================================================
 * Device Context
 * ===========================================================================
 */

/**
 * QUAC100 device context
 */
typedef struct {
    /* PCIe device info */
    uint16_t vendor_id;
    uint16_t device_id;
    uint8_t bus;
    uint8_t device;
    uint8_t function;
    uint8_t irq;

    /* Memory mapped regions */
    volatile void *mmio_base;       /* BAR0 MMIO */
    void *dma_region;               /* BAR2 DMA region */
    uint64_t dma_phys;              /* DMA physical address */

    /* Ring buffers */
    quac100_cmd_t *cmd_ring;        /* Command ring */
    uint64_t cmd_ring_phys;
    uint32_t cmd_head;              /* Software head pointer */
    uint32_t cmd_tail;              /* Hardware tail pointer */

    quac100_resp_t *resp_ring;      /* Response ring */
    uint64_t resp_ring_phys;
    uint32_t resp_head;             /* Software head pointer */
    uint32_t resp_tail;             /* Hardware tail pointer */

    /* State */
    bool initialized;
    bool enabled;
    uint32_t capabilities;
    uint32_t num_key_slots;
    uint32_t next_request_id;

    /* Statistics */
    uint64_t ops_submitted;
    uint64_t ops_completed;
    uint64_t ops_failed;
    uint64_t qrng_bytes;
    uint64_t interrupts;

    /* Synchronization */
    /* spinlock_t lock; */          /* Would use hypervisor spinlock */
} quac100_device_t;

/* ===========================================================================
 * Driver API
 * ===========================================================================
 */

/**
 * Probe for QUAC100 device on PCIe bus
 *
 * @return  Device context or NULL if not found
 */
quac100_device_t *quac100_probe(void);

/**
 * Initialize QUAC100 device
 *
 * @param dev   Device context from probe
 * @return      0 on success
 */
int quac100_init(quac100_device_t *dev);

/**
 * Shutdown QUAC100 device
 *
 * @param dev   Device context
 */
void quac100_shutdown(quac100_device_t *dev);

/**
 * Enable QUAC100 operations
 *
 * @param dev   Device context
 * @return      0 on success
 */
int quac100_enable(quac100_device_t *dev);

/**
 * Disable QUAC100 operations
 *
 * @param dev   Device context
 */
void quac100_disable(quac100_device_t *dev);

/**
 * Reset QUAC100 device
 *
 * @param dev   Device context
 * @return      0 on success
 */
int quac100_reset(quac100_device_t *dev);

/**
 * Check if device is ready
 *
 * @param dev   Device context
 * @return      true if ready
 */
bool quac100_is_ready(quac100_device_t *dev);

/**
 * Get device capabilities
 *
 * @param dev   Device context
 * @return      Capability flags
 */
uint32_t quac100_get_capabilities(quac100_device_t *dev);

/* ===========================================================================
 * Cryptographic Operations
 * ===========================================================================
 */

/**
 * Generate ML-KEM keypair using QUAC100
 *
 * @param dev       Device context
 * @param variant   ML-KEM variant
 * @param pk        Output public key (or NULL to store in slot)
 * @param sk        Output secret key (or NULL to store in slot)
 * @param slot      Key slot to store in (-1 for none)
 * @return          0 on success
 */
int quac100_mlkem_keygen(quac100_device_t *dev,
                         mlkem_variant_t variant,
                         uint8_t *pk, uint8_t *sk,
                         int slot);

/**
 * ML-KEM encapsulation using QUAC100
 *
 * @param dev       Device context
 * @param variant   ML-KEM variant
 * @param pk        Public key (or NULL to use slot)
 * @param pk_slot   Public key slot (-1 if using pk pointer)
 * @param ct        Output ciphertext
 * @param ss        Output shared secret
 * @return          0 on success
 */
int quac100_mlkem_encaps(quac100_device_t *dev,
                         mlkem_variant_t variant,
                         const uint8_t *pk, int pk_slot,
                         uint8_t *ct,
                         uint8_t ss[MLKEM_SHARED_SECRET_SIZE]);

/**
 * ML-KEM decapsulation using QUAC100
 *
 * @param dev       Device context
 * @param variant   ML-KEM variant
 * @param sk        Secret key (or NULL to use slot)
 * @param sk_slot   Secret key slot (-1 if using sk pointer)
 * @param ct        Ciphertext
 * @param ss        Output shared secret
 * @return          0 on success
 */
int quac100_mlkem_decaps(quac100_device_t *dev,
                         mlkem_variant_t variant,
                         const uint8_t *sk, int sk_slot,
                         const uint8_t *ct,
                         uint8_t ss[MLKEM_SHARED_SECRET_SIZE]);

/**
 * Generate ML-DSA keypair using QUAC100
 */
int quac100_mldsa_keygen(quac100_device_t *dev,
                         mldsa_variant_t variant,
                         uint8_t *pk, uint8_t *sk,
                         int slot);

/**
 * ML-DSA sign using QUAC100
 */
int quac100_mldsa_sign(quac100_device_t *dev,
                       mldsa_variant_t variant,
                       const uint8_t *sk, int sk_slot,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t *sig, size_t *sig_len);

/**
 * ML-DSA verify using QUAC100
 */
int quac100_mldsa_verify(quac100_device_t *dev,
                         mldsa_variant_t variant,
                         const uint8_t *pk, int pk_slot,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len);

/* ===========================================================================
 * QRNG Operations
 * ===========================================================================
 */

/**
 * Get random bytes from QRNG
 *
 * @param dev   Device context
 * @param buf   Output buffer
 * @param len   Number of bytes
 * @return      0 on success
 */
int quac100_qrng_get(quac100_device_t *dev, uint8_t *buf, size_t len);

/**
 * Check QRNG health status
 *
 * @param dev   Device context
 * @return      0 if healthy
 */
int quac100_qrng_health_check(quac100_device_t *dev);

/**
 * Reseed QRNG entropy pool
 *
 * @param dev   Device context
 * @return      0 on success
 */
int quac100_qrng_reseed(quac100_device_t *dev);

/* ===========================================================================
 * Key Storage Operations
 * ===========================================================================
 */

/**
 * Store key in hardware slot
 *
 * @param dev       Device context
 * @param slot      Slot index
 * @param type      Key type
 * @param key       Key data
 * @param key_len   Key length
 * @param flags     Key flags
 * @return          0 on success
 */
int quac100_key_store(quac100_device_t *dev,
                      uint32_t slot,
                      quac100_key_type_t type,
                      const uint8_t *key, size_t key_len,
                      uint32_t flags);

/**
 * Load key from hardware slot
 *
 * @param dev       Device context
 * @param slot      Slot index
 * @param key       Output buffer (NULL to check if exists)
 * @param key_len   Buffer size / actual length
 * @return          0 on success
 */
int quac100_key_load(quac100_device_t *dev,
                     uint32_t slot,
                     uint8_t *key, size_t *key_len);

/**
 * Delete key from hardware slot
 *
 * @param dev   Device context
 * @param slot  Slot index
 * @return      0 on success
 */
int quac100_key_delete(quac100_device_t *dev, uint32_t slot);

/**
 * Get key slot information
 *
 * @param dev   Device context
 * @param slot  Slot index
 * @param info  Output slot info
 * @return      0 on success
 */
int quac100_key_info(quac100_device_t *dev,
                     uint32_t slot,
                     quac100_key_slot_t *info);

/**
 * Zeroize all keys (emergency)
 *
 * @param dev   Device context
 * @return      0 on success
 */
int quac100_zeroize_all(quac100_device_t *dev);

/* ===========================================================================
 * Interrupt Handling
 * ===========================================================================
 */

/**
 * QUAC100 interrupt handler
 *
 * @param dev   Device context
 * @return      true if interrupt was from this device
 */
bool quac100_irq_handler(quac100_device_t *dev);

/**
 * Poll for completion (non-interrupt mode)
 *
 * @param dev       Device context
 * @param timeout   Timeout in microseconds
 * @return          Number of completions processed
 */
int quac100_poll(quac100_device_t *dev, uint32_t timeout);

/* ===========================================================================
 * Diagnostics
 * ===========================================================================
 */

/**
 * Run QUAC100 self-test
 *
 * @param dev   Device context
 * @return      0 if all tests pass
 */
int quac100_self_test(quac100_device_t *dev);

/**
 * Get device statistics
 */
void quac100_get_stats(quac100_device_t *dev,
                       uint64_t *submitted, uint64_t *completed,
                       uint64_t *failed, uint64_t *qrng_bytes);

/**
 * Dump device state for debugging
 */
void quac100_dump_state(quac100_device_t *dev);

#endif /* QUANTAVIRT_PQC_QUAC100_H */
