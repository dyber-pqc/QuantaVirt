/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 PQC Accelerator Driver
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * QUAC100 is a PCIe-based Post-Quantum Cryptographic accelerator providing:
 * - ML-KEM key encapsulation (512/768/1024-bit)
 * - ML-DSA digital signatures (44/65/87)
 * - SLH-DSA signatures
 * - True Quantum Random Number Generator (QRNG)
 * - Hardware-protected key storage
 */

#ifndef QUANTAVIRT_QUAC100_CORE_H
#define QUANTAVIRT_QUAC100_CORE_H

#include <quantavirt/types.h>
#include <quantavirt/pci.h>
#include <quantavirt/spinlock.h>

/* DMA address type (physical address for DMA operations) */
typedef uint64_t dma_addr_t;

/* QUAC100 PCI IDs */
#define QUAC100_VENDOR_ID       0x1D9B  /* Dyber, Inc. */
#define QUAC100_DEVICE_ID       0x0100  /* QUAC100 */

/* MMIO BAR layout (256KB) */
#define QUAC100_BAR_SIZE        (256 * 1024)
#define QUAC100_REG_OFFSET      0x0000      /* Registers: 0x0000-0x0FFF (4KB) */
#define QUAC100_CMD_OFFSET      0x1000      /* Command ring: 0x1000-0x1FFF (4KB) */
#define QUAC100_RESP_OFFSET     0x2000      /* Response ring: 0x2000-0x2FFF (4KB) */
#define QUAC100_FW_OFFSET       0x10000     /* Firmware: 0x10000-0x3FFFF (192KB) */

/* Register offsets */
#define QUAC100_REG_VERSION     0x00    /* Version register (RO) */
#define QUAC100_REG_STATUS      0x04    /* Status register (RO) */
#define QUAC100_REG_CONTROL     0x08    /* Control register (RW) */
#define QUAC100_REG_INTR_STATUS 0x0C    /* Interrupt status (RW1C) */
#define QUAC100_REG_INTR_MASK   0x10    /* Interrupt mask (RW) */
#define QUAC100_REG_CAPS        0x14    /* Capabilities (RO) */
#define QUAC100_REG_CMD_BASE_LO 0x18    /* Command ring base (low, RW) */
#define QUAC100_REG_CMD_BASE_HI 0x1C    /* Command ring base (high, RW) */
#define QUAC100_REG_CMD_HEAD    0x20    /* Command ring head (RW) */
#define QUAC100_REG_CMD_TAIL    0x24    /* Command ring tail (RO) */
#define QUAC100_REG_RESP_BASE_LO 0x28   /* Response ring base (low, RW) */
#define QUAC100_REG_RESP_BASE_HI 0x2C   /* Response ring base (high, RW) */
#define QUAC100_REG_CMD_SIZE    0x30    /* Command ring size (RW) */
#define QUAC100_REG_RESP_SIZE   0x34    /* Response ring size (RW) */
#define QUAC100_REG_RESP_HEAD   0x38    /* Response ring head (RO) */
#define QUAC100_REG_RESP_TAIL   0x3C    /* Response ring tail (RW) */
#define QUAC100_REG_QRNG_DATA   0x100   /* QRNG data register (RO) */
#define QUAC100_REG_QRNG_STATUS 0x104   /* QRNG status (RO) */

/* Status register bits */
#define QUAC100_STATUS_READY    (1 << 0)    /* Device ready */
#define QUAC100_STATUS_ERROR    (1 << 1)    /* Error condition */
#define QUAC100_STATUS_BUSY     (1 << 2)    /* Device busy */
#define QUAC100_STATUS_FW_OK    (1 << 3)    /* Firmware loaded */
#define QUAC100_STATUS_QRNG_RDY (1 << 4)    /* QRNG ready */

/* Control register bits */
#define QUAC100_CTRL_ENABLE     (1 << 0)    /* Enable device */
#define QUAC100_CTRL_RESET      (1 << 1)    /* Software reset */
#define QUAC100_CTRL_INT_ENABLE (1 << 2)    /* Global interrupt enable */
#define QUAC100_CTRL_DMA_ENABLE (1 << 3)    /* DMA enable */
#define QUAC100_CTRL_FW_LOAD    (1 << 4)    /* Load firmware */
#define QUAC100_CTRL_QRNG_EN    (1 << 5)    /* Enable QRNG */

/* Interrupt bits */
#define QUAC100_INTR_CMD_DONE   (1 << 0)    /* Command completed */
#define QUAC100_INTR_ERROR      (1 << 1)    /* Error interrupt */
#define QUAC100_INTR_QRNG_RDY   (1 << 2)    /* QRNG data ready */

/* Capability bits */
#define QUAC100_CAP_MLKEM512    (1 << 0)
#define QUAC100_CAP_MLKEM768    (1 << 1)
#define QUAC100_CAP_MLKEM1024   (1 << 2)
#define QUAC100_CAP_MLDSA44     (1 << 3)
#define QUAC100_CAP_MLDSA65     (1 << 4)
#define QUAC100_CAP_MLDSA87     (1 << 5)
#define QUAC100_CAP_SLHDSA      (1 << 6)
#define QUAC100_CAP_QRNG        (1 << 7)
#define QUAC100_CAP_KEYSTORE    (1 << 8)

/* Command types */
enum quac100_cmd_type {
    QUAC100_CMD_NOP = 0,
    QUAC100_CMD_MLKEM_KEYGEN,
    QUAC100_CMD_MLKEM_ENCAPS,
    QUAC100_CMD_MLKEM_DECAPS,
    QUAC100_CMD_MLDSA_KEYGEN,
    QUAC100_CMD_MLDSA_SIGN,
    QUAC100_CMD_MLDSA_VERIFY,
    QUAC100_CMD_SLHDSA_KEYGEN,
    QUAC100_CMD_SLHDSA_SIGN,
    QUAC100_CMD_SLHDSA_VERIFY,
    QUAC100_CMD_QRNG_READ,
    QUAC100_CMD_KEY_STORE,
    QUAC100_CMD_KEY_LOAD,
    QUAC100_CMD_KEY_DELETE,
};

/* Command descriptor */
struct quac100_cmd {
    uint32_t type;              /* Command type */
    uint32_t flags;             /* Command flags */
    uint64_t input_addr;        /* DMA address for input */
    uint32_t input_len;         /* Input length */
    uint64_t output_addr;       /* DMA address for output */
    uint32_t output_len;        /* Output length */
    uint32_t key_id;            /* Key ID (for keystore ops) */
    uint32_t reserved[9];       /* Reserved for alignment */
} __attribute__((aligned(64)));

/* Response descriptor */
struct quac100_resp {
    uint32_t status;            /* Response status */
    uint32_t output_len;        /* Actual output length */
    uint64_t reserved[6];       /* Reserved */
} __attribute__((aligned(64)));

/* Response status codes */
#define QUAC100_RESP_OK         0
#define QUAC100_RESP_ERROR      1
#define QUAC100_RESP_INVALID    2
#define QUAC100_RESP_BUSY       3
#define QUAC100_RESP_NO_MEM     4
#define QUAC100_RESP_BAD_KEY    5

/* DMA ring buffer */
struct quac100_ring {
    void *base;                 /* Virtual base address */
    dma_addr_t dma_addr;        /* DMA address */
    uint32_t size;              /* Number of entries */
    uint32_t head;              /* Head pointer */
    uint32_t tail;              /* Tail pointer */
    spinlock_t lock;            /* Ring lock */
};

/* QUAC100 device structure */
struct quac100_device {
    pci_device_t *pdev;         /* PCI device */
    volatile void *mmio;        /* MMIO base address */
    
    /* DMA rings */
    struct quac100_ring cmd_ring;
    struct quac100_ring resp_ring;
    
    /* Device state */
    uint32_t version;           /* Hardware version */
    uint32_t capabilities;      /* Device capabilities */
    bool ready;                 /* Device ready */
    bool fw_loaded;             /* Firmware loaded */
    
    /* IRQ */
    int irq;
    bool msi_enabled;
    
    /* Synchronization */
    spinlock_t lock;            /* Device lock */
    uint32_t wait_flag;         /* Wait flag for commands */
    
    /* Statistics */
    struct {
        uint64_t commands;
        uint64_t completions;
        uint64_t errors;
        uint64_t qrng_bytes;
    } stats;
    
    /* Keystore */
    void *keystore;             /* Hardware keystore pointer */
};

/* DMA buffer (used by quac100_dma.c and quac100_mlkem.c) */
struct quac100_dma_buf {
    void *cpu_addr;
    dma_addr_t dma_addr;
    size_t size;
    bool in_use;
};

/* DMA operations */
int quac100_dma_init(struct quac100_device *dev);
void quac100_dma_cleanup(struct quac100_device *dev);
struct quac100_dma_buf *quac100_dma_alloc(size_t size);
void quac100_dma_free(struct quac100_dma_buf *buf);
int quac100_dma_copy_to(struct quac100_dma_buf *buf, const void *src, size_t len);
int quac100_dma_copy_from(void *dst, const struct quac100_dma_buf *buf, size_t len);

/* Function declarations */

/* Core operations */
int quac100_init(void);
void quac100_exit(void);
struct quac100_device *quac100_get_device(void);

/* Device management */
int quac100_probe(pci_device_t *pdev, uint32_t device_id);
void quac100_remove(pci_device_t *pdev);
int quac100_reset(struct quac100_device *dev);
int quac100_enable(struct quac100_device *dev);
void quac100_disable(struct quac100_device *dev);

/* Register I/O */
static inline uint32_t quac100_read32(struct quac100_device *dev, uint32_t offset)
{
    return (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset));
}

static inline void quac100_write32(struct quac100_device *dev, uint32_t offset, uint32_t val)
{
    (*(volatile uint32_t *)((uint8_t *)dev->mmio + offset) = (val));
}

static inline uint64_t quac100_read64(struct quac100_device *dev, uint32_t offset)
{
    return (*(volatile uint64_t *)((uint8_t *)dev->mmio + offset));
}

static inline void quac100_write64(struct quac100_device *dev, uint32_t offset, uint64_t val)
{
    (*(volatile uint64_t *)((uint8_t *)dev->mmio + offset) = (val));
}

/* Command submission */
int quac100_submit_cmd(struct quac100_device *dev, struct quac100_cmd *cmd,
                       struct quac100_resp *resp);
int quac100_submit_cmd_async(struct quac100_device *dev, struct quac100_cmd *cmd);
int quac100_wait_completion(struct quac100_device *dev, struct quac100_resp *resp);

/* ML-KEM operations */
int quac100_mlkem_keygen(struct quac100_device *dev, int variant,
                         void *public_key, void *secret_key);
int quac100_mlkem_encaps(struct quac100_device *dev, int variant,
                         const void *public_key, void *ciphertext, void *shared_secret);
int quac100_mlkem_decaps(struct quac100_device *dev, int variant,
                         const void *secret_key, const void *ciphertext, void *shared_secret);

/* ML-DSA operations */
int quac100_mldsa_keygen(struct quac100_device *dev, int variant,
                         void *public_key, void *secret_key);
int quac100_mldsa_sign(struct quac100_device *dev, int variant,
                       const void *secret_key, const void *msg, size_t msg_len,
                       void *signature, size_t *sig_len);
int quac100_mldsa_verify(struct quac100_device *dev, int variant,
                         const void *public_key, const void *msg, size_t msg_len,
                         const void *signature, size_t sig_len);

/* QRNG operations */
int quac100_qrng_read(struct quac100_device *dev, void *buffer, size_t len);
bool quac100_qrng_available(struct quac100_device *dev);

/* Keystore operations */
int quac100_key_store(struct quac100_device *dev, uint32_t key_id,
                      const void *key_data, size_t key_len);
int quac100_key_load(struct quac100_device *dev, uint32_t key_id,
                     void *key_data, size_t *key_len);
int quac100_key_delete(struct quac100_device *dev, uint32_t key_id);

/* Firmware management */
int quac100_load_firmware(struct quac100_device *dev, const void *fw_data, size_t fw_len);
int quac100_check_firmware(struct quac100_device *dev);

/* Diagnostics */
void quac100_dump_registers(struct quac100_device *dev);
void quac100_dump_stats(struct quac100_device *dev);
int quac100_self_test(struct quac100_device *dev);

#endif /* QUANTAVIRT_QUAC100_CORE_H */
