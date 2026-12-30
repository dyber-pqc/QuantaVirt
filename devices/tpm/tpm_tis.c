/* ===========================================================================
 * QuantaVirt Hypervisor - TPM TIS Interface
 * File: devices/tpm/tpm_tis.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * TPM Interface Specification (TIS) 1.3 implementation.
 *
 * Features:
 *   - MMIO-based TPM access at 0xFED40000
 *   - Multiple localities (0-4)
 *   - Command/response FIFO
 *   - Interrupt support
 *   - Status and access control
 * ===========================================================================
 */

#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

/* Forward declaration */
typedef struct tpm_state tpm_state_t;

/* External TPM core functions */
extern int tpm_submit_command(tpm_state_t *tpm, const uint8_t *cmd,
                              uint32_t cmd_size, uint8_t *rsp,
                              uint32_t *rsp_size);
extern bool tpm_is_initialized(tpm_state_t *tpm);

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/*
 * TIS Base Address.
 *
 * NOTE: this is the SAME MMIO base as the CRB interface (tpm_crb.c,
 * TPM_CRB_BASE) and the vTPM (devices/tpm/vtpm.h, VTPM_MMIO_BASE). TIS and CRB
 * are mutually exclusive — a guest sees one TPM interface, not both, at this
 * address. The QuantaVirt vTPM exposes the CRB interface, and the guest ACPI
 * TPM2 table / MSFT0101 device (boot/common/guest_acpi.c) advertise CRB. This
 * TIS implementation is therefore NOT instantiated for the guest alongside the
 * CRB vTPM; it is retained for hosts/firmware that require the legacy TIS FIFO
 * interface and must be given a distinct base if ever enabled concurrently.
 */
#define TPM_TIS_BASE 0xFED40000
#define TPM_TIS_SIZE 0x5000          /* 20KB for 5 localities */
#define TPM_TIS_LOCALITY_SIZE 0x1000 /* 4KB per locality */
#define TPM_TIS_NUM_LOCALITIES 5

/* Register Offsets (within each locality) */
#define TPM_TIS_REG_ACCESS 0x000
#define TPM_TIS_REG_INT_ENABLE 0x008
#define TPM_TIS_REG_INT_VECTOR 0x00C
#define TPM_TIS_REG_INT_STATUS 0x010
#define TPM_TIS_REG_INTF_CAPS 0x014
#define TPM_TIS_REG_STS 0x018
#define TPM_TIS_REG_DATA_FIFO 0x024
#define TPM_TIS_REG_INTF_ID 0x030
#define TPM_TIS_REG_XDATA_FIFO 0x080
#define TPM_TIS_REG_DID_VID 0xF00
#define TPM_TIS_REG_RID 0xF04

/* Access Register Bits */
#define TPM_TIS_ACCESS_TPM_REG_VALID (1 << 7)
#define TPM_TIS_ACCESS_ACTIVE_LOCALITY (1 << 5)
#define TPM_TIS_ACCESS_BEEN_SEIZED (1 << 4)
#define TPM_TIS_ACCESS_SEIZE (1 << 3)
#define TPM_TIS_ACCESS_PENDING_REQUEST (1 << 2)
#define TPM_TIS_ACCESS_REQUEST_USE (1 << 1)
#define TPM_TIS_ACCESS_TPM_ESTABLISHMENT (1 << 0)

/* Status Register Bits */
#define TPM_TIS_STS_VALID (1 << 7)
#define TPM_TIS_STS_COMMAND_READY (1 << 6)
#define TPM_TIS_STS_TPM_GO (1 << 5)
#define TPM_TIS_STS_DATA_AVAIL (1 << 4)
#define TPM_TIS_STS_EXPECT (1 << 3)
#define TPM_TIS_STS_SELFTEST_DONE (1 << 2)
#define TPM_TIS_STS_RESPONSE_RETRY (1 << 1)

/* Interrupt Enable Bits */
#define TPM_TIS_INT_ENABLED (1 << 31)
#define TPM_TIS_INT_DATA_AVAIL (1 << 0)
#define TPM_TIS_INT_STS_VALID (1 << 1)
#define TPM_TIS_INT_LOCALITY_CHANGE (1 << 2)
#define TPM_TIS_INT_COMMAND_READY (1 << 7)

/* Interface Capabilities */
#define TPM_TIS_INTF_CAPS_VERSION (3 << 28)   /* TIS 1.3 */
#define TPM_TIS_INTF_CAPS_TPM_FAMILY (1 << 0) /* TPM 2.0 */
#define TPM_TIS_INTF_CAPS_DATA_XFER (3 << 9)
#define TPM_TIS_INTF_CAPS_INTERRUPT (1 << 3)
#define TPM_TIS_INTF_CAPS_BURST_COUNT (1 << 8)

/* Vendor/Device IDs */
#define TPM_TIS_VENDOR_ID 0x1014 /* IBM */
#define TPM_TIS_DEVICE_ID 0x0001
#define TPM_TIS_REVISION_ID 0x01

/* Buffer sizes */
#define TPM_TIS_BUFFER_SIZE 4096
#define TPM_TIS_BURST_COUNT 64

/* TIS States */
typedef enum {
    TIS_STATE_IDLE,
    TIS_STATE_READY,
    TIS_STATE_RECEPTION,
    TIS_STATE_EXECUTION,
    TIS_STATE_COMPLETION
} tis_state_t;

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

typedef struct tis_locality {
    uint8_t access;
    uint32_t int_enable;
    uint8_t int_vector;
    uint32_t int_status;
    tis_state_t state;
    bool request_pending;
} tis_locality_t;

typedef struct tpm_tis_state {
    tpm_state_t *tpm;

    tis_locality_t localities[TPM_TIS_NUM_LOCALITIES];
    int active_locality;

    uint8_t cmd_buffer[TPM_TIS_BUFFER_SIZE];
    uint32_t cmd_offset;

    uint8_t rsp_buffer[TPM_TIS_BUFFER_SIZE];
    uint32_t rsp_offset;
    uint32_t rsp_size;

    uint32_t intf_caps;
    uint32_t intf_id;

    void (*irq_cb)(void *opaque, int level);
    void *irq_opaque;

    uint64_t commands_sent;
    uint64_t bytes_read;
    uint64_t bytes_written;
} tpm_tis_state_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static void tis_raise_irq(tpm_tis_state_t *s, int locality, uint32_t irq_bits) {
    tis_locality_t *l = &s->localities[locality];
    l->int_status |= irq_bits;

    if ((l->int_enable & TPM_TIS_INT_ENABLED) &&
        (l->int_status & l->int_enable)) {
        if (s->irq_cb)
            s->irq_cb(s->irq_opaque, 1);
    }
}

static void tis_clear_irq(tpm_tis_state_t *s, int locality) {
    tis_locality_t *l = &s->localities[locality];
    if (!(l->int_status & l->int_enable)) {
        if (s->irq_cb)
            s->irq_cb(s->irq_opaque, 0);
    }
}

static uint8_t tis_get_status(tpm_tis_state_t *s) {
    uint8_t status = TPM_TIS_STS_VALID;

    if (s->active_locality < 0)
        return status;

    tis_locality_t *l = &s->localities[s->active_locality];

    switch (l->state) {
    case TIS_STATE_READY:
        status |= TPM_TIS_STS_COMMAND_READY;
        break;
    case TIS_STATE_RECEPTION:
        status |= TPM_TIS_STS_EXPECT;
        break;
    case TIS_STATE_COMPLETION:
        if (s->rsp_offset < s->rsp_size)
            status |= TPM_TIS_STS_DATA_AVAIL;
        break;
    default:
        break;
    }

    if (tpm_is_initialized(s->tpm))
        status |= TPM_TIS_STS_SELFTEST_DONE;
    return status;
}

static uint16_t tis_get_burst_count(tpm_tis_state_t *s) {
    if (s->active_locality < 0)
        return 0;

    tis_locality_t *l = &s->localities[s->active_locality];

    switch (l->state) {
    case TIS_STATE_READY:
    case TIS_STATE_RECEPTION:
        return TPM_TIS_BUFFER_SIZE - s->cmd_offset;
    case TIS_STATE_COMPLETION:
        return s->rsp_size - s->rsp_offset;
    default:
        return 0;
    }
}

static void tis_set_state(tpm_tis_state_t *s, int locality, tis_state_t state) {
    if (locality < 0 || locality >= TPM_TIS_NUM_LOCALITIES)
        return;

    tis_locality_t *l = &s->localities[locality];
    tis_state_t old_state = l->state;
    l->state = state;

    if (state == TIS_STATE_READY && old_state != TIS_STATE_READY)
        tis_raise_irq(s, locality, TPM_TIS_INT_COMMAND_READY);

    if (state == TIS_STATE_COMPLETION)
        tis_raise_irq(s, locality, TPM_TIS_INT_DATA_AVAIL);
}

static void tis_request_locality(tpm_tis_state_t *s, int locality) {
    if (locality < 0 || locality >= TPM_TIS_NUM_LOCALITIES)
        return;

    tis_locality_t *l = &s->localities[locality];

    if (s->active_locality < 0) {
        s->active_locality = locality;
        l->access |= TPM_TIS_ACCESS_ACTIVE_LOCALITY;
        l->access &= ~TPM_TIS_ACCESS_REQUEST_USE;
        tis_set_state(s, locality, TIS_STATE_READY);
        return;
    }

    if (s->active_locality != locality) {
        l->request_pending = true;
        s->localities[s->active_locality].access |=
            TPM_TIS_ACCESS_PENDING_REQUEST;
    }
}

static void tis_relinquish_locality(tpm_tis_state_t *s, int locality) {
    if (locality < 0 || locality >= TPM_TIS_NUM_LOCALITIES)
        return;
    if (s->active_locality != locality)
        return;

    tis_locality_t *l = &s->localities[locality];
    l->access &= ~TPM_TIS_ACCESS_ACTIVE_LOCALITY;
    l->state = TIS_STATE_IDLE;
    s->active_locality = -1;

    /* Check for pending requests (highest priority first) */
    for (int i = TPM_TIS_NUM_LOCALITIES - 1; i >= 0; i--) {
        if (s->localities[i].request_pending) {
            s->localities[i].request_pending = false;
            tis_request_locality(s, i);
            tis_raise_irq(s, i, TPM_TIS_INT_LOCALITY_CHANGE);
            break;
        }
    }
}

static void tis_abort_command(tpm_tis_state_t *s) {
    s->cmd_offset = 0;
    s->rsp_offset = 0;
    s->rsp_size = 0;

    if (s->active_locality >= 0)
        tis_set_state(s, s->active_locality, TIS_STATE_READY);
}

static void tis_execute_command(tpm_tis_state_t *s) {
    if (s->active_locality < 0 || s->cmd_offset == 0)
        return;

    tis_locality_t *l = &s->localities[s->active_locality];
    l->state = TIS_STATE_EXECUTION;

    s->rsp_size = TPM_TIS_BUFFER_SIZE;
    int ret = tpm_submit_command(s->tpm, s->cmd_buffer, s->cmd_offset,
                                 s->rsp_buffer, &s->rsp_size);

    s->cmd_offset = 0;
    s->rsp_offset = 0;
    s->commands_sent++;

    if (ret < 0) {
        /* Build error response */
        s->rsp_buffer[0] = 0x00;
        s->rsp_buffer[1] = 0xC4;
        s->rsp_buffer[2] = 0x00;
        s->rsp_buffer[3] = 0x00;
        s->rsp_buffer[4] = 0x00;
        s->rsp_buffer[5] = 0x0A;
        s->rsp_buffer[6] = 0x00;
        s->rsp_buffer[7] = 0x00;
        s->rsp_buffer[8] = 0x01;
        s->rsp_buffer[9] = 0x01;
        s->rsp_size = 10;
    }

    tis_set_state(s, s->active_locality, TIS_STATE_COMPLETION);
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

uint32_t tpm_tis_read(tpm_tis_state_t *s, uint64_t addr, int size) {
    int locality = (addr - TPM_TIS_BASE) / TPM_TIS_LOCALITY_SIZE;
    int offset = (addr - TPM_TIS_BASE) % TPM_TIS_LOCALITY_SIZE;
    uint32_t val = 0;

    if (locality < 0 || locality >= TPM_TIS_NUM_LOCALITIES)
        return 0xFFFFFFFF;

    tis_locality_t *l = &s->localities[locality];

    switch (offset) {
    case TPM_TIS_REG_ACCESS:
        val = l->access | TPM_TIS_ACCESS_TPM_REG_VALID;
        if (locality == s->active_locality)
            val |= TPM_TIS_ACCESS_ACTIVE_LOCALITY;
        break;

    case TPM_TIS_REG_INT_ENABLE:
        val = l->int_enable;
        break;

    case TPM_TIS_REG_INT_VECTOR:
        val = l->int_vector;
        break;

    case TPM_TIS_REG_INT_STATUS:
        val = l->int_status;
        break;

    case TPM_TIS_REG_INTF_CAPS:
        val = s->intf_caps;
        break;

    case TPM_TIS_REG_STS:
    case TPM_TIS_REG_STS + 1:
    case TPM_TIS_REG_STS + 2:
    case TPM_TIS_REG_STS + 3: {
        uint8_t status = tis_get_status(s);
        uint16_t burst = tis_get_burst_count(s);
        uint32_t sts = status | (burst << 8);
        int byte_offset = offset - TPM_TIS_REG_STS;
        val = (sts >> (byte_offset * 8)) & ((1 << (size * 8)) - 1);
    } break;

    case TPM_TIS_REG_DATA_FIFO:
    case TPM_TIS_REG_XDATA_FIFO:
        if (locality == s->active_locality &&
            l->state == TIS_STATE_COMPLETION && s->rsp_offset < s->rsp_size) {
            val = s->rsp_buffer[s->rsp_offset++];
            s->bytes_read++;
            if (s->rsp_offset >= s->rsp_size)
                tis_raise_irq(s, locality, TPM_TIS_INT_STS_VALID);
        }
        break;

    case TPM_TIS_REG_INTF_ID:
        val = s->intf_id;
        break;

    case TPM_TIS_REG_DID_VID:
        val = (TPM_TIS_DEVICE_ID << 16) | TPM_TIS_VENDOR_ID;
        break;

    case TPM_TIS_REG_RID:
        val = TPM_TIS_REVISION_ID;
        break;
    }

    return val;
}

void tpm_tis_write(tpm_tis_state_t *s, uint64_t addr, uint32_t val, int size) {
    int locality = (addr - TPM_TIS_BASE) / TPM_TIS_LOCALITY_SIZE;
    int offset = (addr - TPM_TIS_BASE) % TPM_TIS_LOCALITY_SIZE;

    if (locality < 0 || locality >= TPM_TIS_NUM_LOCALITIES)
        return;

    tis_locality_t *l = &s->localities[locality];

    switch (offset) {
    case TPM_TIS_REG_ACCESS:
        if (val & TPM_TIS_ACCESS_REQUEST_USE)
            tis_request_locality(s, locality);
        if (val & TPM_TIS_ACCESS_SEIZE) {
            if (s->active_locality >= 0 && s->active_locality != locality) {
                if (locality > s->active_locality) {
                    tis_relinquish_locality(s, s->active_locality);
                    tis_request_locality(s, locality);
                    l->access |= TPM_TIS_ACCESS_BEEN_SEIZED;
                }
            }
        }
        if (val & TPM_TIS_ACCESS_ACTIVE_LOCALITY) {
            if (locality == s->active_locality)
                tis_relinquish_locality(s, locality);
        }
        break;

    case TPM_TIS_REG_INT_ENABLE:
        l->int_enable = val;
        break;

    case TPM_TIS_REG_INT_VECTOR:
        l->int_vector = val & 0xFF;
        break;

    case TPM_TIS_REG_INT_STATUS:
        l->int_status &= ~val;
        tis_clear_irq(s, locality);
        break;

    case TPM_TIS_REG_STS:
        if (locality != s->active_locality)
            break;
        if (val & TPM_TIS_STS_COMMAND_READY)
            tis_abort_command(s);
        if (val & TPM_TIS_STS_TPM_GO) {
            if (l->state == TIS_STATE_RECEPTION)
                tis_execute_command(s);
        }
        if (val & TPM_TIS_STS_RESPONSE_RETRY) {
            if (l->state == TIS_STATE_COMPLETION)
                s->rsp_offset = 0;
        }
        break;

    case TPM_TIS_REG_DATA_FIFO:
    case TPM_TIS_REG_XDATA_FIFO:
        if (locality != s->active_locality)
            break;
        if (l->state == TIS_STATE_READY) {
            l->state = TIS_STATE_RECEPTION;
            s->cmd_offset = 0;
        }
        if (l->state == TIS_STATE_RECEPTION) {
            if (s->cmd_offset < TPM_TIS_BUFFER_SIZE) {
                s->cmd_buffer[s->cmd_offset++] = val & 0xFF;
                s->bytes_written++;
            }
        }
        break;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

tpm_tis_state_t *tpm_tis_create(tpm_state_t *tpm) {
    if (!tpm)
        return NULL;

    tpm_tis_state_t *s = kzalloc(sizeof(tpm_tis_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    s->tpm = tpm;
    s->active_locality = -1;

    for (int i = 0; i < TPM_TIS_NUM_LOCALITIES; i++) {
        s->localities[i].access = TPM_TIS_ACCESS_TPM_REG_VALID;
        s->localities[i].state = TIS_STATE_IDLE;
    }

    s->intf_caps = TPM_TIS_INTF_CAPS_VERSION | TPM_TIS_INTF_CAPS_TPM_FAMILY |
                   TPM_TIS_INTF_CAPS_DATA_XFER | TPM_TIS_INTF_CAPS_INTERRUPT |
                   TPM_TIS_INTF_CAPS_BURST_COUNT;

    s->intf_id = 0xF000 | 0x0000; /* TIS 1.3, FIFO interface */

    pr_info("tpm_tis: Created TIS interface at 0x%08x\n", TPM_TIS_BASE);
    return s;
}

void tpm_tis_destroy(tpm_tis_state_t *s) {
    if (!s)
        return;
    pr_info("tpm_tis: Destroyed (commands=%lu read=%lu written=%lu)\n",
            s->commands_sent, s->bytes_read, s->bytes_written);
    kfree(s);
}

void tpm_tis_set_irq_callback(tpm_tis_state_t *s, void (*cb)(void *, int),
                              void *opaque) {
    if (s) {
        s->irq_cb = cb;
        s->irq_opaque = opaque;
    }
}

uint64_t tpm_tis_get_base_addr(void) { return TPM_TIS_BASE; }
uint64_t tpm_tis_get_size(void) { return TPM_TIS_SIZE; }

void tpm_tis_reset(tpm_tis_state_t *s) {
    if (!s)
        return;

    s->active_locality = -1;
    s->cmd_offset = 0;
    s->rsp_offset = 0;
    s->rsp_size = 0;

    for (int i = 0; i < TPM_TIS_NUM_LOCALITIES; i++) {
        s->localities[i].access = TPM_TIS_ACCESS_TPM_REG_VALID;
        s->localities[i].int_enable = 0;
        s->localities[i].int_status = 0;
        s->localities[i].state = TIS_STATE_IDLE;
        s->localities[i].request_pending = false;
    }
}