/* ===========================================================================
 * QuantaVirt Hypervisor - TPM CRB Interface
 * File: devices/tpm/tpm_crb.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * TPM Command Response Buffer (CRB) interface implementation.
 *
 * Features:
 *   - ACPI-based TPM 2.0 interface
 *   - Direct command/response buffers
 *   - Locality support
 *   - Start method for ACPI
 *   - Idle/ready state management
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

#define TPM_CRB_BASE 0xFED40000
#define TPM_CRB_SIZE 0x1000

/* Register Offsets */
#define TPM_CRB_LOC_STATE 0x000
#define TPM_CRB_LOC_CTRL 0x008
#define TPM_CRB_LOC_STS 0x00C
#define TPM_CRB_INTF_ID 0x030
#define TPM_CRB_INTF_ID2 0x034
#define TPM_CRB_CTRL_EXT 0x038
#define TPM_CRB_CTRL_REQ 0x040
#define TPM_CRB_CTRL_STS 0x044
#define TPM_CRB_CTRL_CANCEL 0x048
#define TPM_CRB_CTRL_START 0x04C
#define TPM_CRB_INT_ENABLE 0x050
#define TPM_CRB_INT_STS 0x054
#define TPM_CRB_CTRL_CMD_SIZE 0x058
#define TPM_CRB_CTRL_CMD_LADDR 0x05C
#define TPM_CRB_CTRL_CMD_HADDR 0x060
#define TPM_CRB_CTRL_RSP_SIZE 0x064
#define TPM_CRB_CTRL_RSP_ADDR 0x068
#define TPM_CRB_DATA_BUFFER 0x080

/* Locality State bits */
#define TPM_CRB_LOC_STATE_ESTABLISHED (1 << 0)
#define TPM_CRB_LOC_STATE_ASSIGNED (1 << 1)
#define TPM_CRB_LOC_STATE_ACTIVE_MASK (0x7 << 2)
#define TPM_CRB_LOC_STATE_VALID (1 << 7)

/* Locality Control bits */
#define TPM_CRB_LOC_CTRL_REQUEST (1 << 0)
#define TPM_CRB_LOC_CTRL_RELINQUISH (1 << 1)
#define TPM_CRB_LOC_CTRL_SEIZE (1 << 2)
#define TPM_CRB_LOC_CTRL_RESET_EST (1 << 3)

/* Locality Status bits */
#define TPM_CRB_LOC_STS_GRANTED (1 << 0)
#define TPM_CRB_LOC_STS_BEEN_SEIZED (1 << 1)

/* Control Request bits */
#define TPM_CRB_CTRL_REQ_CMD_READY (1 << 0)
#define TPM_CRB_CTRL_REQ_GO_IDLE (1 << 1)

/* Control Status bits */
#define TPM_CRB_CTRL_STS_TPM_STATUS (1 << 0)
#define TPM_CRB_CTRL_STS_TPM_IDLE (1 << 1)

/* Control Start bit */
#define TPM_CRB_CTRL_START_START (1 << 0)

/* Control Cancel bit */
#define TPM_CRB_CTRL_CANCEL_CANCEL (1 << 0)

/* Buffer sizes */
#define TPM_CRB_BUFFER_SIZE 3968

/* CRB States */
typedef enum {
    CRB_STATE_IDLE,
    CRB_STATE_READY,
    CRB_STATE_EXECUTING,
    CRB_STATE_COMPLETING
} crb_state_t;

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

typedef struct crb_locality {
    uint8_t loc_state;
    uint32_t loc_sts;
} crb_locality_t;

typedef struct tpm_crb_state {
    tpm_state_t *tpm;

    crb_locality_t localities[5];
    int active_locality;

    uint32_t ctrl_ext;
    uint32_t ctrl_req;
    uint32_t ctrl_sts;
    uint32_t ctrl_cancel;
    uint32_t ctrl_start;
    uint32_t int_enable;
    uint32_t int_sts;

    uint32_t cmd_size;
    uint64_t cmd_addr;
    uint32_t rsp_size;
    uint64_t rsp_addr;

    uint8_t data_buffer[TPM_CRB_BUFFER_SIZE];
    crb_state_t state;
    uint64_t intf_id;

    void (*irq_cb)(void *opaque, int level);
    void *irq_opaque;

    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    uint64_t commands_executed;
} tpm_crb_state_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static void crb_raise_irq(tpm_crb_state_t *s) {
    if ((s->int_enable & 0x1) && (s->int_sts & 0x1) && s->irq_cb) {
        s->irq_cb(s->irq_opaque, 1);
    }
}

static void crb_clear_irq(tpm_crb_state_t *s) {
    if (!(s->int_sts & s->int_enable) && s->irq_cb) {
        s->irq_cb(s->irq_opaque, 0);
    }
}

static void crb_go_idle(tpm_crb_state_t *s) {
    s->state = CRB_STATE_IDLE;
    s->ctrl_sts = TPM_CRB_CTRL_STS_TPM_IDLE;
    s->ctrl_start = 0;
}

static void crb_cmd_ready(tpm_crb_state_t *s) {
    s->state = CRB_STATE_READY;
    s->ctrl_sts = TPM_CRB_CTRL_STS_TPM_STATUS;
}

static void crb_execute_command(tpm_crb_state_t *s) {
    uint8_t cmd_buffer[TPM_CRB_BUFFER_SIZE];
    uint8_t rsp_buffer[TPM_CRB_BUFFER_SIZE];
    uint32_t rsp_size = TPM_CRB_BUFFER_SIZE;

    s->state = CRB_STATE_EXECUTING;

    /* Determine command length */
    uint32_t cmd_len = s->cmd_size;
    if (cmd_len > TPM_CRB_BUFFER_SIZE)
        cmd_len = TPM_CRB_BUFFER_SIZE;

    /* Read command from appropriate buffer */
    if (s->cmd_addr == TPM_CRB_BASE + TPM_CRB_DATA_BUFFER) {
        memcpy(cmd_buffer, s->data_buffer, cmd_len);
    } else if (s->mem_read) {
        s->mem_read(s->mem_opaque, s->cmd_addr, cmd_buffer, cmd_len);
    } else {
        memcpy(cmd_buffer, s->data_buffer, cmd_len);
    }

    /* Get actual command size from TPM header */
    if (cmd_len >= 10) {
        uint32_t tpm_cmd_size = (cmd_buffer[2] << 24) | (cmd_buffer[3] << 16) |
                                (cmd_buffer[4] << 8) | cmd_buffer[5];
        if (tpm_cmd_size < cmd_len)
            cmd_len = tpm_cmd_size;
    }

    /* Execute command */
    int ret =
        tpm_submit_command(s->tpm, cmd_buffer, cmd_len, rsp_buffer, &rsp_size);

    if (ret < 0) {
        /* Build error response */
        rsp_buffer[0] = 0x00;
        rsp_buffer[1] = 0xC4;
        rsp_buffer[2] = 0x00;
        rsp_buffer[3] = 0x00;
        rsp_buffer[4] = 0x00;
        rsp_buffer[5] = 0x0A;
        rsp_buffer[6] = 0x00;
        rsp_buffer[7] = 0x00;
        rsp_buffer[8] = 0x01;
        rsp_buffer[9] = 0x01;
        rsp_size = 10;
    }

    /* Write response to appropriate buffer */
    if (s->rsp_addr == TPM_CRB_BASE + TPM_CRB_DATA_BUFFER) {
        memcpy(s->data_buffer, rsp_buffer, rsp_size);
    } else if (s->mem_write) {
        s->mem_write(s->mem_opaque, s->rsp_addr, rsp_buffer, rsp_size);
    } else {
        memcpy(s->data_buffer, rsp_buffer, rsp_size);
    }

    s->commands_executed++;
    s->state = CRB_STATE_COMPLETING;
    s->ctrl_start = 0;

    /* Raise completion interrupt */
    s->int_sts |= 0x1;
    crb_raise_irq(s);
}

static void crb_request_locality(tpm_crb_state_t *s, int locality) {
    if (locality < 0 || locality >= 5)
        return;

    if (s->active_locality < 0) {
        s->active_locality = locality;
        s->localities[locality].loc_state = TPM_CRB_LOC_STATE_VALID |
                                            TPM_CRB_LOC_STATE_ASSIGNED |
                                            (locality << 2);
        s->localities[locality].loc_sts = TPM_CRB_LOC_STS_GRANTED;
        crb_cmd_ready(s);
    }
}

static void crb_relinquish_locality(tpm_crb_state_t *s, int locality) {
    if (locality != s->active_locality)
        return;

    s->localities[locality].loc_state = TPM_CRB_LOC_STATE_VALID;
    s->localities[locality].loc_sts = 0;
    s->active_locality = -1;
    crb_go_idle(s);
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

uint32_t tpm_crb_read(tpm_crb_state_t *s, uint64_t addr, int size) {
    uint32_t offset = addr - TPM_CRB_BASE;
    uint32_t val = 0;

    switch (offset) {
    case TPM_CRB_LOC_STATE:
        val = (s->active_locality >= 0)
                  ? s->localities[s->active_locality].loc_state
                  : TPM_CRB_LOC_STATE_VALID;
        break;
    case TPM_CRB_LOC_CTRL:
        val = 0;
        break;
    case TPM_CRB_LOC_STS:
        val = (s->active_locality >= 0)
                  ? s->localities[s->active_locality].loc_sts
                  : 0;
        break;
    case TPM_CRB_INTF_ID:
        val = s->intf_id & 0xFFFFFFFF;
        break;
    case TPM_CRB_INTF_ID2:
        val = (s->intf_id >> 32) & 0xFFFFFFFF;
        break;
    case TPM_CRB_CTRL_EXT:
        val = s->ctrl_ext;
        break;
    case TPM_CRB_CTRL_REQ:
        val = s->ctrl_req;
        break;
    case TPM_CRB_CTRL_STS:
        val = s->ctrl_sts;
        break;
    case TPM_CRB_CTRL_CANCEL:
        val = s->ctrl_cancel;
        break;
    case TPM_CRB_CTRL_START:
        val = s->ctrl_start;
        break;
    case TPM_CRB_INT_ENABLE:
        val = s->int_enable;
        break;
    case TPM_CRB_INT_STS:
        val = s->int_sts;
        break;
    case TPM_CRB_CTRL_CMD_SIZE:
        val = s->cmd_size;
        break;
    case TPM_CRB_CTRL_CMD_LADDR:
        val = s->cmd_addr & 0xFFFFFFFF;
        break;
    case TPM_CRB_CTRL_CMD_HADDR:
        val = (s->cmd_addr >> 32) & 0xFFFFFFFF;
        break;
    case TPM_CRB_CTRL_RSP_SIZE:
        val = s->rsp_size;
        break;
    case TPM_CRB_CTRL_RSP_ADDR:
        val = s->rsp_addr & 0xFFFFFFFF;
        break;
    default:
        /* Data buffer access */
        if (offset >= TPM_CRB_DATA_BUFFER &&
            offset < TPM_CRB_DATA_BUFFER + TPM_CRB_BUFFER_SIZE) {
            int buf_off = offset - TPM_CRB_DATA_BUFFER;
            memcpy(&val, &s->data_buffer[buf_off], size);
        }
        break;
    }

    return val;
}

void tpm_crb_write(tpm_crb_state_t *s, uint64_t addr, uint32_t val, int size) {
    uint32_t offset = addr - TPM_CRB_BASE;

    switch (offset) {
    case TPM_CRB_LOC_CTRL:
        if (val & TPM_CRB_LOC_CTRL_REQUEST)
            crb_request_locality(s, 0);
        if (val & TPM_CRB_LOC_CTRL_RELINQUISH)
            crb_relinquish_locality(s, 0);
        break;

    case TPM_CRB_CTRL_REQ:
        if (val & TPM_CRB_CTRL_REQ_CMD_READY) {
            if (s->state == CRB_STATE_IDLE || s->state == CRB_STATE_COMPLETING)
                crb_cmd_ready(s);
        }
        if (val & TPM_CRB_CTRL_REQ_GO_IDLE)
            crb_go_idle(s);
        break;

    case TPM_CRB_CTRL_CANCEL:
        if (val & TPM_CRB_CTRL_CANCEL_CANCEL)
            crb_go_idle(s);
        break;

    case TPM_CRB_CTRL_START:
        if ((val & TPM_CRB_CTRL_START_START) && s->state == CRB_STATE_READY) {
            s->ctrl_start = val;
            crb_execute_command(s);
        }
        break;

    case TPM_CRB_INT_ENABLE:
        s->int_enable = val;
        break;

    case TPM_CRB_INT_STS:
        s->int_sts &= ~val;
        crb_clear_irq(s);
        break;

    case TPM_CRB_CTRL_CMD_SIZE:
        s->cmd_size = val;
        break;

    case TPM_CRB_CTRL_CMD_LADDR:
        s->cmd_addr = (s->cmd_addr & 0xFFFFFFFF00000000ULL) | val;
        break;

    case TPM_CRB_CTRL_CMD_HADDR:
        s->cmd_addr = (s->cmd_addr & 0xFFFFFFFF) | ((uint64_t)val << 32);
        break;

    case TPM_CRB_CTRL_RSP_SIZE:
        s->rsp_size = val;
        break;

    case TPM_CRB_CTRL_RSP_ADDR:
        s->rsp_addr = (s->rsp_addr & 0xFFFFFFFF00000000ULL) | val;
        break;

    default:
        /* Data buffer access */
        if (offset >= TPM_CRB_DATA_BUFFER &&
            offset < TPM_CRB_DATA_BUFFER + TPM_CRB_BUFFER_SIZE) {
            int buf_off = offset - TPM_CRB_DATA_BUFFER;
            memcpy(&s->data_buffer[buf_off], &val, size);
        }
        break;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

tpm_crb_state_t *tpm_crb_create(tpm_state_t *tpm) {
    if (!tpm)
        return NULL;

    tpm_crb_state_t *s = kzalloc(sizeof(tpm_crb_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    s->tpm = tpm;
    s->active_locality = -1;
    s->state = CRB_STATE_IDLE;

    /* Interface ID: CRB interface, TPM 2.0, version 0 */
    s->intf_id = 0x0001000F00000001ULL;

    /* Default buffer configuration */
    s->cmd_size = TPM_CRB_BUFFER_SIZE;
    s->cmd_addr = TPM_CRB_BASE + TPM_CRB_DATA_BUFFER;
    s->rsp_size = TPM_CRB_BUFFER_SIZE;
    s->rsp_addr = TPM_CRB_BASE + TPM_CRB_DATA_BUFFER;

    s->ctrl_sts = TPM_CRB_CTRL_STS_TPM_IDLE;

    for (int i = 0; i < 5; i++)
        s->localities[i].loc_state = TPM_CRB_LOC_STATE_VALID;

    pr_info("tpm_crb: Created CRB interface at 0x%08x\n", TPM_CRB_BASE);
    return s;
}

void tpm_crb_destroy(tpm_crb_state_t *s) {
    if (!s)
        return;
    pr_info("tpm_crb: Destroyed (commands=%llu)\n", s->commands_executed);
    kfree(s);
}

void tpm_crb_set_irq_callback(tpm_crb_state_t *s, void (*cb)(void *, int),
                              void *opaque) {
    if (s) {
        s->irq_cb = cb;
        s->irq_opaque = opaque;
    }
}

void tpm_crb_set_memory_callbacks(
    tpm_crb_state_t *s, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    if (s) {
        s->mem_read = read;
        s->mem_write = write;
        s->mem_opaque = opaque;
    }
}

uint64_t tpm_crb_get_base_addr(void) { return TPM_CRB_BASE; }
uint64_t tpm_crb_get_size(void) { return TPM_CRB_SIZE; }

void tpm_crb_reset(tpm_crb_state_t *s) {
    if (!s)
        return;

    s->active_locality = -1;
    s->state = CRB_STATE_IDLE;
    s->ctrl_sts = TPM_CRB_CTRL_STS_TPM_IDLE;
    s->ctrl_start = 0;
    s->int_sts = 0;

    memset(s->data_buffer, 0, TPM_CRB_BUFFER_SIZE);

    for (int i = 0; i < 5; i++) {
        s->localities[i].loc_state = TPM_CRB_LOC_STATE_VALID;
        s->localities[i].loc_sts = 0;
    }
}

/* ACPI Start Method support */
int tpm_crb_acpi_start(tpm_crb_state_t *s) {
    if (!s)
        return -EINVAL;

    if (s->active_locality < 0)
        crb_request_locality(s, 0);

    return 0;
}