/* ===========================================================================
 * QuantaVirt Hypervisor - PS/2 Controller (8042)
 * File: devices/input/ps2.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Intel 8042 PS/2 Controller emulation.
 *
 * The 8042 controller manages two PS/2 ports:
 *   - Port 1: Keyboard (IRQ 1)
 *   - Port 2: Auxiliary/Mouse (IRQ 12)
 *
 * I/O Ports:
 *   0x60: Data port (read/write)
 *   0x64: Status register (read) / Command register (write)
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* I/O Ports */
#define PS2_DATA_PORT           0x60
#define PS2_STATUS_PORT         0x64
#define PS2_COMMAND_PORT        0x64

/* Status Register Bits */
#define PS2_STATUS_OUTPUT_FULL  (1 << 0)
#define PS2_STATUS_INPUT_FULL   (1 << 1)
#define PS2_STATUS_SYSTEM       (1 << 2)
#define PS2_STATUS_CMD_DATA     (1 << 3)
#define PS2_STATUS_KBD_ENABLED  (1 << 4)
#define PS2_STATUS_AUX_OUTPUT   (1 << 5)
#define PS2_STATUS_TIMEOUT      (1 << 6)
#define PS2_STATUS_PARITY       (1 << 7)

/* Controller Configuration Byte */
#define PS2_CFG_KBD_INT         (1 << 0)
#define PS2_CFG_AUX_INT         (1 << 1)
#define PS2_CFG_SYSTEM          (1 << 2)
#define PS2_CFG_KBD_DISABLE     (1 << 4)
#define PS2_CFG_AUX_DISABLE     (1 << 5)
#define PS2_CFG_KBD_TRANSLATE   (1 << 6)

/* Controller Commands */
#define PS2_CMD_READ_CONFIG     0x20
#define PS2_CMD_WRITE_CONFIG    0x60
#define PS2_CMD_DISABLE_AUX     0xA7
#define PS2_CMD_ENABLE_AUX      0xA8
#define PS2_CMD_TEST_AUX        0xA9
#define PS2_CMD_SELF_TEST       0xAA
#define PS2_CMD_TEST_KBD        0xAB
#define PS2_CMD_DISABLE_KBD     0xAD
#define PS2_CMD_ENABLE_KBD      0xAE
#define PS2_CMD_READ_INPUT      0xC0
#define PS2_CMD_READ_OUTPUT     0xD0
#define PS2_CMD_WRITE_OUTPUT    0xD1
#define PS2_CMD_WRITE_KBD_OUT   0xD2
#define PS2_CMD_WRITE_AUX_OUT   0xD3
#define PS2_CMD_WRITE_AUX       0xD4
#define PS2_CMD_PULSE_OUTPUT    0xF0

/* Response codes */
#define PS2_RESP_SELF_TEST_OK   0x55
#define PS2_RESP_PORT_TEST_OK   0x00
#define PS2_RESP_ACK            0xFA

/* Queue and IRQ */
#define PS2_QUEUE_SIZE          256
#define PS2_KBD_IRQ             1
#define PS2_AUX_IRQ             12

/* Output queue */
typedef struct ps2_queue {
    uint8_t         data[PS2_QUEUE_SIZE];
    int             head;
    int             tail;
    int             count;
} ps2_queue_t;

/* PS/2 device interface */
typedef struct ps2_device {
    void (*write)(void *opaque, uint8_t data);
    void            *opaque;
    ps2_queue_t     queue;
    bool            enabled;
} ps2_device_t;

/* PS/2 Controller State */
typedef struct ps2_controller {
    ps2_device_t    kbd;
    ps2_device_t    aux;
    uint8_t         status;
    uint8_t         config;
    uint8_t         output_port;
    uint8_t         input_port;
    uint8_t         pending_cmd;
    bool            write_aux;
    uint8_t         output_data;
    bool            output_from_aux;
    void (*set_irq)(void *opaque, int irq, int level);
    void            *irq_opaque;
    void (*set_a20)(void *opaque, int level);
    void            *a20_opaque;
    void (*reset_cpu)(void *opaque);
    void            *reset_opaque;
    uint64_t        data_reads;
    uint64_t        data_writes;
    uint64_t        cmd_writes;
} ps2_controller_t;

/* Forward declaration for ps2_reset (defined later in this file) */
void ps2_reset(ps2_controller_t *ctrl);

static void queue_init(ps2_queue_t *q) { q->head = q->tail = q->count = 0; }
static bool queue_empty(ps2_queue_t *q) { return q->count == 0; }
static bool queue_full(ps2_queue_t *q) { return q->count >= PS2_QUEUE_SIZE; }

static void queue_push(ps2_queue_t *q, uint8_t data) {
    if (queue_full(q)) return;
    q->data[q->tail] = data;
    q->tail = (q->tail + 1) % PS2_QUEUE_SIZE;
    q->count++;
}

static uint8_t queue_pop(ps2_queue_t *q) {
    uint8_t data;
    if (queue_empty(q)) return 0;
    data = q->data[q->head];
    q->head = (q->head + 1) % PS2_QUEUE_SIZE;
    q->count--;
    return data;
}

static void ps2_update_irq(ps2_controller_t *ps2) {
    int kbd_irq = 0, aux_irq = 0;
    if (ps2->status & PS2_STATUS_OUTPUT_FULL) {
        if (ps2->output_from_aux) {
            if (ps2->config & PS2_CFG_AUX_INT) aux_irq = 1;
        } else {
            if (ps2->config & PS2_CFG_KBD_INT) kbd_irq = 1;
        }
    }
    if (ps2->set_irq) {
        ps2->set_irq(ps2->irq_opaque, PS2_KBD_IRQ, kbd_irq);
        ps2->set_irq(ps2->irq_opaque, PS2_AUX_IRQ, aux_irq);
    }
}

static void ps2_update_status(ps2_controller_t *ps2) {
    if (!(ps2->status & PS2_STATUS_OUTPUT_FULL)) {
        if (!queue_empty(&ps2->kbd.queue) && ps2->kbd.enabled) {
            ps2->output_data = queue_pop(&ps2->kbd.queue);
            ps2->output_from_aux = false;
            ps2->status |= PS2_STATUS_OUTPUT_FULL;
            ps2->status &= ~PS2_STATUS_AUX_OUTPUT;
        } else if (!queue_empty(&ps2->aux.queue) && ps2->aux.enabled) {
            ps2->output_data = queue_pop(&ps2->aux.queue);
            ps2->output_from_aux = true;
            ps2->status |= PS2_STATUS_OUTPUT_FULL | PS2_STATUS_AUX_OUTPUT;
        }
    }
    ps2_update_irq(ps2);
}

void ps2_device_send(ps2_controller_t *ps2, bool is_aux, uint8_t data) {
    ps2_device_t *dev = is_aux ? &ps2->aux : &ps2->kbd;
    if (!dev->enabled) return;
    queue_push(&dev->queue, data);
    ps2_update_status(ps2);
}

static void ps2_handle_command(ps2_controller_t *ps2, uint8_t cmd) {
    ps2->pending_cmd = 0;
    ps2->write_aux = false;
    
    switch (cmd) {
    case PS2_CMD_READ_CONFIG:
        ps2->output_data = ps2->config;
        ps2->output_from_aux = false;
        ps2->status |= PS2_STATUS_OUTPUT_FULL;
        ps2->status &= ~PS2_STATUS_AUX_OUTPUT;
        break;
    case PS2_CMD_WRITE_CONFIG: ps2->pending_cmd = cmd; break;
    case PS2_CMD_DISABLE_AUX: ps2->config |= PS2_CFG_AUX_DISABLE; ps2->aux.enabled = false; break;
    case PS2_CMD_ENABLE_AUX: ps2->config &= ~PS2_CFG_AUX_DISABLE; ps2->aux.enabled = true; break;
    case PS2_CMD_TEST_AUX:
        ps2->output_data = PS2_RESP_PORT_TEST_OK;
        ps2->output_from_aux = false;
        ps2->status |= PS2_STATUS_OUTPUT_FULL;
        break;
    case PS2_CMD_SELF_TEST:
        ps2->output_data = PS2_RESP_SELF_TEST_OK;
        ps2->output_from_aux = false;
        ps2->status |= PS2_STATUS_OUTPUT_FULL | PS2_STATUS_SYSTEM;
        break;
    case PS2_CMD_TEST_KBD:
        ps2->output_data = PS2_RESP_PORT_TEST_OK;
        ps2->output_from_aux = false;
        ps2->status |= PS2_STATUS_OUTPUT_FULL;
        break;
    case PS2_CMD_DISABLE_KBD: ps2->config |= PS2_CFG_KBD_DISABLE; ps2->kbd.enabled = false; break;
    case PS2_CMD_ENABLE_KBD: ps2->config &= ~PS2_CFG_KBD_DISABLE; ps2->kbd.enabled = true; break;
    case PS2_CMD_READ_INPUT:
        ps2->output_data = ps2->input_port;
        ps2->output_from_aux = false;
        ps2->status |= PS2_STATUS_OUTPUT_FULL;
        break;
    case PS2_CMD_READ_OUTPUT:
        ps2->output_data = ps2->output_port;
        ps2->output_from_aux = false;
        ps2->status |= PS2_STATUS_OUTPUT_FULL;
        break;
    case PS2_CMD_WRITE_OUTPUT:
    case PS2_CMD_WRITE_KBD_OUT:
    case PS2_CMD_WRITE_AUX_OUT:
        ps2->pending_cmd = cmd;
        break;
    case PS2_CMD_WRITE_AUX: ps2->write_aux = true; break;
    default:
        if ((cmd & 0xF0) == PS2_CMD_PULSE_OUTPUT) {
            if (!(cmd & 0x01) && ps2->reset_cpu) ps2->reset_cpu(ps2->reset_opaque);
        } else if (cmd >= 0x20 && cmd <= 0x3F) {
            ps2->output_data = (cmd == 0x20) ? ps2->config : 0;
            ps2->output_from_aux = false;
            ps2->status |= PS2_STATUS_OUTPUT_FULL;
        } else if (cmd >= 0x60 && cmd <= 0x7F) {
            ps2->pending_cmd = cmd;
        }
        break;
    }
    ps2_update_irq(ps2);
}

static void ps2_handle_data_write(ps2_controller_t *ps2, uint8_t data) {
    if (ps2->pending_cmd) {
        uint8_t cmd = ps2->pending_cmd;
        ps2->pending_cmd = 0;
        switch (cmd) {
        case PS2_CMD_WRITE_CONFIG:
            ps2->config = data;
            ps2->kbd.enabled = !(data & PS2_CFG_KBD_DISABLE);
            ps2->aux.enabled = !(data & PS2_CFG_AUX_DISABLE);
            break;
        case PS2_CMD_WRITE_OUTPUT:
            ps2->output_port = data;
            if (!(data & 0x01) && ps2->reset_cpu) ps2->reset_cpu(ps2->reset_opaque);
            if (ps2->set_a20) ps2->set_a20(ps2->a20_opaque, (data >> 1) & 1);
            break;
        case PS2_CMD_WRITE_KBD_OUT:
            ps2->output_data = data;
            ps2->output_from_aux = false;
            ps2->status |= PS2_STATUS_OUTPUT_FULL;
            ps2->status &= ~PS2_STATUS_AUX_OUTPUT;
            break;
        case PS2_CMD_WRITE_AUX_OUT:
            ps2->output_data = data;
            ps2->output_from_aux = true;
            ps2->status |= PS2_STATUS_OUTPUT_FULL | PS2_STATUS_AUX_OUTPUT;
            break;
        default:
            if (cmd >= 0x60 && cmd <= 0x7F && cmd == 0x60) ps2->config = data;
            break;
        }
        ps2_update_irq(ps2);
        return;
    }
    if (ps2->write_aux) {
        ps2->write_aux = false;
        if (ps2->aux.write) ps2->aux.write(ps2->aux.opaque, data);
    } else {
        if (ps2->kbd.write) ps2->kbd.write(ps2->kbd.opaque, data);
    }
}

uint32_t ps2_pio_read(void *opaque, uint16_t port, int size) {
    ps2_controller_t *ps2 = opaque;
    uint32_t val = 0;
    switch (port) {
    case PS2_DATA_PORT:
        ps2->data_reads++;
        val = ps2->output_data;
        ps2->status &= ~(PS2_STATUS_OUTPUT_FULL | PS2_STATUS_AUX_OUTPUT);
        ps2->output_from_aux = false;
        ps2_update_status(ps2);
        break;
    case PS2_STATUS_PORT: val = ps2->status; break;
    }
    return val;
}

void ps2_pio_write(void *opaque, uint16_t port, uint32_t val, int size) {
    ps2_controller_t *ps2 = opaque;
    switch (port) {
    case PS2_DATA_PORT:
        ps2->data_writes++;
        ps2->status &= ~PS2_STATUS_CMD_DATA;
        ps2_handle_data_write(ps2, val);
        break;
    case PS2_COMMAND_PORT:
        ps2->cmd_writes++;
        ps2->status |= PS2_STATUS_CMD_DATA;
        ps2_handle_command(ps2, val);
        break;
    }
}

ps2_controller_t *ps2_create(void) {
    ps2_controller_t *ps2 = kzalloc(sizeof(ps2_controller_t), GFP_KERNEL);
    if (!ps2) return NULL;
    ps2_reset(ps2);
    pr_info("ps2: Created 8042 controller\n");
    return ps2;
}

void ps2_destroy(ps2_controller_t *ps2) {
    if (!ps2) return;
    pr_info("ps2: Destroyed (r=%lu w=%lu cmd=%lu)\n", ps2->data_reads, ps2->data_writes, ps2->cmd_writes);
    kfree(ps2);
}

void ps2_reset(ps2_controller_t *ps2) {
    if (!ps2) return;
    queue_init(&ps2->kbd.queue);
    queue_init(&ps2->aux.queue);
    ps2->config = PS2_CFG_KBD_INT | PS2_CFG_AUX_INT | PS2_CFG_SYSTEM | PS2_CFG_KBD_TRANSLATE;
    ps2->status = PS2_STATUS_SYSTEM;
    ps2->output_port = 0x02;
    ps2->input_port = 0x00;
    ps2->pending_cmd = 0;
    ps2->write_aux = false;
    ps2->output_data = 0;
    ps2->output_from_aux = false;
    ps2->kbd.enabled = true;
    ps2->aux.enabled = true;
    ps2_update_irq(ps2);
}

void ps2_set_irq_callback(ps2_controller_t *ps2, void (*cb)(void*, int, int), void *opaque) {
    ps2->set_irq = cb; ps2->irq_opaque = opaque;
}
void ps2_set_a20_callback(ps2_controller_t *ps2, void (*cb)(void*, int), void *opaque) {
    ps2->set_a20 = cb; ps2->a20_opaque = opaque;
}
void ps2_set_reset_callback(ps2_controller_t *ps2, void (*cb)(void*), void *opaque) {
    ps2->reset_cpu = cb; ps2->reset_opaque = opaque;
}
void ps2_attach_keyboard(ps2_controller_t *ps2, void (*write)(void*, uint8_t), void *opaque) {
    ps2->kbd.write = write; ps2->kbd.opaque = opaque;
}
void ps2_attach_mouse(ps2_controller_t *ps2, void (*write)(void*, uint8_t), void *opaque) {
    ps2->aux.write = write; ps2->aux.opaque = opaque;
}
void ps2_keyboard_send(ps2_controller_t *ps2, uint8_t data) { ps2_device_send(ps2, false, data); }
void ps2_mouse_send(ps2_controller_t *ps2, uint8_t data) { ps2_device_send(ps2, true, data); }
