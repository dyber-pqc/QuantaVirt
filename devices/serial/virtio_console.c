/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO Console Device Emulation
 * File: devices/serial/virtio_console.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO Console (virtio-console) emulation for high-performance serial.
 *
 * Features:
 *   - VirtIO 1.0+ modern device
 *   - Multiple ports support
 *   - Control virtqueue for port management
 *   - Console resize events
 *   - Emergency write for early boot
 *   - Multiple backend support (pty, file, socket)
 * ===========================================================================
 */

#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/pci.h>
#include <quantavirt/types.h>

#include <stddef.h>
#include <string.h>

/* ===========================================================================
 * VirtIO Constants
 * ===========================================================================
 */

/* Device ID */
#define VIRTIO_ID_CONSOLE 3

/* PCI IDs */
#define VIRTIO_PCI_VENDOR 0x1AF4
#define VIRTIO_PCI_DEVICE_CONSOLE 0x1003        /* Legacy */
#define VIRTIO_PCI_DEVICE_CONSOLE_MODERN 0x1043 /* Modern */

/* VirtIO Status */
#define VIRTIO_STATUS_ACK 0x01
#define VIRTIO_STATUS_DRIVER 0x02
#define VIRTIO_STATUS_DRIVER_OK 0x04
#define VIRTIO_STATUS_FEATURES_OK 0x08
#define VIRTIO_STATUS_FAILED 0x80

/* Generic Features */
#define VIRTIO_F_RING_INDIRECT_DESC (1ULL << 28)
#define VIRTIO_F_RING_EVENT_IDX (1ULL << 29)
#define VIRTIO_F_VERSION_1 (1ULL << 32)

/* Console Features */
#define VIRTIO_CONSOLE_F_SIZE (1ULL << 0)        /* Console size in config */
#define VIRTIO_CONSOLE_F_MULTIPORT (1ULL << 1)   /* Multiple ports */
#define VIRTIO_CONSOLE_F_EMERG_WRITE (1ULL << 2) /* Emergency write */

/* Default features */
#define VIRTIO_CONSOLE_FEATURES_DEFAULT                                        \
    (VIRTIO_CONSOLE_F_SIZE | VIRTIO_CONSOLE_F_MULTIPORT |                      \
     VIRTIO_CONSOLE_F_EMERG_WRITE | VIRTIO_F_VERSION_1)

/* Virtqueue indices (for multiport) */
#define VIRTIO_CONSOLE_RX_QUEUE 0 /* Port 0 receive */
#define VIRTIO_CONSOLE_TX_QUEUE 1 /* Port 0 transmit */
#define VIRTIO_CONSOLE_CTRL_RX 2  /* Control receive */
#define VIRTIO_CONSOLE_CTRL_TX 3  /* Control transmit */
/* Additional ports: 4+port*2 (rx), 5+port*2 (tx) */

/* Max queues and ports */
#define VIRTIO_CONSOLE_MAX_PORTS 16
#define VIRTIO_CONSOLE_MAX_QUEUES (4 + VIRTIO_CONSOLE_MAX_PORTS * 2)

/* ===========================================================================
 * Virtqueue Structures
 * ===========================================================================
 */

typedef struct virtq_desc {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
} __attribute__((packed)) virtq_desc_t;

#define VIRTQ_DESC_F_NEXT 1
#define VIRTQ_DESC_F_WRITE 2
#define VIRTQ_DESC_F_INDIRECT 4

typedef struct virtq_avail {
    uint16_t flags;
    uint16_t idx;
    uint16_t ring[];
} __attribute__((packed)) virtq_avail_t;

#define VIRTQ_AVAIL_F_NO_INTERRUPT 1

typedef struct virtq_used_elem {
    uint32_t id;
    uint32_t len;
} __attribute__((packed)) virtq_used_elem_t;

typedef struct virtq_used {
    uint16_t flags;
    uint16_t idx;
    virtq_used_elem_t ring[];
} __attribute__((packed)) virtq_used_t;

#define VIRTQ_USED_F_NO_NOTIFY 1

typedef struct virtqueue {
    uint32_t num;
    uint64_t desc_addr;
    uint64_t avail_addr;
    uint64_t used_addr;
    uint16_t last_avail_idx;
    uint16_t last_used_idx;
    bool enabled;
} virtqueue_t;

/* ===========================================================================
 * Control Messages
 * ===========================================================================
 */

/* Control message header */
typedef struct virtio_console_control {
    uint32_t id;    /* Port number */
    uint16_t event; /* Event type */
    uint16_t value; /* Event value */
} __attribute__((packed)) virtio_console_control_t;

/* Control events */
#define VIRTIO_CONSOLE_DEVICE_READY 0  /* Device ready */
#define VIRTIO_CONSOLE_DEVICE_ADD 1    /* Add port */
#define VIRTIO_CONSOLE_DEVICE_REMOVE 2 /* Remove port */
#define VIRTIO_CONSOLE_PORT_READY 3    /* Port ready (guest->host) */
#define VIRTIO_CONSOLE_CONSOLE_PORT 4  /* Port is console */
#define VIRTIO_CONSOLE_RESIZE 5        /* Console resize */
#define VIRTIO_CONSOLE_PORT_OPEN 6     /* Port open/close */
#define VIRTIO_CONSOLE_PORT_NAME 7     /* Port name */

/* ===========================================================================
 * Config Space
 * ===========================================================================
 */

typedef struct virtio_console_config {
    uint16_t cols;         /* Console columns */
    uint16_t rows;         /* Console rows */
    uint32_t max_nr_ports; /* Max ports (if MULTIPORT) */
    uint32_t emerg_wr;     /* Emergency write (if EMERG_WRITE) */
} __attribute__((packed)) virtio_console_config_t;

/* ===========================================================================
 * Character Backend Operations
 * ===========================================================================
 */

typedef struct console_backend_ops {
    int (*write)(void *opaque, const uint8_t *buf, size_t len);
    int (*read)(void *opaque, uint8_t *buf, size_t len);
    int (*poll)(void *opaque);
    void (*resize)(void *opaque, uint16_t cols, uint16_t rows);
} console_backend_ops_t;

/* ===========================================================================
 * Port State
 * ===========================================================================
 */

typedef struct virtio_console_port {
    uint32_t id;
    char name[64];
    bool is_console;
    bool host_connected;
    bool guest_connected;

    /* Backend */
    console_backend_ops_t *backend_ops;
    void *backend_opaque;

    /* Statistics */
    uint64_t tx_bytes;
    uint64_t rx_bytes;

} virtio_console_port_t;

/* ===========================================================================
 * Device State
 * ===========================================================================
 */

typedef struct virtio_console_state {
    /* PCI device */
    pci_device_t *pci_dev;

    /* VirtIO state */
    uint8_t status;
    uint64_t features;
    uint64_t features_acked;
    uint32_t generation;

    /* Config space */
    virtio_console_config_t config;

    /* Virtqueues */
    virtqueue_t vqs[VIRTIO_CONSOLE_MAX_QUEUES];
    int num_queues;

    /* Ports */
    virtio_console_port_t ports[VIRTIO_CONSOLE_MAX_PORTS];
    int num_ports;
    int max_ports;

    /* Multiport mode */
    bool multiport;

    /* Interrupts */
    void (*irq_cb)(void *opaque, int queue, int level);
    void *irq_opaque;

    /* Guest memory access */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    /* TX buffer */
    uint8_t *tx_buf;
    size_t tx_buf_size;

} virtio_console_state_t;

/* ===========================================================================
 * Virtqueue Operations
 * ===========================================================================
 */

static int vq_pop_avail(virtio_console_state_t *s, virtqueue_t *vq) {
    uint16_t avail_idx;
    uint16_t desc_idx;

    s->mem_read(s->mem_opaque, vq->avail_addr + offsetof(virtq_avail_t, idx),
                &avail_idx, sizeof(avail_idx));

    if (vq->last_avail_idx == avail_idx)
        return -1;

    uint64_t ring_offset = vq->avail_addr + offsetof(virtq_avail_t, ring) +
                           (vq->last_avail_idx % vq->num) * sizeof(uint16_t);
    s->mem_read(s->mem_opaque, ring_offset, &desc_idx, sizeof(desc_idx));

    vq->last_avail_idx++;
    return desc_idx;
}

static void vq_push_used(virtio_console_state_t *s, virtqueue_t *vq,
                         uint16_t desc_idx, uint32_t len) {
    virtq_used_elem_t elem = {.id = desc_idx, .len = len};

    uint64_t ring_offset =
        vq->used_addr + offsetof(virtq_used_t, ring) +
        (vq->last_used_idx % vq->num) * sizeof(virtq_used_elem_t);
    s->mem_write(s->mem_opaque, ring_offset, &elem, sizeof(elem));

    __sync_synchronize();

    vq->last_used_idx++;
    s->mem_write(s->mem_opaque, vq->used_addr + offsetof(virtq_used_t, idx),
                 &vq->last_used_idx, sizeof(vq->last_used_idx));
}

static bool vq_should_notify(virtio_console_state_t *s, virtqueue_t *vq) {
    uint16_t avail_flags;
    s->mem_read(s->mem_opaque, vq->avail_addr + offsetof(virtq_avail_t, flags),
                &avail_flags, sizeof(avail_flags));
    return !(avail_flags & VIRTQ_AVAIL_F_NO_INTERRUPT);
}

static void vq_notify(virtio_console_state_t *s, virtqueue_t *vq,
                      int queue_idx) {
    if (vq_should_notify(s, vq) && s->irq_cb) {
        s->irq_cb(s->irq_opaque, queue_idx, 1);
    }
}

/* ===========================================================================
 * Control Queue
 * ===========================================================================
 */

static void virtio_console_send_control(virtio_console_state_t *s, uint32_t id,
                                        uint16_t event, uint16_t value) {
    virtqueue_t *vq = &s->vqs[VIRTIO_CONSOLE_CTRL_RX];
    int desc_idx;

    if (!vq->enabled)
        return;

    desc_idx = vq_pop_avail(s, vq);
    if (desc_idx < 0)
        return;

    virtq_desc_t desc;
    s->mem_read(s->mem_opaque, vq->desc_addr + desc_idx * sizeof(desc), &desc,
                sizeof(desc));

    virtio_console_control_t ctrl = {
        .id = id,
        .event = event,
        .value = value,
    };

    s->mem_write(s->mem_opaque, desc.addr, &ctrl, sizeof(ctrl));
    vq_push_used(s, vq, desc_idx, sizeof(ctrl));
    vq_notify(s, vq, VIRTIO_CONSOLE_CTRL_RX);
}

static void virtio_console_handle_control(virtio_console_state_t *s) {
    virtqueue_t *vq = &s->vqs[VIRTIO_CONSOLE_CTRL_TX];
    int desc_idx;

    if (!vq->enabled)
        return;

    while ((desc_idx = vq_pop_avail(s, vq)) >= 0) {
        virtq_desc_t desc;
        s->mem_read(s->mem_opaque, vq->desc_addr + desc_idx * sizeof(desc),
                    &desc, sizeof(desc));

        virtio_console_control_t ctrl;
        if (desc.len >= sizeof(ctrl)) {
            s->mem_read(s->mem_opaque, desc.addr, &ctrl, sizeof(ctrl));

            switch (ctrl.event) {
            case VIRTIO_CONSOLE_DEVICE_READY:
                /* Guest is ready, send port info */
                for (int i = 0; i < s->num_ports; i++) {
                    virtio_console_send_control(s, i, VIRTIO_CONSOLE_DEVICE_ADD,
                                                1);
                    if (s->ports[i].is_console) {
                        virtio_console_send_control(
                            s, i, VIRTIO_CONSOLE_CONSOLE_PORT, 1);
                    }
                    if (s->ports[i].name[0]) {
                        /* TODO: Send port name */
                    }
                    if (s->ports[i].host_connected) {
                        virtio_console_send_control(
                            s, i, VIRTIO_CONSOLE_PORT_OPEN, 1);
                    }
                }
                break;

            case VIRTIO_CONSOLE_PORT_READY:
                if (ctrl.id < (uint32_t)s->num_ports) {
                    pr_info("virtio-console: Port %d ready\n", ctrl.id);
                }
                break;

            case VIRTIO_CONSOLE_PORT_OPEN:
                if (ctrl.id < (uint32_t)s->num_ports) {
                    s->ports[ctrl.id].guest_connected = (ctrl.value != 0);
                    pr_info("virtio-console: Port %d %s by guest\n", ctrl.id,
                            ctrl.value ? "opened" : "closed");
                }
                break;
            }
        }

        vq_push_used(s, vq, desc_idx, 0);
    }

    vq_notify(s, vq, VIRTIO_CONSOLE_CTRL_TX);
}

/* ===========================================================================
 * Receive Path (Host -> Guest)
 * ===========================================================================
 */

static int virtio_console_receive(virtio_console_state_t *s, int port_id,
                                  const uint8_t *buf, size_t len) {
    int rx_queue;

    if (port_id >= s->num_ports)
        return -EINVAL;

    virtio_console_port_t *port = &s->ports[port_id];

    if (!port->guest_connected)
        return -ENOTCONN;

    /* Calculate RX queue index */
    if (s->multiport) {
        rx_queue = 4 + port_id * 2;
    } else {
        rx_queue = VIRTIO_CONSOLE_RX_QUEUE;
    }

    virtqueue_t *vq = &s->vqs[rx_queue];
    if (!vq->enabled)
        return -ENODEV;

    int desc_idx = vq_pop_avail(s, vq);
    if (desc_idx < 0)
        return -EAGAIN;

    virtq_desc_t desc;
    s->mem_read(s->mem_opaque, vq->desc_addr + desc_idx * sizeof(desc), &desc,
                sizeof(desc));

    size_t write_len = len;
    if (write_len > desc.len)
        write_len = desc.len;

    s->mem_write(s->mem_opaque, desc.addr, buf, write_len);
    vq_push_used(s, vq, desc_idx, write_len);
    vq_notify(s, vq, rx_queue);

    port->rx_bytes += write_len;

    return write_len;
}

/* ===========================================================================
 * Transmit Path (Guest -> Host)
 * ===========================================================================
 */

static void virtio_console_transmit(virtio_console_state_t *s, int tx_queue) {
    int port_id;

    /* Calculate port ID from queue */
    if (tx_queue == VIRTIO_CONSOLE_TX_QUEUE) {
        port_id = 0;
    } else if (tx_queue >= 5) {
        port_id = (tx_queue - 5) / 2;
    } else {
        return; /* Invalid queue */
    }

    if (port_id >= s->num_ports)
        return;

    virtio_console_port_t *port = &s->ports[port_id];
    virtqueue_t *vq = &s->vqs[tx_queue];
    int desc_idx;

    if (!vq->enabled)
        return;

    while ((desc_idx = vq_pop_avail(s, vq)) >= 0) {
        virtq_desc_t desc;
        size_t total_len = 0;
        int cur_desc = desc_idx;

        /* Gather data from descriptor chain */
        while (1) {
            s->mem_read(s->mem_opaque, vq->desc_addr + cur_desc * sizeof(desc),
                        &desc, sizeof(desc));

            if (total_len + desc.len <= s->tx_buf_size) {
                s->mem_read(s->mem_opaque, desc.addr, s->tx_buf + total_len,
                            desc.len);
                total_len += desc.len;
            }

            if (!(desc.flags & VIRTQ_DESC_F_NEXT))
                break;
            cur_desc = desc.next;
        }

        /* Send to backend */
        if (total_len > 0 && port->backend_ops && port->backend_ops->write) {
            port->backend_ops->write(port->backend_opaque, s->tx_buf,
                                     total_len);
            port->tx_bytes += total_len;
        }

        vq_push_used(s, vq, desc_idx, 0);
    }

    vq_notify(s, vq, tx_queue);
}

/* ===========================================================================
 * Queue Kick Handler
 * ===========================================================================
 */

void virtio_console_kick(virtio_console_state_t *s, int queue) {
    if (queue < 0 || queue >= s->num_queues)
        return;

    if (queue == VIRTIO_CONSOLE_CTRL_TX) {
        virtio_console_handle_control(s);
    } else if ((queue & 1) == 1) {
        /* TX queue (odd indices after control) */
        virtio_console_transmit(s, queue);
    }
}

/* ===========================================================================
 * Config Space Access
 * ===========================================================================
 */

uint8_t virtio_console_read_config(virtio_console_state_t *s, uint32_t offset) {
    if (offset < sizeof(virtio_console_config_t)) {
        return ((uint8_t *)&s->config)[offset];
    }
    return 0;
}

void virtio_console_write_config(virtio_console_state_t *s, uint32_t offset,
                                 uint8_t val) {
    /* Emergency write */
    if (offset == offsetof(virtio_console_config_t, emerg_wr)) {
        /* Output single character immediately */
        if (s->num_ports > 0 && s->ports[0].backend_ops &&
            s->ports[0].backend_ops->write) {
            uint8_t ch = val;
            s->ports[0].backend_ops->write(s->ports[0].backend_opaque, &ch, 1);
        }
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_console_state_t *virtio_console_create(int max_ports) {
    virtio_console_state_t *s;

    s = kzalloc(sizeof(virtio_console_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    if (max_ports < 1)
        max_ports = 1;
    if (max_ports > VIRTIO_CONSOLE_MAX_PORTS)
        max_ports = VIRTIO_CONSOLE_MAX_PORTS;

    s->max_ports = max_ports;
    s->num_ports = 0;
    s->multiport = (max_ports > 1);

    /* Calculate queues */
    if (s->multiport) {
        s->num_queues = 4 + max_ports * 2; /* ctrl + ports */
    } else {
        s->num_queues = 2; /* Just RX + TX */
    }

    /* Set config */
    s->config.cols = 80;
    s->config.rows = 24;
    s->config.max_nr_ports = max_ports;

    /* Set features */
    s->features = VIRTIO_CONSOLE_FEATURES_DEFAULT;
    if (!s->multiport) {
        s->features &= ~VIRTIO_CONSOLE_F_MULTIPORT;
    }

    /* Allocate TX buffer */
    s->tx_buf_size = 65536;
    s->tx_buf = kmalloc(s->tx_buf_size, GFP_KERNEL);
    if (!s->tx_buf) {
        kfree(s);
        return NULL;
    }

    pr_info("virtio-console: Created (max_ports=%d queues=%d)\n", max_ports,
            s->num_queues);

    return s;
}

void virtio_console_destroy(virtio_console_state_t *s) {
    if (!s)
        return;

    pr_info("virtio-console: Destroyed\n");

    if (s->tx_buf)
        kfree(s->tx_buf);
    kfree(s);
}

void virtio_console_reset(virtio_console_state_t *s) {
    if (!s)
        return;

    s->status = 0;
    s->features_acked = 0;

    for (int i = 0; i < s->num_queues; i++) {
        memset(&s->vqs[i], 0, sizeof(virtqueue_t));
    }

    for (int i = 0; i < s->num_ports; i++) {
        s->ports[i].guest_connected = false;
    }
}

int virtio_console_add_port(virtio_console_state_t *s, const char *name,
                            bool is_console) {
    if (s->num_ports >= s->max_ports)
        return -ENOSPC;

    int port_id = s->num_ports;
    virtio_console_port_t *port = &s->ports[port_id];

    port->id = port_id;
    port->is_console = is_console;
    port->host_connected = false;
    port->guest_connected = false;

    if (name) {
        strncpy(port->name, name, sizeof(port->name) - 1);
    }

    s->num_ports++;

    pr_info("virtio-console: Added port %d '%s' (console=%d)\n", port_id,
            name ? name : "", is_console);

    return port_id;
}

void virtio_console_set_port_backend(virtio_console_state_t *s, int port_id,
                                     console_backend_ops_t *ops, void *opaque) {
    if (port_id < 0 || port_id >= s->num_ports)
        return;

    s->ports[port_id].backend_ops = ops;
    s->ports[port_id].backend_opaque = opaque;
    s->ports[port_id].host_connected = (ops != NULL);

    /* Notify guest of connection change */
    if (s->status & VIRTIO_STATUS_DRIVER_OK) {
        virtio_console_send_control(s, port_id, VIRTIO_CONSOLE_PORT_OPEN,
                                    ops ? 1 : 0);
    }
}

void virtio_console_set_irq_callback(virtio_console_state_t *s,
                                     void (*cb)(void *, int, int),
                                     void *opaque) {
    s->irq_cb = cb;
    s->irq_opaque = opaque;
}

void virtio_console_set_memory_callbacks(
    virtio_console_state_t *s, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    s->mem_read = read;
    s->mem_write = write;
    s->mem_opaque = opaque;
}

void virtio_console_set_status(virtio_console_state_t *s, uint8_t status) {
    s->status = status;
}

void virtio_console_set_features(virtio_console_state_t *s, uint64_t features) {
    s->features_acked = features & s->features;
    s->multiport = (s->features_acked & VIRTIO_CONSOLE_F_MULTIPORT) != 0;
}

uint64_t virtio_console_get_features(virtio_console_state_t *s) {
    return s->features;
}

void virtio_console_set_queue(virtio_console_state_t *s, int queue,
                              uint32_t num, uint64_t desc, uint64_t avail,
                              uint64_t used) {
    if (queue < 0 || queue >= s->num_queues)
        return;

    s->vqs[queue].num = num;
    s->vqs[queue].desc_addr = desc;
    s->vqs[queue].avail_addr = avail;
    s->vqs[queue].used_addr = used;
    s->vqs[queue].enabled = true;
}

int virtio_console_can_receive(virtio_console_state_t *s, int port_id) {
    if (port_id < 0 || port_id >= s->num_ports)
        return 0;
    if (!s->ports[port_id].guest_connected)
        return 0;

    int rx_queue = s->multiport ? (4 + port_id * 2) : VIRTIO_CONSOLE_RX_QUEUE;
    virtqueue_t *vq = &s->vqs[rx_queue];

    if (!vq->enabled)
        return 0;

    uint16_t avail_idx;
    s->mem_read(s->mem_opaque, vq->avail_addr + offsetof(virtq_avail_t, idx),
                &avail_idx, sizeof(avail_idx));

    return (vq->last_avail_idx != avail_idx) ? 1 : 0;
}

int virtio_console_rx_data(virtio_console_state_t *s, int port_id,
                           const uint8_t *buf, size_t len) {
    return virtio_console_receive(s, port_id, buf, len);
}

void virtio_console_set_size(virtio_console_state_t *s, int port_id,
                             uint16_t cols, uint16_t rows) {
    if (port_id < 0 || port_id >= s->num_ports)
        return;

    s->config.cols = cols;
    s->config.rows = rows;
    s->generation++;

    /* Notify guest */
    if (s->status & VIRTIO_STATUS_DRIVER_OK) {
        uint16_t size = (cols << 8) | (rows & 0xFF); /* Pack size */
        virtio_console_send_control(s, port_id, VIRTIO_CONSOLE_RESIZE, size);
    }

    /* Notify backend */
    if (s->ports[port_id].backend_ops &&
        s->ports[port_id].backend_ops->resize) {
        s->ports[port_id].backend_ops->resize(s->ports[port_id].backend_opaque,
                                              cols, rows);
    }
}

/* Poll ports for incoming data */
void virtio_console_poll(virtio_console_state_t *s) {
    for (int i = 0; i < s->num_ports; i++) {
        virtio_console_port_t *port = &s->ports[i];

        if (!port->backend_ops || !port->backend_ops->poll)
            continue;
        if (!port->guest_connected)
            continue;

        if (port->backend_ops->poll(port->backend_opaque)) {
            uint8_t buf[4096];
            int n = 0;

            if (port->backend_ops->read) {
                n = port->backend_ops->read(port->backend_opaque, buf,
                                            sizeof(buf));
            }

            if (n > 0) {
                virtio_console_receive(s, i, buf, n);
            }
        }
    }
}

/* PCI device info */
pci_device_id_t virtio_console_pci_id = {
    .vendor_id = VIRTIO_PCI_VENDOR,
    .device_id = VIRTIO_PCI_DEVICE_CONSOLE_MODERN,
    .class_code = 0x078000, /* Communication controller */
    .subsystem_vendor = VIRTIO_PCI_VENDOR,
    .subsystem_id = VIRTIO_ID_CONSOLE,
    .revision = 0x01,
};