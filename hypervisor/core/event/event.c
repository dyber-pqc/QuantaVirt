/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Event Channel Framework
 *
 * Inter-VM and hypervisor-to-VM event notification mechanism.
 * Event channels provide lightweight asynchronous notifications
 * similar to Xen's event channel model.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

#define EVENT_MAX_CHANNELS  1024
#define EVENT_MAX_PORTS     4096

typedef void (*event_handler_t)(uint32_t port, void *data);

typedef enum {
    EVENT_TYPE_UNBOUND = 0,
    EVENT_TYPE_INTERDOMAIN,
    EVENT_TYPE_VIRQ,
    EVENT_TYPE_IPI,
    EVENT_TYPE_PIRQ,
} event_type_t;

typedef struct event_channel {
    uint32_t port;
    event_type_t type;
    event_handler_t handler;
    void *handler_data;
    uint32_t remote_vm_id;
    uint32_t remote_port;
    volatile bool pending;
    bool bound;
    bool masked;
} event_channel_t;

typedef struct event_state {
    event_channel_t channels[EVENT_MAX_CHANNELS];
    unsigned long pending_bitmap[EVENT_MAX_CHANNELS / 64];
    unsigned long mask_bitmap[EVENT_MAX_CHANNELS / 64];
    uint32_t nr_channels;
    uint32_t next_port;
    volatile uint32_t lock;
    bool initialized;
} event_state_t;

static event_state_t g_events;

extern void *_kzalloc(size_t);
#define kzalloc(size, ...) _kzalloc(size)
extern void kfree(void *);
#define GFP_KERNEL 0
#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void event_lock(void)
{
    while (__sync_lock_test_and_set(&g_events.lock, 1)) cpu_relax();
}
static inline void event_unlock(void)
{
    __sync_lock_release(&g_events.lock);
}

int event_init(void)
{
    uint32_t i;

    for (i = 0; i < EVENT_MAX_CHANNELS; i++) {
        g_events.channels[i].port = i;
        g_events.channels[i].type = EVENT_TYPE_UNBOUND;
        g_events.channels[i].handler = NULL;
        g_events.channels[i].handler_data = NULL;
        g_events.channels[i].pending = false;
        g_events.channels[i].bound = false;
        g_events.channels[i].masked = false;
    }

    for (i = 0; i < EVENT_MAX_CHANNELS / 64; i++) {
        g_events.pending_bitmap[i] = 0;
        g_events.mask_bitmap[i] = 0;
    }

    g_events.nr_channels = 0;
    g_events.next_port = 1;
    g_events.lock = 0;
    g_events.initialized = true;

    pr_info("event: framework initialized (%u max channels)", EVENT_MAX_CHANNELS);
    return 0;
}

int event_alloc_port(event_type_t type, event_handler_t handler, void *data)
{
    uint32_t port;

    event_lock();

    port = g_events.next_port;
    while (port < EVENT_MAX_CHANNELS && g_events.channels[port].bound)
        port++;

    if (port >= EVENT_MAX_CHANNELS) {
        event_unlock();
        return -12; /* -ENOMEM */
    }

    g_events.channels[port].type = type;
    g_events.channels[port].handler = handler;
    g_events.channels[port].handler_data = data;
    g_events.channels[port].bound = true;
    g_events.channels[port].pending = false;
    g_events.channels[port].masked = false;
    g_events.nr_channels++;
    g_events.next_port = port + 1;

    event_unlock();
    return (int)port;
}

int event_free_port(uint32_t port)
{
    if (port >= EVENT_MAX_CHANNELS)
        return -22;

    event_lock();

    g_events.channels[port].type = EVENT_TYPE_UNBOUND;
    g_events.channels[port].handler = NULL;
    g_events.channels[port].handler_data = NULL;
    g_events.channels[port].bound = false;
    g_events.channels[port].pending = false;
    g_events.nr_channels--;

    if (port < g_events.next_port)
        g_events.next_port = port;

    event_unlock();
    return 0;
}

int event_send(uint32_t port)
{
    event_channel_t *ch;

    if (port >= EVENT_MAX_CHANNELS)
        return -22;

    ch = &g_events.channels[port];
    if (!ch->bound)
        return -2; /* -ENOENT */

    ch->pending = true;
    g_events.pending_bitmap[port / 64] |= (1UL << (port % 64));

    /* If not masked, deliver immediately */
    if (!ch->masked && ch->handler) {
        ch->handler(port, ch->handler_data);
        ch->pending = false;
        g_events.pending_bitmap[port / 64] &= ~(1UL << (port % 64));
    }

    return 0;
}

int event_mask(uint32_t port)
{
    if (port >= EVENT_MAX_CHANNELS)
        return -22;
    g_events.channels[port].masked = true;
    g_events.mask_bitmap[port / 64] |= (1UL << (port % 64));
    return 0;
}

int event_unmask(uint32_t port)
{
    if (port >= EVENT_MAX_CHANNELS)
        return -22;

    g_events.channels[port].masked = false;
    g_events.mask_bitmap[port / 64] &= ~(1UL << (port % 64));

    /* Deliver any pending event */
    if (g_events.channels[port].pending && g_events.channels[port].handler) {
        g_events.channels[port].handler(port, g_events.channels[port].handler_data);
        g_events.channels[port].pending = false;
        g_events.pending_bitmap[port / 64] &= ~(1UL << (port % 64));
    }

    return 0;
}

bool event_is_pending(uint32_t port)
{
    if (port >= EVENT_MAX_CHANNELS)
        return false;
    return g_events.channels[port].pending;
}

int event_bind_interdomain(uint32_t local_port, uint32_t remote_vm_id,
                           uint32_t remote_port)
{
    if (local_port >= EVENT_MAX_CHANNELS)
        return -22;

    event_lock();
    g_events.channels[local_port].type = EVENT_TYPE_INTERDOMAIN;
    g_events.channels[local_port].remote_vm_id = remote_vm_id;
    g_events.channels[local_port].remote_port = remote_port;
    event_unlock();

    return 0;
}

void event_process_pending(void)
{
    uint32_t word, bit, port;

    for (word = 0; word < EVENT_MAX_CHANNELS / 64; word++) {
        unsigned long pending = g_events.pending_bitmap[word] &
                                ~g_events.mask_bitmap[word];
        while (pending) {
            bit = __builtin_ctzl(pending);
            port = word * 64 + bit;

            if (g_events.channels[port].handler) {
                g_events.channels[port].handler(
                    port, g_events.channels[port].handler_data);
            }

            g_events.channels[port].pending = false;
            g_events.pending_bitmap[word] &= ~(1UL << bit);
            pending &= ~(1UL << bit);
        }
    }
}

uint32_t event_get_channel_count(void)
{
    return g_events.nr_channels;
}
