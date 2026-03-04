/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - EventFD Implementation
 *
 * File-descriptor-like event notification objects for signaling
 * between hypervisor components and VMs. Supports both semaphore
 * and notification modes, compatible with Linux eventfd semantics.
 *
 * Two primary use cases for VM passthrough:
 *   - ioeventfd: VM writes to MMIO/PIO trigger host eventfd notification
 *   - irqfd: host eventfd signal injects an interrupt into the VM
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

#define EVENTFD_MAX         256
#define EVENTFD_SEMAPHORE   (1 << 0)    /* Semaphore mode: read decrements by 1 */
#define EVENTFD_NONBLOCK    (1 << 1)    /* Non-blocking reads */

/* Eventfd counter overflow sentinel */
#define EVENTFD_MAX_VALUE   (UINT64_MAX - 1)

typedef void (*eventfd_callback_t)(uint32_t id, uint64_t value, void *data);

typedef struct eventfd {
    uint64_t counter;
    uint32_t id;
    uint32_t flags;
    eventfd_callback_t callback;
    void *callback_data;
    /* ioeventfd binding: guest MMIO/PIO write triggers this eventfd */
    uint64_t ioaddr;            /* Guest address (GPA or PIO) */
    uint32_t ioaddr_len;        /* Access width: 1, 2, 4, or 8 bytes */
    uint64_t ioaddr_datamatch;  /* Optional data match value */
    bool     ioaddr_bound;      /* Whether ioeventfd binding is active */
    /* irqfd binding: eventfd signal injects interrupt into VM */
    uint32_t irq_vm_id;         /* Target VM for interrupt injection */
    uint32_t irq_gsi;           /* Guest GSI to inject */
    bool     irq_bound;         /* Whether irqfd binding is active */
    /* Statistics */
    uint64_t write_count;       /* Total writes to this eventfd */
    uint64_t read_count;        /* Total reads from this eventfd */
    uint64_t callback_count;    /* Total callback invocations */
    volatile uint32_t lock;
    bool in_use;
} eventfd_t;

typedef struct eventfd_mgr {
    eventfd_t fds[EVENTFD_MAX];
    uint32_t count;
    uint32_t next_id;
    bool initialized;
} eventfd_mgr_t;

static eventfd_mgr_t g_eventfd;

#define cpu_relax() __asm__ volatile("pause" ::: "memory")
#ifndef barrier
#define barrier()   __asm__ volatile("" ::: "memory")
#endif

static inline void efd_lock(eventfd_t *efd)
{
    while (__sync_lock_test_and_set(&efd->lock, 1)) cpu_relax();
}
static inline void efd_unlock(eventfd_t *efd)
{
    __sync_lock_release(&efd->lock);
}

/**
 * eventfd_init - Initialize the eventfd subsystem.
 *
 * Must be called once during hypervisor startup.
 * Returns 0 on success.
 */
int eventfd_init(void)
{
    uint32_t i;

    for (i = 0; i < EVENTFD_MAX; i++) {
        g_eventfd.fds[i].counter = 0;
        g_eventfd.fds[i].id = 0;
        g_eventfd.fds[i].flags = 0;
        g_eventfd.fds[i].callback = NULL;
        g_eventfd.fds[i].callback_data = NULL;
        g_eventfd.fds[i].ioaddr = 0;
        g_eventfd.fds[i].ioaddr_len = 0;
        g_eventfd.fds[i].ioaddr_datamatch = 0;
        g_eventfd.fds[i].ioaddr_bound = false;
        g_eventfd.fds[i].irq_vm_id = 0;
        g_eventfd.fds[i].irq_gsi = 0;
        g_eventfd.fds[i].irq_bound = false;
        g_eventfd.fds[i].write_count = 0;
        g_eventfd.fds[i].read_count = 0;
        g_eventfd.fds[i].callback_count = 0;
        g_eventfd.fds[i].lock = 0;
        g_eventfd.fds[i].in_use = false;
    }

    g_eventfd.count = 0;
    g_eventfd.next_id = 1;
    g_eventfd.initialized = true;

    pr_info("eventfd: initialized (%u max)", EVENTFD_MAX);
    return 0;
}

/**
 * eventfd_create - Create a new eventfd.
 * @initial_value: Initial counter value
 * @flags: EVENTFD_SEMAPHORE for semaphore mode, 0 for notification
 *
 * Returns the eventfd ID on success, negative errno on failure.
 */
int eventfd_create(uint64_t initial_value, uint32_t flags)
{
    uint32_t i;

    if (!g_eventfd.initialized)
        return -19; /* -ENODEV */

    for (i = 0; i < EVENTFD_MAX; i++) {
        if (!g_eventfd.fds[i].in_use) {
            eventfd_t *efd = &g_eventfd.fds[i];

            efd->counter = initial_value;
            efd->id = g_eventfd.next_id++;
            efd->flags = flags;
            efd->callback = NULL;
            efd->callback_data = NULL;
            efd->ioaddr_bound = false;
            efd->irq_bound = false;
            efd->write_count = 0;
            efd->read_count = 0;
            efd->callback_count = 0;
            efd->lock = 0;
            efd->in_use = true;
            g_eventfd.count++;

            pr_debug("eventfd: created id=%u (init=%lu flags=0x%x)",
                     efd->id, initial_value, flags);
            return (int)efd->id;
        }
    }

    return -12; /* -ENOMEM */
}

static eventfd_t *eventfd_find(uint32_t id)
{
    uint32_t i;
    for (i = 0; i < EVENTFD_MAX; i++) {
        if (g_eventfd.fds[i].in_use && g_eventfd.fds[i].id == id)
            return &g_eventfd.fds[i];
    }
    return NULL;
}

/**
 * eventfd_write - Signal an eventfd by adding to its counter.
 * @id: EventFD identifier
 * @value: Value to add (must not be UINT64_MAX)
 *
 * If a callback is registered, it is invoked after the counter update.
 * Returns 0 on success, -EAGAIN on overflow, negative errno on error.
 */
int eventfd_write(uint32_t id, uint64_t value)
{
    eventfd_t *efd = eventfd_find(id);

    if (!efd)
        return -2; /* -ENOENT */

    if (value == UINT64_MAX)
        return -22; /* -EINVAL */

    efd_lock(efd);

    /* Check for overflow */
    if (efd->counter > EVENTFD_MAX_VALUE - value) {
        efd_unlock(efd);
        return -11; /* -EAGAIN */
    }

    efd->counter += value;
    efd->write_count++;

    /* Notify callback if registered */
    if (efd->callback) {
        efd->callback(id, efd->counter, efd->callback_data);
        efd->callback_count++;
    }

    efd_unlock(efd);
    return 0;
}

/**
 * eventfd_read - Read from an eventfd, consuming the counter.
 * @id: EventFD identifier
 * @value: Output value
 *
 * In semaphore mode, decrements counter by 1 and returns 1.
 * In notification mode, returns the full counter and resets to 0.
 * Returns 0 on success, -EAGAIN if counter is zero.
 */
int eventfd_read(uint32_t id, uint64_t *value)
{
    eventfd_t *efd = eventfd_find(id);

    if (!efd || !value)
        return -22;

    efd_lock(efd);

    if (efd->counter == 0) {
        efd_unlock(efd);
        *value = 0;
        return -11; /* -EAGAIN */
    }

    if (efd->flags & EVENTFD_SEMAPHORE) {
        *value = 1;
        efd->counter--;
    } else {
        *value = efd->counter;
        efd->counter = 0;
    }

    efd->read_count++;

    efd_unlock(efd);
    return 0;
}

/**
 * eventfd_set_callback - Register a notification callback.
 * @id: EventFD identifier
 * @cb: Callback function, or NULL to remove
 * @data: Opaque data passed to callback
 */
int eventfd_set_callback(uint32_t id, eventfd_callback_t cb, void *data)
{
    eventfd_t *efd = eventfd_find(id);

    if (!efd)
        return -2;

    efd_lock(efd);
    efd->callback = cb;
    efd->callback_data = data;
    efd_unlock(efd);

    return 0;
}

/**
 * eventfd_bind_ioeventfd - Bind an eventfd to a guest MMIO/PIO address.
 * @id: EventFD identifier
 * @addr: Guest physical address (GPA) or I/O port
 * @len: Access width in bytes (1, 2, 4, or 8)
 * @datamatch: If nonzero, only trigger on writes matching this value
 *
 * When the guest writes to the specified address, the eventfd counter
 * is incremented and any registered callback is invoked.
 * Returns 0 on success, negative errno on failure.
 */
int eventfd_bind_ioeventfd(uint32_t id, uint64_t addr, uint32_t len,
                           uint64_t datamatch)
{
    eventfd_t *efd = eventfd_find(id);

    if (!efd)
        return -2;

    if (len != 1 && len != 2 && len != 4 && len != 8)
        return -22;

    efd_lock(efd);

    if (efd->ioaddr_bound) {
        efd_unlock(efd);
        return -16; /* -EBUSY */
    }

    efd->ioaddr = addr;
    efd->ioaddr_len = len;
    efd->ioaddr_datamatch = datamatch;
    efd->ioaddr_bound = true;

    efd_unlock(efd);

    pr_debug("eventfd: id=%u bound ioeventfd addr=0x%lx len=%u",
             id, addr, len);
    return 0;
}

/**
 * eventfd_unbind_ioeventfd - Remove ioeventfd binding.
 * @id: EventFD identifier
 */
int eventfd_unbind_ioeventfd(uint32_t id)
{
    eventfd_t *efd = eventfd_find(id);

    if (!efd)
        return -2;

    efd_lock(efd);
    efd->ioaddr_bound = false;
    efd->ioaddr = 0;
    efd->ioaddr_len = 0;
    efd->ioaddr_datamatch = 0;
    efd_unlock(efd);
    return 0;
}

/**
 * eventfd_bind_irqfd - Bind an eventfd to inject guest interrupts.
 * @id: EventFD identifier
 * @vm_id: Target VM
 * @gsi: Guest GSI to inject when eventfd is signaled
 *
 * Returns 0 on success, negative errno on failure.
 */
int eventfd_bind_irqfd(uint32_t id, uint32_t vm_id, uint32_t gsi)
{
    eventfd_t *efd = eventfd_find(id);

    if (!efd)
        return -2;

    efd_lock(efd);

    if (efd->irq_bound) {
        efd_unlock(efd);
        return -16; /* -EBUSY */
    }

    efd->irq_vm_id = vm_id;
    efd->irq_gsi = gsi;
    efd->irq_bound = true;

    efd_unlock(efd);

    pr_debug("eventfd: id=%u bound irqfd vm=%u gsi=%u", id, vm_id, gsi);
    return 0;
}

/**
 * eventfd_unbind_irqfd - Remove irqfd binding.
 * @id: EventFD identifier
 */
int eventfd_unbind_irqfd(uint32_t id)
{
    eventfd_t *efd = eventfd_find(id);

    if (!efd)
        return -2;

    efd_lock(efd);
    efd->irq_bound = false;
    efd->irq_vm_id = 0;
    efd->irq_gsi = 0;
    efd_unlock(efd);
    return 0;
}

/**
 * eventfd_destroy - Destroy an eventfd, releasing all bindings.
 * @id: EventFD identifier
 */
int eventfd_destroy(uint32_t id)
{
    eventfd_t *efd = eventfd_find(id);

    if (!efd)
        return -2;

    efd_lock(efd);
    efd->in_use = false;
    efd->counter = 0;
    efd->callback = NULL;
    efd->callback_data = NULL;
    efd->ioaddr_bound = false;
    efd->irq_bound = false;
    g_eventfd.count--;
    efd_unlock(efd);

    pr_debug("eventfd: destroyed id=%u", id);
    return 0;
}

/**
 * eventfd_get_counter - Read current counter without consuming.
 * @id: EventFD identifier
 *
 * Non-destructive peek at the counter value.
 */
uint64_t eventfd_get_counter(uint32_t id)
{
    eventfd_t *efd = eventfd_find(id);
    return efd ? efd->counter : 0;
}

/**
 * eventfd_get_stats - Get statistics for an eventfd.
 * @id: EventFD identifier
 * @writes: Output total write count
 * @reads: Output total read count
 * @callbacks: Output total callback invocation count
 *
 * Returns 0 on success, negative errno on failure.
 */
int eventfd_get_stats(uint32_t id, uint64_t *writes, uint64_t *reads,
                      uint64_t *callbacks)
{
    eventfd_t *efd = eventfd_find(id);

    if (!efd)
        return -2;

    if (writes)    *writes = efd->write_count;
    if (reads)     *reads = efd->read_count;
    if (callbacks) *callbacks = efd->callback_count;
    return 0;
}

/**
 * eventfd_get_count - Get the number of active eventfds.
 */
uint32_t eventfd_get_count(void)
{
    return g_eventfd.count;
}

/**
 * eventfd_shutdown - Tear down all eventfds.
 *
 * Destroys all active eventfds during hypervisor shutdown.
 */
void eventfd_shutdown(void)
{
    uint32_t i;

    for (i = 0; i < EVENTFD_MAX; i++) {
        if (g_eventfd.fds[i].in_use) {
            g_eventfd.fds[i].in_use = false;
            g_eventfd.fds[i].callback = NULL;
        }
    }

    g_eventfd.count = 0;
    g_eventfd.initialized = false;
    pr_info("eventfd: shut down");
}
