/* ===========================================================================
 * QuantaVirt Hypervisor - Event Notification Subsystem
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Asynchronous event notification for inter-vCPU, VM-to-hypervisor,
 * and hypervisor-internal signaling. Provides both synchronous
 * (wait/signal) and asynchronous (callback-based) event delivery.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_CORE_EVENT_H
#define QUANTAVIRT_CORE_EVENT_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Event Types
 * ===========================================================================
 */

typedef enum {
    EVENT_TYPE_NONE         = 0,
    EVENT_TYPE_VM_STATE     = 1,    /* VM state change */
    EVENT_TYPE_VCPU_STATE   = 2,    /* vCPU state change */
    EVENT_TYPE_IO           = 3,    /* I/O completion */
    EVENT_TYPE_IRQ          = 4,    /* Interrupt delivery */
    EVENT_TYPE_TIMER        = 5,    /* Timer expiry */
    EVENT_TYPE_MIGRATION    = 6,    /* Migration event */
    EVENT_TYPE_ERROR        = 7,    /* Error notification */
    EVENT_TYPE_USER         = 8,    /* User-defined event */
    EVENT_TYPE_MAX          = 16
} event_type_t;

/* Event flags */
#define EVENT_FLAG_ONESHOT      (1U << 0)   /* Auto-deregister after delivery */
#define EVENT_FLAG_EDGE         (1U << 1)   /* Edge-triggered (vs level) */
#define EVENT_FLAG_PRIORITY     (1U << 2)   /* High-priority delivery */

/* ===========================================================================
 * Event Structures
 * ===========================================================================
 */

/**
 * Event data payload.
 */
typedef struct {
    event_type_t    type;
    uint32_t        source_id;      /* Source VM or vCPU ID */
    uint32_t        target_id;      /* Target VM or vCPU ID */
    uint64_t        code;           /* Event-specific code */
    uint64_t        data[4];        /* Event-specific data */
    uint64_t        timestamp_ns;   /* When event was generated */
} event_t;

/**
 * Event handler callback.
 * @param event     The event being delivered
 * @param user_data Opaque pointer registered with the handler
 */
typedef void (*event_handler_t)(const event_t *event, void *user_data);

/**
 * Event channel for communication between entities.
 */
typedef struct {
    uint32_t        id;
    event_type_t    type_filter;    /* Filter events by type */
    event_handler_t handler;
    void            *user_data;
    uint32_t        flags;
    bool            active;
} event_channel_t;

/**
 * Synchronous wait handle (for blocking waiters).
 */
typedef struct {
    volatile uint32_t   signaled;
    volatile uint32_t   waiters;
    uint64_t            timeout_ns;
} event_wait_t;

/* ===========================================================================
 * Event Subsystem API
 * ===========================================================================
 */

/**
 * Initialize the event subsystem.
 * @return 0 on success, negative errno on failure
 */
int event_init(void);

/**
 * Shut down the event subsystem.
 */
void event_shutdown(void);

/* ===========================================================================
 * Event Channel Management
 * ===========================================================================
 */

/**
 * Register an event handler for a specific event type.
 * @param type      Event type to listen for
 * @param handler   Callback function
 * @param user_data Opaque data passed to handler
 * @param flags     EVENT_FLAG_* flags
 * @return          Channel ID on success, negative errno on failure
 */
int event_register(event_type_t type, event_handler_t handler,
                   void *user_data, uint32_t flags);

/**
 * Unregister an event handler.
 * @param channel_id    Channel ID returned by event_register()
 */
void event_unregister(int channel_id);

/* ===========================================================================
 * Event Delivery
 * ===========================================================================
 */

/**
 * Send an event (asynchronous delivery to all matching handlers).
 * @param event     Event to deliver
 * @return          Number of handlers notified, or negative errno
 */
int event_send(const event_t *event);

/**
 * Send an event to a specific channel.
 * @param channel_id    Target channel
 * @param event         Event to deliver
 * @return              0 on success, negative errno on failure
 */
int event_send_to(int channel_id, const event_t *event);

/**
 * Broadcast an event to all registered handlers.
 * @param event     Event to broadcast
 * @return          Number of handlers notified
 */
int event_broadcast(const event_t *event);

/* ===========================================================================
 * Synchronous Wait / Signal
 * ===========================================================================
 */

/**
 * Initialize a wait handle.
 */
void event_wait_init(event_wait_t *wait);

/**
 * Wait for an event to be signaled.
 * @param wait          Wait handle
 * @param timeout_ns    Timeout in nanoseconds (0 = infinite)
 * @return              0 on signal received, -ETIMEDOUT on timeout
 */
int event_wait(event_wait_t *wait, uint64_t timeout_ns);

/**
 * Signal one waiter.
 * @param wait  Wait handle
 */
void event_signal(event_wait_t *wait);

/**
 * Signal all waiters.
 * @param wait  Wait handle
 */
void event_signal_all(event_wait_t *wait);

/**
 * Reset a wait handle to unsignaled state.
 */
void event_wait_reset(event_wait_t *wait);

#endif /* QUANTAVIRT_CORE_EVENT_H */
