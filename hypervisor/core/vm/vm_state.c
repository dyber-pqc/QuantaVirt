/* ===========================================================================
 * QuantaVirt Hypervisor - VM State Machine
 * File: hypervisor/core/vm/vm_state.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Virtual Machine lifecycle state machine management.
 *
 * This module provides:
 *   - Formal VM state definitions and transition validation
 *   - Thread-safe state access via spinlock protection
 *   - Event callback registration and dispatch on state changes
 *   - State history tracking for debugging and diagnostics
 *
 * State Machine:
 *
 *   CREATED ---> BOOTING ---> RUNNING ---> PAUSED
 *      |            |            |            |
 *      |            v            v            v
 *      |          ERROR      STOPPED <--- RUNNING
 *      |            ^            ^
 *      |            |            |
 *      +------------|------------+
 *                   |
 *   RUNNING ----> MIGRATING ----> RUNNING (on target)
 *
 * All states can transition to ERROR.
 * STOPPED is a terminal state (must re-create VM).
 * ===========================================================================
 */

#include "vm.h"
#include "vcpu.h"
#include <boot/print.h>
#include <boot/string.h>
#include <boot/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define VM_STATE_MAX_CALLBACKS      16
#define VM_STATE_HISTORY_SIZE       64
#define VM_STATE_NAME_MAX           32

/* ===========================================================================
 * State Definitions
 * ===========================================================================
 */

/* VM lifecycle states */
typedef enum {
    VM_LIFECYCLE_CREATED    = 0,
    VM_LIFECYCLE_BOOTING    = 1,
    VM_LIFECYCLE_RUNNING    = 2,
    VM_LIFECYCLE_PAUSED     = 3,
    VM_LIFECYCLE_STOPPED    = 4,
    VM_LIFECYCLE_ERROR      = 5,
    VM_LIFECYCLE_MIGRATING  = 6,
    VM_LIFECYCLE_MAX
} vm_lifecycle_state_t;

/* State transition event */
typedef struct {
    vm_lifecycle_state_t    old_state;
    vm_lifecycle_state_t    new_state;
    uint64_t                timestamp;
    int                     reason;         /* Reason code for transition */
} vm_state_event_t;

/* Callback function type for state change notifications */
typedef void (*vm_state_callback_fn)(uint32_t vmid,
                                     vm_lifecycle_state_t old_state,
                                     vm_lifecycle_state_t new_state,
                                     void *user_data);

/* Callback registration entry */
typedef struct {
    vm_state_callback_fn    callback;
    void                    *user_data;
    bool                    active;
} vm_state_callback_t;

/* ===========================================================================
 * State Machine Context
 * ===========================================================================
 */

typedef struct vm_state_machine {
    /* Identification */
    uint32_t                vmid;
    char                    name[VM_STATE_NAME_MAX];
    bool                    in_use;

    /* Current state (protected by lock) */
    vm_lifecycle_state_t    current_state;
    volatile uint32_t       lock;           /* Simple spinlock */

    /* State history ring buffer */
    vm_state_event_t        history[VM_STATE_HISTORY_SIZE];
    uint32_t                history_head;
    uint32_t                history_count;

    /* Statistics */
    uint64_t                state_enter_time;   /* When current state was entered */
    uint64_t                transition_count;   /* Total transitions */
    uint64_t                error_count;        /* Times entered ERROR state */

    /* Error information */
    int                     last_error;
    char                    error_msg[128];
} vm_state_machine_t;

/* ===========================================================================
 * Transition Table
 * ===========================================================================
 *
 * Defines which transitions are legal. Row = from-state, Col = to-state.
 * 1 = legal transition, 0 = illegal transition.
 */

static const uint8_t g_transition_table[VM_LIFECYCLE_MAX][VM_LIFECYCLE_MAX] = {
    /*                  CREATED BOOTING RUNNING PAUSED STOPPED ERROR MIGRATING */
    /* CREATED   */ {   0,      1,      0,      0,     1,      1,    0         },
    /* BOOTING   */ {   0,      0,      1,      0,     1,      1,    0         },
    /* RUNNING   */ {   0,      0,      0,      1,     1,      1,    1         },
    /* PAUSED    */ {   0,      0,      1,      0,     1,      1,    0         },
    /* STOPPED   */ {   0,      0,      0,      0,     0,      0,    0         },
    /* ERROR     */ {   0,      0,      0,      0,     1,      0,    0         },
    /* MIGRATING */ {   0,      0,      1,      1,     1,      1,    0         },
};

/* ===========================================================================
 * State Name Strings
 * ===========================================================================
 */

static const char *g_state_names[VM_LIFECYCLE_MAX] = {
    "CREATED",
    "BOOTING",
    "RUNNING",
    "PAUSED",
    "STOPPED",
    "ERROR",
    "MIGRATING",
};

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

#define MAX_STATE_MACHINES      64

static vm_state_machine_t       g_state_machines[MAX_STATE_MACHINES];
static vm_state_callback_t      g_callbacks[VM_STATE_MAX_CALLBACKS];
static uint32_t                 g_callback_count = 0;
static volatile uint32_t        g_global_lock = 0;
static uint64_t                 g_tick_counter = 0;

/* ===========================================================================
 * Simple Spinlock Implementation
 * ===========================================================================
 */

static inline void spin_lock(volatile uint32_t *lock)
{
    while (__sync_lock_test_and_set(lock, 1)) {
        /* Spin with pause hint to save power and avoid pipeline stalls */
        __asm__ __volatile__("pause" ::: "memory");
    }
}

static inline void spin_unlock(volatile uint32_t *lock)
{
    __sync_lock_release(lock);
}

/* ===========================================================================
 * Timestamp Helper
 * ===========================================================================
 */

static uint64_t get_timestamp(void)
{
    /* Use incrementing counter as a simple monotonic timestamp.
     * In a full implementation this would read TSC or system timer. */
    return __sync_fetch_and_add(&g_tick_counter, 1);
}

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * Get the human-readable name for a state
 */
static const char *state_name(vm_lifecycle_state_t state)
{
    if (state >= VM_LIFECYCLE_MAX) {
        return "UNKNOWN";
    }
    return g_state_names[state];
}

/**
 * Check if a transition from old_state to new_state is legal
 */
static bool is_valid_transition(vm_lifecycle_state_t from,
                                vm_lifecycle_state_t to)
{
    if (from >= VM_LIFECYCLE_MAX || to >= VM_LIFECYCLE_MAX) {
        return false;
    }
    return g_transition_table[from][to] != 0;
}

/**
 * Record a state transition in the history ring buffer
 */
static void record_history(vm_state_machine_t *sm,
                           vm_lifecycle_state_t old_state,
                           vm_lifecycle_state_t new_state,
                           int reason)
{
    vm_state_event_t *event;

    event = &sm->history[sm->history_head];
    event->old_state = old_state;
    event->new_state = new_state;
    event->timestamp = get_timestamp();
    event->reason = reason;

    sm->history_head = (sm->history_head + 1) % VM_STATE_HISTORY_SIZE;
    if (sm->history_count < VM_STATE_HISTORY_SIZE) {
        sm->history_count++;
    }
}

/**
 * Dispatch callbacks for a state transition
 *
 * Called with the state machine lock released to avoid deadlocks
 * in callback handlers.
 */
static void dispatch_callbacks(uint32_t vmid,
                               vm_lifecycle_state_t old_state,
                               vm_lifecycle_state_t new_state)
{
    uint32_t i;

    for (i = 0; i < VM_STATE_MAX_CALLBACKS; i++) {
        if (g_callbacks[i].active && g_callbacks[i].callback) {
            g_callbacks[i].callback(vmid, old_state, new_state,
                                    g_callbacks[i].user_data);
        }
    }
}

/**
 * Find a state machine by VM ID
 */
static vm_state_machine_t *find_state_machine(uint32_t vmid)
{
    uint32_t i;

    for (i = 0; i < MAX_STATE_MACHINES; i++) {
        if (g_state_machines[i].in_use &&
            g_state_machines[i].vmid == vmid) {
            return &g_state_machines[i];
        }
    }
    return NULL;
}

/**
 * Find a free state machine slot
 */
static vm_state_machine_t *find_free_slot(void)
{
    uint32_t i;

    for (i = 0; i < MAX_STATE_MACHINES; i++) {
        if (!g_state_machines[i].in_use) {
            return &g_state_machines[i];
        }
    }
    return NULL;
}

/* ===========================================================================
 * State Machine Creation / Destruction
 * ===========================================================================
 */

/**
 * vm_state_create - Create a new VM state machine
 * @vmid:   Virtual machine identifier
 * @name:   Human-readable name for the VM (can be NULL)
 *
 * Allocates and initializes a state machine for the given VM.
 * The initial state is CREATED.
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_state_create(uint32_t vmid, const char *name)
{
    vm_state_machine_t *sm;

    serial_print("[vm_state] Creating state machine for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    spin_lock(&g_global_lock);

    /* Check for duplicate */
    if (find_state_machine(vmid) != NULL) {
        spin_unlock(&g_global_lock);
        serial_print("[vm_state] ERROR: State machine already exists for VM ");
        serial_print_hex(vmid);
        serial_print("\n");
        return -EEXIST;
    }

    /* Find free slot */
    sm = find_free_slot();
    if (!sm) {
        spin_unlock(&g_global_lock);
        serial_print("[vm_state] ERROR: No free state machine slots\n");
        return -ENOMEM;
    }

    /* Initialize the state machine */
    memset(sm, 0, sizeof(*sm));
    sm->vmid = vmid;
    sm->in_use = true;
    sm->current_state = VM_LIFECYCLE_CREATED;
    sm->lock = 0;
    sm->state_enter_time = get_timestamp();
    sm->transition_count = 0;
    sm->error_count = 0;
    sm->history_head = 0;
    sm->history_count = 0;
    sm->last_error = 0;

    if (name) {
        strncpy(sm->name, name, VM_STATE_NAME_MAX - 1);
        sm->name[VM_STATE_NAME_MAX - 1] = '\0';
    } else {
        /* Generate a default name */
        sm->name[0] = 'v';
        sm->name[1] = 'm';
        sm->name[2] = '\0';
    }

    /* Record initial state in history */
    record_history(sm, VM_LIFECYCLE_CREATED, VM_LIFECYCLE_CREATED, 0);

    spin_unlock(&g_global_lock);

    serial_print("[vm_state] State machine created for VM '");
    serial_print(sm->name);
    serial_print("' (ID=");
    serial_print_hex(vmid);
    serial_print(") -> CREATED\n");

    return 0;
}

/**
 * vm_state_destroy - Destroy a VM state machine
 * @vmid:   Virtual machine identifier
 *
 * Releases the state machine for the given VM. The VM should be
 * in STOPPED or ERROR state before destruction.
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_state_destroy(uint32_t vmid)
{
    vm_state_machine_t *sm;
    vm_lifecycle_state_t final_state;

    serial_print("[vm_state] Destroying state machine for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    spin_lock(&g_global_lock);

    sm = find_state_machine(vmid);
    if (!sm) {
        spin_unlock(&g_global_lock);
        serial_print("[vm_state] ERROR: State machine not found for VM ");
        serial_print_hex(vmid);
        serial_print("\n");
        return -ENOENT;
    }

    spin_lock(&sm->lock);

    final_state = sm->current_state;

    /* Warn if not in terminal state */
    if (final_state != VM_LIFECYCLE_STOPPED &&
        final_state != VM_LIFECYCLE_ERROR &&
        final_state != VM_LIFECYCLE_CREATED) {
        serial_print("[vm_state] WARNING: Destroying VM ");
        serial_print_hex(vmid);
        serial_print(" in non-terminal state ");
        serial_print(state_name(final_state));
        serial_print("\n");
    }

    /* Mark as free */
    sm->in_use = false;

    spin_unlock(&sm->lock);
    spin_unlock(&g_global_lock);

    serial_print("[vm_state] State machine destroyed for VM ");
    serial_print_hex(vmid);
    serial_print(" (final state: ");
    serial_print(state_name(final_state));
    serial_print(", transitions: ");
    serial_print_hex(sm->transition_count);
    serial_print(")\n");

    return 0;
}

/* ===========================================================================
 * State Transitions
 * ===========================================================================
 */

/**
 * vm_state_transition - Request a state transition
 * @vmid:       Virtual machine identifier
 * @new_state:  Target state
 * @reason:     Reason code for the transition (for diagnostics)
 *
 * Validates the transition against the state table, updates the state,
 * records history, and dispatches callbacks. Thread-safe.
 *
 * Returns 0 on success, negative errno on error:
 *   -ENOENT:  VM state machine not found
 *   -EINVAL:  Illegal state transition
 *   -EPERM:   VM is in a terminal state
 */
int vm_state_transition(uint32_t vmid, int new_state, int reason)
{
    vm_state_machine_t *sm;
    vm_lifecycle_state_t old_state;
    vm_lifecycle_state_t target;

    if (new_state < 0 || new_state >= VM_LIFECYCLE_MAX) {
        serial_print("[vm_state] ERROR: Invalid target state ");
        serial_print_hex(new_state);
        serial_print("\n");
        return -EINVAL;
    }

    target = (vm_lifecycle_state_t)new_state;

    spin_lock(&g_global_lock);

    sm = find_state_machine(vmid);
    if (!sm) {
        spin_unlock(&g_global_lock);
        serial_print("[vm_state] ERROR: State machine not found for VM ");
        serial_print_hex(vmid);
        serial_print("\n");
        return -ENOENT;
    }

    spin_lock(&sm->lock);
    spin_unlock(&g_global_lock);

    old_state = sm->current_state;

    /* Check if VM is in a terminal state */
    if (old_state == VM_LIFECYCLE_STOPPED) {
        spin_unlock(&sm->lock);
        serial_print("[vm_state] ERROR: VM ");
        serial_print_hex(vmid);
        serial_print(" is in terminal STOPPED state\n");
        return -EPERM;
    }

    /* Validate the transition */
    if (!is_valid_transition(old_state, target)) {
        spin_unlock(&sm->lock);
        serial_print("[vm_state] ERROR: Illegal transition for VM ");
        serial_print_hex(vmid);
        serial_print(": ");
        serial_print(state_name(old_state));
        serial_print(" -> ");
        serial_print(state_name(target));
        serial_print("\n");
        return -EINVAL;
    }

    /* Perform the transition */
    sm->current_state = target;
    sm->state_enter_time = get_timestamp();
    sm->transition_count++;

    /* Track error transitions */
    if (target == VM_LIFECYCLE_ERROR) {
        sm->error_count++;
        sm->last_error = reason;
    }

    /* Record in history */
    record_history(sm, old_state, target, reason);

    spin_unlock(&sm->lock);

    /* Log the transition */
    serial_print("[vm_state] VM ");
    serial_print_hex(vmid);
    serial_print(": ");
    serial_print(state_name(old_state));
    serial_print(" -> ");
    serial_print(state_name(target));
    serial_print(" (reason=");
    serial_print_hex(reason);
    serial_print(")\n");

    /* Dispatch callbacks outside the lock to avoid deadlocks */
    dispatch_callbacks(vmid, old_state, target);

    return 0;
}

/**
 * vm_state_transition_to_error - Force transition to ERROR state
 * @vmid:       Virtual machine identifier
 * @error_code: Error code to record
 * @msg:        Error message (can be NULL)
 *
 * Special transition that is always allowed from any non-terminal state.
 * Records additional error information for diagnostics.
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_state_transition_to_error(uint32_t vmid, int error_code,
                                 const char *msg)
{
    vm_state_machine_t *sm;
    vm_lifecycle_state_t old_state;

    spin_lock(&g_global_lock);

    sm = find_state_machine(vmid);
    if (!sm) {
        spin_unlock(&g_global_lock);
        return -ENOENT;
    }

    spin_lock(&sm->lock);
    spin_unlock(&g_global_lock);

    old_state = sm->current_state;

    /* STOPPED is the only state that cannot transition to ERROR */
    if (old_state == VM_LIFECYCLE_STOPPED) {
        spin_unlock(&sm->lock);
        return -EPERM;
    }

    /* Already in ERROR - just update error info */
    if (old_state == VM_LIFECYCLE_ERROR) {
        sm->last_error = error_code;
        if (msg) {
            strncpy(sm->error_msg, msg, sizeof(sm->error_msg) - 1);
            sm->error_msg[sizeof(sm->error_msg) - 1] = '\0';
        }
        spin_unlock(&sm->lock);
        return 0;
    }

    /* Perform the transition */
    sm->current_state = VM_LIFECYCLE_ERROR;
    sm->state_enter_time = get_timestamp();
    sm->transition_count++;
    sm->error_count++;
    sm->last_error = error_code;

    if (msg) {
        strncpy(sm->error_msg, msg, sizeof(sm->error_msg) - 1);
        sm->error_msg[sizeof(sm->error_msg) - 1] = '\0';
    } else {
        sm->error_msg[0] = '\0';
    }

    record_history(sm, old_state, VM_LIFECYCLE_ERROR, error_code);

    spin_unlock(&sm->lock);

    serial_print("[vm_state] VM ");
    serial_print_hex(vmid);
    serial_print(": ");
    serial_print(state_name(old_state));
    serial_print(" -> ERROR (code=");
    serial_print_hex(error_code);
    serial_print(")\n");

    dispatch_callbacks(vmid, old_state, VM_LIFECYCLE_ERROR);

    return 0;
}

/* ===========================================================================
 * State Query Functions
 * ===========================================================================
 */

/**
 * vm_state_get - Get the current state of a VM
 * @vmid:   Virtual machine identifier
 *
 * Returns the current lifecycle state, or -ENOENT if not found.
 */
int vm_state_get(uint32_t vmid)
{
    vm_state_machine_t *sm;
    vm_lifecycle_state_t state;

    spin_lock(&g_global_lock);

    sm = find_state_machine(vmid);
    if (!sm) {
        spin_unlock(&g_global_lock);
        return -ENOENT;
    }

    spin_lock(&sm->lock);
    spin_unlock(&g_global_lock);

    state = sm->current_state;

    spin_unlock(&sm->lock);

    return (int)state;
}

/**
 * vm_state_get_name - Get the name of a VM state
 * @state:  State value
 *
 * Returns a human-readable string for the state.
 */
const char *vm_state_get_name(int state)
{
    if (state < 0 || state >= VM_LIFECYCLE_MAX) {
        return "UNKNOWN";
    }
    return g_state_names[state];
}

/**
 * vm_state_is_running - Check if VM is in a running state
 * @vmid:   Virtual machine identifier
 *
 * Returns true if the VM is in RUNNING or MIGRATING state.
 */
bool vm_state_is_running(uint32_t vmid)
{
    int state = vm_state_get(vmid);

    return state == VM_LIFECYCLE_RUNNING ||
           state == VM_LIFECYCLE_MIGRATING;
}

/**
 * vm_state_is_active - Check if VM is in an active (non-terminal) state
 * @vmid:   Virtual machine identifier
 *
 * Returns true if the VM is not in STOPPED or ERROR state.
 */
bool vm_state_is_active(uint32_t vmid)
{
    int state = vm_state_get(vmid);

    if (state < 0) {
        return false;
    }

    return state != VM_LIFECYCLE_STOPPED &&
           state != VM_LIFECYCLE_ERROR;
}

/**
 * vm_state_can_transition - Check if a transition is valid
 * @vmid:       Virtual machine identifier
 * @new_state:  Target state to check
 *
 * Returns true if the transition from current state to new_state is legal.
 */
bool vm_state_can_transition(uint32_t vmid, int new_state)
{
    int current;

    if (new_state < 0 || new_state >= VM_LIFECYCLE_MAX) {
        return false;
    }

    current = vm_state_get(vmid);
    if (current < 0) {
        return false;
    }

    return is_valid_transition((vm_lifecycle_state_t)current,
                               (vm_lifecycle_state_t)new_state);
}

/* ===========================================================================
 * Callback Management
 * ===========================================================================
 */

/**
 * vm_state_register_callback - Register a state change callback
 * @callback:   Function to call on state transitions
 * @user_data:  Opaque pointer passed to callback
 *
 * The callback will be invoked for all VM state transitions with the
 * state machine lock released (safe to call other vm_state functions).
 *
 * Returns callback ID (>= 0) on success, negative errno on error.
 */
int vm_state_register_callback(vm_state_callback_fn callback, void *user_data)
{
    uint32_t i;

    if (!callback) {
        return -EINVAL;
    }

    spin_lock(&g_global_lock);

    for (i = 0; i < VM_STATE_MAX_CALLBACKS; i++) {
        if (!g_callbacks[i].active) {
            g_callbacks[i].callback = callback;
            g_callbacks[i].user_data = user_data;
            g_callbacks[i].active = true;
            g_callback_count++;
            spin_unlock(&g_global_lock);

            serial_print("[vm_state] Registered callback ");
            serial_print_hex(i);
            serial_print("\n");

            return (int)i;
        }
    }

    spin_unlock(&g_global_lock);
    serial_print("[vm_state] ERROR: No free callback slots\n");
    return -ENOMEM;
}

/**
 * vm_state_unregister_callback - Remove a state change callback
 * @callback_id:    ID returned by vm_state_register_callback
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_state_unregister_callback(int callback_id)
{
    if (callback_id < 0 || callback_id >= VM_STATE_MAX_CALLBACKS) {
        return -EINVAL;
    }

    spin_lock(&g_global_lock);

    if (!g_callbacks[callback_id].active) {
        spin_unlock(&g_global_lock);
        return -ENOENT;
    }

    g_callbacks[callback_id].active = false;
    g_callbacks[callback_id].callback = NULL;
    g_callbacks[callback_id].user_data = NULL;
    g_callback_count--;

    spin_unlock(&g_global_lock);

    serial_print("[vm_state] Unregistered callback ");
    serial_print_hex(callback_id);
    serial_print("\n");

    return 0;
}

/* ===========================================================================
 * Error Information
 * ===========================================================================
 */

/**
 * vm_state_get_error - Get error information for a VM
 * @vmid:       Virtual machine identifier
 * @error_code: Output: last error code (can be NULL)
 * @msg:        Output: error message buffer (can be NULL)
 * @msg_size:   Size of message buffer
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_state_get_error(uint32_t vmid, int *error_code,
                       char *msg, size_t msg_size)
{
    vm_state_machine_t *sm;

    spin_lock(&g_global_lock);

    sm = find_state_machine(vmid);
    if (!sm) {
        spin_unlock(&g_global_lock);
        return -ENOENT;
    }

    spin_lock(&sm->lock);
    spin_unlock(&g_global_lock);

    if (error_code) {
        *error_code = sm->last_error;
    }

    if (msg && msg_size > 0) {
        strncpy(msg, sm->error_msg, msg_size - 1);
        msg[msg_size - 1] = '\0';
    }

    spin_unlock(&sm->lock);
    return 0;
}

/* ===========================================================================
 * Statistics and Diagnostics
 * ===========================================================================
 */

/**
 * vm_state_get_stats - Get state machine statistics
 * @vmid:               Virtual machine identifier
 * @transition_count:   Output: total number of transitions (can be NULL)
 * @error_count:        Output: total number of error transitions (can be NULL)
 * @uptime:             Output: ticks in current state (can be NULL)
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_state_get_stats(uint32_t vmid, uint64_t *transition_count,
                       uint64_t *error_count, uint64_t *uptime)
{
    vm_state_machine_t *sm;
    uint64_t now;

    spin_lock(&g_global_lock);

    sm = find_state_machine(vmid);
    if (!sm) {
        spin_unlock(&g_global_lock);
        return -ENOENT;
    }

    spin_lock(&sm->lock);
    spin_unlock(&g_global_lock);

    now = get_timestamp();

    if (transition_count) {
        *transition_count = sm->transition_count;
    }

    if (error_count) {
        *error_count = sm->error_count;
    }

    if (uptime) {
        *uptime = now - sm->state_enter_time;
    }

    spin_unlock(&sm->lock);
    return 0;
}

/**
 * vm_state_dump_history - Dump state transition history for debugging
 * @vmid:   Virtual machine identifier
 *
 * Prints all recorded state transitions to the serial console.
 */
void vm_state_dump_history(uint32_t vmid)
{
    vm_state_machine_t *sm;
    uint32_t i, idx, count;

    spin_lock(&g_global_lock);

    sm = find_state_machine(vmid);
    if (!sm) {
        spin_unlock(&g_global_lock);
        serial_print("[vm_state] No state machine for VM ");
        serial_print_hex(vmid);
        serial_print("\n");
        return;
    }

    spin_lock(&sm->lock);
    spin_unlock(&g_global_lock);

    count = sm->history_count;

    serial_print("\n[vm_state] History for VM '");
    serial_print(sm->name);
    serial_print("' (ID=");
    serial_print_hex(vmid);
    serial_print("), ");
    serial_print_hex(count);
    serial_print(" entries:\n");

    if (count == 0) {
        serial_print("  (empty)\n");
        spin_unlock(&sm->lock);
        return;
    }

    /* Calculate starting index in ring buffer */
    if (count < VM_STATE_HISTORY_SIZE) {
        idx = 0;
    } else {
        idx = sm->history_head;
    }

    for (i = 0; i < count; i++) {
        vm_state_event_t *event = &sm->history[idx];

        serial_print("  [");
        serial_print_hex(event->timestamp);
        serial_print("] ");
        serial_print(state_name(event->old_state));
        serial_print(" -> ");
        serial_print(state_name(event->new_state));
        serial_print(" (reason=");
        serial_print_hex(event->reason);
        serial_print(")\n");

        idx = (idx + 1) % VM_STATE_HISTORY_SIZE;
    }

    serial_print("[vm_state] Current state: ");
    serial_print(state_name(sm->current_state));
    serial_print(", transitions: ");
    serial_print_hex(sm->transition_count);
    serial_print(", errors: ");
    serial_print_hex(sm->error_count);
    serial_print("\n\n");

    spin_unlock(&sm->lock);
}

/* ===========================================================================
 * Bulk Operations
 * ===========================================================================
 */

/**
 * vm_state_stop_all - Transition all active VMs to STOPPED
 *
 * Used during hypervisor shutdown. Forces all non-terminal VMs
 * through the STOPPED transition.
 *
 * Returns the number of VMs stopped.
 */
int vm_state_stop_all(void)
{
    uint32_t i;
    int stopped = 0;

    serial_print("[vm_state] Stopping all active VMs...\n");

    for (i = 0; i < MAX_STATE_MACHINES; i++) {
        if (!g_state_machines[i].in_use) {
            continue;
        }

        vm_lifecycle_state_t state = g_state_machines[i].current_state;

        if (state == VM_LIFECYCLE_STOPPED ||
            state == VM_LIFECYCLE_ERROR) {
            continue;
        }

        /* Try the transition; if it fails from current state,
         * force through an intermediate state */
        if (is_valid_transition(state, VM_LIFECYCLE_STOPPED)) {
            vm_state_transition(g_state_machines[i].vmid,
                                VM_LIFECYCLE_STOPPED, 0);
            stopped++;
        } else {
            /* Force to error then stopped */
            vm_state_transition_to_error(g_state_machines[i].vmid,
                                         -1, "forced shutdown");
            vm_state_transition(g_state_machines[i].vmid,
                                VM_LIFECYCLE_STOPPED, 0);
            stopped++;
        }
    }

    serial_print("[vm_state] Stopped ");
    serial_print_hex(stopped);
    serial_print(" VMs\n");

    return stopped;
}

/**
 * vm_state_count_by_state - Count VMs in a given state
 * @state:  State to count
 *
 * Returns the number of VMs currently in the specified state.
 */
int vm_state_count_by_state(int state)
{
    uint32_t i;
    int count = 0;

    if (state < 0 || state >= VM_LIFECYCLE_MAX) {
        return 0;
    }

    spin_lock(&g_global_lock);

    for (i = 0; i < MAX_STATE_MACHINES; i++) {
        if (g_state_machines[i].in_use &&
            g_state_machines[i].current_state == (vm_lifecycle_state_t)state) {
            count++;
        }
    }

    spin_unlock(&g_global_lock);

    return count;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * vm_state_subsystem_init - Initialize the VM state machine subsystem
 *
 * Must be called before any other vm_state functions.
 * Clears all state machines and callback slots.
 *
 * Returns 0 on success.
 */
int vm_state_subsystem_init(void)
{
    serial_print("[vm_state] Initializing VM state subsystem...\n");

    memset(g_state_machines, 0, sizeof(g_state_machines));
    memset(g_callbacks, 0, sizeof(g_callbacks));
    g_callback_count = 0;
    g_global_lock = 0;
    g_tick_counter = 0;

    serial_print("[vm_state] VM state subsystem initialized (max VMs: ");
    serial_print_hex(MAX_STATE_MACHINES);
    serial_print(", max callbacks: ");
    serial_print_hex(VM_STATE_MAX_CALLBACKS);
    serial_print(")\n");

    return 0;
}

/**
 * vm_state_subsystem_shutdown - Shutdown the VM state machine subsystem
 *
 * Stops all active VMs and releases resources.
 */
void vm_state_subsystem_shutdown(void)
{
    serial_print("[vm_state] Shutting down VM state subsystem...\n");

    /* Stop all running VMs */
    vm_state_stop_all();

    /* Clear all state machines */
    memset(g_state_machines, 0, sizeof(g_state_machines));
    memset(g_callbacks, 0, sizeof(g_callbacks));
    g_callback_count = 0;

    serial_print("[vm_state] VM state subsystem shutdown complete\n");
}
