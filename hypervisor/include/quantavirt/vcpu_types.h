/* ===========================================================================
 * QuantaVirt Hypervisor - vCPU Type Definitions
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Full struct vcpu definition for use by arch-layer code that needs
 * to access vCPU internals (e.g., VMX and SVM backends).
 *
 * Include this header instead of <quantavirt/vcpu.h> when you need the
 * complete struct layout rather than just a forward declaration.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_VCPU_TYPES_H
#define QUANTAVIRT_VCPU_TYPES_H

#include <quantavirt/vcpu.h>

/* ===========================================================================
 * Architecture-Specific vCPU Extension
 *
 * These sub-structures hold VMX/SVM-specific state that the arch-layer
 * files (vmentry.c, vmexit.c, apic.c, etc.) access via vcpu->vmx or
 * vcpu->lapic.  They are intentionally kept in this header so that the
 * arch layer can compile without pulling in Linux kernel headers.
 * ===========================================================================
 */

/* Forward declarations for arch-specific opaque types */
struct vapic_page;
struct pi_desc;
struct msr_autoload;

/**
 * VMX-specific per-vCPU state
 */
typedef struct vcpu_vmx_state {
    void *interrupt_queue;          /* Pending interrupt queue */
    struct pi_desc *pi_desc;        /* Posted interrupt descriptor */
    void *msr_autoload_guest;       /* MSR autoload list (guest) */
    void *msr_autoload_host;        /* MSR autoload list (host) */
    uint16_t vpid;                  /* Virtual Processor ID */
    bool nmi_pending;               /* NMI waiting for delivery */
    bool nested_enabled;            /* Nested VMX enabled */
    bool nested_l2_active;          /* L2 guest is currently active */
    void *nested;                   /* struct nested_vmx * (nested VMX context) */
} vcpu_vmx_state_t;

/**
 * Local APIC state
 */
typedef struct vcpu_lapic_state {
    struct vapic_page *apic_page;   /* Virtual APIC page */
    uint32_t apic_id;               /* APIC ID */
    uint64_t apic_base;             /* APIC base MSR value */
} vcpu_lapic_state_t;

/**
 * Pending event for injection
 */
typedef struct vcpu_event {
    uint32_t vector;
    uint32_t type;
    uint32_t error_code;
    bool has_error_code;
    bool pending;
} vcpu_event_t;

/**
 * VM-exit information cache
 */
typedef struct vcpu_exit_info {
    uint32_t reason;
    uint64_t qualification;
} vcpu_exit_info_t;

/**
 * vCPU statistics
 */
typedef struct vcpu_stats {
    uint64_t exits;
    uint64_t total_exits;
    uint64_t hlt_exits;
    uint64_t halts;
    uint64_t io_exits;
    uint64_t mmio_exits;
    uint64_t cpuid_exits;
    uint64_t msr_exits;
    uint64_t cr_exits;
    uint64_t exceptions;
    uint64_t interrupts_injected;
} vcpu_stats_t;

/* ===========================================================================
 * Full vCPU Structure
 * ===========================================================================
 */

struct vcpu {
    /* Identification */
    uint32_t vcpu_id;               /* ID within the VM */
    struct vm *vm;                  /* Parent VM */

    /* State */
    vcpu_state_t state;
    bool running;
    bool should_exit;

    /* Architecture-specific state (VMCS/VMCB wrapper) */
    struct arch_vcpu *arch_vcpu;

    /* Cached registers (for fast access when not running) */
    guest_regs_t regs;

    /* Pending events (generic) */
    event_injection_t pending_event;
    bool interrupt_window_requested;

    /* Exit information (from last exit) */
    exit_info_t last_exit;

    /* Statistics */
    vcpu_stats_t stats;

    /* -- Architecture-specific extensions -- */

    /* VMX-specific state */
    vcpu_vmx_state_t vmx;

    /* Local APIC state */
    vcpu_lapic_state_t lapic;

    /* Event injection queue (used by vmentry.c / vmexit.c) */
    vcpu_event_t event;

    /* Exit info cache (used by vmexit.c) */
    vcpu_exit_info_t exit;

    /* Physical CPU this vCPU is bound to (-1 = unbound) */
    int pcpu_id;
};

#endif /* QUANTAVIRT_VCPU_TYPES_H */
