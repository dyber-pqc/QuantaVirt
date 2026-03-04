/* ===========================================================================
 * QuantaVirt Hypervisor - vCPU Management
 * File: hypervisor/core/vcpu.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Virtual CPU management.
 *
 * This module provides:
 *   - vCPU creation and destruction
 *   - vCPU execution loop
 *   - Register access
 *   - Event injection
 *
 * vCPUs are architecture-agnostic; all hardware-specific operations go through
 * the arch_ops abstraction layer.
 * ===========================================================================
 */

#include "vcpu.h"
#include "arch_ops.h"
#include "vm.h"
#include <boot/page_alloc.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/types.h>

/* ===========================================================================
 * vCPU Structure
 * ===========================================================================
 */

struct vcpu {
    /* Identification */
    uint32_t vcpu_id; /* ID within the VM */
    struct vm *vm;    /* Parent VM */

    /* State */
    vcpu_state_t state;
    bool running;
    bool should_exit;

    /* Architecture-specific state (VMCS/VMCB wrapper) */
    struct arch_vcpu *arch_vcpu;

    /* Cached registers (for fast access when not running) */
    guest_regs_t regs;

    /* Pending events */
    event_injection_t pending_event;
    bool interrupt_window_requested;

    /* Exit information (from last exit) */
    exit_info_t last_exit;

    /* Statistics */
    struct {
        uint64_t total_exits;
        uint64_t hlt_exits;
        uint64_t io_exits;
        uint64_t mmio_exits;
        uint64_t cpuid_exits;
        uint64_t msr_exits;
        uint64_t cr_exits;
        uint64_t exceptions;
        uint64_t interrupts_injected;
    } stats;
};

/* ===========================================================================
 * vCPU Creation/Destruction
 * ===========================================================================
 */

/**
 * Create a new vCPU
 *
 * @param vm        Parent VM
 * @param vcpu_id   vCPU ID within the VM
 * @return          vCPU pointer, or NULL on error
 */
struct vcpu *vcpu_create(struct vm *vm, uint32_t vcpu_id) {
    struct vcpu *vcpu;

    if (!vm || !g_arch_ops) {
        serial_print(
            "[vCPU] ERROR: Invalid VM or hypervisor not initialized\n");
        return NULL;
    }

    /* Allocate vCPU structure */
    vcpu = (struct vcpu *)page_alloc_zero();
    if (!vcpu) {
        serial_print("[vCPU] ERROR: Failed to allocate vCPU structure\n");
        return NULL;
    }

    /* Initialize basic fields */
    vcpu->vcpu_id = vcpu_id;
    vcpu->vm = vm;
    vcpu->state = VCPU_STATE_CREATED;
    vcpu->running = false;
    vcpu->should_exit = false;

    /* Create architecture-specific state */
    if (g_arch_ops->vcpu_create) {
        vcpu->arch_vcpu = g_arch_ops->vcpu_create(vcpu);
        if (!vcpu->arch_vcpu) {
            serial_print("[vCPU] ERROR: Failed to create arch vCPU\n");
            page_free(vcpu);
            return NULL;
        }
    }

    serial_print("[vCPU] Created vCPU ");
    serial_print_hex(vcpu_id);
    serial_print(" for VM ");
    serial_print(vm_get_name(vm));
    serial_print("\n");

    return vcpu;
}

/**
 * Destroy a vCPU
 *
 * @param vcpu  vCPU to destroy
 */
void vcpu_destroy(struct vcpu *vcpu) {
    if (!vcpu) {
        return;
    }

    serial_print("[vCPU] Destroying vCPU ");
    serial_print_hex(vcpu->vcpu_id);
    serial_print("\n");

    /* Stop if running */
    if (vcpu->running) {
        vcpu->should_exit = true;
        /* TODO: Wait for vCPU to exit */
    }

    /* Destroy architecture-specific state */
    if (g_arch_ops && g_arch_ops->vcpu_destroy && vcpu->arch_vcpu) {
        g_arch_ops->vcpu_destroy(vcpu->arch_vcpu);
    }

    /* Free structure */
    page_free(vcpu);
}

/* ===========================================================================
 * vCPU Reset
 * ===========================================================================
 */

/**
 * Reset vCPU to initial state
 *
 * @param vcpu      vCPU to reset
 * @param boot_ip   Initial instruction pointer
 * @return          0 on success
 */
int vcpu_reset(struct vcpu *vcpu, uint64_t boot_ip) {
    if (!vcpu || !g_arch_ops) {
        return -1;
    }

    serial_print("[vCPU] Resetting vCPU ");
    serial_print_hex(vcpu->vcpu_id);
    serial_print(" to IP=");
    serial_print_hex(boot_ip);
    serial_print("\n");

    /* Reset architecture state */
    if (g_arch_ops->vcpu_reset && vcpu->arch_vcpu) {
        int ret = g_arch_ops->vcpu_reset(vcpu->arch_vcpu, boot_ip);
        if (ret < 0) {
            serial_print("[vCPU] ERROR: Arch reset failed\n");
            return ret;
        }
    }

    /* Clear cached registers */
    memset(&vcpu->regs, 0, sizeof(vcpu->regs));
    vcpu->regs.rip = boot_ip;

    /* Clear pending events */
    memset(&vcpu->pending_event, 0, sizeof(vcpu->pending_event));
    vcpu->interrupt_window_requested = false;

    /* Clear statistics */
    memset(&vcpu->stats, 0, sizeof(vcpu->stats));

    vcpu->state = VCPU_STATE_RUNNABLE;
    vcpu->should_exit = false;

    return 0;
}

/* ===========================================================================
 * vCPU Execution
 * ===========================================================================
 */

/**
 * Handle a VM exit
 *
 * @param vcpu  vCPU that exited
 * @param exit  Exit information
 * @return      0 = continue, 1 = halt, negative = error
 */
static int handle_exit(struct vcpu *vcpu, exit_info_t *exit) {
    int ret = 0;

    /* Update statistics */
    vcpu->stats.total_exits++;

    /* Use architecture-specific handler first */
    if (g_arch_ops && g_arch_ops->vcpu_handle_exit && vcpu->arch_vcpu) {
        ret = g_arch_ops->vcpu_handle_exit(vcpu->arch_vcpu, exit);
        if (ret != 0) {
            return ret;
        }
    }

    /* Handle common exit reasons */
    switch (exit->reason) {
    case EXIT_REASON_HLT:
        serial_print("[vCPU] Guest executed HLT\n");
        vcpu->stats.hlt_exits++;
        /* For now, treat HLT as halt request */
        return 1;

    case EXIT_REASON_SHUTDOWN:
    case EXIT_REASON_TRIPLE_FAULT:
        serial_print("[vCPU] Guest shutdown/triple fault\n");
        return 1;

    case EXIT_REASON_CPUID:
        vcpu->stats.cpuid_exits++;
        /* CPUID should be handled by arch layer */
        break;

    case EXIT_REASON_RDMSR:
    case EXIT_REASON_WRMSR:
        vcpu->stats.msr_exits++;
        break;

    case EXIT_REASON_IO:
        vcpu->stats.io_exits++;
        /* TODO: Route to device emulation */
        break;

    case EXIT_REASON_MMIO:
    case EXIT_REASON_EPT_VIOLATION:
    case EXIT_REASON_NPT_FAULT:
        vcpu->stats.mmio_exits++;
        /* TODO: Route to device emulation */
        break;

    case EXIT_REASON_CR_ACCESS:
        vcpu->stats.cr_exits++;
        break;

    case EXIT_REASON_EXCEPTION:
        vcpu->stats.exceptions++;
        serial_print("[vCPU] Guest exception: vector=");
        serial_print_hex(exit->vector);
        serial_print("\n");
        break;

    case EXIT_REASON_VMCALL:
        serial_print("[vCPU] VMCALL hypercall\n");
        /* TODO: Handle hypercalls */
        break;

    case EXIT_REASON_INVALID_STATE:
        serial_print("[vCPU] ERROR: Invalid guest state\n");
        return -1;

    case EXIT_REASON_INTERNAL_ERROR:
        serial_print("[vCPU] ERROR: Internal error\n");
        return -1;

    default:
        serial_print("[vCPU] Unhandled exit: ");
        serial_print(exit_reason_name(exit->reason));
        serial_print("\n");
        break;
    }

    return 0;
}

/**
 * Inject pending events before VM entry
 *
 * @param vcpu  vCPU to inject events into
 */
static void inject_pending_events(struct vcpu *vcpu) {
    if (!vcpu->pending_event.valid) {
        return;
    }

    /* Check if we can inject */
    if (vcpu->pending_event.type == INTR_TYPE_EXT_INT) {
        if (g_arch_ops && g_arch_ops->interrupts_enabled) {
            if (!g_arch_ops->interrupts_enabled(vcpu->arch_vcpu)) {
                /* Request interrupt window */
                if (g_arch_ops->request_interrupt_window) {
                    g_arch_ops->request_interrupt_window(vcpu->arch_vcpu, true);
                    vcpu->interrupt_window_requested = true;
                }
                return;
            }
        }
    }

    /* Inject the event */
    if (g_arch_ops) {
        int ret = -1;

        switch (vcpu->pending_event.type) {
        case INTR_TYPE_EXT_INT:
            if (g_arch_ops->inject_interrupt) {
                ret = g_arch_ops->inject_interrupt(vcpu->arch_vcpu,
                                                   vcpu->pending_event.vector);
            }
            break;

        case INTR_TYPE_NMI:
            if (g_arch_ops->inject_nmi) {
                ret = g_arch_ops->inject_nmi(vcpu->arch_vcpu);
            }
            break;

        case INTR_TYPE_HW_EXCEPTION:
        case INTR_TYPE_SW_EXCEPTION:
            if (g_arch_ops->inject_exception) {
                ret = g_arch_ops->inject_exception(
                    vcpu->arch_vcpu, vcpu->pending_event.vector,
                    vcpu->pending_event.error_code,
                    vcpu->pending_event.has_error_code);
            }
            break;

        default:
            break;
        }

        if (ret == 0) {
            vcpu->pending_event.valid = false;
            vcpu->stats.interrupts_injected++;
        }
    }
}

/**
 * Run a vCPU
 *
 * Main execution loop. Enters guest mode, handles exits, and repeats
 * until the guest halts or an error occurs.
 *
 * @param vcpu  vCPU to run
 * @return      0 on clean exit, negative on error
 */
int vcpu_run(struct vcpu *vcpu) {
    exit_info_t exit;
    int ret;

    if (!vcpu || !g_arch_ops) {
        serial_print(
            "[vCPU] ERROR: Invalid vCPU or hypervisor not initialized\n");
        return -1;
    }

    if (vcpu->state != VCPU_STATE_RUNNABLE) {
        serial_print("[vCPU] ERROR: vCPU not runnable\n");
        return -1;
    }

    serial_print("[vCPU] Starting vCPU ");
    serial_print_hex(vcpu->vcpu_id);
    serial_print("\n");

    vcpu->state = VCPU_STATE_RUNNING;
    vcpu->running = true;
    vcpu->should_exit = false;

    /* Load vCPU state onto physical CPU */
    if (g_arch_ops->vcpu_load && vcpu->arch_vcpu) {
        ret = g_arch_ops->vcpu_load(vcpu->arch_vcpu);
        if (ret < 0) {
            serial_print("[vCPU] ERROR: Failed to load vCPU\n");
            vcpu->running = false;
            vcpu->state = VCPU_STATE_ERROR;
            return ret;
        }
    }

    /* Main execution loop */
    while (!vcpu->should_exit) {
        /* Inject pending events */
        inject_pending_events(vcpu);

        /* Enter guest mode */
        if (g_arch_ops->vcpu_run && vcpu->arch_vcpu) {
            ret = g_arch_ops->vcpu_run(vcpu->arch_vcpu, &exit);
        } else {
            serial_print("[vCPU] ERROR: No vcpu_run implementation\n");
            ret = -1;
        }

        if (ret < 0) {
            serial_print("[vCPU] ERROR: VM entry failed\n");
            vcpu->state = VCPU_STATE_ERROR;
            break;
        }

        /* Save exit information */
        vcpu->last_exit = exit;

        /* Handle the exit */
        ret = handle_exit(vcpu, &exit);

        if (ret < 0) {
            /* Error */
            serial_print("[vCPU] ERROR: Exit handler failed\n");
            vcpu->state = VCPU_STATE_ERROR;
            break;
        }

        if (ret == 1) {
            /* Guest halted */
            serial_print("[vCPU] Guest halted\n");
            vcpu->state = VCPU_STATE_HALTED;
            break;
        }

        /* Continue running */
    }

    /* Unload vCPU state */
    if (g_arch_ops->vcpu_put && vcpu->arch_vcpu) {
        g_arch_ops->vcpu_put(vcpu->arch_vcpu);
    }

    vcpu->running = false;

    serial_print("[vCPU] vCPU ");
    serial_print_hex(vcpu->vcpu_id);
    serial_print(" stopped. Total exits: ");
    serial_print_hex(vcpu->stats.total_exits);
    serial_print("\n");

    return (vcpu->state == VCPU_STATE_ERROR) ? -1 : 0;
}

/**
 * Request vCPU to exit guest mode
 *
 * @param vcpu  vCPU to kick
 */
void vcpu_kick(struct vcpu *vcpu) {
    if (!vcpu) {
        return;
    }

    vcpu->should_exit = true;

    if (g_arch_ops && g_arch_ops->vcpu_kick && vcpu->arch_vcpu) {
        g_arch_ops->vcpu_kick(vcpu->arch_vcpu);
    }
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

/**
 * Get all guest registers
 */
void vcpu_get_regs(struct vcpu *vcpu, guest_regs_t *regs) {
    if (!vcpu || !regs) {
        return;
    }

    if (g_arch_ops && g_arch_ops->vcpu_get_regs && vcpu->arch_vcpu) {
        g_arch_ops->vcpu_get_regs(vcpu->arch_vcpu, regs);
    } else {
        *regs = vcpu->regs;
    }
}

/**
 * Set all guest registers
 */
void vcpu_set_regs(struct vcpu *vcpu, const guest_regs_t *regs) {
    if (!vcpu || !regs) {
        return;
    }

    if (g_arch_ops && g_arch_ops->vcpu_set_regs && vcpu->arch_vcpu) {
        g_arch_ops->vcpu_set_regs(vcpu->arch_vcpu, regs);
    }

    vcpu->regs = *regs;
}

/**
 * Get a single register
 */
uint64_t vcpu_get_reg(struct vcpu *vcpu, int reg) {
    if (!vcpu) {
        return 0;
    }

    if (g_arch_ops && g_arch_ops->vcpu_get_reg && vcpu->arch_vcpu) {
        return g_arch_ops->vcpu_get_reg(vcpu->arch_vcpu, reg);
    }

    /* Fallback to cached values */
    switch (reg) {
    case 0:
        return vcpu->regs.rax;
    case 1:
        return vcpu->regs.rbx;
    case 2:
        return vcpu->regs.rcx;
    case 3:
        return vcpu->regs.rdx;
    case 4:
        return vcpu->regs.rsi;
    case 5:
        return vcpu->regs.rdi;
    case 6:
        return vcpu->regs.rbp;
    case 7:
        return vcpu->regs.rsp;
    case 8:
        return vcpu->regs.r8;
    case 9:
        return vcpu->regs.r9;
    case 10:
        return vcpu->regs.r10;
    case 11:
        return vcpu->regs.r11;
    case 12:
        return vcpu->regs.r12;
    case 13:
        return vcpu->regs.r13;
    case 14:
        return vcpu->regs.r14;
    case 15:
        return vcpu->regs.r15;
    case 16:
        return vcpu->regs.rip;
    case 17:
        return vcpu->regs.rflags;
    default:
        return 0;
    }
}

/**
 * Set a single register
 */
void vcpu_set_reg(struct vcpu *vcpu, int reg, uint64_t value) {
    if (!vcpu) {
        return;
    }

    if (g_arch_ops && g_arch_ops->vcpu_set_reg && vcpu->arch_vcpu) {
        g_arch_ops->vcpu_set_reg(vcpu->arch_vcpu, reg, value);
    }

    /* Update cached value */
    switch (reg) {
    case 0:
        vcpu->regs.rax = value;
        break;
    case 1:
        vcpu->regs.rbx = value;
        break;
    case 2:
        vcpu->regs.rcx = value;
        break;
    case 3:
        vcpu->regs.rdx = value;
        break;
    case 4:
        vcpu->regs.rsi = value;
        break;
    case 5:
        vcpu->regs.rdi = value;
        break;
    case 6:
        vcpu->regs.rbp = value;
        break;
    case 7:
        vcpu->regs.rsp = value;
        break;
    case 8:
        vcpu->regs.r8 = value;
        break;
    case 9:
        vcpu->regs.r9 = value;
        break;
    case 10:
        vcpu->regs.r10 = value;
        break;
    case 11:
        vcpu->regs.r11 = value;
        break;
    case 12:
        vcpu->regs.r12 = value;
        break;
    case 13:
        vcpu->regs.r13 = value;
        break;
    case 14:
        vcpu->regs.r14 = value;
        break;
    case 15:
        vcpu->regs.r15 = value;
        break;
    case 16:
        vcpu->regs.rip = value;
        break;
    case 17:
        vcpu->regs.rflags = value;
        break;
    }
}

/* ===========================================================================
 * Event Injection
 * ===========================================================================
 */

/**
 * Queue an interrupt for injection
 */
int vcpu_queue_interrupt(struct vcpu *vcpu, uint8_t vector) {
    if (!vcpu) {
        return -1;
    }

    if (vcpu->pending_event.valid) {
        /* Already have a pending event */
        return -1;
    }

    vcpu->pending_event.vector = vector;
    vcpu->pending_event.type = INTR_TYPE_EXT_INT;
    vcpu->pending_event.has_error_code = false;
    vcpu->pending_event.valid = true;

    return 0;
}

/**
 * Queue an exception for injection
 */
int vcpu_queue_exception(struct vcpu *vcpu, uint8_t vector, uint32_t error_code,
                         bool has_error) {
    if (!vcpu) {
        return -1;
    }

    if (vcpu->pending_event.valid) {
        return -1;
    }

    vcpu->pending_event.vector = vector;
    vcpu->pending_event.type = INTR_TYPE_HW_EXCEPTION;
    vcpu->pending_event.error_code = error_code;
    vcpu->pending_event.has_error_code = has_error;
    vcpu->pending_event.valid = true;

    return 0;
}

/**
 * Queue an NMI for injection
 */
int vcpu_queue_nmi(struct vcpu *vcpu) {
    if (!vcpu) {
        return -1;
    }

    if (vcpu->pending_event.valid) {
        return -1;
    }

    vcpu->pending_event.vector = 2;
    vcpu->pending_event.type = INTR_TYPE_NMI;
    vcpu->pending_event.has_error_code = false;
    vcpu->pending_event.valid = true;

    return 0;
}

/* ===========================================================================
 * Query Functions
 * ===========================================================================
 */

uint32_t vcpu_get_id(struct vcpu *vcpu) { return vcpu ? vcpu->vcpu_id : 0; }

struct vm *vcpu_get_vm(struct vcpu *vcpu) { return vcpu ? vcpu->vm : NULL; }

vcpu_state_t vcpu_get_state(struct vcpu *vcpu) {
    return vcpu ? vcpu->state : VCPU_STATE_OFFLINE;
}

bool vcpu_is_running(struct vcpu *vcpu) { return vcpu ? vcpu->running : false; }

const exit_info_t *vcpu_get_last_exit(struct vcpu *vcpu) {
    return vcpu ? &vcpu->last_exit : NULL;
}

/* ===========================================================================
 * Debug Support
 * ===========================================================================
 */

/**
 * Dump vCPU state for debugging
 */
void vcpu_dump(struct vcpu *vcpu) {
    if (!vcpu) {
        return;
    }

    serial_print("\n[vCPU] Dump vCPU ");
    serial_print_hex(vcpu->vcpu_id);
    serial_print(":\n");
    serial_print("  State: ");
    switch (vcpu->state) {
    case VCPU_STATE_OFFLINE:
        serial_print("OFFLINE");
        break;
    case VCPU_STATE_CREATED:
        serial_print("CREATED");
        break;
    case VCPU_STATE_RUNNABLE:
        serial_print("RUNNABLE");
        break;
    case VCPU_STATE_RUNNING:
        serial_print("RUNNING");
        break;
    case VCPU_STATE_HALTED:
        serial_print("HALTED");
        break;
    case VCPU_STATE_BLOCKED:
        serial_print("BLOCKED");
        break;
    case VCPU_STATE_PAUSED:
        serial_print("PAUSED");
        break;
    case VCPU_STATE_ERROR:
        serial_print("ERROR");
        break;
    }
    serial_print("\n");

    serial_print("  Stats:\n");
    serial_print("    Total exits: ");
    serial_print_hex(vcpu->stats.total_exits);
    serial_print("\n    HLT exits: ");
    serial_print_hex(vcpu->stats.hlt_exits);
    serial_print("\n    I/O exits: ");
    serial_print_hex(vcpu->stats.io_exits);
    serial_print("\n    CPUID exits: ");
    serial_print_hex(vcpu->stats.cpuid_exits);
    serial_print("\n    MSR exits: ");
    serial_print_hex(vcpu->stats.msr_exits);
    serial_print("\n");

    /* Dump arch-specific state */
    if (g_arch_ops && g_arch_ops->vcpu_dump && vcpu->arch_vcpu) {
        g_arch_ops->vcpu_dump(vcpu->arch_vcpu);
    }
}