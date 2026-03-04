/* ===========================================================================
 * QuantaVirt Hypervisor - Virtual CPU API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public API for vCPU management, execution, and register access.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_VCPU_H
#define QUANTAVIRT_VCPU_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

struct vm;
struct vcpu;
struct arch_vcpu;

/* ===========================================================================
 * vCPU State
 * ===========================================================================
 */

typedef enum {
    VCPU_STATE_OFFLINE = 0,
    VCPU_STATE_CREATED,
    VCPU_STATE_RUNNABLE,
    VCPU_STATE_RUNNING,
    VCPU_STATE_HALTED,
    VCPU_STATE_BLOCKED,
    VCPU_STATE_PAUSED,
    VCPU_STATE_ERROR
} vcpu_state_t;

/* ===========================================================================
 * Guest Register State
 * ===========================================================================
 */

typedef struct {
    uint64_t rax, rbx, rcx, rdx;
    uint64_t rsi, rdi, rbp, rsp;
    uint64_t r8,  r9,  r10, r11;
    uint64_t r12, r13, r14, r15;
    uint64_t rip, rflags;
    /* Segment selectors (cached) */
    uint16_t cs, ds, es, fs, gs, ss;
    /* Control registers */
    uint64_t cr0, cr2, cr3, cr4;
    uint64_t efer;
} guest_regs_t;

/* ===========================================================================
 * Interrupt / Event Injection Types
 * ===========================================================================
 */

typedef enum {
    INTR_TYPE_EXT_INT       = 0,
    INTR_TYPE_NMI           = 2,
    INTR_TYPE_HW_EXCEPTION  = 3,
    INTR_TYPE_SW_INT        = 4,
    INTR_TYPE_SW_EXCEPTION  = 6
} intr_type_t;

typedef struct {
    uint8_t     vector;
    intr_type_t type;
    uint32_t    error_code;
    bool        has_error_code;
    bool        valid;
} event_injection_t;

/* ===========================================================================
 * VM Exit Reasons (architecture-neutral)
 * ===========================================================================
 */

typedef enum {
    EXIT_REASON_NONE = 0,
    EXIT_REASON_EXCEPTION,
    EXIT_REASON_EXT_INT,
    EXIT_REASON_TRIPLE_FAULT,
    EXIT_REASON_CPUID,
    EXIT_REASON_HLT,
    EXIT_REASON_INVLPG,
    EXIT_REASON_RDMSR,
    EXIT_REASON_WRMSR,
    EXIT_REASON_IO,
    EXIT_REASON_MMIO,
    EXIT_REASON_CR_ACCESS,
    EXIT_REASON_DR_ACCESS,
    EXIT_REASON_VMCALL,
    EXIT_REASON_EPT_VIOLATION,
    EXIT_REASON_NPT_FAULT,
    EXIT_REASON_SHUTDOWN,
    EXIT_REASON_INVALID_STATE,
    EXIT_REASON_INTERNAL_ERROR,
    EXIT_REASON_PREEMPTION_TIMER,
    EXIT_REASON_INTERRUPT_WINDOW,
    EXIT_REASON_MAX
} exit_reason_t;

typedef struct {
    exit_reason_t reason;
    uint64_t      qualification;    /* Architecture-specific info */
    uint64_t      guest_rip;
    uint64_t      guest_pa;         /* Faulting physical address */
    uint32_t      vector;           /* Exception vector if applicable */
    uint32_t      error_code;
    uint8_t       io_port_size;
    uint16_t      io_port;
    bool          io_is_write;
    bool          io_is_string;
} exit_info_t;

/* Exit reason name for debug output */
const char *exit_reason_name(exit_reason_t reason);

/* ===========================================================================
 * vCPU Lifecycle
 * ===========================================================================
 */

struct vcpu *vcpu_create(struct vm *vm, uint32_t vcpu_id);
void         vcpu_destroy(struct vcpu *vcpu);
int          vcpu_reset(struct vcpu *vcpu, uint64_t boot_ip);
int          vcpu_run(struct vcpu *vcpu);
void         vcpu_kick(struct vcpu *vcpu);

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

void     vcpu_get_regs(struct vcpu *vcpu, guest_regs_t *regs);
void     vcpu_set_regs(struct vcpu *vcpu, const guest_regs_t *regs);
uint64_t vcpu_get_reg(struct vcpu *vcpu, int reg);
void     vcpu_set_reg(struct vcpu *vcpu, int reg, uint64_t value);

/* ===========================================================================
 * Event Injection
 * ===========================================================================
 */

int vcpu_queue_interrupt(struct vcpu *vcpu, uint8_t vector);
int vcpu_queue_exception(struct vcpu *vcpu, uint8_t vector,
                         uint32_t error_code, bool has_error);
int vcpu_queue_nmi(struct vcpu *vcpu);

/* ===========================================================================
 * Query
 * ===========================================================================
 */

uint32_t     vcpu_get_id(struct vcpu *vcpu);
struct vm   *vcpu_get_vm(struct vcpu *vcpu);
vcpu_state_t vcpu_get_state(struct vcpu *vcpu);
bool         vcpu_is_running(struct vcpu *vcpu);
const exit_info_t *vcpu_get_last_exit(struct vcpu *vcpu);

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

void vcpu_dump(struct vcpu *vcpu);

#endif /* QUANTAVIRT_VCPU_H */
