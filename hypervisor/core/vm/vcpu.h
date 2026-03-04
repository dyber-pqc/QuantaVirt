/* ===========================================================================
 * QuantaVirt Hypervisor - vCPU Definitions
 * File: hypervisor/core/vcpu.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_VCPU_H
#define QUANTAVIRT_VCPU_H

#include "arch_ops.h"
#include <boot/types.h>

/* Forward declarations */
struct vm;
struct vcpu;

/* ===========================================================================
 * Register Indices
 * ===========================================================================
 */

/* General purpose registers */
#define VCPU_REG_RAX 0
#define VCPU_REG_RBX 1
#define VCPU_REG_RCX 2
#define VCPU_REG_RDX 3
#define VCPU_REG_RSI 4
#define VCPU_REG_RDI 5
#define VCPU_REG_RBP 6
#define VCPU_REG_RSP 7
#define VCPU_REG_R8 8
#define VCPU_REG_R9 9
#define VCPU_REG_R10 10
#define VCPU_REG_R11 11
#define VCPU_REG_R12 12
#define VCPU_REG_R13 13
#define VCPU_REG_R14 14
#define VCPU_REG_R15 15
#define VCPU_REG_RIP 16
#define VCPU_REG_RFLAGS 17

/* ===========================================================================
 * vCPU Lifecycle
 * ===========================================================================
 */

/**
 * Create a new vCPU
 *
 * @param vm        Parent VM
 * @param vcpu_id   vCPU ID within the VM
 * @return          vCPU pointer, or NULL on error
 */
struct vcpu *vcpu_create(struct vm *vm, uint32_t vcpu_id);

/**
 * Destroy a vCPU
 *
 * @param vcpu  vCPU to destroy
 */
void vcpu_destroy(struct vcpu *vcpu);

/**
 * Reset vCPU to initial state
 *
 * @param vcpu      vCPU to reset
 * @param boot_ip   Initial instruction pointer
 * @return          0 on success
 */
int vcpu_reset(struct vcpu *vcpu, uint64_t boot_ip);

/* ===========================================================================
 * vCPU Execution
 * ===========================================================================
 */

/**
 * Run a vCPU
 *
 * Enters guest mode and handles exits until the guest halts or an error occurs.
 *
 * @param vcpu  vCPU to run
 * @return      0 on clean exit, negative on error
 */
int vcpu_run(struct vcpu *vcpu);

/**
 * Request vCPU to exit guest mode
 *
 * @param vcpu  vCPU to kick
 */
void vcpu_kick(struct vcpu *vcpu);

/**
 * Single-step vCPU (execute one instruction)
 *
 * @param vcpu  vCPU to step
 * @return      0 on success
 */
int vcpu_step(struct vcpu *vcpu);

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

/**
 * Get all guest registers
 *
 * @param vcpu  vCPU
 * @param regs  Register structure to fill
 */
void vcpu_get_regs(struct vcpu *vcpu, guest_regs_t *regs);

/**
 * Set all guest registers
 *
 * @param vcpu  vCPU
 * @param regs  Register values to set
 */
void vcpu_set_regs(struct vcpu *vcpu, const guest_regs_t *regs);

/**
 * Get a single register
 *
 * @param vcpu  vCPU
 * @param reg   Register index (VCPU_REG_*)
 * @return      Register value
 */
uint64_t vcpu_get_reg(struct vcpu *vcpu, int reg);

/**
 * Set a single register
 *
 * @param vcpu  vCPU
 * @param reg   Register index (VCPU_REG_*)
 * @param value Value to set
 */
void vcpu_set_reg(struct vcpu *vcpu, int reg, uint64_t value);

/**
 * Get instruction pointer
 */
static inline uint64_t vcpu_get_rip(struct vcpu *vcpu) {
    return vcpu_get_reg(vcpu, VCPU_REG_RIP);
}

/**
 * Set instruction pointer
 */
static inline void vcpu_set_rip(struct vcpu *vcpu, uint64_t rip) {
    vcpu_set_reg(vcpu, VCPU_REG_RIP, rip);
}

/**
 * Get stack pointer
 */
static inline uint64_t vcpu_get_rsp(struct vcpu *vcpu) {
    return vcpu_get_reg(vcpu, VCPU_REG_RSP);
}

/**
 * Set stack pointer
 */
static inline void vcpu_set_rsp(struct vcpu *vcpu, uint64_t rsp) {
    vcpu_set_reg(vcpu, VCPU_REG_RSP, rsp);
}

/* ===========================================================================
 * Event Injection
 * ===========================================================================
 */

/**
 * Queue an interrupt for injection
 *
 * @param vcpu      vCPU
 * @param vector    Interrupt vector
 * @return          0 on success, -1 if queue full
 */
int vcpu_queue_interrupt(struct vcpu *vcpu, uint8_t vector);

/**
 * Queue an exception for injection
 *
 * @param vcpu          vCPU
 * @param vector        Exception vector (0-31)
 * @param error_code    Error code
 * @param has_error     true if exception has error code
 * @return              0 on success
 */
int vcpu_queue_exception(struct vcpu *vcpu, uint8_t vector, uint32_t error_code,
                         bool has_error);

/**
 * Queue an NMI for injection
 *
 * @param vcpu  vCPU
 * @return      0 on success
 */
int vcpu_queue_nmi(struct vcpu *vcpu);

/**
 * Inject a #GP (General Protection Fault)
 */
static inline int vcpu_inject_gp(struct vcpu *vcpu, uint32_t error_code) {
    return vcpu_queue_exception(vcpu, 13, error_code, true);
}

/**
 * Inject a #UD (Undefined Opcode)
 */
static inline int vcpu_inject_ud(struct vcpu *vcpu) {
    return vcpu_queue_exception(vcpu, 6, 0, false);
}

/**
 * Inject a #PF (Page Fault)
 */
static inline int vcpu_inject_pf(struct vcpu *vcpu, uint32_t error_code) {
    return vcpu_queue_exception(vcpu, 14, error_code, true);
}

/* ===========================================================================
 * Query Functions
 * ===========================================================================
 */

/**
 * Get vCPU ID
 */
uint32_t vcpu_get_id(struct vcpu *vcpu);

/**
 * Get parent VM
 */
struct vm *vcpu_get_vm(struct vcpu *vcpu);

/**
 * Get vCPU state
 */
vcpu_state_t vcpu_get_state(struct vcpu *vcpu);

/**
 * Check if vCPU is running
 */
bool vcpu_is_running(struct vcpu *vcpu);

/**
 * Get last exit information
 */
const exit_info_t *vcpu_get_last_exit(struct vcpu *vcpu);

/**
 * Check if interrupts can be delivered
 */
bool vcpu_interrupts_enabled(struct vcpu *vcpu);

/* ===========================================================================
 * Debug Support
 * ===========================================================================
 */

/**
 * Dump vCPU state for debugging
 *
 * @param vcpu  vCPU to dump
 */
void vcpu_dump(struct vcpu *vcpu);

#endif /* QUANTAVIRT_VCPU_H */