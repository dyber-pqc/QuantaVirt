/* ===========================================================================
 * QuantaVirt Hypervisor - VM Exit Handling
 * File: boot/include/boot/vmexit.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VM exit handling for AMD SVM (and future Intel VMX support).
 * 
 * This file defines the exit handling interface used by the hypervisor
 * to process VM exits and return to guest execution.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_VMEXIT_H
#define QUANTAVIRT_BOOT_VMEXIT_H

#include <boot/types.h>
#include <boot/svm.h>

/* ===========================================================================
 * Exit Handler Return Values
 * ===========================================================================
 * Note: vmexit_result_t is defined in svm.h
 */

/* ===========================================================================
 * Hypercall Numbers
 * ===========================================================================
 * Used with VMMCALL instruction for guest->hypervisor communication
 */

#define HYPERCALL_EXIT          0x0001  /* Request VM termination */
#define HYPERCALL_PRINT         0x0002  /* Print character (for debugging) */
#define HYPERCALL_INFO          0x0003  /* Get hypervisor info */
#define HYPERCALL_FEATURES      0x0004  /* Query hypervisor features */
#define HYPERCALL_TIME          0x0005  /* Get hypervisor time */

/* Hypercall signature (in RAX upper bits to identify valid calls) */
#define HYPERCALL_SIGNATURE     0x5156  /* 'QV' for QuantaVirt */

/* ===========================================================================
 * Exit Handler Statistics
 * ===========================================================================
 */

typedef struct {
    uint64_t total_exits;           /* Total VM exits processed */
    uint64_t hlt_exits;             /* HLT instruction exits */
    uint64_t cpuid_exits;           /* CPUID instruction exits */
    uint64_t ioio_exits;            /* I/O instruction exits */
    uint64_t msr_exits;             /* MSR access exits */
    uint64_t vmmcall_exits;         /* Hypercall exits */
    uint64_t cr_exits;              /* CR access exits */
    uint64_t exception_exits;       /* Exception exits */
    uint64_t interrupt_exits;       /* Interrupt exits */
    uint64_t npf_exits;             /* Nested page fault exits */
    uint64_t shutdown_exits;        /* Shutdown exits */
    uint64_t unhandled_exits;       /* Unhandled exit codes */
} vmexit_stats_t;

/* ===========================================================================
 * Exit Handler Functions
 * ===========================================================================
 * Note: svm_handle_exit() is declared in svm.h
 */

/**
 * Handle HLT exit
 * 
 * @param vcpu      vCPU that executed HLT
 * @return          VMEXIT_HALT or VMEXIT_CONTINUE (if interrupt pending)
 */
vmexit_result_t handle_exit_hlt(svm_vcpu_t *vcpu);

/**
 * Handle CPUID exit
 * 
 * Emulates CPUID instruction. May modify reported features to hide
 * or expose virtualization capabilities.
 * 
 * @param vcpu      vCPU that executed CPUID
 * @return          VMEXIT_CONTINUE
 */
vmexit_result_t handle_exit_cpuid(svm_vcpu_t *vcpu);

/**
 * Handle I/O instruction exit
 * 
 * Processes IN/OUT instructions. Can emulate port I/O or pass through
 * to real hardware.
 * 
 * @param vcpu      vCPU that executed I/O instruction
 * @return          VMEXIT_CONTINUE or VMEXIT_ERROR
 */
vmexit_result_t handle_exit_ioio(svm_vcpu_t *vcpu);

/**
 * Handle MSR access exit
 * 
 * Processes RDMSR/WRMSR instructions. Emulates or passes through MSR access.
 * 
 * @param vcpu      vCPU that accessed MSR
 * @return          VMEXIT_CONTINUE or VMEXIT_ERROR
 */
vmexit_result_t handle_exit_msr(svm_vcpu_t *vcpu);

/**
 * Handle VMMCALL (hypercall) exit
 * 
 * Processes guest hypercalls for hypervisor services.
 * 
 * @param vcpu      vCPU that executed VMMCALL
 * @return          Depends on hypercall
 */
vmexit_result_t handle_exit_vmmcall(svm_vcpu_t *vcpu);

/**
 * Handle VMRUN exit
 * 
 * Guest attempted to execute VMRUN (nested virtualization attempt).
 * 
 * @param vcpu      vCPU that executed VMRUN
 * @return          VMEXIT_ERROR (nested virt not supported yet)
 */
vmexit_result_t handle_exit_vmrun(svm_vcpu_t *vcpu);

/**
 * Handle shutdown exit
 * 
 * Triple fault or other shutdown condition.
 * 
 * @param vcpu      vCPU that shut down
 * @return          VMEXIT_SHUTDOWN
 */
vmexit_result_t handle_exit_shutdown(svm_vcpu_t *vcpu);

/**
 * Handle exception exit
 * 
 * @param vcpu      vCPU that took exception
 * @param vector    Exception vector (0-31)
 * @return          VMEXIT_CONTINUE or VMEXIT_ERROR
 */
vmexit_result_t handle_exit_exception(svm_vcpu_t *vcpu, uint8_t vector);

/**
 * Handle nested page fault
 * 
 * @param vcpu      vCPU that faulted
 * @return          VMEXIT_CONTINUE or VMEXIT_ERROR
 */
vmexit_result_t handle_exit_npf(svm_vcpu_t *vcpu);

/**
 * Handle CR access exit
 * 
 * @param vcpu      vCPU that accessed CR
 * @param exit_code Exit code (indicates which CR and read/write)
 * @return          VMEXIT_CONTINUE or VMEXIT_ERROR
 */
vmexit_result_t handle_exit_cr_access(svm_vcpu_t *vcpu, uint64_t exit_code);

/* ===========================================================================
 * Exit Handler Utilities
 * ===========================================================================
 */

/**
 * Advance guest RIP past the faulting instruction
 * 
 * Uses NRIP (Next RIP) if available, otherwise decodes instruction length.
 * 
 * @param vcpu      vCPU to advance
 * @param length    Instruction length (used if NRIP not available)
 */
void vmexit_advance_rip(svm_vcpu_t *vcpu, uint32_t length);

/**
 * Get exit handler statistics
 * 
 * @return  Pointer to statistics structure
 */
const vmexit_stats_t *vmexit_get_stats(void);

/**
 * Reset exit handler statistics
 */
void vmexit_reset_stats(void);

/**
 * Dump exit handler statistics
 */
void vmexit_dump_stats(void);

/**
 * Check if guest is interruptible
 * 
 * @param vcpu      vCPU to check
 * @return          true if guest can receive interrupts
 */
bool vmexit_guest_interruptible(svm_vcpu_t *vcpu);

/* An interrupt is waiting for the guest (L1 with nested SVM): the PIC has
 * one, or the LAPIC timer has expired. Injects nothing. */
bool vmexit_l1_irq_pending(const svm_vcpu_t *vcpu);

/* ===========================================================================
 * I/O Port Emulation
 * ===========================================================================
 */

/**
 * I/O handler callback type
 * 
 * @param port      I/O port number
 * @param is_write  true for OUT, false for IN
 * @param size      Operation size (1, 2, or 4 bytes)
 * @param value     Pointer to value (read or write)
 * @return          true if handled, false to use default
 */
typedef bool (*io_handler_t)(uint16_t port, bool is_write, 
                             uint8_t size, uint32_t *value);

/**
 * Register an I/O port handler
 * 
 * @param port      Port number
 * @param handler   Handler function
 * @return          0 on success, -1 if already registered
 */
int vmexit_register_io_handler(uint16_t port, io_handler_t handler);

/**
 * Unregister an I/O port handler
 * 
 * @param port      Port number
 */
void vmexit_unregister_io_handler(uint16_t port);

/* ===========================================================================
 * MSR Emulation
 * ===========================================================================
 */

/**
 * MSR handler callback type
 * 
 * @param msr       MSR number
 * @param is_write  true for WRMSR, false for RDMSR
 * @param value     Pointer to value (read or write)
 * @return          true if handled, false for #GP
 */
typedef bool (*msr_handler_t)(uint32_t msr, bool is_write, uint64_t *value);

/**
 * Register an MSR handler
 * 
 * @param msr       MSR number
 * @param handler   Handler function
 * @return          0 on success, -1 if already registered
 */
int vmexit_register_msr_handler(uint32_t msr, msr_handler_t handler);

/**
 * Unregister an MSR handler
 * 
 * @param msr       MSR number
 */
void vmexit_unregister_msr_handler(uint32_t msr);

#endif /* QUANTAVIRT_BOOT_VMEXIT_H */
