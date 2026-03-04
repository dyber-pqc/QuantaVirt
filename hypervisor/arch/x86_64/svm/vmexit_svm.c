/* ===========================================================================
 * QuantaVirt Hypervisor - SVM Exit Handling
 * File: hypervisor/arch/x86_64/svm/vmexit_svm.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AMD SVM #VMEXIT handling and instruction emulation.
 *
 * This module handles:
 *   - Exit code dispatching
 *   - CPUID emulation
 *   - MSR emulation
 *   - I/O port emulation
 *   - HLT handling
 *   - Other common exit reasons
 *
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2, Chapter 15
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/svm.h>
#include <boot/print.h>
#include <boot/cpu.h>
#include "vmcb.h"

/* ===========================================================================
 * Exit Code Names
 * ===========================================================================
 */

/**
 * Get human-readable name for an exit code
 *
 * @param exit_code     Exit code from VMCB
 * @return              String name of exit code
 */
const char *svm_exit_code_name(uint64_t exit_code)
{
    switch (exit_code) {
    /* CR read exits */
    case SVM_EXIT_CR0_READ:     return "CR0_READ";
    case SVM_EXIT_CR3_READ:     return "CR3_READ";
    case SVM_EXIT_CR4_READ:     return "CR4_READ";
    case SVM_EXIT_CR8_READ:     return "CR8_READ";

    /* CR write exits */
    case SVM_EXIT_CR0_WRITE:    return "CR0_WRITE";
    case SVM_EXIT_CR3_WRITE:    return "CR3_WRITE";
    case SVM_EXIT_CR4_WRITE:    return "CR4_WRITE";
    case SVM_EXIT_CR8_WRITE:    return "CR8_WRITE";

    /* DR exits */
    case SVM_EXIT_DR0_READ:     return "DR_READ";
    case SVM_EXIT_DR0_WRITE:    return "DR_WRITE";

    /* Exception exits (0x040-0x05F) */
    case SVM_EXIT_EXCP_BASE + 0:  return "EXCP_DE";
    case SVM_EXIT_EXCP_BASE + 1:  return "EXCP_DB";
    case SVM_EXIT_EXCP_BASE + 2:  return "EXCP_NMI";
    case SVM_EXIT_EXCP_BASE + 3:  return "EXCP_BP";
    case SVM_EXIT_EXCP_BASE + 6:  return "EXCP_UD";
    case SVM_EXIT_EXCP_BASE + 8:  return "EXCP_DF";
    case SVM_EXIT_EXCP_BASE + 13: return "EXCP_GP";
    case SVM_EXIT_EXCP_BASE + 14: return "EXCP_PF";

    /* Miscellaneous exits */
    case SVM_EXIT_INTR:         return "INTR";
    case SVM_EXIT_NMI:          return "NMI";
    case SVM_EXIT_SMI:          return "SMI";
    case SVM_EXIT_INIT:         return "INIT";
    case SVM_EXIT_VINTR:        return "VINTR";
    case SVM_EXIT_CR0_SEL_WRITE:return "CR0_SEL_WRITE";
    case SVM_EXIT_IDTR_READ:    return "IDTR_READ";
    case SVM_EXIT_GDTR_READ:    return "GDTR_READ";
    case SVM_EXIT_LDTR_READ:    return "LDTR_READ";
    case SVM_EXIT_TR_READ:      return "TR_READ";
    case SVM_EXIT_IDTR_WRITE:   return "IDTR_WRITE";
    case SVM_EXIT_GDTR_WRITE:   return "GDTR_WRITE";
    case SVM_EXIT_LDTR_WRITE:   return "LDTR_WRITE";
    case SVM_EXIT_TR_WRITE:     return "TR_WRITE";
    case SVM_EXIT_RDTSC:        return "RDTSC";
    case SVM_EXIT_RDPMC:        return "RDPMC";
    case SVM_EXIT_PUSHF:        return "PUSHF";
    case SVM_EXIT_POPF:         return "POPF";
    case SVM_EXIT_CPUID:        return "CPUID";
    case SVM_EXIT_RSM:          return "RSM";
    case SVM_EXIT_IRET:         return "IRET";
    case SVM_EXIT_SWINT:        return "SWINT";
    case SVM_EXIT_INVD:         return "INVD";
    case SVM_EXIT_PAUSE:        return "PAUSE";
    case SVM_EXIT_HLT:          return "HLT";
    case SVM_EXIT_INVLPG:       return "INVLPG";
    case SVM_EXIT_INVLPGA:      return "INVLPGA";
    case SVM_EXIT_IOIO:         return "IOIO";
    case SVM_EXIT_MSR:          return "MSR";
    case SVM_EXIT_TASK_SWITCH:  return "TASK_SWITCH";
    case SVM_EXIT_FERR_FREEZE:  return "FERR_FREEZE";
    case SVM_EXIT_SHUTDOWN:     return "SHUTDOWN";

    /* SVM-specific exits */
    case SVM_EXIT_VMRUN:        return "VMRUN";
    case SVM_EXIT_VMMCALL:      return "VMMCALL";
    case SVM_EXIT_VMLOAD:       return "VMLOAD";
    case SVM_EXIT_VMSAVE:       return "VMSAVE";
    case SVM_EXIT_STGI:         return "STGI";
    case SVM_EXIT_CLGI:         return "CLGI";
    case SVM_EXIT_SKINIT:       return "SKINIT";
    case SVM_EXIT_RDTSCP:       return "RDTSCP";
    case SVM_EXIT_ICEBP:        return "ICEBP";
    case SVM_EXIT_WBINVD:       return "WBINVD";
    case SVM_EXIT_MONITOR:      return "MONITOR";
    case SVM_EXIT_MWAIT:        return "MWAIT";
    case SVM_EXIT_MWAIT_ARMED:  return "MWAIT_ARMED";
    case SVM_EXIT_XSETBV:       return "XSETBV";

    /* Nested paging */
    case SVM_EXIT_NPF:          return "NPF";

    /* Invalid */
    case SVM_EXIT_INVALID:      return "INVALID";

    default:
        if (exit_code >= SVM_EXIT_EXCP_BASE &&
            exit_code < SVM_EXIT_EXCP_BASE + 32) {
            return "EXCEPTION";
        }
        return "UNKNOWN";
    }
}

/* ===========================================================================
 * Individual Exit Handlers
 * ===========================================================================
 */

/**
 * Handle HLT exit
 *
 * Guest executed HLT instruction. In a real hypervisor, this would
 * cause the vCPU to sleep until an interrupt arrives.
 *
 * @param vcpu      vCPU that exited
 * @return          1 to stop guest, 0 to continue
 */
static int handle_hlt(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    const svm_state_t *state = svm_get_state();

    print_str("[VMEXIT] HLT executed at RIP=0x");
    print_hex(vmcb->state.rip);
    print_str("\n");

    /*
     * Advance RIP past the HLT instruction (1 byte).
     * If NRIP save is supported, use nrip instead.
     */
    if (state && state->has_nrip && vmcb->control.nrip != 0) {
        vmcb->state.rip = vmcb->control.nrip;
    } else {
        vmcb->state.rip += 1;  /* HLT is 1 byte */
    }

    /*
     * In a real hypervisor:
     * - Check if interrupts are pending
     * - If so, deliver interrupt and continue
     * - Otherwise, put vCPU to sleep
     *
     * For testing, we just stop the guest.
     */
    return 1;  /* Stop guest */
}

/**
 * Handle CPUID exit
 *
 * Emulate CPUID instruction by:
 * 1. Reading EAX (and ECX for some leaves) from guest
 * 2. Executing CPUID on host
 * 3. Optionally modifying results to hide/expose features
 * 4. Writing results to guest EAX, EBX, ECX, EDX
 * 5. Advancing RIP
 *
 * @param vcpu      vCPU that exited
 * @return          0 to continue guest
 */
static int handle_cpuid(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    const svm_state_t *state = svm_get_state();
    uint32_t eax, ebx, ecx, edx;
    uint32_t leaf, subleaf;

    /* Get leaf (EAX) and subleaf (ECX) from guest state */
    leaf = (uint32_t)vmcb->state.rax;
    subleaf = (uint32_t)vcpu->rcx;

    print_str("[VMEXIT] CPUID leaf=0x");
    print_hex(leaf);
    print_str(" subleaf=0x");
    print_hex(subleaf);

    /* Execute CPUID on host */
    __asm__ __volatile__ (
        "cpuid"
        : "=a" (eax), "=b" (ebx), "=c" (ecx), "=d" (edx)
        : "a" (leaf), "c" (subleaf)
    );

    /*
     * Optionally modify CPUID results to:
     * - Hide hypervisor presence (stealth mode)
     * - Expose hypervisor presence (proper guest)
     * - Hide/expose specific CPU features
     *
     * For now, pass through unchanged.
     */

    /* Some common modifications: */
    switch (leaf) {
    case 0x00000001:
        /*
         * Feature flags in ECX/EDX.
         * Could mask out features here.
         */
        /* Example: Hide hypervisor bit (bit 31 of ECX) */
        /* ecx &= ~(1U << 31); */
        break;

    case 0x40000000:
        /*
         * Hypervisor vendor leaf.
         * Could return "QuantaVirt" signature.
         */
        /* eax = 0x40000001;  Highest hypervisor leaf */
        /* ebx = 0x74617551;  "Quan" */
        /* ecx = 0x69566174;  "taVi" */
        /* edx = 0x00007472;  "rt\0\0" */
        break;

    default:
        break;
    }

    print_str(" -> EAX=0x");
    print_hex(eax);
    print_str(" EBX=0x");
    print_hex(ebx);
    print_str(" ECX=0x");
    print_hex(ecx);
    print_str(" EDX=0x");
    print_hex(edx);
    print_str("\n");

    /* Write results back to guest */
    vmcb->state.rax = eax;
    vcpu->rbx = ebx;
    vcpu->rcx = ecx;
    vcpu->rdx = edx;

    /* Advance RIP past CPUID (2 bytes: 0F A2) */
    if (state && state->has_nrip && vmcb->control.nrip != 0) {
        vmcb->state.rip = vmcb->control.nrip;
    } else {
        vmcb->state.rip += 2;
    }

    return 0;  /* Continue guest */
}

/**
 * Handle MSR exit
 *
 * Emulate RDMSR/WRMSR instructions.
 * exit_info_1 bit 0: 0=RDMSR, 1=WRMSR
 *
 * @param vcpu      vCPU that exited
 * @return          0 to continue, negative on error
 */
static int handle_msr(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    const svm_state_t *state = svm_get_state();
    uint32_t msr_index;
    uint64_t msr_value;
    bool is_write;

    /* Get MSR index from ECX */
    msr_index = (uint32_t)vcpu->rcx;
    is_write = (vmcb->control.exit_info_1 & 1) != 0;

    if (is_write) {
        /* WRMSR: value in EDX:EAX */
        msr_value = ((uint64_t)(vcpu->rdx & 0xFFFFFFFF) << 32) |
                    (vmcb->state.rax & 0xFFFFFFFF);

        print_str("[VMEXIT] WRMSR: MSR 0x");
        print_hex(msr_index);
        print_str(" = 0x");
        print_hex(msr_value);
        print_str("\n");

        /*
         * Emulate specific MSRs.
         * For unknown MSRs, either:
         * - Inject #GP(0)
         * - Ignore the write
         * - Pass through to hardware
         */
        switch (msr_index) {
        case 0xC0000080:  /* EFER */
            /* Filter dangerous bits, update VMCB */
            vmcb->state.efer = msr_value;
            break;

        case 0x1A0:  /* IA32_MISC_ENABLE - ignore */
        case 0x48:   /* IA32_SPEC_CTRL - ignore */
        case 0x49:   /* IA32_PRED_CMD - ignore */
            break;

        default:
            print_str("[VMEXIT] Warning: Unknown MSR write, ignoring\n");
            break;
        }
    } else {
        /* RDMSR: return value in EDX:EAX */
        print_str("[VMEXIT] RDMSR: MSR 0x");
        print_hex(msr_index);

        msr_value = 0;

        /*
         * Emulate specific MSRs.
         */
        switch (msr_index) {
        case 0xC0000080:  /* EFER */
            msr_value = vmcb->state.efer;
            break;

        case 0x1A0:  /* IA32_MISC_ENABLE */
            msr_value = 0;  /* Return 0 */
            break;

        case 0x10:   /* IA32_TIME_STAMP_COUNTER */
            /* Read actual TSC */
            __asm__ __volatile__ ("rdtsc" : "=A" (msr_value));
            break;

        default:
            print_str(" (unknown, returning 0)");
            msr_value = 0;
            break;
        }

        print_str(" = 0x");
        print_hex(msr_value);
        print_str("\n");

        /* Return value in EDX:EAX */
        vmcb->state.rax = msr_value & 0xFFFFFFFF;
        vcpu->rdx = (msr_value >> 32) & 0xFFFFFFFF;
    }

    /* Advance RIP past RDMSR/WRMSR (2 bytes: 0F 30 or 0F 32) */
    if (state && state->has_nrip && vmcb->control.nrip != 0) {
        vmcb->state.rip = vmcb->control.nrip;
    } else {
        vmcb->state.rip += 2;
    }

    return 0;  /* Continue guest */
}

/**
 * Handle I/O port exit
 *
 * Emulate IN/OUT instructions.
 * exit_info_1 contains:
 * - Bit 0: IN=1, OUT=0
 * - Bits 4-6: Size (1, 2, or 4 bytes)
 * - Bits 16-31: Port number
 *
 * @param vcpu      vCPU that exited
 * @return          0 to continue, 1 to stop, negative on error
 */
static int handle_ioio(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    const svm_state_t *state = svm_get_state();
    uint64_t exit_info = vmcb->control.exit_info_1;
    uint16_t port;
    uint8_t size;
    bool is_in;
    uint32_t value = 0;

    /* Decode exit_info_1 */
    is_in = (exit_info & SVM_IOIO_TYPE_IN) != 0;
    port = (uint16_t)((exit_info & SVM_IOIO_PORT_MASK) >> SVM_IOIO_PORT_SHIFT);

    if (exit_info & SVM_IOIO_SIZE_8)
        size = 1;
    else if (exit_info & SVM_IOIO_SIZE_16)
        size = 2;
    else if (exit_info & SVM_IOIO_SIZE_32)
        size = 4;
    else
        size = 1;  /* Default */

    print_str("[VMEXIT] I/O: ");
    print_str(is_in ? "IN" : "OUT");
    print_str(" port=0x");
    print_hex(port);
    print_str(" size=");
    print_dec(size);

    if (is_in) {
        /*
         * IN instruction: read from port and return in AL/AX/EAX
         *
         * Emulate common ports or return default values.
         */
        switch (port) {
        case 0x20:  /* PIC1 command */
        case 0x21:  /* PIC1 data */
        case 0xA0:  /* PIC2 command */
        case 0xA1:  /* PIC2 data */
            value = 0;  /* No pending interrupts */
            break;

        case 0x3F8:  /* COM1 data */
        case 0x3FD:  /* COM1 line status */
            value = 0x60;  /* TX empty, ready to send */
            break;

        case 0x64:   /* Keyboard status */
            value = 0;  /* No data available */
            break;

        case 0x60:   /* Keyboard data */
            value = 0;  /* No key pressed */
            break;

        case 0x70:   /* CMOS address */
        case 0x71:   /* CMOS data */
            value = 0;
            break;

        case 0x92:   /* System control port A */
            value = 0x02;  /* A20 enabled */
            break;

        case 0xCF8:  /* PCI config address */
        case 0xCFC:  /* PCI config data */
            value = 0xFFFFFFFF;  /* No device */
            break;

        default:
            value = 0xFF;  /* Default for 8-bit, extended for larger */
            if (size == 2) value = 0xFFFF;
            if (size == 4) value = 0xFFFFFFFF;
            break;
        }

        print_str(" -> 0x");
        print_hex(value);
        print_str("\n");

        /* Return value in AL/AX/EAX (preserve upper bits) */
        switch (size) {
        case 1:
            vmcb->state.rax = (vmcb->state.rax & ~0xFFULL) | (value & 0xFF);
            break;
        case 2:
            vmcb->state.rax = (vmcb->state.rax & ~0xFFFFULL) | (value & 0xFFFF);
            break;
        case 4:
            vmcb->state.rax = value;
            break;
        }
    } else {
        /* OUT instruction: write value from AL/AX/EAX to port */
        switch (size) {
        case 1:
            value = vmcb->state.rax & 0xFF;
            break;
        case 2:
            value = vmcb->state.rax & 0xFFFF;
            break;
        case 4:
            value = vmcb->state.rax & 0xFFFFFFFF;
            break;
        }

        print_str(" <- 0x");
        print_hex(value);
        print_str("\n");

        /*
         * Emulate writes to common ports.
         */
        switch (port) {
        case 0x20:  /* PIC1 EOI */
        case 0xA0:  /* PIC2 EOI */
            /* Acknowledge interrupt, nothing to do */
            break;

        case 0x3F8:  /* COM1 data - print character */
            /* Could output to serial console */
            break;

        case 0x80:   /* POST code - ignore */
            break;

        case 0xCF8:  /* PCI config address */
        case 0xCFC:  /* PCI config data */
            /* PCI configuration, ignore */
            break;

        default:
            /* Ignore unknown writes */
            break;
        }
    }

    /* Advance RIP using NRIP or instruction decode */
    if (state && state->has_nrip && vmcb->control.nrip != 0) {
        vmcb->state.rip = vmcb->control.nrip;
    } else {
        /*
         * I/O instruction length varies:
         * - IN/OUT al, dx = 1 byte
         * - IN/OUT ax, dx = 1 byte (with size prefix)
         * - IN/OUT al, imm8 = 2 bytes
         * - etc.
         *
         * For simplicity, assume 1-2 bytes.
         */
        vmcb->state.rip += 1;
    }

    return 0;  /* Continue guest */
}

/**
 * Handle shutdown exit
 *
 * Triple fault or other fatal condition.
 *
 * @param vcpu      vCPU that exited
 * @return          1 to stop guest
 */
static int handle_shutdown(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;

    print_str("[VMEXIT] SHUTDOWN (triple fault?) at RIP=0x");
    print_hex(vmcb->state.rip);
    print_str("\n");
    print_str("[VMEXIT]   This usually indicates a guest fault\n");

    return 1;  /* Stop guest */
}

/**
 * Handle nested page fault (NPF)
 *
 * Only occurs if NPT is enabled. For now, just report it.
 *
 * @param vcpu      vCPU that exited
 * @return          1 to stop guest (needs page mapping)
 */
static int handle_npf(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;

    print_str("[VMEXIT] NPF: Nested Page Fault\n");
    print_str("[VMEXIT]   Fault address: 0x");
    print_hex(vmcb->control.exit_info_2);
    print_str("\n");
    print_str("[VMEXIT]   Error code: 0x");
    print_hex(vmcb->control.exit_info_1);
    print_str("\n");
    print_str("[VMEXIT]   RIP: 0x");
    print_hex(vmcb->state.rip);
    print_str("\n");

    /* Would need to map the page and continue */
    return 1;  /* Stop guest for now */
}

/**
 * Handle VMRUN exit
 *
 * Guest tried to execute VMRUN. This should be intercepted
 * for nested virtualization support.
 *
 * @param vcpu      vCPU that exited
 * @return          1 to inject #UD or handle nested
 */
static int handle_vmrun(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;

    print_str("[VMEXIT] VMRUN attempted by guest at RIP=0x");
    print_hex(vmcb->state.rip);
    print_str("\n");

    /*
     * Options:
     * 1. Inject #UD if we don't support nested virtualization
     * 2. Emulate nested VMRUN
     *
     * For now, inject #UD.
     */
    print_str("[VMEXIT]   Injecting #UD (nested virt not supported)\n");
    svm_inject_exception(vcpu, 6);  /* #UD */

    return 0;  /* Continue with exception pending */
}

/**
 * Handle VMMCALL exit
 *
 * Hypercall from guest. Can be used for paravirtualized operations.
 *
 * @param vcpu      vCPU that exited
 * @return          0 to continue, 1 to stop
 */
static int handle_vmmcall(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    const svm_state_t *state = svm_get_state();
    uint64_t call_nr;

    call_nr = vmcb->state.rax;

    print_str("[VMEXIT] VMMCALL: hypercall ");
    print_dec(call_nr);
    print_str("\n");

    /* Process hypercall based on RAX value */
    switch (call_nr) {
    case 0:  /* Halt/exit */
        print_str("[VMEXIT]   Hypercall: guest requested halt\n");
        return 1;  /* Stop guest */

    case 1:  /* Print character (RBX = char) */
        print_str("[VMEXIT]   Hypercall: print char '");
        /* print_char(vcpu->rbx & 0xFF); */
        print_str("'\n");
        vmcb->state.rax = 0;  /* Success */
        break;

    default:
        print_str("[VMEXIT]   Unknown hypercall, returning -1\n");
        vmcb->state.rax = (uint64_t)-1;
        break;
    }

    /* Advance RIP past VMMCALL (3 bytes: 0F 01 D9) */
    if (state && state->has_nrip && vmcb->control.nrip != 0) {
        vmcb->state.rip = vmcb->control.nrip;
    } else {
        vmcb->state.rip += 3;
    }

    return 0;  /* Continue guest */
}

/* ===========================================================================
 * Main Exit Handler
 * ===========================================================================
 */

/**
 * Handle VM exit
 *
 * Main dispatcher for #VMEXIT handling. Reads exit code from VMCB
 * and calls appropriate handler.
 *
 * @param vcpu      vCPU that exited
 * @return          0 to continue guest
 *                  >0 to stop guest (normal termination)
 *                  <0 on error
 */
vmexit_result_t svm_handle_exit(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb;
    uint64_t exit_code;

    if (!vcpu || !vcpu->vmcb) {
        print_str("[VMEXIT] Error: Invalid vCPU\n");
        return -1;
    }

    vmcb = vcpu->vmcb;
    exit_code = vmcb->control.exit_code;

    /* Clear VMCB clean bits - must reload everything after our modifications */
    vmcb->control.vmcb_clean = VMCB_CLEAN_NONE;

    /* Clear TLB control - don't flush unless needed */
    vmcb->control.tlb_control = SVM_TLB_CTRL_NONE;

    /* Dispatch based on exit code */
    switch (exit_code) {
    case SVM_EXIT_HLT:
        return handle_hlt(vcpu);

    case SVM_EXIT_CPUID:
        return handle_cpuid(vcpu);

    case SVM_EXIT_MSR:
        return handle_msr(vcpu);

    case SVM_EXIT_IOIO:
        return handle_ioio(vcpu);

    case SVM_EXIT_SHUTDOWN:
        return handle_shutdown(vcpu);

    case SVM_EXIT_NPF:
        return handle_npf(vcpu);

    case SVM_EXIT_VMRUN:
        return handle_vmrun(vcpu);

    case SVM_EXIT_VMMCALL:
        return handle_vmmcall(vcpu);

    case SVM_EXIT_INVALID:
        print_str("[VMEXIT] INVALID: VMCB validation failed!\n");
        print_str("[VMEXIT]   Check VMCB configuration\n");
        vmcb_dump(vcpu);
        return -1;

    /* CR exits */
    case SVM_EXIT_CR0_READ:
    case SVM_EXIT_CR3_READ:
    case SVM_EXIT_CR4_READ:
    case SVM_EXIT_CR8_READ:
    case SVM_EXIT_CR0_WRITE:
    case SVM_EXIT_CR3_WRITE:
    case SVM_EXIT_CR4_WRITE:
    case SVM_EXIT_CR8_WRITE:
        print_str("[VMEXIT] CR access: ");
        print_str(svm_exit_code_name(exit_code));
        print_str(" (not handled)\n");
        return 1;

    /* Other exits - log and stop */
    default:
        print_str("[VMEXIT] Unhandled exit: 0x");
        print_hex(exit_code);
        print_str(" (");
        print_str(svm_exit_code_name(exit_code));
        print_str(") at RIP=0x");
        print_hex(vmcb->state.rip);
        print_str("\n");
        return 1;  /* Stop guest */
    }
}
