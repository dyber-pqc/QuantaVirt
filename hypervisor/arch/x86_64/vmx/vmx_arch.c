/* ===========================================================================
 * QuantaVirt Hypervisor - Intel VMX Architecture Backend
 * File: hypervisor/arch/x86_64/vmx/vmx_arch.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VMX implementation of the unified arch_ops interface.
 *
 * This module adapts the VMX-specific code (vmx_init.c, vmx_ops.c, vmcs.c,
 * ept.c) to the architecture-agnostic interface used by the hypervisor core.
 * ===========================================================================
 */

#include <quantavirt/arch_ops.h>
#include <boot/page_alloc.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/types.h>

/* ===========================================================================
 * External VMX Functions
 * ===========================================================================
 */

/* From vmx_init.c */
extern int vmx_init(void);
extern void vmx_shutdown(void);
extern bool vmx_is_supported(void);
extern bool vmx_is_enabled(void);
extern int vmx_cpu_init(void);
extern void vmx_cpu_shutdown(void);

/* From vmx_ops.c */
extern int vmx_vcpu_run(void *vcpu);
extern int vmx_handle_exit(void *vcpu);
extern void vmx_inject_interrupt(void *vcpu, uint8_t vector);
extern void vmx_inject_exception(void *vcpu, uint8_t vector, uint32_t error,
                                 bool has_error);
extern void vmx_inject_nmi(void *vcpu);

/* From vmcs.c */
extern void *vmx_vmcs_alloc(void);
extern void vmx_vmcs_free(void *vmcs);
extern int vmx_vmcs_init(void *vmcs, uint64_t boot_ip);
extern uint64_t vmx_vmcs_read(void *vmcs, uint32_t field);
extern void vmx_vmcs_write(void *vmcs, uint32_t field, uint64_t value);

/* From ept.c */
extern int ept_init(void);
extern int ept_create_context(void *vm);
extern void ept_destroy_context(void *ctx);
extern int ept_map_page(void *ctx, uint64_t gpa, uint64_t hpa, uint64_t flags);
extern int ept_unmap_page(void *ctx, uint64_t gpa);
extern void ept_invept_all(void);

/* ===========================================================================
 * VMX vCPU Structure (Architecture-Specific)
 * ===========================================================================
 */

typedef struct vmx_arch_vcpu {
    /* Parent vCPU pointer */
    struct vcpu *vcpu;

    /* VMCS */
    void *vmcs;
    uint64_t vmcs_pa;

    /* VPID */
    uint16_t vpid;

    /* State */
    bool launched;
    bool loaded;

    /* Guest GPRs (not in VMCS) */
    struct {
        uint64_t rax, rbx, rcx, rdx;
        uint64_t rsi, rdi, rbp;
        uint64_t r8, r9, r10, r11;
        uint64_t r12, r13, r14, r15;
    } gprs;

    /* Exit information */
    uint32_t exit_reason;
    uint64_t exit_qualification;
    uint64_t guest_physical_address;
    uint64_t guest_linear_address;
    uint32_t vm_exit_intr_info;
    uint32_t vm_exit_intr_error_code;

} vmx_arch_vcpu_t;

/* VPID allocation */
static uint16_t next_vpid = 1;

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

static int vmx_arch_init(void) {
    serial_print("[VMX-ARCH] Initializing VMX backend...\n");

    /* Initialize EPT first */
    int ret = ept_init();
    if (ret < 0) {
        serial_print(
            "[VMX-ARCH] WARNING: EPT init failed, continuing without EPT\n");
        /* EPT is optional for some basic testing */
    }

    /* Initialize VMX */
    ret = vmx_init();
    if (ret < 0) {
        serial_print("[VMX-ARCH] VMX init failed\n");
        return ret;
    }

    serial_print("[VMX-ARCH] VMX backend initialized\n");
    return 0;
}

static void vmx_arch_shutdown(void) {
    serial_print("[VMX-ARCH] Shutting down VMX backend...\n");
    vmx_shutdown();
}

static bool vmx_arch_is_supported(void) { return vmx_is_supported(); }

static bool vmx_arch_is_enabled(void) { return vmx_is_enabled(); }

static int vmx_arch_cpu_init(void) { return vmx_cpu_init(); }

static void vmx_arch_cpu_shutdown(void) { vmx_cpu_shutdown(); }

/* ===========================================================================
 * vCPU Lifecycle
 * ===========================================================================
 */

static struct arch_vcpu *vmx_arch_vcpu_create(struct vcpu *vcpu) {
    vmx_arch_vcpu_t *vmx_vcpu;

    serial_print("[VMX-ARCH] Creating VMX vCPU...\n");

    /* Allocate vCPU structure */
    vmx_vcpu = (vmx_arch_vcpu_t *)page_alloc_zero();
    if (!vmx_vcpu) {
        serial_print("[VMX-ARCH] Failed to allocate vCPU\n");
        return NULL;
    }

    vmx_vcpu->vcpu = vcpu;

    /* Allocate VMCS */
    vmx_vcpu->vmcs = vmx_vmcs_alloc();
    if (!vmx_vcpu->vmcs) {
        serial_print("[VMX-ARCH] Failed to allocate VMCS\n");
        page_free(vmx_vcpu);
        return NULL;
    }
    vmx_vcpu->vmcs_pa = (uint64_t)vmx_vcpu->vmcs;

    /* Allocate VPID */
    vmx_vcpu->vpid = next_vpid++;
    if (next_vpid == 0)
        next_vpid = 1; /* Wrap around, skip 0 */

    vmx_vcpu->launched = false;
    vmx_vcpu->loaded = false;

    serial_print("[VMX-ARCH] Created VMX vCPU, VPID=");
    serial_print_hex(vmx_vcpu->vpid);
    serial_print("\n");

    return (struct arch_vcpu *)vmx_vcpu;
}

static void vmx_arch_vcpu_destroy(struct arch_vcpu *arch_vcpu) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;

    if (!vmx_vcpu) {
        return;
    }

    serial_print("[VMX-ARCH] Destroying VMX vCPU\n");

    /* Free VMCS */
    if (vmx_vcpu->vmcs) {
        vmx_vmcs_free(vmx_vcpu->vmcs);
    }

    /* Free structure */
    page_free(vmx_vcpu);
}

static int vmx_arch_vcpu_reset(struct arch_vcpu *arch_vcpu, uint64_t boot_ip) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;

    if (!vmx_vcpu || !vmx_vcpu->vmcs) {
        return -1;
    }

    serial_print("[VMX-ARCH] Resetting VMX vCPU to IP=");
    serial_print_hex(boot_ip);
    serial_print("\n");

    /* Initialize VMCS with boot IP */
    int ret = vmx_vmcs_init(vmx_vcpu->vmcs, boot_ip);
    if (ret < 0) {
        serial_print("[VMX-ARCH] VMCS init failed\n");
        return ret;
    }

    /* Clear GPRs */
    memset(&vmx_vcpu->gprs, 0, sizeof(vmx_vcpu->gprs));

    /* Reset launch state */
    vmx_vcpu->launched = false;

    return 0;
}

static int vmx_arch_vcpu_load(struct arch_vcpu *arch_vcpu) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;

    if (!vmx_vcpu) {
        return -1;
    }

    /* VMPTRLD - make this VMCS current */
    __asm__ __volatile__("vmptrld %0"
                         :
                         : "m"(vmx_vcpu->vmcs_pa)
                         : "cc", "memory");

    vmx_vcpu->loaded = true;
    return 0;
}

static void vmx_arch_vcpu_put(struct arch_vcpu *arch_vcpu) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;

    if (!vmx_vcpu) {
        return;
    }

    /* VMCLEAR - clear launched state and synchronize data */
    if (vmx_vcpu->loaded) {
        __asm__ __volatile__("vmclear %0"
                             :
                             : "m"(vmx_vcpu->vmcs_pa)
                             : "cc", "memory");
        vmx_vcpu->loaded = false;
        vmx_vcpu->launched = false;
    }
}

/* ===========================================================================
 * vCPU Execution
 * ===========================================================================
 */

/* VMCS field encodings */
#define VMCS_GUEST_RIP 0x681E
#define VMCS_GUEST_RSP 0x681C
#define VMCS_GUEST_RFLAGS 0x6820
#define VMCS_EXIT_REASON 0x4402
#define VMCS_EXIT_QUALIFICATION 0x6400
#define VMCS_GUEST_PHYSICAL_ADDR 0x2400
#define VMCS_GUEST_LINEAR_ADDR 0x640A
#define VMCS_VM_EXIT_INTR_INFO 0x4404
#define VMCS_VM_EXIT_INTR_ERROR 0x4406
#define VMCS_VM_INSTRUCTION_ERROR 0x4400
#define VMCS_ENTRY_INTR_INFO 0x4016
#define VMCS_ENTRY_EXCEPTION_ERROR 0x4018
#define VMCS_GUEST_INTERRUPTIBILITY 0x4824

/* VMX exit reasons */
#define VMX_EXIT_EXCEPTION_NMI 0
#define VMX_EXIT_EXTERNAL_INT 1
#define VMX_EXIT_TRIPLE_FAULT 2
#define VMX_EXIT_INIT 3
#define VMX_EXIT_SIPI 4
#define VMX_EXIT_IO_SMI 5
#define VMX_EXIT_OTHER_SMI 6
#define VMX_EXIT_INT_WINDOW 7
#define VMX_EXIT_NMI_WINDOW 8
#define VMX_EXIT_TASK_SWITCH 9
#define VMX_EXIT_CPUID 10
#define VMX_EXIT_HLT 12
#define VMX_EXIT_INVD 13
#define VMX_EXIT_INVLPG 14
#define VMX_EXIT_RDPMC 15
#define VMX_EXIT_RDTSC 16
#define VMX_EXIT_VMCALL 18
#define VMX_EXIT_VMCLEAR 19
#define VMX_EXIT_VMLAUNCH 20
#define VMX_EXIT_VMPTRLD 21
#define VMX_EXIT_VMPTRST 22
#define VMX_EXIT_VMREAD 23
#define VMX_EXIT_VMRESUME 24
#define VMX_EXIT_VMWRITE 25
#define VMX_EXIT_VMXOFF 26
#define VMX_EXIT_VMXON 27
#define VMX_EXIT_CR_ACCESS 28
#define VMX_EXIT_DR_ACCESS 29
#define VMX_EXIT_IO_INSTR 30
#define VMX_EXIT_RDMSR 31
#define VMX_EXIT_WRMSR 32
#define VMX_EXIT_ENTRY_FAIL_GUEST 33
#define VMX_EXIT_ENTRY_FAIL_MSR 34
#define VMX_EXIT_MWAIT 36
#define VMX_EXIT_MONITOR 39
#define VMX_EXIT_PAUSE 40
#define VMX_EXIT_ENTRY_FAIL_MC 41
#define VMX_EXIT_EPT_VIOLATION 48
#define VMX_EXIT_EPT_MISCONFIG 49
#define VMX_EXIT_PREEMPTION_TIMER 52
#define VMX_EXIT_WBINVD 54
#define VMX_EXIT_XSETBV 55

static inline uint64_t __vmread(uint32_t field) {
    uint64_t value;
    __asm__ __volatile__("vmread %1, %0"
                         : "=r"(value)
                         : "r"((uint64_t)field)
                         : "cc");
    return value;
}

static inline void __vmwrite(uint32_t field, uint64_t value) {
    __asm__ __volatile__("vmwrite %1, %0"
                         :
                         : "r"((uint64_t)field), "r"(value)
                         : "cc");
}

/**
 * Convert VMX exit reason to unified exit reason
 */
static unified_exit_reason_t vmx_to_unified_exit(uint32_t vmx_reason) {
    switch (vmx_reason & 0xFFFF) {
    case VMX_EXIT_HLT:
        return EXIT_REASON_HLT;
    case VMX_EXIT_TRIPLE_FAULT:
        return EXIT_REASON_TRIPLE_FAULT;
    case VMX_EXIT_CPUID:
        return EXIT_REASON_CPUID;
    case VMX_EXIT_RDMSR:
        return EXIT_REASON_RDMSR;
    case VMX_EXIT_WRMSR:
        return EXIT_REASON_WRMSR;
    case VMX_EXIT_CR_ACCESS:
        return EXIT_REASON_CR_ACCESS;
    case VMX_EXIT_DR_ACCESS:
        return EXIT_REASON_DR_ACCESS;
    case VMX_EXIT_IO_INSTR:
        return EXIT_REASON_IO;
    case VMX_EXIT_EXCEPTION_NMI:
        return EXIT_REASON_EXCEPTION;
    case VMX_EXIT_EXTERNAL_INT:
        return EXIT_REASON_EXTERNAL_INT;
    case VMX_EXIT_INT_WINDOW:
        return EXIT_REASON_INTERRUPT_WINDOW;
    case VMX_EXIT_EPT_VIOLATION:
        return EXIT_REASON_EPT_VIOLATION;
    case VMX_EXIT_EPT_MISCONFIG:
        return EXIT_REASON_MMIO;
    case VMX_EXIT_VMCALL:
        return EXIT_REASON_VMCALL;
    case VMX_EXIT_PREEMPTION_TIMER:
        return EXIT_REASON_PREEMPTION_TIMER;
    case VMX_EXIT_TASK_SWITCH:
        return EXIT_REASON_TASK_SWITCH;
    case VMX_EXIT_PAUSE:
        return EXIT_REASON_PAUSE;
    case VMX_EXIT_ENTRY_FAIL_GUEST:
        return EXIT_REASON_INVALID_STATE;
    case VMX_EXIT_ENTRY_FAIL_MSR:
        return EXIT_REASON_INVALID_STATE;
    default:
        return EXIT_REASON_INTERNAL_ERROR;
    }
}

static int vmx_arch_vcpu_run(struct arch_vcpu *arch_vcpu, exit_info_t *exit) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;
    int result;
    uint64_t *gprs;

    if (!vmx_vcpu || !vmx_vcpu->loaded) {
        return -1;
    }

    gprs = (uint64_t *)&vmx_vcpu->gprs;

    /* VM entry */
    if (!vmx_vcpu->launched) {
        /* First entry - VMLAUNCH */
        __asm__ __volatile__(
            /* Save callee-saved registers */
            "push %%rbx\n\t"
            "push %%rbp\n\t"
            "push %%r12\n\t"
            "push %%r13\n\t"
            "push %%r14\n\t"
            "push %%r15\n\t"

            /* Load guest GPRs */
            "mov %[gprs], %%r15\n\t"
            "mov 0(%%r15), %%rax\n\t"
            "mov 8(%%r15), %%rbx\n\t"
            "mov 16(%%r15), %%rcx\n\t"
            "mov 24(%%r15), %%rdx\n\t"
            "mov 32(%%r15), %%rsi\n\t"
            "mov 40(%%r15), %%rdi\n\t"
            "mov 48(%%r15), %%rbp\n\t"
            "mov 56(%%r15), %%r8\n\t"
            "mov 64(%%r15), %%r9\n\t"
            "mov 72(%%r15), %%r10\n\t"
            "mov 80(%%r15), %%r11\n\t"
            "mov 88(%%r15), %%r12\n\t"
            "mov 96(%%r15), %%r13\n\t"
            "mov 104(%%r15), %%r14\n\t"
            "push %[gprs]\n\t" /* Save gprs pointer */
            "mov 112(%%r15), %%r15\n\t"

            "vmlaunch\n\t"

            /* If we get here, VMLAUNCH failed */
            "jbe 1f\n\t"
            "mov $0, %[result]\n\t"
            "jmp 2f\n\t"
            "1:\n\t"
            "mov $-1, %[result]\n\t"
            "2:\n\t"

            /* VM exit path - save guest GPRs */
            "pop %%r15\n\t" /* Restore gprs pointer */
            "push %%rax\n\t"
            "mov %%r15, %%rax\n\t" /* rax = gprs pointer */
            "pop 0(%%rax)\n\t"     /* Save guest RAX */
            "mov %%rbx, 8(%%rax)\n\t"
            "mov %%rcx, 16(%%rax)\n\t"
            "mov %%rdx, 24(%%rax)\n\t"
            "mov %%rsi, 32(%%rax)\n\t"
            "mov %%rdi, 40(%%rax)\n\t"
            "mov %%rbp, 48(%%rax)\n\t"
            "mov %%r8, 56(%%rax)\n\t"
            "mov %%r9, 64(%%rax)\n\t"
            "mov %%r10, 72(%%rax)\n\t"
            "mov %%r11, 80(%%rax)\n\t"
            "mov %%r12, 88(%%rax)\n\t"
            "mov %%r13, 96(%%rax)\n\t"
            "mov %%r14, 104(%%rax)\n\t"

            /* Restore callee-saved */
            "pop %%r15\n\t"
            "pop %%r14\n\t"
            "pop %%r13\n\t"
            "pop %%r12\n\t"
            "pop %%rbp\n\t"
            "pop %%rbx\n\t"

            : [result] "=r"(result)
            : [gprs] "r"(gprs)
            : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
              "memory", "cc");

        if (result == 0) {
            vmx_vcpu->launched = true;
        }
    } else {
        /* Subsequent entries - VMRESUME */
        __asm__ __volatile__("push %%rbx\n\t"
                             "push %%rbp\n\t"
                             "push %%r12\n\t"
                             "push %%r13\n\t"
                             "push %%r14\n\t"
                             "push %%r15\n\t"

                             "mov %[gprs], %%r15\n\t"
                             "mov 0(%%r15), %%rax\n\t"
                             "mov 8(%%r15), %%rbx\n\t"
                             "mov 16(%%r15), %%rcx\n\t"
                             "mov 24(%%r15), %%rdx\n\t"
                             "mov 32(%%r15), %%rsi\n\t"
                             "mov 40(%%r15), %%rdi\n\t"
                             "mov 48(%%r15), %%rbp\n\t"
                             "mov 56(%%r15), %%r8\n\t"
                             "mov 64(%%r15), %%r9\n\t"
                             "mov 72(%%r15), %%r10\n\t"
                             "mov 80(%%r15), %%r11\n\t"
                             "mov 88(%%r15), %%r12\n\t"
                             "mov 96(%%r15), %%r13\n\t"
                             "mov 104(%%r15), %%r14\n\t"
                             "push %[gprs]\n\t"
                             "mov 112(%%r15), %%r15\n\t"

                             "vmresume\n\t"

                             "jbe 1f\n\t"
                             "mov $0, %[result]\n\t"
                             "jmp 2f\n\t"
                             "1:\n\t"
                             "mov $-1, %[result]\n\t"
                             "2:\n\t"

                             "pop %%r15\n\t"
                             "push %%rax\n\t"
                             "mov %%r15, %%rax\n\t"
                             "pop 0(%%rax)\n\t"
                             "mov %%rbx, 8(%%rax)\n\t"
                             "mov %%rcx, 16(%%rax)\n\t"
                             "mov %%rdx, 24(%%rax)\n\t"
                             "mov %%rsi, 32(%%rax)\n\t"
                             "mov %%rdi, 40(%%rax)\n\t"
                             "mov %%rbp, 48(%%rax)\n\t"
                             "mov %%r8, 56(%%rax)\n\t"
                             "mov %%r9, 64(%%rax)\n\t"
                             "mov %%r10, 72(%%rax)\n\t"
                             "mov %%r11, 80(%%rax)\n\t"
                             "mov %%r12, 88(%%rax)\n\t"
                             "mov %%r13, 96(%%rax)\n\t"
                             "mov %%r14, 104(%%rax)\n\t"

                             "pop %%r15\n\t"
                             "pop %%r14\n\t"
                             "pop %%r13\n\t"
                             "pop %%r12\n\t"
                             "pop %%rbp\n\t"
                             "pop %%rbx\n\t"

                             : [result] "=r"(result)
                             : [gprs] "r"(gprs)
                             : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9",
                               "r10", "r11", "memory", "cc");
    }

    if (result < 0) {
        serial_print("[VMX-ARCH] VM entry failed\n");
        return -1;
    }

    /* Read exit information */
    vmx_vcpu->exit_reason = (uint32_t)__vmread(VMCS_EXIT_REASON);
    vmx_vcpu->exit_qualification = __vmread(VMCS_EXIT_QUALIFICATION);
    vmx_vcpu->guest_physical_address = __vmread(VMCS_GUEST_PHYSICAL_ADDR);
    vmx_vcpu->guest_linear_address = __vmread(VMCS_GUEST_LINEAR_ADDR);
    vmx_vcpu->vm_exit_intr_info = (uint32_t)__vmread(VMCS_VM_EXIT_INTR_INFO);
    vmx_vcpu->vm_exit_intr_error_code =
        (uint32_t)__vmread(VMCS_VM_EXIT_INTR_ERROR);

    /* Fill unified exit structure */
    if (exit) {
        exit->reason = vmx_to_unified_exit(vmx_vcpu->exit_reason);
        exit->qualification = vmx_vcpu->exit_qualification;
        exit->info2 = vmx_vcpu->exit_reason;
        exit->guest_pa = vmx_vcpu->guest_physical_address;
        exit->guest_va = vmx_vcpu->guest_linear_address;
        exit->interrupt_info = vmx_vcpu->vm_exit_intr_info;
        exit->error_code = vmx_vcpu->vm_exit_intr_error_code;
        exit->vector = vmx_vcpu->vm_exit_intr_info & 0xFF;
        exit->has_error_code = (vmx_vcpu->vm_exit_intr_info & (1 << 11)) != 0;
    }

    return 0;
}

static int vmx_arch_vcpu_handle_exit(struct arch_vcpu *arch_vcpu,
                                     exit_info_t *exit) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;
    uint64_t rip;
    uint32_t instr_len;

    if (!vmx_vcpu || !exit) {
        return -1;
    }

    /* Get instruction length for advancing RIP */
    instr_len = (uint32_t)__vmread(0x440C); /* VM_EXIT_INSTRUCTION_LEN */

    switch (exit->reason) {
    case EXIT_REASON_HLT:
        /* Advance past HLT instruction */
        rip = __vmread(VMCS_GUEST_RIP);
        __vmwrite(VMCS_GUEST_RIP, rip + instr_len);
        return 1; /* Halt */

    case EXIT_REASON_CPUID:
        /* Handle CPUID emulation */
        {
            uint32_t eax, ebx, ecx, edx;
            uint32_t leaf = (uint32_t)vmx_vcpu->gprs.rax;
            uint32_t subleaf = (uint32_t)vmx_vcpu->gprs.rcx;

            __asm__ __volatile__("cpuid"
                                 : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                                 : "a"(leaf), "c"(subleaf));

            /* Return CPUID results */
            vmx_vcpu->gprs.rax = eax;
            vmx_vcpu->gprs.rbx = ebx;
            vmx_vcpu->gprs.rcx = ecx;
            vmx_vcpu->gprs.rdx = edx;

            /* Advance RIP */
            rip = __vmread(VMCS_GUEST_RIP);
            __vmwrite(VMCS_GUEST_RIP, rip + instr_len);
        }
        return 0;

    case EXIT_REASON_VMCALL:
        /* Handle hypercall */
        rip = __vmread(VMCS_GUEST_RIP);
        __vmwrite(VMCS_GUEST_RIP, rip + instr_len);
        return 0;

    case EXIT_REASON_TRIPLE_FAULT:
    case EXIT_REASON_SHUTDOWN:
        return 1; /* Halt */

    case EXIT_REASON_INVALID_STATE:
        serial_print("[VMX-ARCH] Invalid guest state\n");
        return -1;

    default:
        /* Let higher layer handle */
        return 0;
    }
}

static void vmx_arch_vcpu_kick(struct arch_vcpu *arch_vcpu) {
    /* For VMX, we would send an IPI to force VM exit */
    /* For single-CPU testing, this is a no-op */
    (void)arch_vcpu;
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

static void vmx_arch_vcpu_get_regs(struct arch_vcpu *arch_vcpu,
                                   guest_regs_t *regs) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;

    if (!vmx_vcpu || !regs) {
        return;
    }

    /* GPRs from our storage */
    regs->rax = vmx_vcpu->gprs.rax;
    regs->rbx = vmx_vcpu->gprs.rbx;
    regs->rcx = vmx_vcpu->gprs.rcx;
    regs->rdx = vmx_vcpu->gprs.rdx;
    regs->rsi = vmx_vcpu->gprs.rsi;
    regs->rdi = vmx_vcpu->gprs.rdi;
    regs->rbp = vmx_vcpu->gprs.rbp;
    regs->r8 = vmx_vcpu->gprs.r8;
    regs->r9 = vmx_vcpu->gprs.r9;
    regs->r10 = vmx_vcpu->gprs.r10;
    regs->r11 = vmx_vcpu->gprs.r11;
    regs->r12 = vmx_vcpu->gprs.r12;
    regs->r13 = vmx_vcpu->gprs.r13;
    regs->r14 = vmx_vcpu->gprs.r14;
    regs->r15 = vmx_vcpu->gprs.r15;

    /* From VMCS */
    if (vmx_vcpu->loaded) {
        regs->rip = __vmread(VMCS_GUEST_RIP);
        regs->rsp = __vmread(VMCS_GUEST_RSP);
        regs->rflags = __vmread(VMCS_GUEST_RFLAGS);
    }
}

static void vmx_arch_vcpu_set_regs(struct arch_vcpu *arch_vcpu,
                                   const guest_regs_t *regs) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;

    if (!vmx_vcpu || !regs) {
        return;
    }

    vmx_vcpu->gprs.rax = regs->rax;
    vmx_vcpu->gprs.rbx = regs->rbx;
    vmx_vcpu->gprs.rcx = regs->rcx;
    vmx_vcpu->gprs.rdx = regs->rdx;
    vmx_vcpu->gprs.rsi = regs->rsi;
    vmx_vcpu->gprs.rdi = regs->rdi;
    vmx_vcpu->gprs.rbp = regs->rbp;
    vmx_vcpu->gprs.r8 = regs->r8;
    vmx_vcpu->gprs.r9 = regs->r9;
    vmx_vcpu->gprs.r10 = regs->r10;
    vmx_vcpu->gprs.r11 = regs->r11;
    vmx_vcpu->gprs.r12 = regs->r12;
    vmx_vcpu->gprs.r13 = regs->r13;
    vmx_vcpu->gprs.r14 = regs->r14;
    vmx_vcpu->gprs.r15 = regs->r15;

    if (vmx_vcpu->loaded) {
        __vmwrite(VMCS_GUEST_RIP, regs->rip);
        __vmwrite(VMCS_GUEST_RSP, regs->rsp);
        __vmwrite(VMCS_GUEST_RFLAGS, regs->rflags);
    }
}

/* ===========================================================================
 * Event Injection
 * ===========================================================================
 */

static int vmx_arch_inject_interrupt(struct arch_vcpu *arch_vcpu,
                                     uint8_t vector) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;
    uint32_t intr_info;

    if (!vmx_vcpu || !vmx_vcpu->loaded) {
        return -1;
    }

    /* Check if interrupts are enabled */
    uint32_t interruptibility = (uint32_t)__vmread(VMCS_GUEST_INTERRUPTIBILITY);
    uint64_t rflags = __vmread(VMCS_GUEST_RFLAGS);

    if ((interruptibility & 0x3) || !(rflags & (1 << 9))) {
        return -1; /* Blocked */
    }

    /* Build interrupt info */
    intr_info = vector | (0 << 8) | (1 << 31); /* External interrupt, valid */
    __vmwrite(VMCS_ENTRY_INTR_INFO, intr_info);

    return 0;
}

static int vmx_arch_inject_exception(struct arch_vcpu *arch_vcpu,
                                     uint8_t vector, uint32_t error_code,
                                     bool has_error) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;
    uint32_t intr_info;

    if (!vmx_vcpu || !vmx_vcpu->loaded) {
        return -1;
    }

    /* Build exception info */
    intr_info = vector | (3 << 8) | (1 << 31); /* Hardware exception, valid */

    if (has_error) {
        intr_info |= (1 << 11); /* Deliver error code */
        __vmwrite(VMCS_ENTRY_EXCEPTION_ERROR, error_code);
    }

    __vmwrite(VMCS_ENTRY_INTR_INFO, intr_info);

    return 0;
}

static int vmx_arch_inject_nmi(struct arch_vcpu *arch_vcpu) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;
    uint32_t intr_info;

    if (!vmx_vcpu || !vmx_vcpu->loaded) {
        return -1;
    }

    /* Check NMI blocking */
    uint32_t interruptibility = (uint32_t)__vmread(VMCS_GUEST_INTERRUPTIBILITY);
    if (interruptibility & (1 << 3)) {
        return -1; /* NMI blocked */
    }

    /* Build NMI info */
    intr_info = 2 | (2 << 8) | (1 << 31); /* NMI, valid */
    __vmwrite(VMCS_ENTRY_INTR_INFO, intr_info);

    return 0;
}

static bool vmx_arch_interrupts_enabled(struct arch_vcpu *arch_vcpu) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;

    if (!vmx_vcpu || !vmx_vcpu->loaded) {
        return false;
    }

    uint32_t interruptibility = (uint32_t)__vmread(VMCS_GUEST_INTERRUPTIBILITY);
    uint64_t rflags = __vmread(VMCS_GUEST_RFLAGS);

    return !(interruptibility & 0x3) && (rflags & (1 << 9));
}

/* ===========================================================================
 * Memory Virtualization
 * ===========================================================================
 */

static int vmx_arch_mmu_init(struct vm *vm) { return ept_create_context(vm); }

static void vmx_arch_mmu_destroy(struct vm *vm) {
    /* TODO: Get EPT context from vm and destroy */
}

static int vmx_arch_mmu_map(struct vm *vm, uint64_t gpa, uint64_t hpa,
                            uint64_t size, uint32_t perm, mem_type_t mem_type) {
    uint64_t ept_flags = 0;

    if (perm & MEM_PERM_READ)
        ept_flags |= 0x1;
    if (perm & MEM_PERM_WRITE)
        ept_flags |= 0x2;
    if (perm & MEM_PERM_EXEC)
        ept_flags |= 0x4;

    /* Add memory type */
    ept_flags |= ((uint64_t)mem_type << 3);

    /* Map each page */
    for (uint64_t offset = 0; offset < size; offset += 4096) {
        int ret = ept_map_page(vm, gpa + offset, hpa + offset, ept_flags);
        if (ret < 0) {
            return ret;
        }
    }

    return 0;
}

static void vmx_arch_mmu_flush(struct vm *vm) { ept_invept_all(); }

/* ===========================================================================
 * Feature Queries
 * ===========================================================================
 */

static bool vmx_arch_nested_supported(void) {
    /* Check IA32_VMX_PROCBASED_CTLS2.VMCS shadowing */
    return false; /* Not implemented yet */
}

static bool vmx_arch_vpid_supported(void) {
    return true; /* Most modern CPUs support VPID */
}

static bool vmx_arch_large_pages_supported(page_size_t size) {
    /* Check EPT capabilities */
    return size == PAGE_SIZE_2M; /* 2MB supported, 1GB varies */
}

static bool vmx_arch_unrestricted_guest_supported(void) {
    /* Check IA32_VMX_PROCBASED_CTLS2 */
    return true; /* Most modern CPUs support this */
}

/* ===========================================================================
 * Debug Support
 * ===========================================================================
 */

static void vmx_arch_vcpu_dump(struct arch_vcpu *arch_vcpu) {
    vmx_arch_vcpu_t *vmx_vcpu = (vmx_arch_vcpu_t *)arch_vcpu;

    if (!vmx_vcpu) {
        return;
    }

    serial_print("[VMX-ARCH] vCPU dump:\n");
    serial_print("  VPID: ");
    serial_print_hex(vmx_vcpu->vpid);
    serial_print("\n  Launched: ");
    serial_print(vmx_vcpu->launched ? "Yes" : "No");
    serial_print("\n  Last exit: ");
    serial_print_hex(vmx_vcpu->exit_reason);
    serial_print("\n");
}

/* ===========================================================================
 * VMX Architecture Operations Structure
 * ===========================================================================
 */

const arch_ops_t vmx_arch_ops = {
    .name = "Intel VMX",
    .type = ARCH_VMX,

    /* Initialization */
    .init = vmx_arch_init,
    .shutdown = vmx_arch_shutdown,
    .is_supported = vmx_arch_is_supported,
    .is_enabled = vmx_arch_is_enabled,

    /* Per-CPU */
    .cpu_init = vmx_arch_cpu_init,
    .cpu_shutdown = vmx_arch_cpu_shutdown,

    /* vCPU Lifecycle */
    .vcpu_create = vmx_arch_vcpu_create,
    .vcpu_destroy = vmx_arch_vcpu_destroy,
    .vcpu_reset = vmx_arch_vcpu_reset,
    .vcpu_load = vmx_arch_vcpu_load,
    .vcpu_put = vmx_arch_vcpu_put,

    /* vCPU Execution */
    .vcpu_run = vmx_arch_vcpu_run,
    .vcpu_handle_exit = vmx_arch_vcpu_handle_exit,
    .vcpu_kick = vmx_arch_vcpu_kick,

    /* Register Access */
    .vcpu_get_regs = vmx_arch_vcpu_get_regs,
    .vcpu_set_regs = vmx_arch_vcpu_set_regs,

    /* Event Injection */
    .inject_interrupt = vmx_arch_inject_interrupt,
    .inject_exception = vmx_arch_inject_exception,
    .inject_nmi = vmx_arch_inject_nmi,
    .interrupts_enabled = vmx_arch_interrupts_enabled,

    /* Memory */
    .mmu_init = vmx_arch_mmu_init,
    .mmu_destroy = vmx_arch_mmu_destroy,
    .mmu_map = vmx_arch_mmu_map,
    .mmu_flush = vmx_arch_mmu_flush,

    /* Features */
    .nested_supported = vmx_arch_nested_supported,
    .vpid_supported = vmx_arch_vpid_supported,
    .large_pages_supported = vmx_arch_large_pages_supported,
    .unrestricted_guest_supported = vmx_arch_unrestricted_guest_supported,

    /* Debug */
    .vcpu_dump = vmx_arch_vcpu_dump,
};