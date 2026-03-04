/* ===========================================================================
 * QuantaVirt Hypervisor - AMD SVM Architecture Backend
 * File: hypervisor/arch/x86_64/svm/svm_arch.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * SVM implementation of the unified arch_ops interface.
 *
 * This module adapts the SVM-specific code (svm_init.c, svm_ops.c, vmcb.c,
 * npt.c) to the architecture-agnostic interface used by the hypervisor core.
 * ===========================================================================
 */

#include <quantavirt/arch_ops.h>
#include <boot/page_alloc.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/types.h>

/* ===========================================================================
 * External SVM Functions
 * ===========================================================================
 */

/* From svm_init.c */
extern int svm_init(void);
extern void svm_shutdown(void);
extern bool svm_is_supported(void);
extern bool svm_is_enabled(void);
extern int svm_cpu_init(void);
extern void svm_cpu_shutdown(void);

/* From svm_ops.c */
extern int svm_vcpu_run(void *vcpu);
extern int svm_handle_exit(void *vcpu);

/* From vmcb.c */
extern void *svm_vmcb_alloc(void);
extern void svm_vmcb_free(void *vmcb);
extern int svm_vmcb_init(void *vmcb, uint64_t boot_ip);

/* From npt.c */
extern int npt_init(void);
extern int npt_create_context(void *vm);
extern void npt_destroy_context(void *ctx);
extern int npt_map_page(void *ctx, uint64_t gpa, uint64_t hpa, uint64_t flags);
extern void npt_flush_all(void);

/* ===========================================================================
 * SVM vCPU Structure (Architecture-Specific)
 * ===========================================================================
 */

/* VMCB offsets (from AMD manual) */
#define VMCB_CTRL_INTERCEPTS_CR_RD 0x000
#define VMCB_CTRL_INTERCEPTS_CR_WR 0x002
#define VMCB_CTRL_INTERCEPTS_DR_RD 0x004
#define VMCB_CTRL_INTERCEPTS_DR_WR 0x006
#define VMCB_CTRL_INTERCEPTS_EXCEPTION 0x008
#define VMCB_CTRL_INTERCEPTS_1 0x00C
#define VMCB_CTRL_INTERCEPTS_2 0x010
#define VMCB_CTRL_PAUSE_FILTER_COUNT 0x03C
#define VMCB_CTRL_PAUSE_FILTER_THRESH 0x03E
#define VMCB_CTRL_IOPM_BASE_PA 0x040
#define VMCB_CTRL_MSRPM_BASE_PA 0x048
#define VMCB_CTRL_TSC_OFFSET 0x050
#define VMCB_CTRL_GUEST_ASID 0x058
#define VMCB_CTRL_TLB_CONTROL 0x05C
#define VMCB_CTRL_V_IRQ 0x060
#define VMCB_CTRL_INTR_SHADOW 0x068
#define VMCB_CTRL_EXIT_CODE 0x070
#define VMCB_CTRL_EXIT_INFO_1 0x078
#define VMCB_CTRL_EXIT_INFO_2 0x080
#define VMCB_CTRL_EXIT_INT_INFO 0x088
#define VMCB_CTRL_NP_ENABLE 0x090
#define VMCB_CTRL_AVIC_APIC_BAR 0x098
#define VMCB_CTRL_NCR3 0x0B0
#define VMCB_CTRL_EVENT_INJ 0x0A8
#define VMCB_CTRL_N_CR3 0x0B0
#define VMCB_CTRL_LBR_VIRT_ENABLE 0x0B8
#define VMCB_CTRL_VMCB_CLEAN 0x0C0
#define VMCB_CTRL_NRIP 0x0C8

/* Guest state area offsets */
#define VMCB_SAVE_ES_SEL 0x400
#define VMCB_SAVE_CS_SEL 0x410
#define VMCB_SAVE_SS_SEL 0x420
#define VMCB_SAVE_DS_SEL 0x430
#define VMCB_SAVE_FS_SEL 0x440
#define VMCB_SAVE_GS_SEL 0x450
#define VMCB_SAVE_GDTR_SEL 0x460
#define VMCB_SAVE_LDTR_SEL 0x470
#define VMCB_SAVE_IDTR_SEL 0x480
#define VMCB_SAVE_TR_SEL 0x490
#define VMCB_SAVE_CPL 0x4CB
#define VMCB_SAVE_EFER 0x4D0
#define VMCB_SAVE_CR4 0x548
#define VMCB_SAVE_CR3 0x550
#define VMCB_SAVE_CR0 0x558
#define VMCB_SAVE_DR7 0x560
#define VMCB_SAVE_DR6 0x568
#define VMCB_SAVE_RFLAGS 0x570
#define VMCB_SAVE_RIP 0x578
#define VMCB_SAVE_RSP 0x5D8
#define VMCB_SAVE_RAX 0x5F8

/* SVM exit codes */
#define SVM_EXIT_CR0_READ 0x000
#define SVM_EXIT_CR0_WRITE 0x010
#define SVM_EXIT_DR0_READ 0x020
#define SVM_EXIT_DR0_WRITE 0x030
#define SVM_EXIT_EXCP_BASE 0x040
#define SVM_EXIT_INTR 0x060
#define SVM_EXIT_NMI 0x061
#define SVM_EXIT_SMI 0x062
#define SVM_EXIT_INIT 0x063
#define SVM_EXIT_VINTR 0x064
#define SVM_EXIT_CR0_SEL_WRITE 0x065
#define SVM_EXIT_IDTR_READ 0x066
#define SVM_EXIT_GDTR_READ 0x067
#define SVM_EXIT_LDTR_READ 0x068
#define SVM_EXIT_TR_READ 0x069
#define SVM_EXIT_IDTR_WRITE 0x06A
#define SVM_EXIT_GDTR_WRITE 0x06B
#define SVM_EXIT_LDTR_WRITE 0x06C
#define SVM_EXIT_TR_WRITE 0x06D
#define SVM_EXIT_RDTSC 0x06E
#define SVM_EXIT_RDPMC 0x06F
#define SVM_EXIT_PUSHF 0x070
#define SVM_EXIT_POPF 0x071
#define SVM_EXIT_CPUID 0x072
#define SVM_EXIT_RSM 0x073
#define SVM_EXIT_IRET 0x074
#define SVM_EXIT_SWINT 0x075
#define SVM_EXIT_INVD 0x076
#define SVM_EXIT_PAUSE 0x077
#define SVM_EXIT_HLT 0x078
#define SVM_EXIT_INVLPG 0x079
#define SVM_EXIT_INVLPGA 0x07A
#define SVM_EXIT_IOIO 0x07B
#define SVM_EXIT_MSR 0x07C
#define SVM_EXIT_TASK_SWITCH 0x07D
#define SVM_EXIT_FERR_FREEZE 0x07E
#define SVM_EXIT_SHUTDOWN 0x07F
#define SVM_EXIT_VMRUN 0x080
#define SVM_EXIT_VMMCALL 0x081
#define SVM_EXIT_VMLOAD 0x082
#define SVM_EXIT_VMSAVE 0x083
#define SVM_EXIT_STGI 0x084
#define SVM_EXIT_CLGI 0x085
#define SVM_EXIT_SKINIT 0x086
#define SVM_EXIT_RDTSCP 0x087
#define SVM_EXIT_ICEBP 0x088
#define SVM_EXIT_WBINVD 0x089
#define SVM_EXIT_MONITOR 0x08A
#define SVM_EXIT_MWAIT 0x08B
#define SVM_EXIT_MWAIT_COND 0x08C
#define SVM_EXIT_XSETBV 0x08D
#define SVM_EXIT_NPF 0x400
#define SVM_EXIT_AVIC_INCP_IPI 0x401
#define SVM_EXIT_AVIC_NOACCEL 0x402

typedef struct svm_arch_vcpu {
    /* Parent vCPU pointer */
    struct vcpu *vcpu;

    /* VMCB */
    uint8_t *vmcb;    /* Virtual address */
    uint64_t vmcb_pa; /* Physical address */

    /* Host save area */
    uint8_t *host_save;
    uint64_t host_save_pa;

    /* ASID */
    uint32_t asid;

    /* State */
    bool initialized;

    /* Guest GPRs (not in VMCB except RAX) */
    struct {
        uint64_t rbx, rcx, rdx;
        uint64_t rsi, rdi, rbp;
        uint64_t r8, r9, r10, r11;
        uint64_t r12, r13, r14, r15;
    } gprs;

    /* Exit information (cached from VMCB) */
    uint64_t exit_code;
    uint64_t exit_info_1;
    uint64_t exit_info_2;
    uint64_t exit_int_info;

} svm_arch_vcpu_t;

/* ASID allocation */
static uint32_t next_asid = 1;
static uint32_t max_asid = 0;

/* ===========================================================================
 * VMCB Access Helpers
 * ===========================================================================
 */

static inline uint64_t vmcb_read64(uint8_t *vmcb, uint32_t offset) {
    return *(uint64_t *)(vmcb + offset);
}

static inline void vmcb_write64(uint8_t *vmcb, uint32_t offset,
                                uint64_t value) {
    *(uint64_t *)(vmcb + offset) = value;
}

static inline uint32_t vmcb_read32(uint8_t *vmcb, uint32_t offset) {
    return *(uint32_t *)(vmcb + offset);
}

static inline void vmcb_write32(uint8_t *vmcb, uint32_t offset,
                                uint32_t value) {
    *(uint32_t *)(vmcb + offset) = value;
}

static inline uint16_t vmcb_read16(uint8_t *vmcb, uint32_t offset) {
    return *(uint16_t *)(vmcb + offset);
}

static inline void vmcb_write16(uint8_t *vmcb, uint32_t offset,
                                uint16_t value) {
    *(uint16_t *)(vmcb + offset) = value;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

static int svm_arch_init(void) {
    uint32_t eax, ebx, ecx, edx;

    serial_print("[SVM-ARCH] Initializing SVM backend...\n");

    /* Get max ASID from CPUID */
    __asm__ __volatile__("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(0x8000000A));
    max_asid = ebx;

    serial_print("[SVM-ARCH] Max ASID: ");
    serial_print_hex(max_asid);
    serial_print("\n");

    /* Initialize NPT */
    int ret = npt_init();
    if (ret < 0) {
        serial_print("[SVM-ARCH] WARNING: NPT init failed\n");
    }

    /* Initialize SVM */
    ret = svm_init();
    if (ret < 0) {
        serial_print("[SVM-ARCH] SVM init failed\n");
        return ret;
    }

    serial_print("[SVM-ARCH] SVM backend initialized\n");
    return 0;
}

static void svm_arch_shutdown(void) {
    serial_print("[SVM-ARCH] Shutting down SVM backend...\n");
    svm_shutdown();
}

static bool svm_arch_is_supported(void) { return svm_is_supported(); }

static bool svm_arch_is_enabled(void) { return svm_is_enabled(); }

static int svm_arch_cpu_init(void) { return svm_cpu_init(); }

static void svm_arch_cpu_shutdown(void) { svm_cpu_shutdown(); }

/* ===========================================================================
 * vCPU Lifecycle
 * ===========================================================================
 */

static struct arch_vcpu *svm_arch_vcpu_create(struct vcpu *vcpu) {
    svm_arch_vcpu_t *svm_vcpu;

    serial_print("[SVM-ARCH] Creating SVM vCPU...\n");

    /* Allocate vCPU structure */
    svm_vcpu = (svm_arch_vcpu_t *)page_alloc_zero();
    if (!svm_vcpu) {
        serial_print("[SVM-ARCH] Failed to allocate vCPU\n");
        return NULL;
    }

    svm_vcpu->vcpu = vcpu;

    /* Allocate VMCB (must be 4KB aligned) */
    svm_vcpu->vmcb = (uint8_t *)page_alloc_zero();
    if (!svm_vcpu->vmcb) {
        serial_print("[SVM-ARCH] Failed to allocate VMCB\n");
        page_free(svm_vcpu);
        return NULL;
    }
    svm_vcpu->vmcb_pa = (uint64_t)svm_vcpu->vmcb;

    /* Allocate host save area (must be 4KB aligned) */
    svm_vcpu->host_save = (uint8_t *)page_alloc_zero();
    if (!svm_vcpu->host_save) {
        serial_print("[SVM-ARCH] Failed to allocate host save area\n");
        page_free(svm_vcpu->vmcb);
        page_free(svm_vcpu);
        return NULL;
    }
    svm_vcpu->host_save_pa = (uint64_t)svm_vcpu->host_save;

    /* Set host save area in VM_HSAVE_PA MSR */
    __asm__ __volatile__("wrmsr"
                         :
                         : "c"(0xC0010117), /* VM_HSAVE_PA */
                           "a"((uint32_t)svm_vcpu->host_save_pa),
                           "d"((uint32_t)(svm_vcpu->host_save_pa >> 32)));

    /* Allocate ASID */
    svm_vcpu->asid = next_asid++;
    if (next_asid > max_asid) {
        next_asid = 1;
    }

    serial_print("[SVM-ARCH] Created SVM vCPU, ASID=");
    serial_print_hex(svm_vcpu->asid);
    serial_print("\n");

    return (struct arch_vcpu *)svm_vcpu;
}

static void svm_arch_vcpu_destroy(struct arch_vcpu *arch_vcpu) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;

    if (!svm_vcpu) {
        return;
    }

    serial_print("[SVM-ARCH] Destroying SVM vCPU\n");

    if (svm_vcpu->host_save) {
        page_free(svm_vcpu->host_save);
    }

    if (svm_vcpu->vmcb) {
        page_free(svm_vcpu->vmcb);
    }

    page_free(svm_vcpu);
}

static int svm_arch_vcpu_reset(struct arch_vcpu *arch_vcpu, uint64_t boot_ip) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;

    if (!svm_vcpu || !svm_vcpu->vmcb) {
        return -1;
    }

    serial_print("[SVM-ARCH] Resetting SVM vCPU to IP=");
    serial_print_hex(boot_ip);
    serial_print("\n");

    /* Clear VMCB */
    memset(svm_vcpu->vmcb, 0, 4096);

    /* Set up control area */

    /* Intercept CR0/CR4 writes */
    vmcb_write16(svm_vcpu->vmcb, VMCB_CTRL_INTERCEPTS_CR_WR, 0x0011);

    /* Intercept: INTR, NMI, CPUID, HLT, INVD, INVLPG, IOIO, MSR, VMMCALL */
    uint32_t intercepts = (1 << 0) |  /* INTR */
                          (1 << 1) |  /* NMI */
                          (1 << 18) | /* CPUID */
                          (1 << 24) | /* HLT */
                          (1 << 22) | /* INVD */
                          (1 << 25) | /* INVLPGA */
                          (1 << 27) | /* IOIO */
                          (1 << 28) | /* MSR */
                          (1 << 1);   /* VMRUN in second intercept word? */
    vmcb_write32(svm_vcpu->vmcb, VMCB_CTRL_INTERCEPTS_1, intercepts);

    /* Intercept VMRUN, VMMCALL, VMLOAD, VMSAVE, STGI, CLGI */
    uint32_t intercepts2 = (1 << 0) | /* VMRUN */
                           (1 << 1) | /* VMMCALL */
                           (1 << 2) | /* VMLOAD */
                           (1 << 3) | /* VMSAVE */
                           (1 << 4) | /* STGI */
                           (1 << 5);  /* CLGI */
    vmcb_write32(svm_vcpu->vmcb, VMCB_CTRL_INTERCEPTS_2, intercepts2);

    /* Set ASID */
    vmcb_write32(svm_vcpu->vmcb, VMCB_CTRL_GUEST_ASID, svm_vcpu->asid);

    /* Set up guest state - real mode at boot_ip */

    /* Code segment: base=boot_ip & 0xFFFF0000, limit=0xFFFF */
    uint64_t cs_base = boot_ip & 0xFFFF0000;
    vmcb_write16(svm_vcpu->vmcb, VMCB_SAVE_CS_SEL, (uint16_t)(cs_base >> 4));
    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_CS_SEL + 8, cs_base);
    vmcb_write32(svm_vcpu->vmcb, VMCB_SAVE_CS_SEL + 4, 0xFFFF);
    vmcb_write16(svm_vcpu->vmcb, VMCB_SAVE_CS_SEL + 2, 0x009B);

    /* Data segments */
    vmcb_write16(svm_vcpu->vmcb, VMCB_SAVE_DS_SEL, 0);
    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_DS_SEL + 8, 0);
    vmcb_write32(svm_vcpu->vmcb, VMCB_SAVE_DS_SEL + 4, 0xFFFF);
    vmcb_write16(svm_vcpu->vmcb, VMCB_SAVE_DS_SEL + 2, 0x0093);

    vmcb_write16(svm_vcpu->vmcb, VMCB_SAVE_ES_SEL, 0);
    vmcb_write16(svm_vcpu->vmcb, VMCB_SAVE_SS_SEL, 0);
    vmcb_write16(svm_vcpu->vmcb, VMCB_SAVE_FS_SEL, 0);
    vmcb_write16(svm_vcpu->vmcb, VMCB_SAVE_GS_SEL, 0);

    /* RIP = offset within segment */
    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RIP, boot_ip & 0xFFFF);

    /* RSP = 0 */
    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RSP, 0);

    /* RFLAGS = 0x2 (reserved bit) */
    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RFLAGS, 0x2);

    /* CR0: PE=0 (real mode), ET=1 */
    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_CR0, 0x10);

    /* CR4: none */
    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_CR4, 0);

    /* EFER: SVME=1 */
    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_EFER, (1 << 12));

    /* Clear GPRs */
    memset(&svm_vcpu->gprs, 0, sizeof(svm_vcpu->gprs));

    svm_vcpu->initialized = true;

    return 0;
}

static int svm_arch_vcpu_load(struct arch_vcpu *arch_vcpu) {
    /* SVM doesn't need explicit load - VMRUN handles everything */
    (void)arch_vcpu;
    return 0;
}

static void svm_arch_vcpu_put(struct arch_vcpu *arch_vcpu) {
    /* SVM doesn't need explicit put - VMRUN handles everything */
    (void)arch_vcpu;
}

/* ===========================================================================
 * vCPU Execution
 * ===========================================================================
 */

/**
 * Convert SVM exit code to unified exit reason
 */
static unified_exit_reason_t svm_to_unified_exit(uint64_t svm_exit) {
    /* Handle exception exits */
    if (svm_exit >= SVM_EXIT_EXCP_BASE && svm_exit < SVM_EXIT_EXCP_BASE + 32) {
        return EXIT_REASON_EXCEPTION;
    }

    /* Handle CR accesses */
    if (svm_exit >= SVM_EXIT_CR0_READ && svm_exit < SVM_EXIT_CR0_READ + 16) {
        return EXIT_REASON_CR_ACCESS;
    }
    if (svm_exit >= SVM_EXIT_CR0_WRITE && svm_exit < SVM_EXIT_CR0_WRITE + 16) {
        return EXIT_REASON_CR_ACCESS;
    }

    /* Handle DR accesses */
    if (svm_exit >= SVM_EXIT_DR0_READ && svm_exit < SVM_EXIT_DR0_READ + 16) {
        return EXIT_REASON_DR_ACCESS;
    }
    if (svm_exit >= SVM_EXIT_DR0_WRITE && svm_exit < SVM_EXIT_DR0_WRITE + 16) {
        return EXIT_REASON_DR_ACCESS;
    }

    switch (svm_exit) {
    case SVM_EXIT_HLT:
        return EXIT_REASON_HLT;
    case SVM_EXIT_SHUTDOWN:
        return EXIT_REASON_SHUTDOWN;
    case SVM_EXIT_CPUID:
        return EXIT_REASON_CPUID;
    case SVM_EXIT_MSR:
        return EXIT_REASON_RDMSR; /* Exit info tells r/w */
    case SVM_EXIT_IOIO:
        return EXIT_REASON_IO;
    case SVM_EXIT_INTR:
        return EXIT_REASON_EXTERNAL_INT;
    case SVM_EXIT_NMI:
        return EXIT_REASON_NMI;
    case SVM_EXIT_VINTR:
        return EXIT_REASON_INTERRUPT_WINDOW;
    case SVM_EXIT_NPF:
        return EXIT_REASON_NPT_FAULT;
    case SVM_EXIT_VMMCALL:
        return EXIT_REASON_VMCALL;
    case SVM_EXIT_TASK_SWITCH:
        return EXIT_REASON_TASK_SWITCH;
    case SVM_EXIT_PAUSE:
        return EXIT_REASON_PAUSE;
    default:
        return EXIT_REASON_INTERNAL_ERROR;
    }
}

static int svm_arch_vcpu_run(struct arch_vcpu *arch_vcpu, exit_info_t *exit) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;

    if (!svm_vcpu || !svm_vcpu->vmcb) {
        return -1;
    }

    /* Execute VMRUN */
    __asm__ __volatile__(
        /* Save host GPRs */
        "push %%rbx\n\t"
        "push %%rcx\n\t"
        "push %%rdx\n\t"
        "push %%rsi\n\t"
        "push %%rdi\n\t"
        "push %%rbp\n\t"
        "push %%r8\n\t"
        "push %%r9\n\t"
        "push %%r10\n\t"
        "push %%r11\n\t"
        "push %%r12\n\t"
        "push %%r13\n\t"
        "push %%r14\n\t"
        "push %%r15\n\t"

        /* Load guest GPRs */
        "mov %[gprs], %%r15\n\t"
        "mov 0(%%r15), %%rbx\n\t"
        "mov 8(%%r15), %%rcx\n\t"
        "mov 16(%%r15), %%rdx\n\t"
        "mov 24(%%r15), %%rsi\n\t"
        "mov 32(%%r15), %%rdi\n\t"
        "mov 40(%%r15), %%rbp\n\t"
        "mov 48(%%r15), %%r8\n\t"
        "mov 56(%%r15), %%r9\n\t"
        "mov 64(%%r15), %%r10\n\t"
        "mov 72(%%r15), %%r11\n\t"
        "mov 80(%%r15), %%r12\n\t"
        "mov 88(%%r15), %%r13\n\t"
        "mov 96(%%r15), %%r14\n\t"
        "push %[gprs]\n\t"
        "mov 104(%%r15), %%r15\n\t"

        /* Load VMCB PA into RAX */
        "mov %[vmcb], %%rax\n\t"

        /* Execute VMRUN */
        "vmrun\n\t"

        /* Save guest GPRs (RAX saved by hardware in VMCB) */
        "pop %%rax\n\t" /* Get gprs pointer */
        "mov %%rbx, 0(%%rax)\n\t"
        "mov %%rcx, 8(%%rax)\n\t"
        "mov %%rdx, 16(%%rax)\n\t"
        "mov %%rsi, 24(%%rax)\n\t"
        "mov %%rdi, 32(%%rax)\n\t"
        "mov %%rbp, 40(%%rax)\n\t"
        "mov %%r8, 48(%%rax)\n\t"
        "mov %%r9, 56(%%rax)\n\t"
        "mov %%r10, 64(%%rax)\n\t"
        "mov %%r11, 72(%%rax)\n\t"
        "mov %%r12, 80(%%rax)\n\t"
        "mov %%r13, 88(%%rax)\n\t"
        "mov %%r14, 96(%%rax)\n\t"
        "mov %%r15, 104(%%rax)\n\t"

        /* Restore host GPRs */
        "pop %%r15\n\t"
        "pop %%r14\n\t"
        "pop %%r13\n\t"
        "pop %%r12\n\t"
        "pop %%r11\n\t"
        "pop %%r10\n\t"
        "pop %%r9\n\t"
        "pop %%r8\n\t"
        "pop %%rbp\n\t"
        "pop %%rdi\n\t"
        "pop %%rsi\n\t"
        "pop %%rdx\n\t"
        "pop %%rcx\n\t"
        "pop %%rbx\n\t"

        :
        : [vmcb] "r"(svm_vcpu->vmcb_pa), [gprs] "r"(&svm_vcpu->gprs)
        : "rax", "memory");

    /* Read exit information from VMCB */
    svm_vcpu->exit_code = vmcb_read64(svm_vcpu->vmcb, VMCB_CTRL_EXIT_CODE);
    svm_vcpu->exit_info_1 = vmcb_read64(svm_vcpu->vmcb, VMCB_CTRL_EXIT_INFO_1);
    svm_vcpu->exit_info_2 = vmcb_read64(svm_vcpu->vmcb, VMCB_CTRL_EXIT_INFO_2);
    svm_vcpu->exit_int_info =
        vmcb_read64(svm_vcpu->vmcb, VMCB_CTRL_EXIT_INT_INFO);

    /* Fill unified exit structure */
    if (exit) {
        exit->reason = svm_to_unified_exit(svm_vcpu->exit_code);
        exit->qualification = svm_vcpu->exit_info_1;
        exit->info2 = svm_vcpu->exit_info_2;
        exit->guest_pa = svm_vcpu->exit_info_2;
        exit->guest_va = svm_vcpu->exit_info_1;
        exit->interrupt_info = (uint32_t)svm_vcpu->exit_int_info;
        exit->error_code = (uint32_t)(svm_vcpu->exit_int_info >> 32);
        exit->vector = svm_vcpu->exit_int_info & 0xFF;
        exit->has_error_code = (svm_vcpu->exit_int_info & (1UL << 11)) != 0;
    }

    return 0;
}

static int svm_arch_vcpu_handle_exit(struct arch_vcpu *arch_vcpu,
                                     exit_info_t *exit) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;
    uint64_t rip, nrip;

    if (!svm_vcpu || !exit) {
        return -1;
    }

    /* Get current and next RIP */
    rip = vmcb_read64(svm_vcpu->vmcb, VMCB_SAVE_RIP);
    nrip = vmcb_read64(svm_vcpu->vmcb, VMCB_CTRL_NRIP);

    switch (exit->reason) {
    case EXIT_REASON_HLT:
        /* Advance past HLT */
        if (nrip) {
            vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RIP, nrip);
        } else {
            vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RIP, rip + 1);
        }
        return 1; /* Halt */

    case EXIT_REASON_CPUID:
        /* Handle CPUID */
        {
            uint64_t rax = vmcb_read64(svm_vcpu->vmcb, VMCB_SAVE_RAX);
            uint32_t leaf = (uint32_t)rax;
            uint32_t subleaf = (uint32_t)svm_vcpu->gprs.rcx;
            uint32_t eax, ebx, ecx, edx;

            __asm__ __volatile__("cpuid"
                                 : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                                 : "a"(leaf), "c"(subleaf));

            vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RAX, eax);
            svm_vcpu->gprs.rbx = ebx;
            svm_vcpu->gprs.rcx = ecx;
            svm_vcpu->gprs.rdx = edx;

            if (nrip) {
                vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RIP, nrip);
            } else {
                vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RIP, rip + 2);
            }
        }
        return 0;

    case EXIT_REASON_VMCALL:
        /* Handle VMMCALL */
        if (nrip) {
            vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RIP, nrip);
        } else {
            vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RIP, rip + 3);
        }
        return 0;

    case EXIT_REASON_SHUTDOWN:
        return 1; /* Halt */

    default:
        return 0; /* Let higher layer handle */
    }
}

static void svm_arch_vcpu_kick(struct arch_vcpu *arch_vcpu) {
    /* For SVM, would send IPI to force exit */
    (void)arch_vcpu;
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

static void svm_arch_vcpu_get_regs(struct arch_vcpu *arch_vcpu,
                                   guest_regs_t *regs) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;

    if (!svm_vcpu || !regs || !svm_vcpu->vmcb) {
        return;
    }

    /* RAX from VMCB */
    regs->rax = vmcb_read64(svm_vcpu->vmcb, VMCB_SAVE_RAX);

    /* Other GPRs from our storage */
    regs->rbx = svm_vcpu->gprs.rbx;
    regs->rcx = svm_vcpu->gprs.rcx;
    regs->rdx = svm_vcpu->gprs.rdx;
    regs->rsi = svm_vcpu->gprs.rsi;
    regs->rdi = svm_vcpu->gprs.rdi;
    regs->rbp = svm_vcpu->gprs.rbp;
    regs->r8 = svm_vcpu->gprs.r8;
    regs->r9 = svm_vcpu->gprs.r9;
    regs->r10 = svm_vcpu->gprs.r10;
    regs->r11 = svm_vcpu->gprs.r11;
    regs->r12 = svm_vcpu->gprs.r12;
    regs->r13 = svm_vcpu->gprs.r13;
    regs->r14 = svm_vcpu->gprs.r14;
    regs->r15 = svm_vcpu->gprs.r15;

    /* From VMCB state area */
    regs->rip = vmcb_read64(svm_vcpu->vmcb, VMCB_SAVE_RIP);
    regs->rsp = vmcb_read64(svm_vcpu->vmcb, VMCB_SAVE_RSP);
    regs->rflags = vmcb_read64(svm_vcpu->vmcb, VMCB_SAVE_RFLAGS);
}

static void svm_arch_vcpu_set_regs(struct arch_vcpu *arch_vcpu,
                                   const guest_regs_t *regs) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;

    if (!svm_vcpu || !regs || !svm_vcpu->vmcb) {
        return;
    }

    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RAX, regs->rax);

    svm_vcpu->gprs.rbx = regs->rbx;
    svm_vcpu->gprs.rcx = regs->rcx;
    svm_vcpu->gprs.rdx = regs->rdx;
    svm_vcpu->gprs.rsi = regs->rsi;
    svm_vcpu->gprs.rdi = regs->rdi;
    svm_vcpu->gprs.rbp = regs->rbp;
    svm_vcpu->gprs.r8 = regs->r8;
    svm_vcpu->gprs.r9 = regs->r9;
    svm_vcpu->gprs.r10 = regs->r10;
    svm_vcpu->gprs.r11 = regs->r11;
    svm_vcpu->gprs.r12 = regs->r12;
    svm_vcpu->gprs.r13 = regs->r13;
    svm_vcpu->gprs.r14 = regs->r14;
    svm_vcpu->gprs.r15 = regs->r15;

    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RIP, regs->rip);
    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RSP, regs->rsp);
    vmcb_write64(svm_vcpu->vmcb, VMCB_SAVE_RFLAGS, regs->rflags);
}

/* ===========================================================================
 * Event Injection
 * ===========================================================================
 */

#define SVM_EVENTINJ_TYPE_SHIFT 8
#define SVM_EVENTINJ_TYPE_MASK (0x7 << 8)
#define SVM_EVENTINJ_ERROR_SHIFT 11
#define SVM_EVENTINJ_VALID (1UL << 31)

static int svm_arch_inject_interrupt(struct arch_vcpu *arch_vcpu,
                                     uint8_t vector) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;
    uint64_t event;

    if (!svm_vcpu || !svm_vcpu->vmcb) {
        return -1;
    }

    /* Check if interrupts are enabled */
    uint64_t rflags = vmcb_read64(svm_vcpu->vmcb, VMCB_SAVE_RFLAGS);
    if (!(rflags & (1 << 9))) {
        return -1;
    }

    /* Build event injection */
    event = vector | (0 << SVM_EVENTINJ_TYPE_SHIFT) | /* External interrupt */
            SVM_EVENTINJ_VALID;

    vmcb_write64(svm_vcpu->vmcb, VMCB_CTRL_EVENT_INJ, event);

    return 0;
}

static int svm_arch_inject_exception(struct arch_vcpu *arch_vcpu,
                                     uint8_t vector, uint32_t error_code,
                                     bool has_error) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;
    uint64_t event;

    if (!svm_vcpu || !svm_vcpu->vmcb) {
        return -1;
    }

    event = vector | (3 << SVM_EVENTINJ_TYPE_SHIFT) | /* Hardware exception */
            SVM_EVENTINJ_VALID;

    if (has_error) {
        event |= (1 << SVM_EVENTINJ_ERROR_SHIFT);
        event |= ((uint64_t)error_code << 32);
    }

    vmcb_write64(svm_vcpu->vmcb, VMCB_CTRL_EVENT_INJ, event);

    return 0;
}

static int svm_arch_inject_nmi(struct arch_vcpu *arch_vcpu) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;
    uint64_t event;

    if (!svm_vcpu || !svm_vcpu->vmcb) {
        return -1;
    }

    event = 2 |                              /* NMI vector */
            (2 << SVM_EVENTINJ_TYPE_SHIFT) | /* NMI */
            SVM_EVENTINJ_VALID;

    vmcb_write64(svm_vcpu->vmcb, VMCB_CTRL_EVENT_INJ, event);

    return 0;
}

static bool svm_arch_interrupts_enabled(struct arch_vcpu *arch_vcpu) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;

    if (!svm_vcpu || !svm_vcpu->vmcb) {
        return false;
    }

    uint64_t rflags = vmcb_read64(svm_vcpu->vmcb, VMCB_SAVE_RFLAGS);
    return (rflags & (1 << 9)) != 0;
}

/* ===========================================================================
 * Memory Virtualization
 * ===========================================================================
 */

static int svm_arch_mmu_init(struct vm *vm) { return npt_create_context(vm); }

static void svm_arch_mmu_destroy(struct vm *vm) {
    /* TODO: Get NPT context from vm and destroy */
}

static int svm_arch_mmu_map(struct vm *vm, uint64_t gpa, uint64_t hpa,
                            uint64_t size, uint32_t perm, mem_type_t mem_type) {
    uint64_t npt_flags = 0;

    if (perm & MEM_PERM_READ)
        npt_flags |= 0x1;
    if (perm & MEM_PERM_WRITE)
        npt_flags |= 0x2;
    if (perm & MEM_PERM_USER)
        npt_flags |= 0x4;

    for (uint64_t offset = 0; offset < size; offset += 4096) {
        int ret = npt_map_page(vm, gpa + offset, hpa + offset, npt_flags);
        if (ret < 0) {
            return ret;
        }
    }

    return 0;
}

static void svm_arch_mmu_flush(struct vm *vm) { npt_flush_all(); }

/* ===========================================================================
 * Feature Queries
 * ===========================================================================
 */

static bool svm_arch_nested_supported(void) {
    return false; /* Not implemented */
}

static bool svm_arch_vpid_supported(void) { return max_asid > 0; }

static bool svm_arch_large_pages_supported(page_size_t size) {
    return size == PAGE_SIZE_2M;
}

/* ===========================================================================
 * Debug Support
 * ===========================================================================
 */

static void svm_arch_vcpu_dump(struct arch_vcpu *arch_vcpu) {
    svm_arch_vcpu_t *svm_vcpu = (svm_arch_vcpu_t *)arch_vcpu;

    if (!svm_vcpu) {
        return;
    }

    serial_print("[SVM-ARCH] vCPU dump:\n");
    serial_print("  ASID: ");
    serial_print_hex(svm_vcpu->asid);
    serial_print("\n  Last exit: ");
    serial_print_hex(svm_vcpu->exit_code);
    serial_print("\n");
}

/* ===========================================================================
 * SVM Architecture Operations Structure
 * ===========================================================================
 */

const arch_ops_t svm_arch_ops = {
    .name = "AMD SVM",
    .type = ARCH_SVM,

    /* Initialization */
    .init = svm_arch_init,
    .shutdown = svm_arch_shutdown,
    .is_supported = svm_arch_is_supported,
    .is_enabled = svm_arch_is_enabled,

    /* Per-CPU */
    .cpu_init = svm_arch_cpu_init,
    .cpu_shutdown = svm_arch_cpu_shutdown,

    /* vCPU Lifecycle */
    .vcpu_create = svm_arch_vcpu_create,
    .vcpu_destroy = svm_arch_vcpu_destroy,
    .vcpu_reset = svm_arch_vcpu_reset,
    .vcpu_load = svm_arch_vcpu_load,
    .vcpu_put = svm_arch_vcpu_put,

    /* vCPU Execution */
    .vcpu_run = svm_arch_vcpu_run,
    .vcpu_handle_exit = svm_arch_vcpu_handle_exit,
    .vcpu_kick = svm_arch_vcpu_kick,

    /* Register Access */
    .vcpu_get_regs = svm_arch_vcpu_get_regs,
    .vcpu_set_regs = svm_arch_vcpu_set_regs,

    /* Event Injection */
    .inject_interrupt = svm_arch_inject_interrupt,
    .inject_exception = svm_arch_inject_exception,
    .inject_nmi = svm_arch_inject_nmi,
    .interrupts_enabled = svm_arch_interrupts_enabled,

    /* Memory */
    .mmu_init = svm_arch_mmu_init,
    .mmu_destroy = svm_arch_mmu_destroy,
    .mmu_map = svm_arch_mmu_map,
    .mmu_flush = svm_arch_mmu_flush,

    /* Features */
    .nested_supported = svm_arch_nested_supported,
    .vpid_supported = svm_arch_vpid_supported,
    .large_pages_supported = svm_arch_large_pages_supported,

    /* Debug */
    .vcpu_dump = svm_arch_vcpu_dump,
};