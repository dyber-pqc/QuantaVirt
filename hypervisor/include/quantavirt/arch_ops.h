/* ===========================================================================
 * QuantaVirt Hypervisor - Architecture Operations Abstraction
 * File: hypervisor/core/arch_ops.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Unified interface for CPU virtualization operations.
 *
 * This abstraction layer allows the hypervisor core to work with both
 * Intel VMX and AMD SVM without hardware-specific knowledge. Higher-level
 * components (VM management, scheduler, device emulation) use these
 * operations rather than calling VMX/SVM functions directly.
 *
 * Architecture backends must implement all functions in arch_ops_t.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ARCH_OPS_H
#define QUANTAVIRT_ARCH_OPS_H

#include <boot/types.h>

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

struct vm;
struct vcpu;
struct arch_vcpu;
struct memory_region;

/* ===========================================================================
 * Architecture Type
 * ===========================================================================
 */

typedef enum {
    ARCH_NONE = 0,
    ARCH_VMX,     /* Intel VT-x */
    ARCH_SVM,     /* AMD-V */
    ARCH_ARM_VHE, /* ARM VHE (future) */
} arch_type_t;

/* ===========================================================================
 * vCPU States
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
    VCPU_STATE_ERROR,
} vcpu_state_t;

/* ===========================================================================
 * VM Exit Information
 * ===========================================================================
 */

/* Unified exit reasons (mapped from arch-specific codes) */
typedef enum {
    EXIT_REASON_NONE = 0,

    /* CPU State */
    EXIT_REASON_HLT,
    EXIT_REASON_SHUTDOWN,
    EXIT_REASON_TRIPLE_FAULT,

    /* Privileged Instructions */
    EXIT_REASON_CPUID,
    EXIT_REASON_RDMSR,
    EXIT_REASON_WRMSR,
    EXIT_REASON_CR_ACCESS,
    EXIT_REASON_DR_ACCESS,

    /* I/O */
    EXIT_REASON_IO,
    EXIT_REASON_MMIO,

    /* Interrupts */
    EXIT_REASON_EXTERNAL_INT,
    EXIT_REASON_NMI,
    EXIT_REASON_EXCEPTION,
    EXIT_REASON_INTERRUPT_WINDOW,

    /* Memory */
    EXIT_REASON_EPT_VIOLATION, /* Intel */
    EXIT_REASON_NPT_FAULT,     /* AMD */
    EXIT_REASON_PAGE_FAULT,

    /* VMX/SVM Instructions */
    EXIT_REASON_VMCALL, /* VMCALL/VMMCALL hypercall */
    EXIT_REASON_NESTED_ENTRY,
    EXIT_REASON_NESTED_EXIT,

    /* Timer */
    EXIT_REASON_PREEMPTION_TIMER,
    EXIT_REASON_APIC_ACCESS,
    EXIT_REASON_APIC_WRITE,

    /* Task Switch */
    EXIT_REASON_TASK_SWITCH,

    /* Pause */
    EXIT_REASON_PAUSE,
    EXIT_REASON_PAUSE_LOOP,

    /* Error */
    EXIT_REASON_INVALID_STATE,
    EXIT_REASON_INTERNAL_ERROR,

    EXIT_REASON_MAX
} unified_exit_reason_t;

/* Exit information structure */
typedef struct {
    unified_exit_reason_t reason;
    uint64_t qualification;  /* Exit qualification/info1 */
    uint64_t info2;          /* Additional info (arch-specific) */
    uint64_t guest_pa;       /* Guest physical address (EPT/NPT) */
    uint64_t guest_va;       /* Guest linear address */
    uint32_t interrupt_info; /* For exception/interrupt exits */
    uint32_t error_code;     /* Exception error code */
    uint8_t vector;          /* Exception/interrupt vector */
    bool has_error_code;
} exit_info_t;

/* ===========================================================================
 * Guest Registers
 * ===========================================================================
 */

typedef struct {
    /* General purpose registers */
    uint64_t rax, rbx, rcx, rdx;
    uint64_t rsi, rdi, rbp, rsp;
    uint64_t r8, r9, r10, r11;
    uint64_t r12, r13, r14, r15;

    /* Instruction pointer and flags */
    uint64_t rip;
    uint64_t rflags;

    /* Segment registers (hidden portions stored in arch_vcpu) */
    uint16_t cs, ss, ds, es, fs, gs;

    /* Control registers */
    uint64_t cr0, cr2, cr3, cr4, cr8;

    /* Extended control registers */
    uint64_t efer;

    /* Debug registers */
    uint64_t dr0, dr1, dr2, dr3, dr6, dr7;
} guest_regs_t;

/* ===========================================================================
 * Memory Virtualization
 * ===========================================================================
 */

/* Memory region permissions */
#define MEM_PERM_READ (1 << 0)
#define MEM_PERM_WRITE (1 << 1)
#define MEM_PERM_EXEC (1 << 2)
#define MEM_PERM_USER (1 << 3)
#define MEM_PERM_RW (MEM_PERM_READ | MEM_PERM_WRITE)
#define MEM_PERM_RWX (MEM_PERM_RW | MEM_PERM_EXEC)

/* Memory types */
typedef enum {
    MEM_TYPE_UC = 0, /* Uncacheable */
    MEM_TYPE_WC = 1, /* Write Combining */
    MEM_TYPE_WT = 4, /* Write Through */
    MEM_TYPE_WP = 5, /* Write Protected */
    MEM_TYPE_WB = 6, /* Write Back */
} mem_type_t;

/* Page sizes */
typedef enum {
    PAGE_SIZE_4K = 0,
    PAGE_SIZE_2M = 1,
    PAGE_SIZE_1G = 2,
} page_size_t;

/* ===========================================================================
 * Interrupt/Exception Injection
 * ===========================================================================
 */

typedef enum {
    INTR_TYPE_EXT_INT = 0,      /* External interrupt */
    INTR_TYPE_NMI = 2,          /* Non-maskable interrupt */
    INTR_TYPE_HW_EXCEPTION = 3, /* Hardware exception */
    INTR_TYPE_SW_INT = 4,       /* Software interrupt (INT n) */
    INTR_TYPE_PRIV_SW_EXC = 5,  /* Privileged software exception */
    INTR_TYPE_SW_EXCEPTION = 6, /* Software exception (INT3/INTO) */
} intr_type_t;

typedef struct {
    uint8_t vector;
    intr_type_t type;
    bool has_error_code;
    uint32_t error_code;
    bool valid;
} event_injection_t;

/* ===========================================================================
 * Hypervisor Feature Flags
 * ===========================================================================
 * Reports hardware and hypervisor capabilities for higher-level code.
 */

typedef struct hypervisor_features {
    /* Memory virtualization */
    bool has_ept_npt;         /* EPT (Intel) or NPT (AMD) available */
    bool has_large_pages_2mb; /* 2MB page support in EPT/NPT */
    bool has_large_pages_1gb; /* 1GB page support in EPT/NPT */

    /* TLB optimization */
    bool has_vpid_asid;     /* VPID (Intel) or ASID (AMD) available */
    uint32_t max_asid_vpid; /* Maximum ASID/VPID value */

    /* Guest mode features */
    bool has_unrestricted_guest; /* Can run real mode guests */
    bool has_nested;             /* Nested virtualization support */

    /* Interrupt optimization */
    bool has_posted_interrupts; /* Posted interrupts (Intel) */
    bool has_avic;              /* AVIC (AMD) */
    bool has_apicv;             /* APICv (Intel) */

    /* Security features */
    bool has_sev;     /* AMD SEV memory encryption */
    bool has_sev_es;  /* AMD SEV-ES encrypted state */
    bool has_sev_snp; /* AMD SEV-SNP */
    bool has_tdx;     /* Intel TDX */
    bool has_mktme;   /* Intel MKTME memory encryption */

    /* Miscellaneous */
    bool has_nrip_save;     /* Next RIP saved on exit (AMD) */
    bool has_pause_filter;  /* Pause loop filtering */
    bool has_vmcb_clean;    /* VMCB clean bits (AMD) */
    bool has_flush_by_asid; /* Flush by ASID (AMD) */
} hypervisor_features_t;

/* ===========================================================================
 * Architecture Operations Structure
 * ===========================================================================
 */

typedef struct arch_ops {
    /* Identification */
    const char *name; /* "VMX" or "SVM" */
    arch_type_t type;

    /* ==== Initialization ==== */

    /**
     * Initialize architecture-specific virtualization
     * Called once at hypervisor startup
     * @return 0 on success, negative on error
     */
    int (*init)(void);

    /**
     * Shutdown architecture-specific virtualization
     * Called at hypervisor shutdown
     */
    void (*shutdown)(void);

    /**
     * Check if virtualization is supported on this CPU
     * @return true if supported
     */
    bool (*is_supported)(void);

    /**
     * Check if virtualization is currently enabled
     * @return true if enabled
     */
    bool (*is_enabled)(void);

    /* ==== Per-CPU Initialization ==== */

    /**
     * Initialize virtualization on the current CPU
     * Called once per CPU during SMP bringup
     * @return 0 on success
     */
    int (*cpu_init)(void);

    /**
     * Shutdown virtualization on the current CPU
     */
    void (*cpu_shutdown)(void);

    /* ==== vCPU Lifecycle ==== */

    /**
     * Allocate and initialize arch-specific vCPU state
     * @param vcpu      Generic vCPU structure
     * @return          Arch-specific vCPU state, or NULL on error
     */
    struct arch_vcpu *(*vcpu_create)(struct vcpu *vcpu);

    /**
     * Destroy arch-specific vCPU state
     * @param arch_vcpu Arch-specific vCPU state
     */
    void (*vcpu_destroy)(struct arch_vcpu *arch_vcpu);

    /**
     * Reset vCPU to initial state (power-on reset)
     * @param arch_vcpu Arch-specific vCPU state
     * @param boot_ip   Initial instruction pointer
     * @return          0 on success
     */
    int (*vcpu_reset)(struct arch_vcpu *arch_vcpu, uint64_t boot_ip);

    /**
     * Load vCPU state onto current physical CPU
     * @param arch_vcpu Arch-specific vCPU state
     * @return          0 on success
     */
    int (*vcpu_load)(struct arch_vcpu *arch_vcpu);

    /**
     * Unload vCPU state from current physical CPU
     * @param arch_vcpu Arch-specific vCPU state
     */
    void (*vcpu_put)(struct arch_vcpu *arch_vcpu);

    /* ==== vCPU Execution ==== */

    /**
     * Run the vCPU (enter guest mode)
     * Returns on VM exit
     * @param arch_vcpu Arch-specific vCPU state
     * @param exit      Exit information filled on return
     * @return          0 on normal exit, negative on error
     */
    int (*vcpu_run)(struct arch_vcpu *arch_vcpu, exit_info_t *exit);

    /**
     * Handle a VM exit
     * @param arch_vcpu Arch-specific vCPU state
     * @param exit      Exit information
     * @return          0 = continue, 1 = halt, negative = error
     */
    int (*vcpu_handle_exit)(struct arch_vcpu *arch_vcpu, exit_info_t *exit);

    /**
     * Request vCPU to exit guest mode
     * @param arch_vcpu Arch-specific vCPU state
     */
    void (*vcpu_kick)(struct arch_vcpu *arch_vcpu);

    /* ==== Register Access ==== */

    /**
     * Get guest register values
     * @param arch_vcpu Arch-specific vCPU state
     * @param regs      Register structure to fill
     */
    void (*vcpu_get_regs)(struct arch_vcpu *arch_vcpu, guest_regs_t *regs);

    /**
     * Set guest register values
     * @param arch_vcpu Arch-specific vCPU state
     * @param regs      Register values to set
     */
    void (*vcpu_set_regs)(struct arch_vcpu *arch_vcpu,
                          const guest_regs_t *regs);

    /**
     * Get a single guest register
     * @param arch_vcpu Arch-specific vCPU state
     * @param reg       Register index
     * @return          Register value
     */
    uint64_t (*vcpu_get_reg)(struct arch_vcpu *arch_vcpu, int reg);

    /**
     * Set a single guest register
     * @param arch_vcpu Arch-specific vCPU state
     * @param reg       Register index
     * @param value     Value to set
     */
    void (*vcpu_set_reg)(struct arch_vcpu *arch_vcpu, int reg, uint64_t value);

    /* ==== Event Injection ==== */

    /**
     * Inject an interrupt into the guest
     * @param arch_vcpu Arch-specific vCPU state
     * @param vector    Interrupt vector
     * @return          0 on success, -1 if not injectable
     */
    int (*inject_interrupt)(struct arch_vcpu *arch_vcpu, uint8_t vector);

    /**
     * Inject an exception into the guest
     * @param arch_vcpu     Arch-specific vCPU state
     * @param vector        Exception vector (0-31)
     * @param error_code    Error code (for exceptions that have one)
     * @param has_error     true if exception has error code
     * @return              0 on success
     */
    int (*inject_exception)(struct arch_vcpu *arch_vcpu, uint8_t vector,
                            uint32_t error_code, bool has_error);

    /**
     * Inject an NMI into the guest
     * @param arch_vcpu Arch-specific vCPU state
     * @return          0 on success, -1 if blocked
     */
    int (*inject_nmi)(struct arch_vcpu *arch_vcpu);

    /**
     * Check if interrupts can be injected
     * @param arch_vcpu Arch-specific vCPU state
     * @return          true if injectable
     */
    bool (*interrupts_enabled)(struct arch_vcpu *arch_vcpu);

    /**
     * Request interrupt window exit
     * @param arch_vcpu Arch-specific vCPU state
     * @param enable    Enable or disable interrupt window exiting
     */
    void (*request_interrupt_window)(struct arch_vcpu *arch_vcpu, bool enable);

    /* ==== Memory Virtualization ==== */

    /**
     * Create page table root for a VM
     * @param vm        VM structure
     * @return          0 on success
     */
    int (*mmu_init)(struct vm *vm);

    /**
     * Destroy page table root
     * @param vm        VM structure
     */
    void (*mmu_destroy)(struct vm *vm);

    /**
     * Map guest physical address to host physical address
     * @param vm        VM structure
     * @param gpa       Guest physical address
     * @param hpa       Host physical address
     * @param size      Mapping size
     * @param perm      Permissions (MEM_PERM_*)
     * @param mem_type  Memory type
     * @return          0 on success
     */
    int (*mmu_map)(struct vm *vm, uint64_t gpa, uint64_t hpa, uint64_t size,
                   uint32_t perm, mem_type_t mem_type);

    /**
     * Unmap guest physical address range
     * @param vm        VM structure
     * @param gpa       Guest physical address
     * @param size      Size to unmap
     * @return          0 on success
     */
    int (*mmu_unmap)(struct vm *vm, uint64_t gpa, uint64_t size);

    /**
     * Change permissions on a mapping
     * @param vm        VM structure
     * @param gpa       Guest physical address
     * @param size      Size of region
     * @param perm      New permissions
     * @return          0 on success
     */
    int (*mmu_protect)(struct vm *vm, uint64_t gpa, uint64_t size,
                       uint32_t perm);

    /**
     * Invalidate TLB entries for a VM
     * @param vm        VM structure (NULL = all)
     */
    void (*mmu_flush)(struct vm *vm);

    /**
     * Get host physical address for guest physical address
     * @param vm        VM structure
     * @param gpa       Guest physical address
     * @param hpa       Output: host physical address
     * @return          0 on success, -1 if not mapped
     */
    int (*mmu_gpa_to_hpa)(struct vm *vm, uint64_t gpa, uint64_t *hpa);

    /* ==== Hardware Features ==== */

    /**
     * Check if nested virtualization is supported
     */
    bool (*nested_supported)(void);

    /**
     * Check if VPID/ASID is supported
     */
    bool (*vpid_supported)(void);

    /**
     * Check if large pages (2MB/1GB) are supported
     */
    bool (*large_pages_supported)(page_size_t size);

    /**
     * Check if unrestricted guest is supported (VMX)
     */
    bool (*unrestricted_guest_supported)(void);

    /**
     * Check if posted interrupts are supported
     */
    bool (*posted_interrupts_supported)(void);

    /* ==== Debug Support ==== */

    /**
     * Dump vCPU state for debugging
     * @param arch_vcpu Arch-specific vCPU state
     */
    void (*vcpu_dump)(struct arch_vcpu *arch_vcpu);

    /**
     * Dump VMCS/VMCB for debugging
     * @param arch_vcpu Arch-specific vCPU state
     */
    void (*dump_control_structure)(struct arch_vcpu *arch_vcpu);

} arch_ops_t;

/* ===========================================================================
 * Global Architecture Operations
 * ===========================================================================
 */

/* Current architecture operations (set during init) */
extern const arch_ops_t *g_arch_ops;

/* Architecture-specific implementations */
extern const arch_ops_t vmx_arch_ops;
extern const arch_ops_t svm_arch_ops;

/* ===========================================================================
 * Inline Helper Functions
 * ===========================================================================
 */

static inline arch_type_t arch_get_type(void) {
    return g_arch_ops ? g_arch_ops->type : ARCH_NONE;
}

static inline const char *arch_get_name(void) {
    return g_arch_ops ? g_arch_ops->name : "none";
}

static inline bool arch_is_vmx(void) {
    return g_arch_ops && g_arch_ops->type == ARCH_VMX;
}

static inline bool arch_is_svm(void) {
    return g_arch_ops && g_arch_ops->type == ARCH_SVM;
}

/* ===========================================================================
 * Exit Reason Helpers
 * ===========================================================================
 */

/**
 * Get string name for unified exit reason
 */
const char *exit_reason_name(unified_exit_reason_t reason);

/**
 * Check if exit reason requires emulation
 */
static inline bool exit_requires_emulation(unified_exit_reason_t reason) {
    switch (reason) {
    case EXIT_REASON_IO:
    case EXIT_REASON_MMIO:
    case EXIT_REASON_CPUID:
    case EXIT_REASON_RDMSR:
    case EXIT_REASON_WRMSR:
    case EXIT_REASON_CR_ACCESS:
        return true;
    default:
        return false;
    }
}

/**
 * Check if exit reason is a memory fault
 */
static inline bool exit_is_memory_fault(unified_exit_reason_t reason) {
    return reason == EXIT_REASON_EPT_VIOLATION ||
           reason == EXIT_REASON_NPT_FAULT || reason == EXIT_REASON_PAGE_FAULT;
}

/* ===========================================================================
 * Hypervisor Feature Query
 * ===========================================================================
 */

/**
 * Get hypervisor feature flags
 * Returns a pointer to the global feature flags structure
 */
const hypervisor_features_t *hypervisor_get_features(void);

#endif /* QUANTAVIRT_ARCH_OPS_H */