// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Per-CPU Data Management
 * File: hypervisor/arch/x86_64/cpu/percpu.c
 *
 * Allocates and manages per-CPU data areas for each logical processor.
 * Each physical CPU gets its own percpu_data_t structure accessed via
 * the GS segment base register, providing fast, lockless access to
 * CPU-local data including the current vCPU pointer, host stack,
 * VMCS/VMCB pointer, and interrupt nesting depth.
 *
 * On x86-64, the GS base MSR (MSR_GS_BASE) is used to point to the
 * per-CPU area.  SWAPGS on kernel entry/exit swaps between user and
 * kernel GS base values.
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 3A, Section 3.4.4 (Segment Loading in IA-32e Mode)
 *            AMD64 Architecture Programmer's Manual, Volume 2 (SWAPGS)
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/compiler.h>
#include <quantavirt/config.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/msr.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define MAX_CPUS                CONFIG_MAX_PCPUS
#define PERCPU_MAGIC            0x50435055  /* "PCPU" */
#define HOST_STACK_SIZE         (16 * 1024) /* 16KB host stack per CPU */
#define HOST_STACK_ALIGNMENT    16          /* x86-64 ABI requires 16-byte */

/* CPU state values */
#define CPU_STATE_OFFLINE       0
#define CPU_STATE_BOOTING       1
#define CPU_STATE_ONLINE        2
#define CPU_STATE_HALTED        3
#define CPU_STATE_ERROR         4

/* ===========================================================================
 * Per-CPU Data Structure
 * ===========================================================================
 */

typedef struct __cacheline_aligned percpu_data {
    /* --- Hot data (accessed on every VM exit) --- */
    uint32_t        magic;              /* Validation magic */
    uint32_t        cpu_id;             /* Logical CPU ID (0-based) */
    uint32_t        apic_id;            /* Hardware APIC ID */
    uint32_t        state;              /* CPU_STATE_* */

    /* Current vCPU running on this pCPU */
    void           *current_vcpu;       /* struct vcpu * */
    void           *current_vm;         /* struct vm * (cached for speed) */

    /* Host state saved across VM entry */
    uint64_t        host_rsp;           /* Host stack pointer */
    void           *host_stack_base;    /* Base of allocated host stack */
    uint64_t        host_cr3;           /* Host page table root */
    uint64_t        host_gs_base;       /* Host GS base (this struct) */

    /* VMCS / VMCB pointer (architecture-specific) */
    void           *vmcs_ptr;           /* Current VMCS (Intel) */
    uint64_t        vmcs_pa;            /* Physical address of VMCS */
    void           *vmcb_ptr;           /* Current VMCB (AMD) */
    uint64_t        vmcb_pa;            /* Physical address of VMCB */

    /* --- Interrupt handling --- */
    uint32_t        irq_nesting;        /* Interrupt nesting depth */
    uint32_t        nmi_nesting;        /* NMI nesting depth */
    bool            in_hypervisor;      /* True when in hypervisor context */
    bool            irqs_disabled;      /* Soft IRQ disable flag */

    /* --- Scheduling --- */
    uint64_t        tsc_offset;         /* TSC offset for current guest */
    uint64_t        last_tsc;           /* TSC at last VM exit */
    uint64_t        total_exits;        /* Total VM exit count */
    uint64_t        total_entries;      /* Total VM entry count */

    /* --- FPU ownership tracking --- */
    uint32_t        fpu_owner_vcpu;     /* vCPU ID owning FPU state */
    bool            fpu_owner_valid;    /* Is fpu_owner_vcpu valid? */

    /* --- Temporary scratch space for VM exit handling --- */
    uint64_t        scratch[8];

    /* --- Self pointer for validation --- */
    struct percpu_data *self;
} percpu_data_t;

/* ===========================================================================
 * Global Per-CPU State
 * ===========================================================================
 */

static percpu_data_t   *g_percpu_areas[MAX_CPUS];
static uint32_t         g_nr_cpus;
static bool             g_percpu_initialized;

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static int  percpu_alloc_area(uint32_t cpu_id);
static void percpu_free_area(uint32_t cpu_id);
static int  percpu_alloc_host_stack(percpu_data_t *data);
int         percpu_setup_gs(uint32_t cpu_id);

/* ===========================================================================
 * GS Base Access Helpers
 * ===========================================================================
 */

/**
 * percpu_write_gs_base - Set the GS base MSR to point to the per-CPU area
 * @base: Virtual address of the percpu_data_t for this CPU
 */
static inline void percpu_write_gs_base(uint64_t base)
{
    wrmsr(MSR_GS_BASE, base);
}

/**
 * percpu_read_gs_base - Read the current GS base MSR
 */
static inline uint64_t percpu_read_gs_base(void)
{
    return rdmsr(MSR_GS_BASE);
}

/**
 * percpu_gs_read64 - Read a 64-bit value at offset in GS-relative area
 * @offset: Byte offset within percpu_data_t
 */
static inline uint64_t percpu_gs_read64(size_t offset)
{
    uint64_t val;
    __asm__ volatile("movq %%gs:%1, %0"
                     : "=r"(val)
                     : "m"(*(uint64_t *)offset));
    return val;
}

/**
 * percpu_gs_write64 - Write a 64-bit value at offset in GS-relative area
 * @offset: Byte offset within percpu_data_t
 * @val:    Value to write
 */
static inline void percpu_gs_write64(size_t offset, uint64_t val)
{
    __asm__ volatile("movq %0, %%gs:%1"
                     :: "r"(val), "m"(*(uint64_t *)offset)
                     : "memory");
}

/**
 * percpu_gs_read32 - Read a 32-bit value at offset in GS-relative area
 */
static inline uint32_t percpu_gs_read32(size_t offset)
{
    uint32_t val;
    __asm__ volatile("movl %%gs:%1, %0"
                     : "=r"(val)
                     : "m"(*(uint32_t *)offset));
    return val;
}

/**
 * percpu_gs_write32 - Write a 32-bit value at offset in GS-relative area
 */
static inline void percpu_gs_write32(size_t offset, uint32_t val)
{
    __asm__ volatile("movl %0, %%gs:%1"
                     :: "r"(val), "m"(*(uint32_t *)offset)
                     : "memory");
}

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * percpu_alloc_area - Allocate and initialize a per-CPU data area
 * @cpu_id: Logical CPU ID
 *
 * @return 0 on success, negative errno on failure
 */
static int percpu_alloc_area(uint32_t cpu_id)
{
    percpu_data_t *data;
    int ret;

    if (cpu_id >= MAX_CPUS)
        return -EINVAL;

    if (g_percpu_areas[cpu_id] != NULL) {
        pr_warn("percpu: area for CPU %u already allocated\n", cpu_id);
        return -EEXIST;
    }

    /* Allocate cache-line aligned per-CPU data */
    data = (percpu_data_t *)kzalloc(sizeof(percpu_data_t));
    if (!data) {
        pr_err("percpu: failed to allocate per-CPU area for CPU %u "
               "(%zu bytes)\n", cpu_id, sizeof(percpu_data_t));
        return -ENOMEM;
    }

    /* Initialize fields */
    data->magic          = PERCPU_MAGIC;
    data->cpu_id         = cpu_id;
    data->apic_id        = 0;  /* Will be filled by SMP init */
    data->state          = CPU_STATE_OFFLINE;
    data->current_vcpu   = NULL;
    data->current_vm     = NULL;
    data->vmcs_ptr       = NULL;
    data->vmcb_ptr       = NULL;
    data->irq_nesting    = 0;
    data->nmi_nesting    = 0;
    data->in_hypervisor  = false;
    data->irqs_disabled  = false;
    data->total_exits    = 0;
    data->total_entries  = 0;
    data->fpu_owner_valid = false;
    data->self           = data;

    /* Allocate host stack for VM exit handling */
    ret = percpu_alloc_host_stack(data);
    if (ret < 0) {
        kfree(data);
        return ret;
    }

    /* Save host CR3 */
    data->host_cr3    = read_cr3();
    data->host_gs_base = (uint64_t)data;

    g_percpu_areas[cpu_id] = data;

    pr_debug("percpu: allocated area for CPU %u at %p (stack=%p)\n",
             cpu_id, data, data->host_stack_base);

    return 0;
}

/**
 * percpu_alloc_host_stack - Allocate the host-mode stack for a CPU
 * @data: Per-CPU data structure
 *
 * @return 0 on success, negative errno on failure
 */
static int percpu_alloc_host_stack(percpu_data_t *data)
{
    void *stack;
    size_t pages;

    pages = (HOST_STACK_SIZE + PAGE_SIZE - 1) / PAGE_SIZE;
    stack = page_alloc_contiguous(pages);
    if (!stack) {
        pr_err("percpu: failed to allocate host stack for CPU %u\n",
               data->cpu_id);
        return -ENOMEM;
    }

    memset(stack, 0, pages * PAGE_SIZE);

    data->host_stack_base = stack;
    /* Stack grows downward; RSP points to top */
    data->host_rsp = (uint64_t)stack + HOST_STACK_SIZE;
    /* Ensure 16-byte alignment per x86-64 ABI */
    data->host_rsp &= ~(HOST_STACK_ALIGNMENT - 1);

    return 0;
}

/**
 * percpu_free_area - Free a per-CPU data area and its resources
 * @cpu_id: Logical CPU ID
 */
static void percpu_free_area(uint32_t cpu_id)
{
    percpu_data_t *data;
    size_t pages;

    if (cpu_id >= MAX_CPUS)
        return;

    data = g_percpu_areas[cpu_id];
    if (!data)
        return;

    BUG_ON(data->magic != PERCPU_MAGIC);

    /* Free host stack */
    if (data->host_stack_base) {
        pages = (HOST_STACK_SIZE + PAGE_SIZE - 1) / PAGE_SIZE;
        page_free_contiguous(data->host_stack_base, pages);
        data->host_stack_base = NULL;
    }

    data->magic = 0;
    kfree(data);
    g_percpu_areas[cpu_id] = NULL;
}

/* ===========================================================================
 * Public API - Initialization
 * ===========================================================================
 */

/**
 * percpu_init - Initialize per-CPU data areas for all logical CPUs
 * @nr_cpus: Number of CPUs to initialize areas for
 *
 * Allocates a percpu_data_t for each CPU and sets up the BSP's
 * GS base register.
 *
 * @return 0 on success, negative errno on failure
 */
int percpu_init(uint32_t nr_cpus)
{
    uint32_t i;
    int ret;

    if (g_percpu_initialized) {
        pr_warn("percpu: already initialized\n");
        return 0;
    }

    if (nr_cpus == 0 || nr_cpus > MAX_CPUS) {
        pr_err("percpu: invalid CPU count %u (max %u)\n",
               nr_cpus, MAX_CPUS);
        return -EINVAL;
    }

    pr_info("percpu: initializing per-CPU areas for %u CPUs\n", nr_cpus);

    memset(g_percpu_areas, 0, sizeof(g_percpu_areas));
    g_nr_cpus = nr_cpus;

    /* Allocate per-CPU areas */
    for (i = 0; i < nr_cpus; i++) {
        ret = percpu_alloc_area(i);
        if (ret < 0) {
            pr_err("percpu: failed to allocate area for CPU %u\n", i);
            /* Clean up already allocated areas */
            while (i > 0) {
                i--;
                percpu_free_area(i);
            }
            return ret;
        }
    }

    /* Set up GS base for the BSP (CPU 0) */
    percpu_setup_gs(0);

    g_percpu_initialized = true;

    pr_info("percpu: initialization complete (%u CPUs, %zu bytes each)\n",
            nr_cpus, sizeof(percpu_data_t));

    return 0;
}

/**
 * percpu_shutdown - Free all per-CPU data areas
 */
void percpu_shutdown(void)
{
    uint32_t i;

    if (!g_percpu_initialized)
        return;

    pr_info("percpu: shutting down...\n");

    for (i = 0; i < g_nr_cpus; i++) {
        percpu_free_area(i);
    }

    g_nr_cpus = 0;
    g_percpu_initialized = false;
}

/* ===========================================================================
 * Public API - GS Segment Setup
 * ===========================================================================
 */

/**
 * percpu_setup_gs - Set up GS base for a specific CPU
 * @cpu_id: Logical CPU ID
 *
 * Must be called on the target CPU itself (during AP init).
 * Sets MSR_GS_BASE to point to that CPU's percpu_data_t.
 *
 * @return 0 on success, negative errno on failure
 */
int percpu_setup_gs(uint32_t cpu_id)
{
    percpu_data_t *data;

    if (cpu_id >= g_nr_cpus || !g_percpu_areas[cpu_id])
        return -EINVAL;

    data = g_percpu_areas[cpu_id];
    BUG_ON(data->magic != PERCPU_MAGIC);

    percpu_write_gs_base((uint64_t)data);

    /* Also set the kernel GS base for SWAPGS usage */
    wrmsr(MSR_KERNEL_GS_BASE, 0);

    pr_debug("percpu: GS base set for CPU %u -> %p\n", cpu_id, data);

    return 0;
}

/* ===========================================================================
 * Public API - Per-CPU Data Accessors
 * ===========================================================================
 */

/**
 * percpu_get - Get the per-CPU data pointer for the calling CPU
 *
 * Uses the GS segment to retrieve the per-CPU pointer without
 * needing to know the current CPU ID.
 *
 * @return Per-CPU data for current CPU, or NULL if not set up
 */
percpu_data_t *percpu_get(void)
{
    uint64_t gs_base = percpu_read_gs_base();
    percpu_data_t *data;

    if (gs_base == 0)
        return NULL;

    data = (percpu_data_t *)gs_base;
    if (data->magic != PERCPU_MAGIC)
        return NULL;

    return data;
}

/**
 * percpu_get_cpu - Get the per-CPU data for a specific CPU by ID
 * @cpu_id: Logical CPU ID
 *
 * @return Per-CPU data, or NULL if not allocated
 */
percpu_data_t *percpu_get_cpu(uint32_t cpu_id)
{
    if (cpu_id >= g_nr_cpus)
        return NULL;

    return g_percpu_areas[cpu_id];
}

/**
 * percpu_get_id - Get the current CPU's logical ID
 *
 * Fast path using GS-relative access.
 *
 * @return CPU ID, or UINT32_MAX if per-CPU not set up
 */
uint32_t percpu_get_id(void)
{
    percpu_data_t *data = percpu_get();
    if (!data)
        return UINT32_MAX;
    return data->cpu_id;
}

/**
 * percpu_set_apic_id - Set the APIC ID for a CPU
 * @cpu_id:  Logical CPU ID
 * @apic_id: Hardware APIC ID
 */
void percpu_set_apic_id(uint32_t cpu_id, uint32_t apic_id)
{
    percpu_data_t *data = percpu_get_cpu(cpu_id);
    if (data)
        data->apic_id = apic_id;
}

/**
 * percpu_get_apic_id - Get the APIC ID for a CPU
 * @cpu_id: Logical CPU ID
 *
 * @return APIC ID, or UINT32_MAX if invalid
 */
uint32_t percpu_get_apic_id(uint32_t cpu_id)
{
    percpu_data_t *data = percpu_get_cpu(cpu_id);
    if (!data)
        return UINT32_MAX;
    return data->apic_id;
}

/* ===========================================================================
 * Public API - Current vCPU Management
 * ===========================================================================
 */

/**
 * percpu_set_current_vcpu - Set the vCPU running on this CPU
 * @vcpu: Pointer to the vCPU structure (or NULL)
 */
void percpu_set_current_vcpu(void *vcpu)
{
    percpu_data_t *data = percpu_get();
    if (data)
        data->current_vcpu = vcpu;
}

/**
 * percpu_get_current_vcpu - Get the vCPU currently running on this CPU
 *
 * @return Current vCPU pointer, or NULL
 */
void *percpu_get_current_vcpu(void)
{
    percpu_data_t *data = percpu_get();
    if (!data)
        return NULL;
    return data->current_vcpu;
}

/**
 * percpu_set_current_vm - Cache the current VM pointer
 * @vm: VM pointer (or NULL)
 */
void percpu_set_current_vm(void *vm)
{
    percpu_data_t *data = percpu_get();
    if (data)
        data->current_vm = vm;
}

/**
 * percpu_get_current_vm - Get the cached current VM pointer
 */
void *percpu_get_current_vm(void)
{
    percpu_data_t *data = percpu_get();
    if (!data)
        return NULL;
    return data->current_vm;
}

/* ===========================================================================
 * Public API - VMCS / VMCB Management
 * ===========================================================================
 */

/**
 * percpu_set_vmcs - Set the VMCS pointer for this CPU
 * @vmcs:    Virtual address of the VMCS
 * @vmcs_pa: Physical address of the VMCS
 */
void percpu_set_vmcs(void *vmcs, uint64_t vmcs_pa)
{
    percpu_data_t *data = percpu_get();
    if (data) {
        data->vmcs_ptr = vmcs;
        data->vmcs_pa  = vmcs_pa;
    }
}

/**
 * percpu_set_vmcb - Set the VMCB pointer for this CPU
 * @vmcb:    Virtual address of the VMCB
 * @vmcb_pa: Physical address of the VMCB
 */
void percpu_set_vmcb(void *vmcb, uint64_t vmcb_pa)
{
    percpu_data_t *data = percpu_get();
    if (data) {
        data->vmcb_ptr = vmcb;
        data->vmcb_pa  = vmcb_pa;
    }
}

/* ===========================================================================
 * Public API - Interrupt Tracking
 * ===========================================================================
 */

/**
 * percpu_irq_enter - Record entry into an interrupt handler
 */
void percpu_irq_enter(void)
{
    percpu_data_t *data = percpu_get();
    if (data)
        data->irq_nesting++;
}

/**
 * percpu_irq_exit - Record exit from an interrupt handler
 */
void percpu_irq_exit(void)
{
    percpu_data_t *data = percpu_get();
    if (data && data->irq_nesting > 0)
        data->irq_nesting--;
}

/**
 * percpu_in_irq - Check if we are in an interrupt context
 *
 * @return true if in interrupt handler
 */
bool percpu_in_irq(void)
{
    percpu_data_t *data = percpu_get();
    if (!data)
        return false;
    return data->irq_nesting > 0;
}

/**
 * percpu_nmi_enter - Record entry into an NMI handler
 */
void percpu_nmi_enter(void)
{
    percpu_data_t *data = percpu_get();
    if (data)
        data->nmi_nesting++;
}

/**
 * percpu_nmi_exit - Record exit from an NMI handler
 */
void percpu_nmi_exit(void)
{
    percpu_data_t *data = percpu_get();
    if (data && data->nmi_nesting > 0)
        data->nmi_nesting--;
}

/* ===========================================================================
 * Public API - CPU State
 * ===========================================================================
 */

/**
 * percpu_set_state - Update the state of a logical CPU
 * @cpu_id: Logical CPU ID
 * @state:  New state (CPU_STATE_*)
 */
void percpu_set_state(uint32_t cpu_id, uint32_t state)
{
    percpu_data_t *data = percpu_get_cpu(cpu_id);
    if (data)
        WRITE_ONCE(data->state, state);
}

/**
 * percpu_get_state - Get the state of a logical CPU
 * @cpu_id: Logical CPU ID
 *
 * @return CPU state, or CPU_STATE_OFFLINE if invalid
 */
uint32_t percpu_get_state(uint32_t cpu_id)
{
    percpu_data_t *data = percpu_get_cpu(cpu_id);
    if (!data)
        return CPU_STATE_OFFLINE;
    return READ_ONCE(data->state);
}

/**
 * percpu_get_host_rsp - Get the host stack pointer for a CPU
 * @cpu_id: Logical CPU ID
 *
 * @return Host RSP value for use in VMCS HOST_RSP field
 */
uint64_t percpu_get_host_rsp(uint32_t cpu_id)
{
    percpu_data_t *data = percpu_get_cpu(cpu_id);
    if (!data)
        return 0;
    return data->host_rsp;
}

/**
 * percpu_get_nr_cpus - Get the total number of initialized CPUs
 */
uint32_t percpu_get_nr_cpus(void)
{
    return g_nr_cpus;
}

/* ===========================================================================
 * Public API - Statistics
 * ===========================================================================
 */

/**
 * percpu_inc_exits - Increment the VM exit counter for this CPU
 */
void percpu_inc_exits(void)
{
    percpu_data_t *data = percpu_get();
    if (data)
        data->total_exits++;
}

/**
 * percpu_inc_entries - Increment the VM entry counter for this CPU
 */
void percpu_inc_entries(void)
{
    percpu_data_t *data = percpu_get();
    if (data)
        data->total_entries++;
}

/* ===========================================================================
 * Public API - Debug
 * ===========================================================================
 */

/**
 * percpu_dump - Dump per-CPU data for all CPUs
 */
void percpu_dump(void)
{
    uint32_t i;

    pr_info("=== Per-CPU Data Dump (%u CPUs) ===\n", g_nr_cpus);

    for (i = 0; i < g_nr_cpus; i++) {
        percpu_data_t *data = g_percpu_areas[i];

        if (!data) {
            pr_info("  CPU %u: (not allocated)\n", i);
            continue;
        }

        pr_info("  CPU %u: apic=%u state=%u vcpu=%p vm=%p\n",
                i, data->apic_id, data->state,
                data->current_vcpu, data->current_vm);
        pr_info("         rsp=%016llx cr3=%016llx gs=%016llx\n",
                data->host_rsp, data->host_cr3, data->host_gs_base);
        pr_info("         irq_nest=%u nmi_nest=%u exits=%llu "
                "entries=%llu\n",
                data->irq_nesting, data->nmi_nesting,
                data->total_exits, data->total_entries);
        pr_info("         vmcs=%p(%016llx) vmcb=%p(%016llx)\n",
                data->vmcs_ptr, data->vmcs_pa,
                data->vmcb_ptr, data->vmcb_pa);
    }

    pr_info("=== End Per-CPU Dump ===\n");
}
