/* ===========================================================================
 * QuantaVirt Hypervisor - AMD AVIC (Advanced Virtual Interrupt Controller)
 * File: hypervisor/arch/x86_64/svm/avic.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AVIC implementation for efficient interrupt virtualization on AMD SVM.
 *
 * AVIC allows hardware-accelerated virtual interrupt delivery without
 * requiring VM exits in many cases, significantly improving performance
 * for interrupt-heavy workloads.
 *
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2, Section 15.29
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/page_alloc.h>
#include <boot/string.h>
#include "vmcb.h"

/* ===========================================================================
 * AVIC Constants
 * ===========================================================================
 */

/* AVIC Backing Page Layout */
#define AVIC_BACKING_PAGE_SIZE          4096
#define AVIC_BACKING_PAGE_ALIGN         4096

/* AVIC Physical APIC ID Table */
#define AVIC_PHYSICAL_TABLE_SIZE        4096    /* Supports up to 512 vCPUs */
#define AVIC_PHYSICAL_TABLE_ALIGN       4096
#define AVIC_PHYSICAL_ENTRY_SIZE        8
#define AVIC_PHYSICAL_MAX_ENTRIES       512

/* AVIC Logical APIC ID Table */
#define AVIC_LOGICAL_TABLE_SIZE         4096    /* Supports up to 512 entries */
#define AVIC_LOGICAL_TABLE_ALIGN        4096
#define AVIC_LOGICAL_ENTRY_SIZE         4
#define AVIC_LOGICAL_MAX_ENTRIES        1024

/* Physical APIC ID Entry flags (bits 0-63) */
#define AVIC_PHYS_ENTRY_VALID           (1ULL << 0)     /* Entry is valid */
#define AVIC_PHYS_ENTRY_IS_RUNNING      (1ULL << 1)     /* vCPU is running */
#define AVIC_PHYS_ENTRY_BACKING_SHIFT   12              /* Backing page PA >> 12 */
#define AVIC_PHYS_ENTRY_BACKING_MASK    0xFFFFFFFFFFFFF000ULL

/* Logical APIC ID Entry flags (bits 0-31) */
#define AVIC_LOG_ENTRY_VALID            (1ULL << 31)
#define AVIC_LOG_ENTRY_PHYS_ID_MASK     0x1FF           /* Physical ID (9 bits) */

/* APIC BAR */
#define AVIC_APIC_BAR_MASK              0xFFFFFFFFFF000ULL  /* PA bits */
#define AVIC_APIC_BAR_ENABLE            (1ULL << 11)        /* APIC enable */
#define AVIC_APIC_BAR_X2APIC            (1ULL << 10)        /* x2APIC mode */

/* Default APIC base */
#define AVIC_DEFAULT_APIC_BASE          0xFEE00000ULL

/* ===========================================================================
 * AVIC Data Structures
 * ===========================================================================
 */

/**
 * AVIC Physical APIC ID Table Entry
 */
typedef struct {
    uint64_t entry;
} avic_physical_entry_t;

_Static_assert(sizeof(avic_physical_entry_t) == AVIC_PHYSICAL_ENTRY_SIZE,
               "AVIC physical entry must be 8 bytes");

/**
 * AVIC Logical APIC ID Table Entry
 */
typedef struct {
    uint32_t entry;
} avic_logical_entry_t;

_Static_assert(sizeof(avic_logical_entry_t) == AVIC_LOGICAL_ENTRY_SIZE,
               "AVIC logical entry must be 4 bytes");

/**
 * AVIC Context for a VM
 */
typedef struct {
    /* Physical APIC ID table */
    avic_physical_entry_t *physical_table;
    uint64_t physical_table_pa;
    
    /* Logical APIC ID table */
    avic_logical_entry_t *logical_table;
    uint64_t logical_table_pa;
    
    /* Per-vCPU backing pages (array of pointers) */
    void **backing_pages;
    uint64_t *backing_page_pas;
    uint32_t num_vcpus;
    uint32_t max_vcpus;
    
    /* APIC configuration */
    uint64_t apic_bar;
    bool x2apic_enabled;
    
    /* State */
    bool initialized;
    bool enabled;
    
    /* Statistics */
    uint64_t doorbell_count;
    uint64_t ipi_count;
} avic_context_t;

/**
 * Global AVIC state
 */
typedef struct {
    bool supported;
    bool initialized;
    uint32_t max_physical_id;
} avic_global_t;

static avic_global_t g_avic = {
    .supported = false,
    .initialized = false,
    .max_physical_id = 255
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * Create a physical table entry
 */
static inline uint64_t avic_make_physical_entry(uint64_t backing_page_pa,
                                                 bool is_running)
{
    uint64_t entry = AVIC_PHYS_ENTRY_VALID;
    
    entry |= (backing_page_pa & AVIC_PHYS_ENTRY_BACKING_MASK);
    
    if (is_running) {
        entry |= AVIC_PHYS_ENTRY_IS_RUNNING;
    }
    
    return entry;
}

/**
 * Create a logical table entry
 */
static inline uint32_t avic_make_logical_entry(uint32_t physical_id)
{
    return AVIC_LOG_ENTRY_VALID | (physical_id & AVIC_LOG_ENTRY_PHYS_ID_MASK);
}

/* ===========================================================================
 * AVIC Initialization
 * ===========================================================================
 */

/**
 * Check if AVIC is supported by the CPU
 */
bool avic_is_supported(void)
{
    /* Get SVM state to check AVIC support */
    const svm_state_t *svm = svm_get_state();
    if (!svm || !svm->initialized) {
        return false;
    }
    return svm->has_avic;
}

/**
 * Initialize global AVIC state
 */
int avic_init(void)
{
    if (g_avic.initialized) {
        return 0;
    }

    print_str("[AVIC] Initializing AVIC support...\n");

    /* Check hardware support */
    g_avic.supported = avic_is_supported();
    if (!g_avic.supported) {
        print_str("[AVIC] AVIC not supported by hardware\n");
        return -ENOTSUP;
    }

    /* Get max physical APIC ID from CPUID */
    /* For now, use default */
    g_avic.max_physical_id = 255;

    g_avic.initialized = true;
    
    print_str("[AVIC] AVIC initialized, max_physical_id=");
    print_dec(g_avic.max_physical_id);
    print_str("\n");

    return 0;
}

/**
 * Shutdown global AVIC state
 */
void avic_shutdown(void)
{
    if (!g_avic.initialized) {
        return;
    }

    print_str("[AVIC] Shutting down...\n");
    g_avic.initialized = false;
}

/* ===========================================================================
 * Per-VM AVIC Context
 * ===========================================================================
 */

/**
 * Create AVIC context for a VM
 *
 * @param max_vcpus     Maximum number of vCPUs for this VM
 * @return              Pointer to AVIC context, or NULL on failure
 */
avic_context_t *avic_create_context(uint32_t max_vcpus)
{
    avic_context_t *ctx;

    if (!g_avic.supported) {
        print_str("[AVIC] AVIC not supported\n");
        return NULL;
    }

    if (max_vcpus > AVIC_PHYSICAL_MAX_ENTRIES) {
        max_vcpus = AVIC_PHYSICAL_MAX_ENTRIES;
    }

    /* Allocate context */
    ctx = (avic_context_t *)page_alloc_zero();
    if (!ctx) {
        print_str("[AVIC] Failed to allocate context\n");
        return NULL;
    }

    /* Allocate physical APIC ID table */
    ctx->physical_table = (avic_physical_entry_t *)page_alloc_zero();
    if (!ctx->physical_table) {
        print_str("[AVIC] Failed to allocate physical table\n");
        page_free(ctx);
        return NULL;
    }
    ctx->physical_table_pa = (uint64_t)ctx->physical_table;

    /* Allocate logical APIC ID table */
    ctx->logical_table = (avic_logical_entry_t *)page_alloc_zero();
    if (!ctx->logical_table) {
        print_str("[AVIC] Failed to allocate logical table\n");
        page_free(ctx->physical_table);
        page_free(ctx);
        return NULL;
    }
    ctx->logical_table_pa = (uint64_t)ctx->logical_table;

    /* Allocate backing page pointer arrays */
    ctx->backing_pages = (void **)page_alloc_zero();
    ctx->backing_page_pas = (uint64_t *)page_alloc_zero();
    if (!ctx->backing_pages || !ctx->backing_page_pas) {
        print_str("[AVIC] Failed to allocate backing page arrays\n");
        if (ctx->backing_pages) page_free(ctx->backing_pages);
        if (ctx->backing_page_pas) page_free(ctx->backing_page_pas);
        page_free(ctx->logical_table);
        page_free(ctx->physical_table);
        page_free(ctx);
        return NULL;
    }

    ctx->max_vcpus = max_vcpus;
    ctx->num_vcpus = 0;
    ctx->apic_bar = AVIC_DEFAULT_APIC_BASE | AVIC_APIC_BAR_ENABLE;
    ctx->x2apic_enabled = false;
    ctx->initialized = true;
    ctx->enabled = false;

    print_str("[AVIC] Created context for up to ");
    print_dec(max_vcpus);
    print_str(" vCPUs\n");
    print_str("[AVIC] Physical table PA: 0x");
    print_hex(ctx->physical_table_pa);
    print_str("\n");
    print_str("[AVIC] Logical table PA: 0x");
    print_hex(ctx->logical_table_pa);
    print_str("\n");

    return ctx;
}

/**
 * Destroy AVIC context
 */
void avic_destroy_context(avic_context_t *ctx)
{
    uint32_t i;

    if (!ctx) return;

    print_str("[AVIC] Destroying context\n");

    /* Free backing pages */
    if (ctx->backing_pages) {
        for (i = 0; i < ctx->num_vcpus; i++) {
            if (ctx->backing_pages[i]) {
                page_free(ctx->backing_pages[i]);
            }
        }
        page_free(ctx->backing_pages);
    }

    if (ctx->backing_page_pas) {
        page_free(ctx->backing_page_pas);
    }

    /* Free tables */
    if (ctx->logical_table) {
        page_free(ctx->logical_table);
    }

    if (ctx->physical_table) {
        page_free(ctx->physical_table);
    }

    /* Free context */
    page_free(ctx);
}

/**
 * Register a vCPU with AVIC
 *
 * @param ctx           AVIC context
 * @param vcpu_id       vCPU ID (0-based)
 * @param apic_id       APIC ID for this vCPU
 * @return              0 on success, negative error on failure
 */
int avic_register_vcpu(avic_context_t *ctx, uint32_t vcpu_id, uint32_t apic_id)
{
    void *backing_page;

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    if (vcpu_id >= ctx->max_vcpus) {
        print_str("[AVIC] vCPU ID too large: ");
        print_dec(vcpu_id);
        print_str("\n");
        return -EINVAL;
    }

    if (apic_id > g_avic.max_physical_id) {
        print_str("[AVIC] APIC ID too large: ");
        print_dec(apic_id);
        print_str("\n");
        return -EINVAL;
    }

    /* Allocate backing page for this vCPU */
    backing_page = page_alloc_zero();
    if (!backing_page) {
        print_str("[AVIC] Failed to allocate backing page\n");
        return -ENOMEM;
    }

    ctx->backing_pages[vcpu_id] = backing_page;
    ctx->backing_page_pas[vcpu_id] = (uint64_t)backing_page;

    /* Set up physical table entry */
    ctx->physical_table[apic_id].entry = avic_make_physical_entry(
        ctx->backing_page_pas[vcpu_id], false);

    /* Set up logical table entry (simple flat model) */
    ctx->logical_table[apic_id].entry = avic_make_logical_entry(apic_id);

    if (vcpu_id >= ctx->num_vcpus) {
        ctx->num_vcpus = vcpu_id + 1;
    }

    print_str("[AVIC] Registered vCPU ");
    print_dec(vcpu_id);
    print_str(" with APIC ID ");
    print_dec(apic_id);
    print_str(", backing page PA: 0x");
    print_hex(ctx->backing_page_pas[vcpu_id]);
    print_str("\n");

    return 0;
}

/**
 * Unregister a vCPU from AVIC
 */
int avic_unregister_vcpu(avic_context_t *ctx, uint32_t vcpu_id, uint32_t apic_id)
{
    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    if (vcpu_id >= ctx->max_vcpus) {
        return -EINVAL;
    }

    /* Clear physical table entry */
    if (apic_id <= g_avic.max_physical_id) {
        ctx->physical_table[apic_id].entry = 0;
        ctx->logical_table[apic_id].entry = 0;
    }

    /* Free backing page */
    if (ctx->backing_pages[vcpu_id]) {
        page_free(ctx->backing_pages[vcpu_id]);
        ctx->backing_pages[vcpu_id] = NULL;
        ctx->backing_page_pas[vcpu_id] = 0;
    }

    return 0;
}

/* ===========================================================================
 * VMCB Configuration
 * ===========================================================================
 */

/**
 * Configure VMCB for AVIC
 *
 * @param vmcb          VMCB to configure
 * @param ctx           AVIC context
 * @param vcpu_id       vCPU ID
 * @param apic_id       APIC ID
 */
void avic_setup_vmcb(vmcb_t *vmcb, avic_context_t *ctx, uint32_t vcpu_id,
                     uint32_t apic_id)
{
    if (!vmcb || !ctx || !ctx->initialized) {
        return;
    }

    if (vcpu_id >= ctx->max_vcpus) {
        return;
    }

    /* Enable AVIC */
    vmcb->control.avic_enable = 1;

    /* Set APIC BAR */
    vmcb->control.avic_apic_bar = ctx->apic_bar;

    /* Set backing page */
    vmcb->control.avic_backing_page = ctx->backing_page_pas[vcpu_id];

    /* Set logical table */
    vmcb->control.avic_logical_table = ctx->logical_table_pa;

    /* Set physical table (with this vCPU's max index) */
    vmcb->control.avic_physical_table = ctx->physical_table_pa |
                                        ((uint64_t)apic_id << 48);

    print_str("[AVIC] Configured VMCB for vCPU ");
    print_dec(vcpu_id);
    print_str(", APIC ID ");
    print_dec(apic_id);
    print_str("\n");
}

/**
 * Update vCPU running state in AVIC
 *
 * Call this before VMRUN (is_running=true) and after VMEXIT (is_running=false)
 */
void avic_set_running(avic_context_t *ctx, uint32_t apic_id, bool is_running)
{
    uint64_t entry;

    if (!ctx || !ctx->initialized) {
        return;
    }

    if (apic_id > g_avic.max_physical_id) {
        return;
    }

    entry = ctx->physical_table[apic_id].entry;
    
    if (is_running) {
        entry |= AVIC_PHYS_ENTRY_IS_RUNNING;
    } else {
        entry &= ~AVIC_PHYS_ENTRY_IS_RUNNING;
    }

    ctx->physical_table[apic_id].entry = entry;
}

/* ===========================================================================
 * Interrupt Injection
 * ===========================================================================
 */

/**
 * Send an IPI via AVIC doorbell
 *
 * @param ctx           AVIC context
 * @param target_apic   Target APIC ID
 * @return              0 on success
 */
int avic_send_ipi(avic_context_t *ctx, uint32_t target_apic)
{
    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }

    /* The AVIC doorbell mechanism is triggered by writing to
     * the AVIC doorbell MSR (0xC001011B) with the target APIC ID.
     * For now, this is a placeholder - actual implementation would
     * write to the MSR from within the hypervisor context. */

    ctx->ipi_count++;

    /* On real hardware, we would:
     * wrmsr(MSR_AMD_AVIC_DOORBELL, target_apic);
     */

    return 0;
}

/**
 * Set interrupt pending in vCPU's backing page
 */
int avic_set_irr(avic_context_t *ctx, uint32_t vcpu_id, uint8_t vector)
{
    uint32_t *backing;
    uint32_t reg_offset;
    uint32_t bit_offset;

    if (!ctx || !ctx->initialized || vcpu_id >= ctx->max_vcpus) {
        return -EINVAL;
    }

    if (!ctx->backing_pages[vcpu_id]) {
        return -EINVAL;
    }

    /* IRR is at offset 0x200-0x270 in APIC page, 256 bits (8 32-bit regs) */
    backing = (uint32_t *)ctx->backing_pages[vcpu_id];
    reg_offset = 0x200 / 4 + (vector / 32);
    bit_offset = vector % 32;

    backing[reg_offset] |= (1U << bit_offset);

    return 0;
}

/**
 * Clear interrupt pending in vCPU's backing page
 */
int avic_clear_irr(avic_context_t *ctx, uint32_t vcpu_id, uint8_t vector)
{
    uint32_t *backing;
    uint32_t reg_offset;
    uint32_t bit_offset;

    if (!ctx || !ctx->initialized || vcpu_id >= ctx->max_vcpus) {
        return -EINVAL;
    }

    if (!ctx->backing_pages[vcpu_id]) {
        return -EINVAL;
    }

    backing = (uint32_t *)ctx->backing_pages[vcpu_id];
    reg_offset = 0x200 / 4 + (vector / 32);
    bit_offset = vector % 32;

    backing[reg_offset] &= ~(1U << bit_offset);

    return 0;
}

/* ===========================================================================
 * Debugging
 * ===========================================================================
 */

/**
 * Dump AVIC state
 */
void avic_dump_state(avic_context_t *ctx)
{
    uint32_t i;

    print_str("\n=== AVIC State ===\n");
    
    print_str("Global:\n");
    print_str("  Supported: ");
    print_str(g_avic.supported ? "yes" : "no");
    print_str("\n");
    print_str("  Initialized: ");
    print_str(g_avic.initialized ? "yes" : "no");
    print_str("\n");
    print_str("  Max physical ID: ");
    print_dec(g_avic.max_physical_id);
    print_str("\n");

    if (!ctx) {
        print_str("No context provided\n");
        print_str("==================\n\n");
        return;
    }

    print_str("\nContext:\n");
    print_str("  Initialized: ");
    print_str(ctx->initialized ? "yes" : "no");
    print_str("\n");
    print_str("  Enabled: ");
    print_str(ctx->enabled ? "yes" : "no");
    print_str("\n");
    print_str("  Num vCPUs: ");
    print_dec(ctx->num_vcpus);
    print_str("/");
    print_dec(ctx->max_vcpus);
    print_str("\n");
    print_str("  Physical table PA: 0x");
    print_hex(ctx->physical_table_pa);
    print_str("\n");
    print_str("  Logical table PA: 0x");
    print_hex(ctx->logical_table_pa);
    print_str("\n");
    print_str("  APIC BAR: 0x");
    print_hex(ctx->apic_bar);
    print_str("\n");
    print_str("  x2APIC: ");
    print_str(ctx->x2apic_enabled ? "enabled" : "disabled");
    print_str("\n");

    print_str("\nBacking pages:\n");
    for (i = 0; i < ctx->num_vcpus && i < 8; i++) {
        print_str("  vCPU ");
        print_dec(i);
        print_str(": PA 0x");
        print_hex(ctx->backing_page_pas[i]);
        print_str("\n");
    }
    if (ctx->num_vcpus > 8) {
        print_str("  ... (");
        print_dec(ctx->num_vcpus - 8);
        print_str(" more)\n");
    }

    print_str("\nStatistics:\n");
    print_str("  Doorbell count: ");
    print_dec(ctx->doorbell_count);
    print_str("\n");
    print_str("  IPI count: ");
    print_dec(ctx->ipi_count);
    print_str("\n");

    print_str("==================\n\n");
}
