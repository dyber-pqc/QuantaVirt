/* ===========================================================================
 * QuantaVirt Hypervisor - Intel VMX Initialization
 * File: hypervisor/arch/x86_64/vmx/vmx_init.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Intel VT-x (VMX) hardware initialization for QuantaVirt.
 *
 * This module handles:
 *   - VMX feature detection and capability reading
 *   - CR0/CR4 adjustment for VMX operation
 *   - VMXON region allocation and execution
 *   - I/O and MSR bitmap setup
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 3C: System Programming Guide, Part 3
 *            Chapter 23: Introduction to Virtual Machine Extensions
 *            Chapter 24: Virtual Machine Control Structures
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#include <boot/vmx.h>
#include <boot/cpu.h>
#include <boot/mm.h>
#include <boot/page_alloc.h>
#include <boot/print.h>
#include <boot/string.h>

/* ===========================================================================
 * Global VMX State
 * ===========================================================================
 */

static vmx_state_t g_vmx_state = {
    .initialized = false,
    .enabled = false,
    .vmxon_region = NULL,
    .vmxon_region_pa = 0,
    .io_bitmap_a = NULL,
    .io_bitmap_a_pa = 0,
    .io_bitmap_b = NULL,
    .io_bitmap_b_pa = 0,
    .msr_bitmap = NULL,
    .msr_bitmap_pa = 0,
    .next_vpid = 1,  /* VPID 0 is reserved */
    .vmentry_count = 0,
    .vmexit_count = 0,
};

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static int vmx_check_support(void);
static int vmx_read_capabilities(void);
static int vmx_adjust_cr0_cr4(void);
static int vmx_alloc_vmxon_region(void);
static int vmx_alloc_bitmaps(void);
static int vmx_enable(void);

/* ===========================================================================
 * VMX Support Detection
 * ===========================================================================
 */

/**
 * Check if VMX is supported on this CPU
 * 
 * @return 0 if supported, negative error if not
 */
static int vmx_check_support(void)
{
    cpuid_regs_t regs;
    uint64_t feature_control;

    /* Check CPUID.1:ECX.VMX (bit 5) */
    cpuid(1, 0, &regs);
    if (!(regs.ecx & CPUID_FEAT_ECX_VMX)) {
        kprintf("[VMX] Error: VMX not supported by CPU\n");
        return -1;  /* -ENOTSUP */
    }
    
    kprintf("[VMX] VMX supported by CPU\n");
    
    /* Check IA32_FEATURE_CONTROL MSR */
    feature_control = rdmsr(MSR_IA32_FEATURE_CONTROL);
    
    /* Bit 0: Lock bit - if set, changes are locked */
    /* Bit 2: Enable VMX outside SMX */
    /* Bit 1: Enable VMX inside SMX */
    
    if (feature_control & BIT(0)) {
        /* Lock bit is set - check if VMX is enabled */
        if (!(feature_control & BIT(2))) {
            kprintf("[VMX] Error: VMX locked and disabled by BIOS\n");
            kprintf("[VMX]        Enable Intel Virtualization Technology in BIOS\n");
            return -2;  /* -EBUSY */
        }
        kprintf("[VMX] IA32_FEATURE_CONTROL: locked, VMX enabled\n");
    } else {
        /* Lock bit not set - we can enable VMX */
        kprintf("[VMX] IA32_FEATURE_CONTROL: unlocked, enabling VMX...\n");
        feature_control |= BIT(0) | BIT(2);  /* Set lock and enable VMX */
        wrmsr(MSR_IA32_FEATURE_CONTROL, feature_control);
        kprintf("[VMX] IA32_FEATURE_CONTROL: VMX enabled and locked\n");
    }
    
    return 0;
}

/* ===========================================================================
 * VMX Capability Reading
 * ===========================================================================
 */

/**
 * Read VMX capabilities from MSRs
 * 
 * @return 0 on success
 */
static int vmx_read_capabilities(void)
{
    vmx_caps_t *caps = &g_vmx_state.caps;
    uint64_t msr_val;
    
    /* Read IA32_VMX_BASIC */
    msr_val = rdmsr(MSR_IA32_VMX_BASIC);
    
    caps->vmcs_revision = (uint32_t)(msr_val & VMX_BASIC_VMCS_REVISION_MASK);
    caps->vmcs_size = (uint32_t)((msr_val & VMX_BASIC_VMCS_SIZE_MASK) >> VMX_BASIC_VMCS_SIZE_SHIFT);
    caps->vmcs_mem_type = (uint8_t)((msr_val & VMX_BASIC_MEM_TYPE_MASK) >> VMX_BASIC_MEM_TYPE_SHIFT);
    caps->true_ctls = !!(msr_val & VMX_BASIC_TRUE_CTLS);
    
    kprintf("[VMX] VMCS revision: 0x%x, size: %u bytes\n", 
            caps->vmcs_revision, caps->vmcs_size);
    kprintf("[VMX] VMCS memory type: %s\n",
            caps->vmcs_mem_type == 6 ? "Write-Back" : 
            caps->vmcs_mem_type == 0 ? "Uncacheable" : "Unknown");
    kprintf("[VMX] True MSRs: %s\n", caps->true_ctls ? "Yes" : "No");
    
    /* Read pin-based controls */
    if (caps->true_ctls) {
        msr_val = rdmsr(MSR_IA32_VMX_TRUE_PINBASED_CTLS);
    } else {
        msr_val = rdmsr(MSR_IA32_VMX_PINBASED_CTLS);
    }
    caps->pin_based_ctls_0 = (uint32_t)msr_val;
    caps->pin_based_ctls_1 = (uint32_t)(msr_val >> 32);
    
    /* Read primary processor-based controls */
    if (caps->true_ctls) {
        msr_val = rdmsr(MSR_IA32_VMX_TRUE_PROCBASED_CTLS);
    } else {
        msr_val = rdmsr(MSR_IA32_VMX_PROCBASED_CTLS);
    }
    caps->proc_based_ctls_0 = (uint32_t)msr_val;
    caps->proc_based_ctls_1 = (uint32_t)(msr_val >> 32);
    
    /* Check if secondary controls are available */
    if (caps->proc_based_ctls_1 & VMX_PROC_SECONDARY_CTLS) {
        msr_val = rdmsr(MSR_IA32_VMX_PROCBASED_CTLS2);
        caps->proc_based_ctls2_0 = (uint32_t)msr_val;
        caps->proc_based_ctls2_1 = (uint32_t)(msr_val >> 32);
        
        /* Decode secondary control features */
        caps->ept_supported = !!(caps->proc_based_ctls2_1 & VMX_PROC2_EPT);
        caps->vpid_supported = !!(caps->proc_based_ctls2_1 & VMX_PROC2_VPID);
        caps->unrestricted_guest = !!(caps->proc_based_ctls2_1 & VMX_PROC2_UNRESTRICTED_GUEST);
    }
    
    /* Read exit controls */
    if (caps->true_ctls) {
        msr_val = rdmsr(MSR_IA32_VMX_TRUE_EXIT_CTLS);
    } else {
        msr_val = rdmsr(MSR_IA32_VMX_EXIT_CTLS);
    }
    caps->exit_ctls_0 = (uint32_t)msr_val;
    caps->exit_ctls_1 = (uint32_t)(msr_val >> 32);
    
    /* Read entry controls */
    if (caps->true_ctls) {
        msr_val = rdmsr(MSR_IA32_VMX_TRUE_ENTRY_CTLS);
    } else {
        msr_val = rdmsr(MSR_IA32_VMX_ENTRY_CTLS);
    }
    caps->entry_ctls_0 = (uint32_t)msr_val;
    caps->entry_ctls_1 = (uint32_t)(msr_val >> 32);
    
    /* Read CR0/CR4 fixed bits */
    caps->cr0_fixed0 = rdmsr(MSR_IA32_VMX_CR0_FIXED0);
    caps->cr0_fixed1 = rdmsr(MSR_IA32_VMX_CR0_FIXED1);
    caps->cr4_fixed0 = rdmsr(MSR_IA32_VMX_CR4_FIXED0);
    caps->cr4_fixed1 = rdmsr(MSR_IA32_VMX_CR4_FIXED1);
    
    /* Read EPT/VPID capabilities if available */
    if (caps->ept_supported || caps->vpid_supported) {
        caps->ept_vpid_cap = rdmsr(MSR_IA32_VMX_EPT_VPID_CAP);
        caps->ept_ad_bits = !!(caps->ept_vpid_cap & BIT(21));  /* AD bits support */
        caps->invept_supported = !!(caps->ept_vpid_cap & BIT(20));
        caps->invvpid_supported = !!(caps->ept_vpid_cap & BIT(32));
    }
    
    /* Read miscellaneous capabilities */
    msr_val = rdmsr(MSR_IA32_VMX_MISC);
    caps->preemption_timer = !!(caps->pin_based_ctls_1 & VMX_PIN_PREEMPTION_TIMER);
    caps->posted_interrupts = !!(caps->pin_based_ctls_1 & VMX_PIN_POSTED_INTR);
    caps->vmfunc_supported = !!(caps->proc_based_ctls2_1 & VMX_PROC2_VMFUNC);
    
    /* Print capabilities */
    kprintf("[VMX] Features:\n");
    kprintf("[VMX]   EPT: %s\n", caps->ept_supported ? "Yes" : "No");
    kprintf("[VMX]   VPID: %s\n", caps->vpid_supported ? "Yes" : "No");
    kprintf("[VMX]   Unrestricted Guest: %s\n", caps->unrestricted_guest ? "Yes" : "No");
    kprintf("[VMX]   Preemption Timer: %s\n", caps->preemption_timer ? "Yes" : "No");
    if (caps->ept_supported) {
        kprintf("[VMX]   EPT A/D bits: %s\n", caps->ept_ad_bits ? "Yes" : "No");
        kprintf("[VMX]   INVEPT: %s\n", caps->invept_supported ? "Yes" : "No");
    }
    if (caps->vpid_supported) {
        kprintf("[VMX]   INVVPID: %s\n", caps->invvpid_supported ? "Yes" : "No");
    }
    
    return 0;
}

/* ===========================================================================
 * CR0/CR4 Adjustment
 * ===========================================================================
 */

/**
 * Adjust CR0 and CR4 for VMX operation
 * 
 * VMX requires certain bits to be set/cleared in CR0 and CR4.
 * The fixed0 MSR indicates bits that must be 1.
 * The fixed1 MSR indicates bits that must be 0 (as complement).
 * 
 * @return 0 on success
 */
static int vmx_adjust_cr0_cr4(void)
{
    vmx_caps_t *caps = &g_vmx_state.caps;
    uint64_t cr0, cr4;
    
    /* Adjust CR0 */
    cr0 = read_cr0();
    kprintf("[VMX] CR0 before: 0x%llx\n", cr0);
    
    /* Set bits that must be 1 */
    cr0 |= caps->cr0_fixed0;
    /* Clear bits that must be 0 */
    cr0 &= caps->cr0_fixed1;
    
    write_cr0(cr0);
    kprintf("[VMX] CR0 after:  0x%llx\n", read_cr0());
    
    /* Adjust CR4 - must set VMXE bit before VMXON */
    cr4 = read_cr4();
    kprintf("[VMX] CR4 before: 0x%llx\n", cr4);
    
    /* Set VMXE (bit 13) to enable VMX */
    cr4 |= CR4_VMXE;
    
    /* Set bits that must be 1 */
    cr4 |= caps->cr4_fixed0;
    /* Clear bits that must be 0 */
    cr4 &= caps->cr4_fixed1;
    
    write_cr4(cr4);
    kprintf("[VMX] CR4 after:  0x%llx (VMXE set)\n", read_cr4());
    
    return 0;
}

/* ===========================================================================
 * VMXON Region Allocation
 * ===========================================================================
 */

/**
 * Allocate and initialize VMXON region
 * 
 * @return 0 on success, negative error on failure
 */
static int vmx_alloc_vmxon_region(void)
{
    vmx_region_t *region;
    uint64_t pa;
    
    /* Allocate page-aligned VMXON region */
    region = (vmx_region_t *)page_alloc_zero();
    if (!region) {
        kprintf("[VMX] Error: Failed to allocate VMXON region\n");
        return -3;  /* -ENOMEM */
    }
    
    /* Get physical address */
    pa = virt_to_phys(region);
    
    /* Initialize VMXON region with VMCS revision ID */
    region->revision_id = g_vmx_state.caps.vmcs_revision;
    
    g_vmx_state.vmxon_region = region;
    g_vmx_state.vmxon_region_pa = pa;
    
    kprintf("[VMX] VMXON region: VA=0x%llx PA=0x%llx\n", 
            (uint64_t)region, pa);
    kprintf("[VMX] VMXON revision ID: 0x%x\n", region->revision_id);
    
    return 0;
}

/* ===========================================================================
 * I/O and MSR Bitmap Allocation
 * ===========================================================================
 */

/**
 * Allocate I/O and MSR bitmaps
 * 
 * I/O Bitmap A: Ports 0x0000-0x7FFF (4KB)
 * I/O Bitmap B: Ports 0x8000-0xFFFF (4KB)
 * MSR Bitmap: Read/write for low/high MSRs (4KB total)
 * 
 * @return 0 on success, negative error on failure
 */
static int vmx_alloc_bitmaps(void)
{
    void *bitmap;
    uint64_t pa;
    
    /* Allocate I/O Bitmap A */
    bitmap = page_alloc_zero();
    if (!bitmap) {
        kprintf("[VMX] Error: Failed to allocate I/O bitmap A\n");
        return -3;  /* -ENOMEM */
    }
    pa = virt_to_phys(bitmap);
    g_vmx_state.io_bitmap_a = bitmap;
    g_vmx_state.io_bitmap_a_pa = pa;
    
    /* Default: intercept all I/O ports (all bits set to 1) */
    memset(bitmap, 0xFF, VMX_IO_BITMAP_SIZE);
    
    kprintf("[VMX] I/O bitmap A: VA=0x%llx PA=0x%llx\n", 
            (uint64_t)bitmap, pa);
    
    /* Allocate I/O Bitmap B */
    bitmap = page_alloc_zero();
    if (!bitmap) {
        kprintf("[VMX] Error: Failed to allocate I/O bitmap B\n");
        return -3;
    }
    pa = virt_to_phys(bitmap);
    g_vmx_state.io_bitmap_b = bitmap;
    g_vmx_state.io_bitmap_b_pa = pa;
    
    /* Default: intercept all I/O ports */
    memset(bitmap, 0xFF, VMX_IO_BITMAP_SIZE);
    
    kprintf("[VMX] I/O bitmap B: VA=0x%llx PA=0x%llx\n", 
            (uint64_t)bitmap, pa);
    
    /* Allocate MSR bitmap */
    bitmap = page_alloc_zero();
    if (!bitmap) {
        kprintf("[VMX] Error: Failed to allocate MSR bitmap\n");
        return -3;
    }
    pa = virt_to_phys(bitmap);
    g_vmx_state.msr_bitmap = bitmap;
    g_vmx_state.msr_bitmap_pa = pa;
    
    /* Default: intercept all MSR accesses (all bits set to 1) */
    /* MSR bitmap layout:
     * 0x000-0x3FF: Read bitmap for MSRs 0x00000000-0x00001FFF
     * 0x400-0x7FF: Read bitmap for MSRs 0xC0000000-0xC0001FFF
     * 0x800-0xBFF: Write bitmap for MSRs 0x00000000-0x00001FFF
     * 0xC00-0xFFF: Write bitmap for MSRs 0xC0000000-0xC0001FFF
     */
    memset(bitmap, 0xFF, VMX_MSR_BITMAP_SIZE);
    
    kprintf("[VMX] MSR bitmap: VA=0x%llx PA=0x%llx\n", 
            (uint64_t)bitmap, pa);
    
    return 0;
}

/* ===========================================================================
 * VMX Enable (VMXON)
 * ===========================================================================
 */

/**
 * Enable VMX operation by executing VMXON
 * 
 * @return 0 on success, negative error on failure
 */
static int vmx_enable(void)
{
    int ret;
    
    kprintf("[VMX] Executing VMXON...\n");
    
    ret = vmx_on(g_vmx_state.vmxon_region_pa);
    if (ret != 0) {
        kprintf("[VMX] Error: VMXON failed!\n");
        kprintf("[VMX]        Check that VMX is enabled in BIOS\n");
        kprintf("[VMX]        and no other hypervisor is running\n");
        return -4;  /* -EIO */
    }
    
    g_vmx_state.enabled = true;
    kprintf("[VMX] VMXON successful - now in VMX root operation\n");
    
    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize VMX support
 */
int vmx_init(void)
{
    int ret;
    
    kprintf("[VMX] Initializing Intel VMX support...\n");
    
    if (g_vmx_state.initialized) {
        kprintf("[VMX] Warning: VMX already initialized\n");
        return 0;
    }
    
    /* Step 1: Check VMX support */
    ret = vmx_check_support();
    if (ret != 0) {
        return ret;
    }
    
    /* Step 2: Read VMX capabilities */
    ret = vmx_read_capabilities();
    if (ret != 0) {
        return ret;
    }
    
    /* Step 3: Adjust CR0/CR4 for VMX */
    ret = vmx_adjust_cr0_cr4();
    if (ret != 0) {
        return ret;
    }
    
    /* Step 4: Allocate VMXON region */
    ret = vmx_alloc_vmxon_region();
    if (ret != 0) {
        return ret;
    }
    
    /* Step 5: Allocate bitmaps */
    ret = vmx_alloc_bitmaps();
    if (ret != 0) {
        /* Free VMXON region on failure */
        if (g_vmx_state.vmxon_region) {
            page_free(g_vmx_state.vmxon_region);
            g_vmx_state.vmxon_region = NULL;
        }
        return ret;
    }
    
    /* Step 6: Execute VMXON */
    ret = vmx_enable();
    if (ret != 0) {
        /* Free allocated resources on failure */
        if (g_vmx_state.vmxon_region) {
            page_free(g_vmx_state.vmxon_region);
        }
        if (g_vmx_state.io_bitmap_a) {
            page_free(g_vmx_state.io_bitmap_a);
        }
        if (g_vmx_state.io_bitmap_b) {
            page_free(g_vmx_state.io_bitmap_b);
        }
        if (g_vmx_state.msr_bitmap) {
            page_free(g_vmx_state.msr_bitmap);
        }
        return ret;
    }
    
    g_vmx_state.initialized = true;
    kprintf("[VMX] VMX initialization complete\n");
    
    return 0;
}

/**
 * Shutdown VMX support
 */
void vmx_shutdown(void)
{
    if (!g_vmx_state.initialized) {
        return;
    }
    
    kprintf("[VMX] Shutting down VMX...\n");
    
    /* Execute VMXOFF if enabled */
    if (g_vmx_state.enabled) {
        vmx_off();
        g_vmx_state.enabled = false;
        kprintf("[VMX] VMXOFF executed - left VMX root operation\n");
    }
    
    /* Clear CR4.VMXE */
    uint64_t cr4 = read_cr4();
    cr4 &= ~CR4_VMXE;
    write_cr4(cr4);
    
    /* Free allocated resources */
    if (g_vmx_state.vmxon_region) {
        page_free(g_vmx_state.vmxon_region);
        g_vmx_state.vmxon_region = NULL;
    }
    if (g_vmx_state.io_bitmap_a) {
        page_free(g_vmx_state.io_bitmap_a);
        g_vmx_state.io_bitmap_a = NULL;
    }
    if (g_vmx_state.io_bitmap_b) {
        page_free(g_vmx_state.io_bitmap_b);
        g_vmx_state.io_bitmap_b = NULL;
    }
    if (g_vmx_state.msr_bitmap) {
        page_free(g_vmx_state.msr_bitmap);
        g_vmx_state.msr_bitmap = NULL;
    }
    
    g_vmx_state.initialized = false;
    kprintf("[VMX] VMX shutdown complete\n");
}

/**
 * Check if VMX is enabled
 */
bool vmx_is_enabled(void)
{
    return g_vmx_state.enabled;
}

/**
 * Get VMX state
 */
const vmx_state_t *vmx_get_state(void)
{
    return &g_vmx_state;
}

/**
 * Get VMX capabilities
 */
const vmx_caps_t *vmx_get_caps(void)
{
    return &g_vmx_state.caps;
}

/**
 * Dump VMX state for debugging
 */
void vmx_dump_state(void)
{
    const vmx_caps_t *caps = &g_vmx_state.caps;
    
    kprintf("\n[VMX] VMX State:\n");
    kprintf("  Initialized: %s\n", g_vmx_state.initialized ? "Yes" : "No");
    kprintf("  Enabled: %s\n", g_vmx_state.enabled ? "Yes" : "No");
    
    if (!g_vmx_state.initialized) {
        return;
    }
    
    kprintf("\n  VMXON region:\n");
    kprintf("    VA: 0x%llx\n", (uint64_t)g_vmx_state.vmxon_region);
    kprintf("    PA: 0x%llx\n", g_vmx_state.vmxon_region_pa);
    
    kprintf("\n  Capabilities:\n");
    kprintf("    VMCS revision: 0x%x\n", caps->vmcs_revision);
    kprintf("    VMCS size: %u bytes\n", caps->vmcs_size);
    kprintf("    True MSRs: %s\n", caps->true_ctls ? "Yes" : "No");
    
    kprintf("\n  Features:\n");
    kprintf("    EPT: %s\n", caps->ept_supported ? "Yes" : "No");
    kprintf("    VPID: %s\n", caps->vpid_supported ? "Yes" : "No");
    kprintf("    Unrestricted Guest: %s\n", caps->unrestricted_guest ? "Yes" : "No");
    kprintf("    Preemption Timer: %s\n", caps->preemption_timer ? "Yes" : "No");
    kprintf("    Posted Interrupts: %s\n", caps->posted_interrupts ? "Yes" : "No");
    
    if (caps->ept_supported) {
        kprintf("    EPT A/D bits: %s\n", caps->ept_ad_bits ? "Yes" : "No");
        kprintf("    INVEPT: %s\n", caps->invept_supported ? "Yes" : "No");
    }
    if (caps->vpid_supported) {
        kprintf("    INVVPID: %s\n", caps->invvpid_supported ? "Yes" : "No");
    }
    
    kprintf("\n  Statistics:\n");
    kprintf("    VM entries: %llu\n", g_vmx_state.vmentry_count);
    kprintf("    VM exits: %llu\n", g_vmx_state.vmexit_count);
    kprintf("    Next VPID: %u\n", g_vmx_state.next_vpid);
}

/**
 * Get exit reason name
 */
const char *vmx_exit_reason_name(uint32_t exit_reason)
{
    static const char *names[] = {
        [VMX_EXIT_EXCEPTION_NMI]        = "EXCEPTION_NMI",
        [VMX_EXIT_EXTERNAL_INTR]        = "EXTERNAL_INTR",
        [VMX_EXIT_TRIPLE_FAULT]         = "TRIPLE_FAULT",
        [VMX_EXIT_INIT_SIGNAL]          = "INIT_SIGNAL",
        [VMX_EXIT_SIPI]                 = "SIPI",
        [VMX_EXIT_IO_SMI]               = "IO_SMI",
        [VMX_EXIT_OTHER_SMI]            = "OTHER_SMI",
        [VMX_EXIT_INTR_WINDOW]          = "INTR_WINDOW",
        [VMX_EXIT_NMI_WINDOW]           = "NMI_WINDOW",
        [VMX_EXIT_TASK_SWITCH]          = "TASK_SWITCH",
        [VMX_EXIT_CPUID]                = "CPUID",
        [VMX_EXIT_GETSEC]               = "GETSEC",
        [VMX_EXIT_HLT]                  = "HLT",
        [VMX_EXIT_INVD]                 = "INVD",
        [VMX_EXIT_INVLPG]               = "INVLPG",
        [VMX_EXIT_RDPMC]                = "RDPMC",
        [VMX_EXIT_RDTSC]                = "RDTSC",
        [VMX_EXIT_RSM]                  = "RSM",
        [VMX_EXIT_VMCALL]               = "VMCALL",
        [VMX_EXIT_VMCLEAR]              = "VMCLEAR",
        [VMX_EXIT_VMLAUNCH]             = "VMLAUNCH",
        [VMX_EXIT_VMPTRLD]              = "VMPTRLD",
        [VMX_EXIT_VMPTRST]              = "VMPTRST",
        [VMX_EXIT_VMREAD]               = "VMREAD",
        [VMX_EXIT_VMRESUME]             = "VMRESUME",
        [VMX_EXIT_VMWRITE]              = "VMWRITE",
        [VMX_EXIT_VMXOFF]               = "VMXOFF",
        [VMX_EXIT_VMXON]                = "VMXON",
        [VMX_EXIT_CR_ACCESS]            = "CR_ACCESS",
        [VMX_EXIT_DR_ACCESS]            = "DR_ACCESS",
        [VMX_EXIT_IO_INSTR]             = "IO_INSTR",
        [VMX_EXIT_RDMSR]                = "RDMSR",
        [VMX_EXIT_WRMSR]                = "WRMSR",
        [VMX_EXIT_ENTRY_FAIL_GUEST]     = "ENTRY_FAIL_GUEST",
        [VMX_EXIT_ENTRY_FAIL_MSR]       = "ENTRY_FAIL_MSR",
        [VMX_EXIT_MWAIT]                = "MWAIT",
        [VMX_EXIT_MONITOR_TRAP_FLAG]    = "MONITOR_TRAP_FLAG",
        [VMX_EXIT_MONITOR]              = "MONITOR",
        [VMX_EXIT_PAUSE]                = "PAUSE",
        [VMX_EXIT_ENTRY_FAIL_MC]        = "ENTRY_FAIL_MC",
        [VMX_EXIT_TPR_BELOW_THRESHOLD]  = "TPR_BELOW_THRESHOLD",
        [VMX_EXIT_APIC_ACCESS]          = "APIC_ACCESS",
        [VMX_EXIT_VIRT_EOI]             = "VIRT_EOI",
        [VMX_EXIT_GDTR_IDTR_ACCESS]     = "GDTR_IDTR_ACCESS",
        [VMX_EXIT_LDTR_TR_ACCESS]       = "LDTR_TR_ACCESS",
        [VMX_EXIT_EPT_VIOLATION]        = "EPT_VIOLATION",
        [VMX_EXIT_EPT_MISCONFIG]        = "EPT_MISCONFIG",
        [VMX_EXIT_INVEPT]               = "INVEPT",
        [VMX_EXIT_RDTSCP]               = "RDTSCP",
        [VMX_EXIT_PREEMPTION_TIMER]     = "PREEMPTION_TIMER",
        [VMX_EXIT_INVVPID]              = "INVVPID",
        [VMX_EXIT_WBINVD]               = "WBINVD",
        [VMX_EXIT_XSETBV]               = "XSETBV",
        [VMX_EXIT_APIC_WRITE]           = "APIC_WRITE",
        [VMX_EXIT_RDRAND]               = "RDRAND",
        [VMX_EXIT_INVPCID]              = "INVPCID",
        [VMX_EXIT_VMFUNC]               = "VMFUNC",
        [VMX_EXIT_ENCLS]                = "ENCLS",
        [VMX_EXIT_RDSEED]               = "RDSEED",
        [VMX_EXIT_PML_FULL]             = "PML_FULL",
        [VMX_EXIT_XSAVES]               = "XSAVES",
        [VMX_EXIT_XRSTORS]              = "XRSTORS",
    };
    
    uint32_t reason = exit_reason & VMX_EXIT_REASON_MASK;
    
    if (reason < VMX_EXIT_MAX && names[reason]) {
        return names[reason];
    }
    
    return "UNKNOWN";
}
