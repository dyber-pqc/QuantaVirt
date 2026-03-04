/* ===========================================================================
 * QuantaVirt Hypervisor - CPU Detection Implementation
 * File: boot/common/cpu.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Implementation of CPU feature detection for x86-64 processors.
 * Detects Intel VT-x (VMX) and AMD-V (SVM) capabilities.
 * ===========================================================================
 */

#include <boot/cpu.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/memory.h>

/* Global CPU information */
static cpu_info_t g_cpu_info;
static bool g_cpu_initialized = false;

/* ===========================================================================
 * Low-Level CPU Instructions
 * ===========================================================================
 */

/**
 * Execute CPUID instruction
 */
void cpuid(uint32_t leaf, uint32_t subleaf, cpuid_regs_t *regs)
{
    __asm__ volatile(
        "cpuid"
        : "=a"(regs->eax), "=b"(regs->ebx), "=c"(regs->ecx), "=d"(regs->edx)
        : "a"(leaf), "c"(subleaf)
    );
}

/**
 * Read MSR
 */
uint64_t rdmsr(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile(
        "rdmsr"
        : "=a"(lo), "=d"(hi)
        : "c"(msr)
    );
    return ((uint64_t)hi << 32) | lo;
}

/**
 * Write MSR
 */
void wrmsr(uint32_t msr, uint64_t value)
{
    uint32_t lo = (uint32_t)value;
    uint32_t hi = (uint32_t)(value >> 32);
    __asm__ volatile(
        "wrmsr"
        :: "c"(msr), "a"(lo), "d"(hi)
        : "memory"
    );
}

/* ===========================================================================
 * CPU Identification
 * ===========================================================================
 */

/**
 * Detect CPU vendor from CPUID
 */
static void detect_vendor(cpu_id_t *id)
{
    cpuid_regs_t regs;
    
    cpuid(CPUID_VENDOR, 0, &regs);
    
    /* Maximum standard CPUID leaf */
    id->max_std_leaf = regs.eax;
    
    /* Build vendor string from EBX, EDX, ECX (note the order!) */
    memcpy(&id->vendor_string[0], &regs.ebx, 4);
    memcpy(&id->vendor_string[4], &regs.edx, 4);
    memcpy(&id->vendor_string[8], &regs.ecx, 4);
    id->vendor_string[12] = '\0';
    
    /* Determine vendor enum */
    if (memcmp(id->vendor_string, CPU_VENDOR_INTEL_STR, 12) == 0) {
        id->vendor = CPU_VENDOR_INTEL;
    } else if (memcmp(id->vendor_string, CPU_VENDOR_AMD_STR, 12) == 0) {
        id->vendor = CPU_VENDOR_AMD;
    } else {
        id->vendor = CPU_VENDOR_OTHER;
    }
    
    /* Get maximum extended CPUID leaf */
    cpuid(CPUID_EXT_MAX, 0, &regs);
    id->max_ext_leaf = regs.eax;
}

/**
 * Detect CPU version information
 */
static void detect_version(cpu_id_t *id)
{
    cpuid_regs_t regs;
    
    if (id->max_std_leaf < CPUID_FEATURES) {
        return;
    }
    
    cpuid(CPUID_FEATURES, 0, &regs);
    
    /* Extract version fields from EAX */
    id->stepping = regs.eax & 0xF;
    id->model = (regs.eax >> 4) & 0xF;
    id->family = (regs.eax >> 8) & 0xF;
    id->type = (regs.eax >> 12) & 0x3;
    id->ext_model = (regs.eax >> 16) & 0xF;
    id->ext_family = (regs.eax >> 20) & 0xFF;
    
    /* Calculate display family and model */
    if (id->family == 0xF) {
        id->display_family = id->family + id->ext_family;
    } else {
        id->display_family = id->family;
    }
    
    if (id->family == 0x6 || id->family == 0xF) {
        id->display_model = (id->ext_model << 4) | id->model;
    } else {
        id->display_model = id->model;
    }
}

/**
 * Detect CPU brand string
 */
static void detect_brand_string(cpu_id_t *id)
{
    cpuid_regs_t regs;
    
    if (id->max_ext_leaf < CPUID_EXT_BRAND_3) {
        id->brand_string[0] = '\0';
        return;
    }
    
    /* Brand string spans three CPUID leaves */
    cpuid(CPUID_EXT_BRAND_1, 0, &regs);
    memcpy(&id->brand_string[0], &regs, 16);
    
    cpuid(CPUID_EXT_BRAND_2, 0, &regs);
    memcpy(&id->brand_string[16], &regs, 16);
    
    cpuid(CPUID_EXT_BRAND_3, 0, &regs);
    memcpy(&id->brand_string[32], &regs, 16);
    
    id->brand_string[48] = '\0';
    
    /* Trim leading spaces */
    char *src = id->brand_string;
    while (*src == ' ') src++;
    if (src != id->brand_string) {
        memmove(id->brand_string, src, strlen(src) + 1);
    }
}

/* ===========================================================================
 * Feature Detection
 * ===========================================================================
 */

/**
 * Detect CPU features from CPUID
 */
static void detect_features(cpu_features_t *feat, const cpu_id_t *id)
{
    cpuid_regs_t regs;
    
    memset(feat, 0, sizeof(*feat));
    
    /* Standard features (CPUID.01H) */
    if (id->max_std_leaf >= CPUID_FEATURES) {
        cpuid(CPUID_FEATURES, 0, &regs);
        feat->ecx = regs.ecx;
        feat->edx = regs.edx;
    }
    
    /* Extended features (CPUID.80000001H) */
    if (id->max_ext_leaf >= CPUID_EXT_FEATURES_1) {
        cpuid(CPUID_EXT_FEATURES_1, 0, &regs);
        feat->ext_ecx = regs.ecx;
        feat->ext_edx = regs.edx;
    }
    
    /* Structured extended features (CPUID.07H) */
    if (id->max_std_leaf >= CPUID_EXT_FEATURES) {
        cpuid(CPUID_EXT_FEATURES, 0, &regs);
        feat->feat7_ebx = regs.ebx;
        feat->feat7_ecx = regs.ecx;
        feat->feat7_edx = regs.edx;
    }
}

/**
 * Detect address size information
 */
static void detect_address_sizes(cpu_info_t *info)
{
    cpuid_regs_t regs;
    
    if (info->id.max_ext_leaf >= CPUID_EXT_ADDR_SIZE) {
        cpuid(CPUID_EXT_ADDR_SIZE, 0, &regs);
        info->phys_addr_bits = regs.eax & 0xFF;
        info->virt_addr_bits = (regs.eax >> 8) & 0xFF;
        info->guest_phys_bits = (regs.eax >> 16) & 0xFF;
        
        /* Guest physical bits defaults to physical if not specified */
        if (info->guest_phys_bits == 0) {
            info->guest_phys_bits = info->phys_addr_bits;
        }
    } else {
        /* Default for older CPUs */
        info->phys_addr_bits = 36;
        info->virt_addr_bits = 48;
        info->guest_phys_bits = 36;
    }
}

/* ===========================================================================
 * Intel VMX Detection
 * ===========================================================================
 */

/**
 * Detect Intel VMX capabilities
 */
static void detect_vmx_capabilities(vmx_caps_t *vmx, const cpu_features_t *feat)
{
    uint64_t val;
    
    memset(vmx, 0, sizeof(*vmx));
    
    /* Check if VMX is supported */
    if (!(feat->ecx & CPUID_FEAT_ECX_VMX)) {
        vmx->supported = false;
        return;
    }
    
    vmx->supported = true;
    
    /* Read IA32_FEATURE_CONTROL MSR */
    val = rdmsr(MSR_IA32_FEATURE_CONTROL);
    vmx->locked = (val & FEATURE_CONTROL_LOCKED) != 0;
    vmx->enabled = (val & FEATURE_CONTROL_VMXON) != 0;
    
    /* If not locked, VMX can potentially be enabled */
    if (!vmx->locked) {
        vmx->enabled = true;  /* Can be enabled */
    }
    
    /* If VMX is not enabled and locked, we can't use it */
    if (vmx->locked && !vmx->enabled) {
        return;
    }
    
    /* Read VMX Basic MSR */
    val = rdmsr(MSR_IA32_VMX_BASIC);
    vmx->vmcs_revision = val & 0x7FFFFFFF;
    vmx->vmcs_size = (val >> 32) & 0x1FFF;
    vmx->vmcs_mem_type = (val >> 50) & 0xF;
    vmx->ins_outs_info = (val & VMX_BASIC_INS_OUTS) != 0;
    vmx->true_ctls = (val & VMX_BASIC_TRUE_CTLS) != 0;
    
    /* Read Pin-Based VM-Execution Controls */
    if (vmx->true_ctls) {
        val = rdmsr(MSR_IA32_VMX_TRUE_PINBASED_CTLS);
    } else {
        val = rdmsr(MSR_IA32_VMX_PINBASED_CTLS);
    }
    vmx->pin_based_ctls_0 = val & 0xFFFFFFFF;
    vmx->pin_based_ctls_1 = val >> 32;
    
    /* Read Primary Processor-Based Controls */
    if (vmx->true_ctls) {
        val = rdmsr(MSR_IA32_VMX_TRUE_PROCBASED_CTLS);
    } else {
        val = rdmsr(MSR_IA32_VMX_PROCBASED_CTLS);
    }
    vmx->proc_based_ctls_0 = val & 0xFFFFFFFF;
    vmx->proc_based_ctls_1 = val >> 32;
    
    /* Check for secondary processor-based controls */
    if (vmx->proc_based_ctls_1 & VMX_PROC_SECONDARY_CTLS) {
        val = rdmsr(MSR_IA32_VMX_PROCBASED_CTLS2);
        vmx->proc_based_ctls2_0 = val & 0xFFFFFFFF;
        vmx->proc_based_ctls2_1 = val >> 32;
        
        /* Check for key features */
        vmx->ept_supported = (vmx->proc_based_ctls2_1 & VMX_PROC2_EPT) != 0;
        vmx->vpid_supported = (vmx->proc_based_ctls2_1 & VMX_PROC2_VPID) != 0;
        vmx->unrestricted_guest = (vmx->proc_based_ctls2_1 & VMX_PROC2_UNRESTRICTED) != 0;
        vmx->posted_interrupts = (vmx->pin_based_ctls_1 & VMX_PIN_POSTED_INTERRUPTS) != 0;
    }
    
    /* Check for preemption timer */
    vmx->preemption_timer = (vmx->pin_based_ctls_1 & VMX_PIN_PREEMPT_TIMER) != 0;
    
    /* Read VM-Exit Controls */
    if (vmx->true_ctls) {
        val = rdmsr(MSR_IA32_VMX_TRUE_EXIT_CTLS);
    } else {
        val = rdmsr(MSR_IA32_VMX_EXIT_CTLS);
    }
    vmx->exit_ctls_0 = val & 0xFFFFFFFF;
    vmx->exit_ctls_1 = val >> 32;
    
    /* Read VM-Entry Controls */
    if (vmx->true_ctls) {
        val = rdmsr(MSR_IA32_VMX_TRUE_ENTRY_CTLS);
    } else {
        val = rdmsr(MSR_IA32_VMX_ENTRY_CTLS);
    }
    vmx->entry_ctls_0 = val & 0xFFFFFFFF;
    vmx->entry_ctls_1 = val >> 32;
    
    /* Read EPT/VPID capabilities if EPT is supported */
    if (vmx->ept_supported) {
        val = rdmsr(MSR_IA32_VMX_EPT_VPID_CAP);
        vmx->ept_vpid_cap = val;
        
        vmx->ept_ad_bits = (val & VMX_EPT_AD_BITS) != 0;
        vmx->ept_1gb_pages = (val & VMX_EPT_1GB_PAGE) != 0;
        vmx->invept_supported = (val & VMX_EPT_INVEPT) != 0;
        vmx->invvpid_supported = (val & VMX_VPID_INVVPID) != 0;
    }
    
    /* Read CR0/CR4 fixed bits */
    vmx->cr0_fixed0 = rdmsr(MSR_IA32_VMX_CR0_FIXED0);
    vmx->cr0_fixed1 = rdmsr(MSR_IA32_VMX_CR0_FIXED1);
    vmx->cr4_fixed0 = rdmsr(MSR_IA32_VMX_CR4_FIXED0);
    vmx->cr4_fixed1 = rdmsr(MSR_IA32_VMX_CR4_FIXED1);
}

/* ===========================================================================
 * AMD SVM Detection
 * ===========================================================================
 */

/**
 * Detect AMD SVM capabilities
 */
static void detect_svm_capabilities(svm_caps_t *svm, const cpu_features_t *feat, 
                                     const cpu_id_t *id)
{
    cpuid_regs_t regs;
    uint64_t val;
    
    memset(svm, 0, sizeof(*svm));
    
    /* Check if SVM is supported */
    if (!(feat->ext_ecx & CPUID_EXT_ECX_SVM)) {
        svm->supported = false;
        return;
    }
    
    svm->supported = true;
    
    /* Check VM_CR MSR for SVM status */
    val = rdmsr(MSR_AMD_VM_CR);
    svm->disabled_by_bios = (val & VM_CR_SVMDIS) != 0;
    svm->locked = (val & VM_CR_LOCK) != 0;
    
    /* Check EFER for SVM enable status */
    val = rdmsr(MSR_EFER);
    svm->enabled = (val & EFER_SVME) != 0;
    
    /* If SVM is disabled by BIOS and locked, we can't use it */
    if (svm->disabled_by_bios && svm->locked) {
        return;
    }
    
    /* Get SVM features from CPUID */
    if (id->max_ext_leaf >= CPUID_SVM_FEATURES) {
        cpuid(CPUID_SVM_FEATURES, 0, &regs);
        
        svm->svm_revision = regs.eax & 0xFF;
        svm->nasid = regs.ebx;
        svm->features = regs.edx;
        
        /* Extract key features */
        svm->npt_supported = (regs.edx & SVM_FEAT_NPT) != 0;
        svm->nrip_save = (regs.edx & SVM_FEAT_NRIP_SAVE) != 0;
        svm->vmcb_clean = (regs.edx & SVM_FEAT_VMCB_CLEAN) != 0;
        svm->flush_by_asid = (regs.edx & SVM_FEAT_FLUSH_BY_ASID) != 0;
        svm->decode_assists = (regs.edx & SVM_FEAT_DECODE_ASSISTS) != 0;
        svm->pause_filter = (regs.edx & SVM_FEAT_PAUSE_FILTER) != 0;
        svm->avic_supported = (regs.edx & SVM_FEAT_AVIC) != 0;
        svm->vgif_supported = (regs.edx & SVM_FEAT_VGIF) != 0;
        svm->vnmi_supported = (regs.edx & SVM_FEAT_VNMI) != 0;
    }
}

/* ===========================================================================
 * Public API Implementation
 * ===========================================================================
 */

/**
 * Initialize CPU detection
 */
int cpu_init(void)
{
    memset(&g_cpu_info, 0, sizeof(g_cpu_info));
    
    /* Detect CPU identification */
    detect_vendor(&g_cpu_info.id);
    detect_version(&g_cpu_info.id);
    detect_brand_string(&g_cpu_info.id);
    
    /* Detect features */
    detect_features(&g_cpu_info.features, &g_cpu_info.id);
    
    /* Detect address sizes */
    detect_address_sizes(&g_cpu_info);
    
    /* Detect virtualization capabilities based on vendor */
    if (g_cpu_info.id.vendor == CPU_VENDOR_INTEL) {
        detect_vmx_capabilities(&g_cpu_info.vmx, &g_cpu_info.features);
    } else if (g_cpu_info.id.vendor == CPU_VENDOR_AMD) {
        detect_svm_capabilities(&g_cpu_info.svm, &g_cpu_info.features, 
                                &g_cpu_info.id);
    }
    
    /* Get cache line size */
    if (g_cpu_info.id.max_std_leaf >= CPUID_FEATURES) {
        cpuid_regs_t regs;
        cpuid(CPUID_FEATURES, 0, &regs);
        g_cpu_info.cache_line_size = ((regs.ebx >> 8) & 0xFF) * 8;
    }
    
    /* Get topology info */
    if (g_cpu_info.id.max_std_leaf >= CPUID_FEATURES) {
        cpuid_regs_t regs;
        cpuid(CPUID_FEATURES, 0, &regs);
        if (regs.edx & CPUID_FEAT_EDX_HTT) {
            g_cpu_info.max_logical_cpus = (regs.ebx >> 16) & 0xFF;
        } else {
            g_cpu_info.max_logical_cpus = 1;
        }
    }
    
    g_cpu_initialized = true;
    return 0;
}

/**
 * Get CPU information
 */
const cpu_info_t *cpu_get_info(void)
{
    return &g_cpu_info;
}

/**
 * Check if virtualization is supported
 */
bool cpu_has_virtualization(void)
{
    return cpu_has_vmx() || cpu_has_svm();
}

/**
 * Check if VMX is available
 */
bool cpu_has_vmx(void)
{
    if (!g_cpu_initialized) return false;
    
    return g_cpu_info.vmx.supported && 
           (g_cpu_info.vmx.enabled || !g_cpu_info.vmx.locked);
}

/**
 * Check if SVM is available
 */
bool cpu_has_svm(void)
{
    if (!g_cpu_initialized) return false;
    
    return g_cpu_info.svm.supported && 
           !(g_cpu_info.svm.disabled_by_bios && g_cpu_info.svm.locked);
}

/**
 * Check if EPT is supported
 */
bool cpu_has_ept(void)
{
    if (!g_cpu_initialized) return false;
    return g_cpu_info.vmx.ept_supported;
}

/**
 * Check if NPT is supported
 */
bool cpu_has_npt(void)
{
    if (!g_cpu_initialized) return false;
    return g_cpu_info.svm.npt_supported;
}

/* ===========================================================================
 * Debug Output
 * ===========================================================================
 */

/**
 * Dump CPU information
 */
void cpu_dump_info(void)
{
    const cpu_info_t *info = &g_cpu_info;
    
    print_string("\n=== CPU Information ===\n");
    
    /* Vendor and brand */
    print_string("Vendor: ");
    print_string(info->id.vendor_string);
    switch (info->id.vendor) {
        case CPU_VENDOR_INTEL: print_string(" (Intel)\n"); break;
        case CPU_VENDOR_AMD:   print_string(" (AMD)\n"); break;
        default:               print_string(" (Unknown)\n"); break;
    }
    
    print_string("Brand: ");
    print_string(info->id.brand_string);
    print_string("\n");
    
    /* Version */
    print_string("Family: ");
    print_hex(info->id.display_family);
    print_string("  Model: ");
    print_hex(info->id.display_model);
    print_string("  Stepping: ");
    print_hex(info->id.stepping);
    print_string("\n");
    
    /* Address sizes */
    print_string("Physical Address Bits: ");
    print_dec(info->phys_addr_bits);
    print_string("  Virtual: ");
    print_dec(info->virt_addr_bits);
    print_string("  Guest Physical: ");
    print_dec(info->guest_phys_bits);
    print_string("\n");
    
    /* CPUID support */
    print_string("Max CPUID Leaf: ");
    print_hex(info->id.max_std_leaf);
    print_string("  Extended: ");
    print_hex(info->id.max_ext_leaf);
    print_string("\n");
    
    /* Key features */
    print_string("\nKey Features:\n");
    print_string("  SSE:     "); print_string((info->features.edx & CPUID_FEAT_EDX_SSE) ? "Yes" : "No"); print_string("\n");
    print_string("  SSE2:    "); print_string((info->features.edx & CPUID_FEAT_EDX_SSE2) ? "Yes" : "No"); print_string("\n");
    print_string("  SSE3:    "); print_string((info->features.ecx & CPUID_FEAT_ECX_SSE3) ? "Yes" : "No"); print_string("\n");
    print_string("  SSE4.1:  "); print_string((info->features.ecx & CPUID_FEAT_ECX_SSE4_1) ? "Yes" : "No"); print_string("\n");
    print_string("  SSE4.2:  "); print_string((info->features.ecx & CPUID_FEAT_ECX_SSE4_2) ? "Yes" : "No"); print_string("\n");
    print_string("  AVX:     "); print_string((info->features.ecx & CPUID_FEAT_ECX_AVX) ? "Yes" : "No"); print_string("\n");
    print_string("  AES-NI:  "); print_string((info->features.ecx & CPUID_FEAT_ECX_AES) ? "Yes" : "No"); print_string("\n");
    print_string("  XSAVE:   "); print_string((info->features.ecx & CPUID_FEAT_ECX_XSAVE) ? "Yes" : "No"); print_string("\n");
    print_string("  x2APIC:  "); print_string((info->features.ecx & CPUID_FEAT_ECX_X2APIC) ? "Yes" : "No"); print_string("\n");
    print_string("  PCID:    "); print_string((info->features.ecx & CPUID_FEAT_ECX_PCID) ? "Yes" : "No"); print_string("\n");
    print_string("  RDRAND:  "); print_string((info->features.ecx & CPUID_FEAT_ECX_RDRAND) ? "Yes" : "No"); print_string("\n");
    
    /* Virtualization support summary */
    print_string("\nVirtualization Support:\n");
    if (info->id.vendor == CPU_VENDOR_INTEL) {
        print_string("  VMX (VT-x): ");
        if (info->vmx.supported) {
            if (info->vmx.enabled || !info->vmx.locked) {
                print_string("Available\n");
            } else {
                print_string("Disabled in BIOS (locked)\n");
            }
        } else {
            print_string("Not supported\n");
        }
    } else if (info->id.vendor == CPU_VENDOR_AMD) {
        print_string("  SVM (AMD-V): ");
        if (info->svm.supported) {
            if (info->svm.disabled_by_bios && info->svm.locked) {
                print_string("Disabled in BIOS (locked)\n");
            } else {
                print_string("Available\n");
            }
        } else {
            print_string("Not supported\n");
        }
    }
    
    /* Hypervisor detection */
    if (info->features.ecx & CPUID_FEAT_ECX_HYPERVISOR) {
        print_string("  Running under hypervisor: Yes (nested virt)\n");
    }
}

/**
 * Dump VMX capabilities
 */
void cpu_dump_vmx_caps(void)
{
    const vmx_caps_t *vmx = &g_cpu_info.vmx;
    
    print_string("\n=== Intel VMX Capabilities ===\n");
    
    if (!vmx->supported) {
        print_string("VMX not supported on this CPU\n");
        return;
    }
    
    /* Basic info */
    print_string("VMCS Revision: ");
    print_hex(vmx->vmcs_revision);
    print_string("\n");
    
    print_string("VMCS Size: ");
    print_dec(vmx->vmcs_size);
    print_string(" bytes\n");
    
    print_string("VMCS Memory Type: ");
    switch (vmx->vmcs_mem_type) {
        case 0: print_string("Uncacheable (UC)\n"); break;
        case 6: print_string("Write-Back (WB)\n"); break;
        default: print_hex(vmx->vmcs_mem_type); print_string("\n"); break;
    }
    
    /* Status */
    print_string("\nStatus:\n");
    print_string("  Feature Control Locked: ");
    print_string(vmx->locked ? "Yes" : "No");
    print_string("\n");
    
    print_string("  VMX Enabled: ");
    print_string(vmx->enabled ? "Yes" : "No");
    print_string("\n");
    
    print_string("  True VMX Controls: ");
    print_string(vmx->true_ctls ? "Yes" : "No");
    print_string("\n");
    
    /* Key features */
    print_string("\nKey Features:\n");
    print_string("  EPT (Extended Page Tables): ");
    print_string(vmx->ept_supported ? "Yes" : "No");
    print_string("\n");
    
    print_string("  VPID: ");
    print_string(vmx->vpid_supported ? "Yes" : "No");
    print_string("\n");
    
    print_string("  Unrestricted Guest: ");
    print_string(vmx->unrestricted_guest ? "Yes" : "No");
    print_string("\n");
    
    print_string("  Posted Interrupts: ");
    print_string(vmx->posted_interrupts ? "Yes" : "No");
    print_string("\n");
    
    print_string("  Preemption Timer: ");
    print_string(vmx->preemption_timer ? "Yes" : "No");
    print_string("\n");
    
    if (vmx->ept_supported) {
        print_string("\nEPT Capabilities:\n");
        print_string("  Access/Dirty Bits: ");
        print_string(vmx->ept_ad_bits ? "Yes" : "No");
        print_string("\n");
        
        print_string("  1GB Pages: ");
        print_string(vmx->ept_1gb_pages ? "Yes" : "No");
        print_string("\n");
        
        print_string("  INVEPT: ");
        print_string(vmx->invept_supported ? "Yes" : "No");
        print_string("\n");
        
        print_string("  INVVPID: ");
        print_string(vmx->invvpid_supported ? "Yes" : "No");
        print_string("\n");
    }
    
    /* CR fixed bits */
    print_string("\nCR0 Fixed Bits:\n");
    print_string("  Must be 0: ");
    print_hex64(~vmx->cr0_fixed1 & 0xFFFFFFFF);
    print_string("\n");
    print_string("  Must be 1: ");
    print_hex64(vmx->cr0_fixed0);
    print_string("\n");
    
    print_string("CR4 Fixed Bits:\n");
    print_string("  Must be 0: ");
    print_hex64(~vmx->cr4_fixed1 & 0xFFFFFFFF);
    print_string("\n");
    print_string("  Must be 1: ");
    print_hex64(vmx->cr4_fixed0);
    print_string("\n");
}

/**
 * Dump SVM capabilities
 */
void cpu_dump_svm_caps(void)
{
    const svm_caps_t *svm = &g_cpu_info.svm;
    
    print_string("\n=== AMD SVM Capabilities ===\n");
    
    if (!svm->supported) {
        print_string("SVM not supported on this CPU\n");
        return;
    }
    
    /* Basic info */
    print_string("SVM Revision: ");
    print_dec(svm->svm_revision);
    print_string("\n");
    
    print_string("Number of ASIDs: ");
    print_dec(svm->nasid);
    print_string("\n");
    
    /* Status */
    print_string("\nStatus:\n");
    print_string("  Disabled by BIOS: ");
    print_string(svm->disabled_by_bios ? "Yes" : "No");
    print_string("\n");
    
    print_string("  SVM Lock: ");
    print_string(svm->locked ? "Yes" : "No");
    print_string("\n");
    
    print_string("  Currently Enabled: ");
    print_string(svm->enabled ? "Yes" : "No");
    print_string("\n");
    
    /* Features */
    print_string("\nFeatures:\n");
    print_string("  NPT (Nested Page Tables): ");
    print_string(svm->npt_supported ? "Yes" : "No");
    print_string("\n");
    
    print_string("  Next RIP Save: ");
    print_string(svm->nrip_save ? "Yes" : "No");
    print_string("\n");
    
    print_string("  VMCB Clean Bits: ");
    print_string(svm->vmcb_clean ? "Yes" : "No");
    print_string("\n");
    
    print_string("  Flush by ASID: ");
    print_string(svm->flush_by_asid ? "Yes" : "No");
    print_string("\n");
    
    print_string("  Decode Assists: ");
    print_string(svm->decode_assists ? "Yes" : "No");
    print_string("\n");
    
    print_string("  Pause Filter: ");
    print_string(svm->pause_filter ? "Yes" : "No");
    print_string("\n");
    
    print_string("  AVIC (Adv. Virt. Int. Ctrl.): ");
    print_string(svm->avic_supported ? "Yes" : "No");
    print_string("\n");
    
    print_string("  Virtual GIF: ");
    print_string(svm->vgif_supported ? "Yes" : "No");
    print_string("\n");
    
    print_string("  Virtual NMI: ");
    print_string(svm->vnmi_supported ? "Yes" : "No");
    print_string("\n");
    
    /* Raw features for debugging */
    print_string("\nRaw Features (EDX): ");
    print_hex(svm->features);
    print_string("\n");
}
