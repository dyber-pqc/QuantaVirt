/* ===========================================================================
 * QuantaVirt Hypervisor - AMD SVM Initialization
 * File: hypervisor/arch/x86_64/svm/svm_init.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AMD Secure Virtual Machine (SVM) initialization and setup.
 *
 * This module handles:
 *   - SVM hardware detection and capability enumeration
 *   - EFER.SVME enablement
 *   - Host save area allocation
 *   - I/O and MSR permission map setup
 *   - Global SVM state management
 *
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2, Chapter 15
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/cpu.h>
#include <boot/svm.h>
#include <boot/print.h>
#include <boot/page_alloc.h>
#include <boot/string.h>

/* ===========================================================================
 * Global SVM State
 * ===========================================================================
 */

static svm_state_t g_svm_state = {
    .initialized = false,
    .enabled = false,
    .host_save = NULL,
    .host_save_pa = 0,
    .iopm = NULL,
    .iopm_pa = 0,
    .msrpm = NULL,
    .msrpm_pa = 0,
    .svm_revision = 0,
    .nasid = 0,
    .features = 0,
    .has_npt = false,
    .has_nrip = false,
    .has_vmcb_clean = false,
    .has_flush_asid = false,
    .has_decode_assists = false,
    .has_pause_filter = false,
    .has_avic = false,
    .has_vgif = false,
    .has_vnmi = false,
    .next_asid = 1,
    .vmrun_count = 0,
    .vmexit_count = 0
};

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static int svm_check_support(void);
static int svm_detect_features(void);
static int svm_alloc_structures(void);
static void svm_free_structures(void);
static void svm_setup_iopm(void);
static void svm_setup_msrpm(void);
static int svm_enable_hardware(void);
static void svm_disable_hardware(void);

/* ===========================================================================
 * SVM Initialization
 * ===========================================================================
 */

/**
 * Initialize AMD SVM support
 *
 * This function performs complete SVM initialization:
 * 1. Verify CPU supports SVM
 * 2. Check SVM is not locked/disabled by BIOS
 * 3. Detect SVM features (NPT, NRIP, etc.)
 * 4. Allocate required memory structures
 * 5. Enable EFER.SVME
 * 6. Set up host save area via VM_HSAVE_PA MSR
 *
 * @return  0 on success
 *          -ENOTSUP if SVM not supported
 *          -EBUSY if SVM locked by BIOS
 *          -ENOMEM if memory allocation failed
 *          -EIO if hardware enable failed
 */
int svm_init(void)
{
    int ret;

    print_str("[SVM] Initializing AMD SVM support...\n");

    /* Don't reinitialize */
    if (g_svm_state.initialized) {
        print_str("[SVM] Already initialized\n");
        return 0;
    }

    /* Step 1: Check CPU support */
    ret = svm_check_support();
    if (ret < 0) {
        print_str("[SVM] CPU does not support SVM\n");
        return ret;
    }

    /* Step 2: Detect features */
    ret = svm_detect_features();
    if (ret < 0) {
        print_str("[SVM] Feature detection failed\n");
        return ret;
    }

    /* Step 3: Allocate memory structures */
    ret = svm_alloc_structures();
    if (ret < 0) {
        print_str("[SVM] Memory allocation failed\n");
        return ret;
    }

    /* Step 4: Set up permission maps */
    svm_setup_iopm();
    svm_setup_msrpm();

    /* Step 5: Enable SVM in hardware */
    ret = svm_enable_hardware();
    if (ret < 0) {
        print_str("[SVM] Hardware enable failed\n");
        svm_free_structures();
        return ret;
    }

    g_svm_state.initialized = true;
    g_svm_state.enabled = true;

    print_str("[SVM] Initialization complete\n");
    print_str("[SVM]   Revision: ");
    print_dec(g_svm_state.svm_revision);
    print_str("\n");
    print_str("[SVM]   ASIDs available: ");
    print_dec(g_svm_state.nasid);
    print_str("\n");
    print_str("[SVM]   Features: NPT=");
    print_str(g_svm_state.has_npt ? "yes" : "no");
    print_str(" NRIP=");
    print_str(g_svm_state.has_nrip ? "yes" : "no");
    print_str(" VMCB_CLEAN=");
    print_str(g_svm_state.has_vmcb_clean ? "yes" : "no");
    print_str(" AVIC=");
    print_str(g_svm_state.has_avic ? "yes" : "no");
    print_str("\n");

    return 0;
}

/**
 * Shutdown SVM support
 *
 * Disables SVM and frees all allocated resources.
 */
void svm_shutdown(void)
{
    if (!g_svm_state.initialized) {
        return;
    }

    print_str("[SVM] Shutting down...\n");

    /* Disable SVM hardware */
    svm_disable_hardware();

    /* Free allocated structures */
    svm_free_structures();

    /* Reset state */
    g_svm_state.initialized = false;
    g_svm_state.enabled = false;

    print_str("[SVM] Shutdown complete\n");
}

/**
 * Check if SVM is initialized and enabled
 */
bool svm_is_enabled(void)
{
    return g_svm_state.initialized && g_svm_state.enabled;
}

/**
 * Get SVM global state (read-only)
 */
const svm_state_t *svm_get_state(void)
{
    return &g_svm_state;
}

/* ===========================================================================
 * Internal Helper Functions
 * ===========================================================================
 */

/**
 * Check if CPU supports SVM
 *
 * Verifies:
 * - CPU is AMD
 * - CPUID.80000001H:ECX.SVM bit is set
 * - VM_CR.SVMDIS is not set (SVM not disabled by BIOS)
 * - VM_CR.LOCK is acceptable
 */
static int svm_check_support(void)
{
    const cpu_info_t *cpu = cpu_get_info();
    uint64_t vm_cr;

    /* Must be AMD processor */
    if (cpu->id.vendor != CPU_VENDOR_AMD) {
        print_str("[SVM] Not an AMD processor\n");
        return -ENOTSUP;
    }

    /* Check SVM support in CPUID */
    if (!cpu->svm.supported) {
        print_str("[SVM] SVM not supported by CPU\n");
        return -ENOTSUP;
    }

    /* Read VM_CR MSR to check for BIOS restrictions */
    vm_cr = rdmsr(MSR_AMD_VM_CR);

    /* Check if SVM is disabled by BIOS */
    if (vm_cr & VM_CR_SVMDIS) {
        print_str("[SVM] SVM disabled by BIOS (VM_CR.SVMDIS=1)\n");
        
        /* Check if we can enable it */
        if (vm_cr & VM_CR_LOCK) {
            print_str("[SVM] VM_CR is locked, cannot enable SVM\n");
            return -EBUSY;
        }
        
        /* Try to clear SVMDIS */
        print_str("[SVM] Attempting to clear VM_CR.SVMDIS...\n");
        wrmsr(MSR_AMD_VM_CR, vm_cr & ~VM_CR_SVMDIS);
        
        /* Verify it worked */
        vm_cr = rdmsr(MSR_AMD_VM_CR);
        if (vm_cr & VM_CR_SVMDIS) {
            print_str("[SVM] Failed to clear VM_CR.SVMDIS\n");
            return -EBUSY;
        }
    }

    print_str("[SVM] SVM support verified\n");
    return 0;
}

/**
 * Detect SVM features from CPUID
 */
static int svm_detect_features(void)
{
    cpuid_regs_t regs;

    /* Get SVM features from CPUID.8000000AH */
    cpuid(CPUID_SVM_FEATURES, 0, &regs);

    /* EAX contains SVM revision */
    g_svm_state.svm_revision = regs.eax & 0xFF;

    /* EBX contains number of ASIDs */
    g_svm_state.nasid = regs.ebx;
    if (g_svm_state.nasid == 0) {
        /* Must have at least 1 ASID */
        g_svm_state.nasid = 1;
    }

    /* EDX contains feature flags */
    g_svm_state.features = regs.edx;

    /* Decode feature flags */
    g_svm_state.has_npt = !!(regs.edx & SVM_FEAT_NPT);
    g_svm_state.has_nrip = !!(regs.edx & SVM_FEAT_NRIP_SAVE);
    g_svm_state.has_vmcb_clean = !!(regs.edx & SVM_FEAT_VMCB_CLEAN);
    g_svm_state.has_flush_asid = !!(regs.edx & SVM_FEAT_FLUSH_BY_ASID);
    g_svm_state.has_decode_assists = !!(regs.edx & SVM_FEAT_DECODE_ASSISTS);
    g_svm_state.has_pause_filter = !!(regs.edx & SVM_FEAT_PAUSE_FILTER);
    g_svm_state.has_avic = !!(regs.edx & SVM_FEAT_AVIC);
    g_svm_state.has_vgif = !!(regs.edx & SVM_FEAT_VGIF);
    g_svm_state.has_vnmi = !!(regs.edx & SVM_FEAT_VNMI);

    print_str("[SVM] Features detected:\n");
    print_str("[SVM]   NPT (Nested Page Tables): ");
    print_str(g_svm_state.has_npt ? "supported\n" : "not supported\n");
    print_str("[SVM]   NRIP Save: ");
    print_str(g_svm_state.has_nrip ? "supported\n" : "not supported\n");
    print_str("[SVM]   VMCB Clean Bits: ");
    print_str(g_svm_state.has_vmcb_clean ? "supported\n" : "not supported\n");
    print_str("[SVM]   Flush by ASID: ");
    print_str(g_svm_state.has_flush_asid ? "supported\n" : "not supported\n");
    print_str("[SVM]   Decode Assists: ");
    print_str(g_svm_state.has_decode_assists ? "supported\n" : "not supported\n");
    print_str("[SVM]   Pause Filter: ");
    print_str(g_svm_state.has_pause_filter ? "supported\n" : "not supported\n");
    print_str("[SVM]   AVIC: ");
    print_str(g_svm_state.has_avic ? "supported\n" : "not supported\n");
    print_str("[SVM]   Virtual GIF: ");
    print_str(g_svm_state.has_vgif ? "supported\n" : "not supported\n");
    print_str("[SVM]   Virtual NMI: ");
    print_str(g_svm_state.has_vnmi ? "supported\n" : "not supported\n");

    return 0;
}

/**
 * Allocate SVM memory structures
 *
 * Allocates:
 * - Host save area (4KB, page-aligned)
 * - I/O permission map (12KB, page-aligned)
 * - MSR permission map (8KB, page-aligned)
 */
static int svm_alloc_structures(void)
{
    /* Allocate host save area (1 page = 4KB) */
    g_svm_state.host_save = page_alloc_zero();
    if (!g_svm_state.host_save) {
        print_str("[SVM] Failed to allocate host save area\n");
        return -ENOMEM;
    }
    g_svm_state.host_save_pa = (uint64_t)g_svm_state.host_save;  /* Identity mapped */
    print_str("[SVM] Host save area at PA: 0x");
    print_hex(g_svm_state.host_save_pa);
    print_str("\n");

    /* Allocate I/O permission map (12KB = 3 pages) */
    g_svm_state.iopm = (void *)(uintptr_t)page_alloc_contiguous(3);
    if (!g_svm_state.iopm) {
        print_str("[SVM] Failed to allocate IOPM\n");
        page_free(g_svm_state.host_save);
        g_svm_state.host_save = NULL;
        return -ENOMEM;
    }
    memset(g_svm_state.iopm, 0, SVM_IOPM_SIZE);
    g_svm_state.iopm_pa = (uint64_t)g_svm_state.iopm;
    print_str("[SVM] IOPM at PA: 0x");
    print_hex(g_svm_state.iopm_pa);
    print_str("\n");

    /* Allocate MSR permission map (8KB = 2 pages) */
    g_svm_state.msrpm = (void *)(uintptr_t)page_alloc_contiguous(2);
    if (!g_svm_state.msrpm) {
        print_str("[SVM] Failed to allocate MSRPM\n");
        page_free_contiguous(g_svm_state.iopm, 3);
        g_svm_state.iopm = NULL;
        page_free(g_svm_state.host_save);
        g_svm_state.host_save = NULL;
        return -ENOMEM;
    }
    memset(g_svm_state.msrpm, 0, SVM_MSRPM_SIZE);
    g_svm_state.msrpm_pa = (uint64_t)g_svm_state.msrpm;
    print_str("[SVM] MSRPM at PA: 0x");
    print_hex(g_svm_state.msrpm_pa);
    print_str("\n");

    return 0;
}

/**
 * Free SVM memory structures
 */
static void svm_free_structures(void)
{
    if (g_svm_state.msrpm) {
        page_free_contiguous(g_svm_state.msrpm, 2);
        g_svm_state.msrpm = NULL;
        g_svm_state.msrpm_pa = 0;
    }

    if (g_svm_state.iopm) {
        page_free_contiguous(g_svm_state.iopm, 3);
        g_svm_state.iopm = NULL;
        g_svm_state.iopm_pa = 0;
    }

    if (g_svm_state.host_save) {
        page_free(g_svm_state.host_save);
        g_svm_state.host_save = NULL;
        g_svm_state.host_save_pa = 0;
    }
}

/**
 * Set up I/O permission map
 *
 * The IOPM is a bitmap where each bit controls access to an I/O port.
 * Bit=0 means allow access, bit=1 means intercept.
 *
 * For now, we intercept all I/O ports (set all bits to 1).
 * This allows us to emulate all I/O for the guest.
 */
static void svm_setup_iopm(void)
{
    /* Set all bits to 1 to intercept all I/O ports */
    memset(g_svm_state.iopm, 0xFF, SVM_IOPM_SIZE);

    print_str("[SVM] IOPM configured (all ports intercepted)\n");
}

/**
 * Set up MSR permission map
 *
 * The MSRPM is a bitmap controlling MSR access.
 * It covers three ranges:
 *   0x0000_0000 - 0x0000_1FFF (offset 0x000)
 *   0xC000_0000 - 0xC000_1FFF (offset 0x800)
 *   0xC001_0000 - 0xC001_1FFF (offset 0x1000)
 *
 * Each MSR has 2 bits: bit 0 = read intercept, bit 1 = write intercept
 * Bit=0 means allow, bit=1 means intercept.
 *
 * For now, we intercept all MSR accesses.
 */
static void svm_setup_msrpm(void)
{
    /* Set all bits to intercept all MSR accesses */
    memset(g_svm_state.msrpm, 0xFF, SVM_MSRPM_SIZE);

    print_str("[SVM] MSRPM configured (all MSRs intercepted)\n");
}

/**
 * Enable SVM in hardware
 *
 * Steps:
 * 1. Set EFER.SVME to enable SVM
 * 2. Write host save area address to VM_HSAVE_PA MSR
 */
static int svm_enable_hardware(void)
{
    uint64_t efer;

    print_str("[SVM] Enabling SVM in hardware...\n");

    /* Read current EFER */
    efer = rdmsr(MSR_EFER);
    print_str("[SVM] Current EFER: 0x");
    print_hex(efer);
    print_str("\n");

    /* Set SVME bit */
    efer |= EFER_SVME;
    wrmsr(MSR_EFER, efer);

    /* Verify SVME is set */
    efer = rdmsr(MSR_EFER);
    if (!(efer & EFER_SVME)) {
        print_str("[SVM] Failed to set EFER.SVME\n");
        return -EIO;
    }
    print_str("[SVM] EFER.SVME enabled, EFER: 0x");
    print_hex(efer);
    print_str("\n");

    /* Set host save area address */
    wrmsr(MSR_AMD_VM_HSAVE_PA, g_svm_state.host_save_pa);

    /* Verify host save area is set */
    uint64_t hsave_pa = rdmsr(MSR_AMD_VM_HSAVE_PA);
    if (hsave_pa != g_svm_state.host_save_pa) {
        print_str("[SVM] Failed to set VM_HSAVE_PA MSR\n");
        /* Disable SVME on failure */
        efer = rdmsr(MSR_EFER);
        efer &= ~EFER_SVME;
        wrmsr(MSR_EFER, efer);
        return -EIO;
    }
    print_str("[SVM] VM_HSAVE_PA set to: 0x");
    print_hex(hsave_pa);
    print_str("\n");

    print_str("[SVM] Hardware enabled successfully\n");
    return 0;
}

/**
 * Disable SVM in hardware
 */
static void svm_disable_hardware(void)
{
    uint64_t efer;

    print_str("[SVM] Disabling SVM in hardware...\n");

    /* Clear host save area */
    wrmsr(MSR_AMD_VM_HSAVE_PA, 0);

    /* Clear EFER.SVME */
    efer = rdmsr(MSR_EFER);
    efer &= ~EFER_SVME;
    wrmsr(MSR_EFER, efer);

    g_svm_state.enabled = false;

    print_str("[SVM] Hardware disabled\n");
}

/* ===========================================================================
 * ASID Management
 * ===========================================================================
 */

/**
 * Allocate an ASID for a vCPU
 *
 * @return  Valid ASID (1 to nasid-1), or 0 on failure
 */
uint32_t svm_alloc_asid(void)
{
    uint32_t asid;

    if (!g_svm_state.initialized) {
        return 0;
    }

    /* Simple round-robin ASID allocation */
    asid = g_svm_state.next_asid;
    g_svm_state.next_asid++;

    /* Wrap around, but skip ASID 0 (host) */
    if (g_svm_state.next_asid >= g_svm_state.nasid) {
        g_svm_state.next_asid = 1;
    }

    return asid;
}

/**
 * Free an ASID
 *
 * For now, this is a no-op since we use simple round-robin allocation.
 * A production implementation would use proper ASID tracking.
 */
void svm_free_asid(uint32_t asid)
{
    (void)asid;
    /* No-op for now */
}

/* ===========================================================================
 * Debugging Support
 * ===========================================================================
 */

/**
 * Dump SVM state for debugging
 */
void svm_dump_state(void)
{
    print_str("\n=== SVM Global State ===\n");
    print_str("Initialized: ");
    print_str(g_svm_state.initialized ? "yes" : "no");
    print_str("\n");
    print_str("Enabled: ");
    print_str(g_svm_state.enabled ? "yes" : "no");
    print_str("\n");
    print_str("SVM Revision: ");
    print_dec(g_svm_state.svm_revision);
    print_str("\n");
    print_str("Number of ASIDs: ");
    print_dec(g_svm_state.nasid);
    print_str("\n");
    print_str("Next ASID: ");
    print_dec(g_svm_state.next_asid);
    print_str("\n");
    print_str("Features: 0x");
    print_hex(g_svm_state.features);
    print_str("\n");
    print_str("  NPT: ");
    print_str(g_svm_state.has_npt ? "yes" : "no");
    print_str("\n");
    print_str("  NRIP Save: ");
    print_str(g_svm_state.has_nrip ? "yes" : "no");
    print_str("\n");
    print_str("  VMCB Clean: ");
    print_str(g_svm_state.has_vmcb_clean ? "yes" : "no");
    print_str("\n");
    print_str("  Flush by ASID: ");
    print_str(g_svm_state.has_flush_asid ? "yes" : "no");
    print_str("\n");
    print_str("  AVIC: ");
    print_str(g_svm_state.has_avic ? "yes" : "no");
    print_str("\n");
    print_str("  VGIF: ");
    print_str(g_svm_state.has_vgif ? "yes" : "no");
    print_str("\n");
    print_str("  VNMI: ");
    print_str(g_svm_state.has_vnmi ? "yes" : "no");
    print_str("\n");
    print_str("Host Save Area PA: 0x");
    print_hex(g_svm_state.host_save_pa);
    print_str("\n");
    print_str("IOPM PA: 0x");
    print_hex(g_svm_state.iopm_pa);
    print_str("\n");
    print_str("MSRPM PA: 0x");
    print_hex(g_svm_state.msrpm_pa);
    print_str("\n");
    print_str("VMRUN count: ");
    print_dec(g_svm_state.vmrun_count);
    print_str("\n");
    print_str("VMEXIT count: ");
    print_dec(g_svm_state.vmexit_count);
    print_str("\n");
    print_str("========================\n\n");
}
