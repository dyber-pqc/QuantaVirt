// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - CPU Feature Detection
 * File: hypervisor/arch/x86_64/cpu/features.c
 *
 * Probes and records all CPU capabilities at boot time.  The hypervisor
 * uses this information to decide which virtualization backend (VMX or
 * SVM) to use, which extended state areas to manage, and which features
 * to expose to guest VMs.
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 2A: Instruction Set Reference (CPUID)
 *            AMD64 Architecture Programmer's Manual, Volume 3
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/compiler.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/msr.h>
#include <quantavirt/cpuid_defs.h>

/* ===========================================================================
 * CR4 Bit Definitions
 * ===========================================================================
 */

#define CR4_VME         BIT(0)
#define CR4_PVI         BIT(1)
#define CR4_TSD         BIT(2)
#define CR4_DE          BIT(3)
#define CR4_PSE         BIT(4)
#define CR4_PAE         BIT(5)
#define CR4_MCE         BIT(6)
#define CR4_PGE         BIT(7)
#define CR4_PCE         BIT(8)
#define CR4_OSFXSR      BIT(9)
#define CR4_OSXMMEXCPT  BIT(10)
#define CR4_UMIP        BIT(11)
#define CR4_VMXE        BIT(13)
#define CR4_SMXE        BIT(14)
#define CR4_FSGSBASE    BIT(16)
#define CR4_PCIDE       BIT(17)
#define CR4_OSXSAVE     BIT(18)
#define CR4_SMEP        BIT(20)
#define CR4_SMAP        BIT(21)
#define CR4_PKE         BIT(22)

/* ===========================================================================
 * CPU Feature Bitfield Structure
 * ===========================================================================
 */

typedef struct cpu_features {
    /* Basic CPU info */
    cpu_vendor_t    vendor;
    uint16_t        family;
    uint8_t         model;
    uint8_t         stepping;
    uint32_t        max_std_leaf;
    uint32_t        max_ext_leaf;

    /* --- Virtualization features --- */
    bool vmx;                   /* Intel VT-x */
    bool svm;                   /* AMD-V (SVM) */
    bool ept;                   /* Extended Page Tables (Intel) */
    bool npt;                   /* Nested Page Tables (AMD) */
    bool vpid;                  /* Virtual Processor IDs (Intel) */
    bool unrestricted_guest;    /* Unrestricted guest (Intel) */
    bool posted_interrupts;     /* Posted interrupts (Intel) */
    bool preemption_timer;      /* VMX preemption timer */
    bool vmfunc;                /* VM functions */
    bool avic;                  /* AMD Advanced Virtual Interrupt Controller */
    bool sev;                   /* AMD Secure Encrypted Virtualization */
    bool sev_es;                /* AMD SEV Encrypted State */
    bool sev_snp;               /* AMD SEV Secure Nested Paging */

    /* --- x87 / SSE / AVX --- */
    bool fpu;
    bool sse;
    bool sse2;
    bool sse3;
    bool ssse3;
    bool sse4_1;
    bool sse4_2;
    bool avx;
    bool avx2;
    bool avx512f;
    bool avx512bw;
    bool avx512vl;
    bool avx512dq;
    bool avx512cd;
    bool fma;

    /* --- Crypto --- */
    bool aes_ni;
    bool pclmulqdq;
    bool sha;
    bool rdrand;
    bool rdseed;

    /* --- Memory / TLB --- */
    bool pae;
    bool pse;
    bool pge;
    bool pat;
    bool mtrr;
    bool nx;                    /* Execute Disable bit */
    bool smep;
    bool smap;
    bool pku;
    bool umip;
    bool pcid;
    bool invpcid;
    bool la57;                  /* 5-level paging */
    bool gbpages;              /* 1GB huge pages */

    /* --- System --- */
    bool tsc;
    bool tsc_invariant;
    bool tsc_deadline;
    bool rdtscp;
    bool apic;
    bool x2apic;
    bool htt;                   /* Hyper-Threading Technology */
    bool monitor_mwait;
    bool xsave;
    bool osxsave;
    bool fsgsbase;
    bool syscall;
    bool lm;                    /* Long Mode (64-bit) */

    /* --- Misc --- */
    bool popcnt;
    bool bmi1;
    bool bmi2;
    bool cmov;
    bool cmpxchg16b;
    bool movbe;
    bool clflush;
    bool clflushopt;
    bool clwb;

    /* Address sizes */
    uint8_t phys_addr_bits;
    uint8_t virt_addr_bits;
    uint8_t guest_phys_bits;

    bool    detected;
} cpu_features_t;

/* Global feature record */
static cpu_features_t g_features;

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static void features_detect_basic(void);
static void features_detect_std_01(void);
static void features_detect_std_07(void);
static void features_detect_xsave_leaf(void);
static void features_detect_ext_01(void);
static void features_detect_ext_07(void);
static void features_detect_ext_08(void);
static void features_detect_vmx_caps(void);
static void features_detect_svm_caps(void);

/* ===========================================================================
 * Feature Detection - Leaf Parsing
 * ===========================================================================
 */

/**
 * features_detect_basic - Read leaf 0 for vendor and max leaf
 */
static void features_detect_basic(void)
{
    cpuid_regs_t regs;

    cpuid(0, 0, &regs);
    g_features.max_std_leaf = regs.eax;

    /* Vendor detection */
    if (regs.ebx == 0x756E6547 && regs.edx == 0x49656E69 &&
        regs.ecx == 0x6C65746E) {
        g_features.vendor = CPU_VENDOR_INTEL;
    } else if (regs.ebx == 0x68747541 && regs.edx == 0x69746E65 &&
               regs.ecx == 0x444D4163) {
        g_features.vendor = CPU_VENDOR_AMD;
    } else {
        g_features.vendor = CPU_VENDOR_OTHER;
    }

    /* Extended max leaf */
    cpuid(0x80000000, 0, &regs);
    g_features.max_ext_leaf = regs.eax;
}

/**
 * features_detect_std_01 - Parse leaf 0x01 (version + feature flags)
 */
static void features_detect_std_01(void)
{
    cpuid_regs_t regs;
    uint32_t base_family, ext_family;
    uint32_t base_model, ext_model;

    if (g_features.max_std_leaf < 1)
        return;

    cpuid(1, 0, &regs);

    /* Decode family/model/stepping */
    base_family = (regs.eax >> 8) & 0xF;
    ext_family  = (regs.eax >> 20) & 0xFF;
    base_model  = (regs.eax >> 4) & 0xF;
    ext_model   = (regs.eax >> 16) & 0xF;

    if (base_family == 0xF)
        g_features.family = (uint16_t)(base_family + ext_family);
    else
        g_features.family = (uint16_t)base_family;

    if (base_family == 0x6 || base_family == 0xF)
        g_features.model = (uint8_t)((ext_model << 4) | base_model);
    else
        g_features.model = (uint8_t)base_model;

    g_features.stepping = (uint8_t)(regs.eax & 0xF);

    /* ECX features */
    g_features.sse3        = !!(regs.ecx & CPUID_01_ECX_SSE3);
    g_features.pclmulqdq   = !!(regs.ecx & CPUID_01_ECX_PCLMULQDQ);
    g_features.monitor_mwait = !!(regs.ecx & CPUID_01_ECX_MONITOR);
    g_features.vmx         = !!(regs.ecx & CPUID_01_ECX_VMX);
    g_features.ssse3       = !!(regs.ecx & CPUID_01_ECX_SSSE3);
    g_features.fma         = !!(regs.ecx & CPUID_01_ECX_FMA);
    g_features.sse4_1      = !!(regs.ecx & CPUID_01_ECX_SSE4_1);
    g_features.sse4_2      = !!(regs.ecx & CPUID_01_ECX_SSE4_2);
    g_features.x2apic      = !!(regs.ecx & CPUID_01_ECX_X2APIC);
    g_features.popcnt      = !!(regs.ecx & CPUID_01_ECX_POPCNT);
    g_features.aes_ni      = !!(regs.ecx & CPUID_01_ECX_AES);
    g_features.xsave       = !!(regs.ecx & CPUID_01_ECX_XSAVE);
    g_features.avx         = !!(regs.ecx & CPUID_01_ECX_AVX);
    g_features.rdrand      = !!(regs.ecx & CPUID_01_ECX_RDRAND);
    g_features.cmpxchg16b  = !!(regs.ecx & BIT(13));
    g_features.pcid        = !!(regs.ecx & BIT(17));
    g_features.tsc_deadline = !!(regs.ecx & BIT(24));
    g_features.movbe       = !!(regs.ecx & BIT(22));

    /* EDX features */
    g_features.fpu         = !!(regs.edx & CPUID_01_EDX_FPU);
    g_features.tsc         = !!(regs.edx & CPUID_01_EDX_TSC);
    g_features.pae         = !!(regs.edx & CPUID_01_EDX_PAE);
    g_features.apic        = !!(regs.edx & CPUID_01_EDX_APIC);
    g_features.mtrr        = !!(regs.edx & CPUID_01_EDX_MTRR);
    g_features.pge         = !!(regs.edx & CPUID_01_EDX_PGE);
    g_features.cmov        = !!(regs.edx & CPUID_01_EDX_CMOV);
    g_features.pat         = !!(regs.edx & CPUID_01_EDX_PAT);
    g_features.pse         = !!(regs.edx & BIT(3));
    g_features.clflush     = !!(regs.edx & BIT(19));
    g_features.sse         = !!(regs.edx & CPUID_01_EDX_SSE);
    g_features.sse2        = !!(regs.edx & CPUID_01_EDX_SSE2);
    g_features.htt         = !!(regs.edx & CPUID_01_EDX_HTT);
    g_features.syscall     = !!(regs.edx & BIT(11));
}

/**
 * features_detect_std_07 - Parse leaf 0x07 (structured extended features)
 */
static void features_detect_std_07(void)
{
    cpuid_regs_t regs;

    if (g_features.max_std_leaf < 7)
        return;

    cpuid(7, 0, &regs);

    /* EBX features */
    g_features.fsgsbase    = !!(regs.ebx & CPUID_07_EBX_FSGSBASE);
    g_features.bmi1        = !!(regs.ebx & CPUID_07_EBX_BMI1);
    g_features.avx2        = !!(regs.ebx & CPUID_07_EBX_AVX2);
    g_features.smep        = !!(regs.ebx & CPUID_07_EBX_SMEP);
    g_features.bmi2        = !!(regs.ebx & CPUID_07_EBX_BMI2);
    g_features.invpcid     = !!(regs.ebx & CPUID_07_EBX_INVPCID);
    g_features.avx512f     = !!(regs.ebx & CPUID_07_EBX_AVX512F);
    g_features.rdseed      = !!(regs.ebx & CPUID_07_EBX_RDSEED);
    g_features.smap        = !!(regs.ebx & CPUID_07_EBX_SMAP);
    g_features.sha         = !!(regs.ebx & CPUID_07_EBX_SHA);
    g_features.clflushopt  = !!(regs.ebx & BIT(23));
    g_features.clwb        = !!(regs.ebx & BIT(24));
    g_features.avx512dq    = !!(regs.ebx & BIT(17));
    g_features.avx512cd    = !!(regs.ebx & BIT(28));
    g_features.avx512bw    = !!(regs.ebx & BIT(30));
    g_features.avx512vl    = !!(regs.ebx & BIT(31));

    /* ECX features */
    g_features.pku         = !!(regs.ecx & BIT(3));
    g_features.umip        = !!(regs.ecx & BIT(2));
    g_features.la57        = !!(regs.ecx & BIT(16));
}

/**
 * features_detect_xsave_leaf - Parse leaf 0xD for XSAVE support confirmation
 */
static void features_detect_xsave_leaf(void)
{
    cpuid_regs_t regs;

    if (!g_features.xsave || g_features.max_std_leaf < 0x0D)
        return;

    cpuid(0x0D, 1, &regs);
    /* Check XSAVEOPT (bit 0), XSAVEC (bit 1), XSAVES (bit 3) */
    g_features.osxsave = !!(read_cr4() & CR4_OSXSAVE);
}

/**
 * features_detect_ext_01 - Parse extended leaf 0x80000001
 */
static void features_detect_ext_01(void)
{
    cpuid_regs_t regs;

    if (g_features.max_ext_leaf < 0x80000001)
        return;

    cpuid(0x80000001, 0, &regs);

    /* ECX */
    g_features.svm      = !!(regs.ecx & BIT(2));

    /* EDX */
    g_features.nx       = !!(regs.edx & BIT(20));
    g_features.lm       = !!(regs.edx & BIT(29));
    g_features.rdtscp   = !!(regs.edx & BIT(27));
    g_features.gbpages  = !!(regs.edx & BIT(26));
    g_features.syscall  = g_features.syscall || !!(regs.edx & BIT(11));
}

/**
 * features_detect_ext_07 - Parse extended leaf 0x80000007 (APM/TSC invariant)
 */
static void features_detect_ext_07(void)
{
    cpuid_regs_t regs;

    if (g_features.max_ext_leaf < 0x80000007)
        return;

    cpuid(0x80000007, 0, &regs);
    g_features.tsc_invariant = !!(regs.edx & BIT(8));
}

/**
 * features_detect_ext_08 - Parse extended leaf 0x80000008 (address sizes)
 */
static void features_detect_ext_08(void)
{
    cpuid_regs_t regs;

    if (g_features.max_ext_leaf < 0x80000008)
        return;

    cpuid(0x80000008, 0, &regs);
    g_features.phys_addr_bits  = (uint8_t)(regs.eax & 0xFF);
    g_features.virt_addr_bits  = (uint8_t)((regs.eax >> 8) & 0xFF);
    g_features.guest_phys_bits = (uint8_t)((regs.eax >> 16) & 0xFF);
    if (g_features.guest_phys_bits == 0)
        g_features.guest_phys_bits = g_features.phys_addr_bits;
}

/**
 * features_detect_vmx_caps - Detect Intel VMX sub-features from MSRs
 */
static void features_detect_vmx_caps(void)
{
    uint64_t msr_val;
    uint32_t proc2_allowed1;

    if (!g_features.vmx)
        return;

    /* Check if VMX is enabled in IA32_FEATURE_CONTROL */
    msr_val = rdmsr(MSR_IA32_FEATURE_CONTROL);
    if ((msr_val & FEATURE_CONTROL_LOCKED) &&
        !(msr_val & FEATURE_CONTROL_VMXON)) {
        pr_warn("features: VMX disabled by BIOS (FEATURE_CONTROL)\n");
        g_features.vmx = false;
        return;
    }

    /* Read secondary processor-based controls capability */
    msr_val = rdmsr(MSR_IA32_VMX_PROCBASED_CTLS);
    if ((uint32_t)(msr_val >> 32) & BIT(31)) {
        /* Secondary controls are available */
        msr_val = rdmsr(MSR_IA32_VMX_PROCBASED_CTLS2);
        proc2_allowed1 = (uint32_t)(msr_val >> 32);

        g_features.ept                = !!(proc2_allowed1 & BIT(1));
        g_features.vpid               = !!(proc2_allowed1 & BIT(5));
        g_features.unrestricted_guest = !!(proc2_allowed1 & BIT(7));
        g_features.vmfunc             = !!(proc2_allowed1 & BIT(13));
    }

    /* Preemption timer from pin-based controls */
    msr_val = rdmsr(MSR_IA32_VMX_PINBASED_CTLS);
    g_features.preemption_timer = !!((uint32_t)(msr_val >> 32) & BIT(6));

    /* Posted interrupts from pin-based controls */
    g_features.posted_interrupts = !!((uint32_t)(msr_val >> 32) & BIT(7));
}

/**
 * features_detect_svm_caps - Detect AMD SVM sub-features
 */
static void features_detect_svm_caps(void)
{
    cpuid_regs_t regs;
    uint64_t vm_cr;

    if (!g_features.svm)
        return;

    /* Check if SVM is disabled via VM_CR MSR */
    vm_cr = rdmsr(MSR_AMD_VM_CR);
    if (vm_cr & VM_CR_SVMDIS) {
        pr_warn("features: SVM disabled by BIOS (VM_CR.SVMDIS)\n");
        g_features.svm = false;
        return;
    }

    /* SVM features from CPUID 0x8000000A */
    if (g_features.max_ext_leaf >= 0x8000000A) {
        cpuid(0x8000000A, 0, &regs);

        g_features.npt  = !!(regs.edx & BIT(0));
        g_features.avic = !!(regs.edx & BIT(13));
    }

    /* SEV features from CPUID 0x8000001F */
    if (g_features.max_ext_leaf >= 0x8000001F) {
        cpuid(0x8000001F, 0, &regs);

        g_features.sev     = !!(regs.eax & BIT(1));
        g_features.sev_es  = !!(regs.eax & BIT(3));
        g_features.sev_snp = !!(regs.eax & BIT(4));
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * features_detect_all - Probe all CPU capabilities at boot
 *
 * Must be called once on the BSP during early initialization.
 * Populates the global cpu_features_t with all detected capabilities.
 *
 * @return 0 on success
 */
int features_detect_all(void)
{
    if (g_features.detected) {
        pr_warn("features: already detected\n");
        return 0;
    }

    memset(&g_features, 0, sizeof(g_features));

    pr_info("features: detecting CPU capabilities...\n");

    features_detect_basic();
    features_detect_std_01();
    features_detect_std_07();
    features_detect_xsave_leaf();
    features_detect_ext_01();
    features_detect_ext_07();
    features_detect_ext_08();
    features_detect_vmx_caps();
    features_detect_svm_caps();

    g_features.detected = true;

    pr_info("features: CPU family=%u model=%u stepping=%u\n",
            g_features.family, g_features.model, g_features.stepping);
    pr_info("features: phys_bits=%u virt_bits=%u\n",
            g_features.phys_addr_bits, g_features.virt_addr_bits);

    return 0;
}

/**
 * features_check_required - Verify that minimum features are present
 *
 * Checks that the CPU has the bare minimum capabilities required to
 * run the QuantaVirt hypervisor (long mode, PAE, APIC, and either
 * VMX or SVM).
 *
 * @return 0 if all required features present, -ENOTSUP otherwise
 */
int features_check_required(void)
{
    int errors = 0;

    if (!g_features.detected) {
        pr_err("features: features_detect_all() not yet called\n");
        return -EINVAL;
    }

    if (!g_features.lm) {
        pr_err("features: REQUIRED: Long Mode (x86-64) not supported\n");
        errors++;
    }

    if (!g_features.pae) {
        pr_err("features: REQUIRED: PAE not supported\n");
        errors++;
    }

    if (!g_features.apic) {
        pr_err("features: REQUIRED: Local APIC not present\n");
        errors++;
    }

    if (!g_features.mtrr) {
        pr_err("features: REQUIRED: MTRR not supported\n");
        errors++;
    }

    if (!g_features.tsc) {
        pr_err("features: REQUIRED: TSC not available\n");
        errors++;
    }

    if (!g_features.vmx && !g_features.svm) {
        pr_err("features: REQUIRED: No hardware virtualization "
               "(VMX or SVM) detected\n");
        errors++;
    }

    if (!g_features.nx) {
        pr_err("features: REQUIRED: NX/XD (Execute Disable) not "
               "supported\n");
        errors++;
    }

    if (errors > 0) {
        pr_err("features: %d required feature(s) missing\n", errors);
        return -ENOTSUP;
    }

    pr_info("features: all required features present\n");

    /* Warnings for recommended features */
    if (!g_features.tsc_invariant)
        pr_warn("features: TSC is not invariant - timer accuracy "
                "may suffer\n");

    if (g_features.vmx && !g_features.ept)
        pr_warn("features: VMX without EPT - shadow page tables "
                "will be used\n");

    if (g_features.svm && !g_features.npt)
        pr_warn("features: SVM without NPT - shadow page tables "
                "will be used\n");

    return 0;
}

/**
 * features_enable - Enable detected features via control register writes
 *
 * Sets the appropriate bits in CR4 and MSRs to activate CPU features
 * that require explicit enablement (e.g., OSXSAVE, OSFXSR, FSGSBASE).
 *
 * @return 0 on success, negative errno on failure
 */
int features_enable(void)
{
    uint64_t cr4;
    uint64_t efer;

    if (!g_features.detected) {
        pr_err("features: cannot enable - not yet detected\n");
        return -EINVAL;
    }

    cr4 = read_cr4();

    /* Enable OSFXSR for SSE support */
    if (g_features.sse) {
        cr4 |= CR4_OSFXSR;
        pr_debug("features: enabling CR4.OSFXSR\n");
    }

    /* Enable OSXMMEXCPT for SSE exceptions */
    if (g_features.sse) {
        cr4 |= CR4_OSXMMEXCPT;
        pr_debug("features: enabling CR4.OSXMMEXCPT\n");
    }

    /* Enable OSXSAVE for XSAVE/XRSTOR */
    if (g_features.xsave) {
        cr4 |= CR4_OSXSAVE;
        g_features.osxsave = true;
        pr_debug("features: enabling CR4.OSXSAVE\n");
    }

    /* Enable FSGSBASE instructions */
    if (g_features.fsgsbase) {
        cr4 |= CR4_FSGSBASE;
        pr_debug("features: enabling CR4.FSGSBASE\n");
    }

    /* Enable SMEP (Supervisor Mode Execution Prevention) */
    if (g_features.smep) {
        cr4 |= CR4_SMEP;
        pr_debug("features: enabling CR4.SMEP\n");
    }

    /* Enable SMAP (Supervisor Mode Access Prevention) */
    if (g_features.smap) {
        cr4 |= CR4_SMAP;
        pr_debug("features: enabling CR4.SMAP\n");
    }

    /* Enable UMIP (User Mode Instruction Prevention) */
    if (g_features.umip) {
        cr4 |= CR4_UMIP;
        pr_debug("features: enabling CR4.UMIP\n");
    }

    /* Enable PCID */
    if (g_features.pcid) {
        cr4 |= CR4_PCIDE;
        pr_debug("features: enabling CR4.PCIDE\n");
    }

    /* Enable PGE (Page Global Enable) */
    if (g_features.pge) {
        cr4 |= CR4_PGE;
        pr_debug("features: enabling CR4.PGE\n");
    }

    write_cr4(cr4);

    /* Enable NX bit in EFER */
    if (g_features.nx) {
        efer = rdmsr(MSR_EFER);
        efer |= EFER_NXE;
        wrmsr(MSR_EFER, efer);
        pr_debug("features: enabling EFER.NXE\n");
    }

    /* Enable SYSCALL/SYSRET in EFER */
    if (g_features.syscall) {
        efer = rdmsr(MSR_EFER);
        efer |= EFER_SCE;
        wrmsr(MSR_EFER, efer);
        pr_debug("features: enabling EFER.SCE\n");
    }

    pr_info("features: CPU features enabled (CR4=0x%llx)\n", read_cr4());
    return 0;
}

/**
 * features_get - Get pointer to the global feature structure
 *
 * @return Pointer to cpu_features_t (always valid after detection)
 */
const cpu_features_t *features_get(void)
{
    return &g_features;
}

/**
 * features_has_vmx - Check for Intel VMX support
 */
bool features_has_vmx(void)
{
    return g_features.vmx;
}

/**
 * features_has_svm - Check for AMD SVM support
 */
bool features_has_svm(void)
{
    return g_features.svm;
}

/**
 * features_has_ept - Check for Intel EPT support
 */
bool features_has_ept(void)
{
    return g_features.ept;
}

/**
 * features_has_npt - Check for AMD NPT support
 */
bool features_has_npt(void)
{
    return g_features.npt;
}

/**
 * features_print - Log all detected features
 *
 * Prints a comprehensive list of detected CPU features to the
 * hypervisor console log.
 */
void features_print(void)
{
    if (!g_features.detected) {
        pr_info("features: not yet detected\n");
        return;
    }

    pr_info("=== CPU Feature Detection Results ===\n");
    pr_info("  Vendor: %s\n",
            g_features.vendor == CPU_VENDOR_INTEL ? "Intel" :
            g_features.vendor == CPU_VENDOR_AMD   ? "AMD"   : "Other");
    pr_info("  Family: %u  Model: %u  Stepping: %u\n",
            g_features.family, g_features.model, g_features.stepping);
    pr_info("  Address bits: phys=%u virt=%u guest_phys=%u\n",
            g_features.phys_addr_bits, g_features.virt_addr_bits,
            g_features.guest_phys_bits);

    pr_info("  Virtualization:\n");
    pr_info("    VMX=%d SVM=%d EPT=%d NPT=%d VPID=%d\n",
            g_features.vmx, g_features.svm, g_features.ept,
            g_features.npt, g_features.vpid);
    pr_info("    UnrestrictedGuest=%d PostedInt=%d PreemptTimer=%d\n",
            g_features.unrestricted_guest,
            g_features.posted_interrupts,
            g_features.preemption_timer);
    pr_info("    AVIC=%d SEV=%d SEV-ES=%d SEV-SNP=%d\n",
            g_features.avic, g_features.sev,
            g_features.sev_es, g_features.sev_snp);

    pr_info("  SIMD/FPU:\n");
    pr_info("    FPU=%d SSE=%d SSE2=%d SSE3=%d SSSE3=%d\n",
            g_features.fpu, g_features.sse, g_features.sse2,
            g_features.sse3, g_features.ssse3);
    pr_info("    SSE4.1=%d SSE4.2=%d AVX=%d AVX2=%d FMA=%d\n",
            g_features.sse4_1, g_features.sse4_2, g_features.avx,
            g_features.avx2, g_features.fma);
    pr_info("    AVX-512: F=%d BW=%d VL=%d DQ=%d CD=%d\n",
            g_features.avx512f, g_features.avx512bw,
            g_features.avx512vl, g_features.avx512dq,
            g_features.avx512cd);

    pr_info("  Crypto:\n");
    pr_info("    AES-NI=%d PCLMULQDQ=%d SHA=%d RDRAND=%d RDSEED=%d\n",
            g_features.aes_ni, g_features.pclmulqdq,
            g_features.sha, g_features.rdrand, g_features.rdseed);

    pr_info("  Memory:\n");
    pr_info("    PAE=%d PSE=%d PGE=%d PAT=%d MTRR=%d NX=%d\n",
            g_features.pae, g_features.pse, g_features.pge,
            g_features.pat, g_features.mtrr, g_features.nx);
    pr_info("    SMEP=%d SMAP=%d PKU=%d PCID=%d INVPCID=%d\n",
            g_features.smep, g_features.smap, g_features.pku,
            g_features.pcid, g_features.invpcid);
    pr_info("    LA57=%d GBPages=%d UMIP=%d\n",
            g_features.la57, g_features.gbpages, g_features.umip);

    pr_info("  System:\n");
    pr_info("    TSC=%d TSC_invariant=%d TSC_deadline=%d RDTSCP=%d\n",
            g_features.tsc, g_features.tsc_invariant,
            g_features.tsc_deadline, g_features.rdtscp);
    pr_info("    APIC=%d x2APIC=%d HTT=%d XSAVE=%d OSXSAVE=%d\n",
            g_features.apic, g_features.x2apic, g_features.htt,
            g_features.xsave, g_features.osxsave);
    pr_info("    FSGSBASE=%d SYSCALL=%d LongMode=%d\n",
            g_features.fsgsbase, g_features.syscall, g_features.lm);

    pr_info("=== End Feature Detection ===\n");
}
