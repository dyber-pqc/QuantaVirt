/* ===========================================================================
 * QuantaVirt Hypervisor - CPU Detection and Features
 * File: boot/include/boot/cpu.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * CPU feature detection for x86-64 processors.
 * Detects virtualization support (Intel VT-x / AMD-V) and other features.
 *
 * Key Features Detected:
 *   - CPU vendor (Intel, AMD, or other)
 *   - Intel VMX (VT-x) support and capabilities
 *   - AMD SVM (AMD-V) support and capabilities
 *   - Extended Page Tables (EPT) / Nested Page Tables (NPT)
 *   - VPID / ASID support
 *   - Unrestricted guest support
 *   - Posted interrupts
 *   - And many more...
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_CPU_H
#define QUANTAVIRT_BOOT_CPU_H

#include <boot/types.h>

/* ===========================================================================
 * CPU Vendor Identification
 * ===========================================================================
 */

/* CPU Vendors */
typedef enum {
    CPU_VENDOR_UNKNOWN = 0,
    CPU_VENDOR_INTEL,
    CPU_VENDOR_AMD,
    CPU_VENDOR_OTHER
} cpu_vendor_t;

/* Vendor ID strings (12 bytes from CPUID) */
#define CPU_VENDOR_INTEL_STR    "GenuineIntel"
#define CPU_VENDOR_AMD_STR      "AuthenticAMD"

/* ===========================================================================
 * CPUID Leaf Definitions
 * ===========================================================================
 */

/* Standard CPUID leaves */
#define CPUID_VENDOR            0x00000000
#define CPUID_FEATURES          0x00000001
#define CPUID_CACHE_TLB         0x00000002
#define CPUID_SERIAL            0x00000003
#define CPUID_CACHE_PARAMS      0x00000004
#define CPUID_MONITOR_MWAIT     0x00000005
#define CPUID_POWER_MGMT        0x00000006
#define CPUID_EXT_FEATURES      0x00000007
#define CPUID_XSAVE             0x0000000D

/* Extended CPUID leaves */
#define CPUID_EXT_MAX           0x80000000
#define CPUID_EXT_FEATURES_1    0x80000001
#define CPUID_EXT_BRAND_1       0x80000002
#define CPUID_EXT_BRAND_2       0x80000003
#define CPUID_EXT_BRAND_3       0x80000004
#define CPUID_EXT_CACHE_L1      0x80000005
#define CPUID_EXT_CACHE_L2      0x80000006
#define CPUID_EXT_POWER         0x80000007
#define CPUID_EXT_ADDR_SIZE     0x80000008
#define CPUID_SVM_FEATURES      0x8000000A

/* ===========================================================================
 * CPUID Feature Bits (Leaf 1)
 * ===========================================================================
 */

/* ECX features (CPUID.01H:ECX) */
#define CPUID_FEAT_ECX_SSE3         BIT(0)
#define CPUID_FEAT_ECX_PCLMULQDQ    BIT(1)
#define CPUID_FEAT_ECX_DTES64       BIT(2)
#define CPUID_FEAT_ECX_MONITOR      BIT(3)
#define CPUID_FEAT_ECX_DS_CPL       BIT(4)
#define CPUID_FEAT_ECX_VMX          BIT(5)      /* Intel VT-x */
#define CPUID_FEAT_ECX_SMX          BIT(6)      /* Safer Mode Extensions */
#define CPUID_FEAT_ECX_EIST         BIT(7)
#define CPUID_FEAT_ECX_TM2          BIT(8)
#define CPUID_FEAT_ECX_SSSE3        BIT(9)
#define CPUID_FEAT_ECX_CNXT_ID      BIT(10)
#define CPUID_FEAT_ECX_SDBG         BIT(11)
#define CPUID_FEAT_ECX_FMA          BIT(12)
#define CPUID_FEAT_ECX_CMPXCHG16B   BIT(13)
#define CPUID_FEAT_ECX_XTPR         BIT(14)
#define CPUID_FEAT_ECX_PDCM         BIT(15)
#define CPUID_FEAT_ECX_PCID         BIT(17)
#define CPUID_FEAT_ECX_DCA          BIT(18)
#define CPUID_FEAT_ECX_SSE4_1       BIT(19)
#define CPUID_FEAT_ECX_SSE4_2       BIT(20)
#define CPUID_FEAT_ECX_X2APIC       BIT(21)
#define CPUID_FEAT_ECX_MOVBE        BIT(22)
#define CPUID_FEAT_ECX_POPCNT       BIT(23)
#define CPUID_FEAT_ECX_TSC_DEADLINE BIT(24)
#define CPUID_FEAT_ECX_AES          BIT(25)
#define CPUID_FEAT_ECX_XSAVE        BIT(26)
#define CPUID_FEAT_ECX_OSXSAVE      BIT(27)
#define CPUID_FEAT_ECX_AVX          BIT(28)
#define CPUID_FEAT_ECX_F16C         BIT(29)
#define CPUID_FEAT_ECX_RDRAND       BIT(30)
#define CPUID_FEAT_ECX_HYPERVISOR   BIT(31)

/* EDX features (CPUID.01H:EDX) */
#define CPUID_FEAT_EDX_FPU          BIT(0)
#define CPUID_FEAT_EDX_VME          BIT(1)
#define CPUID_FEAT_EDX_DE           BIT(2)
#define CPUID_FEAT_EDX_PSE          BIT(3)
#define CPUID_FEAT_EDX_TSC          BIT(4)
#define CPUID_FEAT_EDX_MSR          BIT(5)
#define CPUID_FEAT_EDX_PAE          BIT(6)
#define CPUID_FEAT_EDX_MCE          BIT(7)
#define CPUID_FEAT_EDX_CX8          BIT(8)
#define CPUID_FEAT_EDX_APIC         BIT(9)
#define CPUID_FEAT_EDX_SEP          BIT(11)
#define CPUID_FEAT_EDX_MTRR         BIT(12)
#define CPUID_FEAT_EDX_PGE          BIT(13)
#define CPUID_FEAT_EDX_MCA          BIT(14)
#define CPUID_FEAT_EDX_CMOV         BIT(15)
#define CPUID_FEAT_EDX_PAT          BIT(16)
#define CPUID_FEAT_EDX_PSE36        BIT(17)
#define CPUID_FEAT_EDX_PSN          BIT(18)
#define CPUID_FEAT_EDX_CLFSH        BIT(19)
#define CPUID_FEAT_EDX_DS           BIT(21)
#define CPUID_FEAT_EDX_ACPI         BIT(22)
#define CPUID_FEAT_EDX_MMX          BIT(23)
#define CPUID_FEAT_EDX_FXSR         BIT(24)
#define CPUID_FEAT_EDX_SSE          BIT(25)
#define CPUID_FEAT_EDX_SSE2         BIT(26)
#define CPUID_FEAT_EDX_SS           BIT(27)
#define CPUID_FEAT_EDX_HTT          BIT(28)
#define CPUID_FEAT_EDX_TM           BIT(29)
#define CPUID_FEAT_EDX_PBE          BIT(31)

/* ===========================================================================
 * Extended CPUID Feature Bits (Leaf 0x80000001)
 * ===========================================================================
 */

/* ECX extended features */
#define CPUID_EXT_ECX_LAHF_LM       BIT(0)
#define CPUID_EXT_ECX_CMP_LEGACY    BIT(1)
#define CPUID_EXT_ECX_SVM           BIT(2)      /* AMD SVM (AMD-V) */
#define CPUID_EXT_ECX_EXTAPIC       BIT(3)
#define CPUID_EXT_ECX_CR8_LEGACY    BIT(4)
#define CPUID_EXT_ECX_ABM           BIT(5)
#define CPUID_EXT_ECX_SSE4A         BIT(6)
#define CPUID_EXT_ECX_MISALIGNSSE   BIT(7)
#define CPUID_EXT_ECX_3DNOWPREFETCH BIT(8)
#define CPUID_EXT_ECX_OSVW          BIT(9)
#define CPUID_EXT_ECX_IBS           BIT(10)
#define CPUID_EXT_ECX_XOP           BIT(11)
#define CPUID_EXT_ECX_SKINIT        BIT(12)
#define CPUID_EXT_ECX_WDT           BIT(13)
#define CPUID_EXT_ECX_LWP           BIT(15)
#define CPUID_EXT_ECX_FMA4          BIT(16)
#define CPUID_EXT_ECX_TCE           BIT(17)
#define CPUID_EXT_ECX_NODEID_MSR    BIT(19)
#define CPUID_EXT_ECX_TBM           BIT(21)
#define CPUID_EXT_ECX_TOPOEXT       BIT(22)
#define CPUID_EXT_ECX_PERFCTR_CORE  BIT(23)
#define CPUID_EXT_ECX_PERFCTR_NB    BIT(24)

/* EDX extended features */
#define CPUID_EXT_EDX_FPU           BIT(0)
#define CPUID_EXT_EDX_VME           BIT(1)
#define CPUID_EXT_EDX_DE            BIT(2)
#define CPUID_EXT_EDX_PSE           BIT(3)
#define CPUID_EXT_EDX_TSC           BIT(4)
#define CPUID_EXT_EDX_MSR           BIT(5)
#define CPUID_EXT_EDX_PAE           BIT(6)
#define CPUID_EXT_EDX_MCE           BIT(7)
#define CPUID_EXT_EDX_CX8           BIT(8)
#define CPUID_EXT_EDX_APIC          BIT(9)
#define CPUID_EXT_EDX_SYSCALL       BIT(11)
#define CPUID_EXT_EDX_MTRR          BIT(12)
#define CPUID_EXT_EDX_PGE           BIT(13)
#define CPUID_EXT_EDX_MCA           BIT(14)
#define CPUID_EXT_EDX_CMOV          BIT(15)
#define CPUID_EXT_EDX_PAT           BIT(16)
#define CPUID_EXT_EDX_PSE36         BIT(17)
#define CPUID_EXT_EDX_MP            BIT(19)
#define CPUID_EXT_EDX_NX            BIT(20)
#define CPUID_EXT_EDX_MMXEXT        BIT(22)
#define CPUID_EXT_EDX_MMX           BIT(23)
#define CPUID_EXT_EDX_FXSR          BIT(24)
#define CPUID_EXT_EDX_FFXSR         BIT(25)
#define CPUID_EXT_EDX_PAGE1GB       BIT(26)
#define CPUID_EXT_EDX_RDTSCP        BIT(27)
#define CPUID_EXT_EDX_LM            BIT(29)     /* Long Mode (64-bit) */
#define CPUID_EXT_EDX_3DNOWEXT      BIT(30)
#define CPUID_EXT_EDX_3DNOW         BIT(31)

/* ===========================================================================
 * AMD SVM Feature Bits (Leaf 0x8000000A)
 * ===========================================================================
 */

/* EDX SVM features */
#define SVM_FEAT_NPT                BIT(0)      /* Nested Page Tables */
#define SVM_FEAT_LBR_VIRT           BIT(1)      /* LBR Virtualization */
#define SVM_FEAT_SVML               BIT(2)      /* SVM Lock */
#define SVM_FEAT_NRIP_SAVE          BIT(3)      /* Next RIP Save */
#define SVM_FEAT_TSC_RATE_MSR       BIT(4)      /* TSC Rate MSR */
#define SVM_FEAT_VMCB_CLEAN         BIT(5)      /* VMCB Clean Bits */
#define SVM_FEAT_FLUSH_BY_ASID      BIT(6)      /* Flush by ASID */
#define SVM_FEAT_DECODE_ASSISTS     BIT(7)      /* Decode Assists */
#define SVM_FEAT_PAUSE_FILTER       BIT(10)     /* Pause Filter */
#define SVM_FEAT_PAUSE_FILTER_THR   BIT(12)     /* Pause Filter Threshold */
#define SVM_FEAT_AVIC               BIT(13)     /* Advanced Virtual Interrupt Controller */
#define SVM_FEAT_VMSAVE_VIRT        BIT(15)     /* VMSAVE/VMLOAD Virtualization */
#define SVM_FEAT_VGIF               BIT(16)     /* Virtual GIF */
#define SVM_FEAT_GMET               BIT(17)     /* Guest Mode Execute Trap */
#define SVM_FEAT_X2AVIC             BIT(18)     /* x2APIC for AVIC */
#define SVM_FEAT_SSSCHECK           BIT(19)     /* Supervisor Shadow Stack */
#define SVM_FEAT_SPEC_CTRL          BIT(20)     /* SPEC_CTRL Virtualization */
#define SVM_FEAT_ROGPT              BIT(21)     /* Read-Only Guest Page Table */
#define SVM_FEAT_HOST_MCE           BIT(23)     /* Host MCE Override */
#define SVM_FEAT_TLBICTL            BIT(24)     /* INVLPGB/TLBSYNC */
#define SVM_FEAT_VNMI               BIT(25)     /* Virtual NMI */
#define SVM_FEAT_IBS_VIRT           BIT(26)     /* IBS Virtualization */

/* ===========================================================================
 * Model Specific Registers (MSRs)
 * ===========================================================================
 */

/* Intel MSRs */
#define MSR_IA32_FEATURE_CONTROL    0x0000003A
#define MSR_IA32_VMX_BASIC          0x00000480
#define MSR_IA32_VMX_PINBASED_CTLS  0x00000481
#define MSR_IA32_VMX_PROCBASED_CTLS 0x00000482
#define MSR_IA32_VMX_EXIT_CTLS      0x00000483
#define MSR_IA32_VMX_ENTRY_CTLS     0x00000484
#define MSR_IA32_VMX_MISC           0x00000485
#define MSR_IA32_VMX_CR0_FIXED0     0x00000486
#define MSR_IA32_VMX_CR0_FIXED1     0x00000487
#define MSR_IA32_VMX_CR4_FIXED0     0x00000488
#define MSR_IA32_VMX_CR4_FIXED1     0x00000489
#define MSR_IA32_VMX_VMCS_ENUM      0x0000048A
#define MSR_IA32_VMX_PROCBASED_CTLS2 0x0000048B
#define MSR_IA32_VMX_EPT_VPID_CAP   0x0000048C
#define MSR_IA32_VMX_TRUE_PINBASED_CTLS  0x0000048D
#define MSR_IA32_VMX_TRUE_PROCBASED_CTLS 0x0000048E
#define MSR_IA32_VMX_TRUE_EXIT_CTLS      0x0000048F
#define MSR_IA32_VMX_TRUE_ENTRY_CTLS     0x00000490
#define MSR_IA32_VMX_VMFUNC         0x00000491

/* IA32_FEATURE_CONTROL bits */
#define FEATURE_CONTROL_LOCKED      BIT(0)
#define FEATURE_CONTROL_VMXON_SMX   BIT(1)
#define FEATURE_CONTROL_VMXON       BIT(2)

/* AMD MSRs */
#define MSR_AMD_VM_CR               0xC0010114
#define MSR_AMD_VM_HSAVE_PA         0xC0010117
#define MSR_AMD_SVM_KEY             0xC0010118

/* VM_CR bits */
#define VM_CR_DPD                   BIT(0)      /* Debug Port Disable */
#define VM_CR_R_INIT                BIT(1)      /* Intercept INIT */
#define VM_CR_DIS_A20M              BIT(2)      /* Disable A20 Masking */
#define VM_CR_LOCK                  BIT(3)      /* SVM Lock */
#define VM_CR_SVMDIS                BIT(4)      /* SVM Disable */

/* Other common MSRs */
#define MSR_EFER                    0xC0000080
#define MSR_FS_BASE                 0xC0000100
#define MSR_GS_BASE                 0xC0000101
#define MSR_KERNEL_GS_BASE          0xC0000102
#define MSR_TSC_AUX                 0xC0000103
#define MSR_TSC                     0x00000010  /* Time Stamp Counter (read via RDTSC) */

/* RFLAGS bits */
#define RFLAGS_CF                   BIT(0)      /* Carry Flag */
#define RFLAGS_PF                   BIT(2)      /* Parity Flag */
#define RFLAGS_AF                   BIT(4)      /* Auxiliary Carry Flag */
#define RFLAGS_ZF                   BIT(6)      /* Zero Flag */
#define RFLAGS_SF                   BIT(7)      /* Sign Flag */
#define RFLAGS_TF                   BIT(8)      /* Trap Flag */
#define RFLAGS_IF                   BIT(9)      /* Interrupt Enable Flag */
#define RFLAGS_DF                   BIT(10)     /* Direction Flag */
#define RFLAGS_OF                   BIT(11)     /* Overflow Flag */
#define RFLAGS_IOPL_MASK            (3ULL << 12) /* I/O Privilege Level */
#define RFLAGS_NT                   BIT(14)     /* Nested Task */
#define RFLAGS_RF                   BIT(16)     /* Resume Flag */
#define RFLAGS_VM                   BIT(17)     /* Virtual 8086 Mode */
#define RFLAGS_AC                   BIT(18)     /* Alignment Check */
#define RFLAGS_VIF                  BIT(19)     /* Virtual Interrupt Flag */
#define RFLAGS_VIP                  BIT(20)     /* Virtual Interrupt Pending */
#define RFLAGS_ID                   BIT(21)     /* ID Flag */

/* EFER bits */
#define EFER_SCE                    BIT(0)      /* System Call Extensions */
#define EFER_LME                    BIT(8)      /* Long Mode Enable */
#define EFER_LMA                    BIT(10)     /* Long Mode Active */
#define EFER_NXE                    BIT(11)     /* No-Execute Enable */
#define EFER_SVME                   BIT(12)     /* SVM Enable */
#define EFER_LMSLE                  BIT(13)     /* Long Mode Segment Limit Enable */
#define EFER_FFXSR                  BIT(14)     /* Fast FXSAVE/FXRSTOR */
#define EFER_TCE                    BIT(15)     /* Translation Cache Extension */

/* ===========================================================================
 * Intel VMX Capability Bits
 * ===========================================================================
 */

/* VMX Basic MSR bits */
#define VMX_BASIC_VMCS_SIZE_MASK    GENMASK(44, 32)
#define VMX_BASIC_MEM_TYPE_MASK     GENMASK(53, 50)
#define VMX_BASIC_INS_OUTS          BIT(54)
#define VMX_BASIC_TRUE_CTLS         BIT(55)

/* VMX Pin-Based Controls */
#define VMX_PIN_EXTINT_EXIT         BIT(0)
#define VMX_PIN_NMI_EXIT            BIT(3)
#define VMX_PIN_VIRTUAL_NMIS        BIT(5)
#define VMX_PIN_PREEMPT_TIMER       BIT(6)
#define VMX_PIN_POSTED_INTERRUPTS   BIT(7)

/* VMX Primary Processor-Based Controls */
#define VMX_PROC_INT_WINDOW_EXIT    BIT(2)
#define VMX_PROC_TSC_OFFSETTING     BIT(3)
#define VMX_PROC_HLT_EXIT           BIT(7)
#define VMX_PROC_INVLPG_EXIT        BIT(9)
#define VMX_PROC_MWAIT_EXIT         BIT(10)
#define VMX_PROC_RDPMC_EXIT         BIT(11)
#define VMX_PROC_RDTSC_EXIT         BIT(12)
#define VMX_PROC_CR3_LOAD_EXIT      BIT(15)
#define VMX_PROC_CR3_STORE_EXIT     BIT(16)
#define VMX_PROC_CR8_LOAD_EXIT      BIT(19)
#define VMX_PROC_CR8_STORE_EXIT     BIT(20)
#define VMX_PROC_TPR_SHADOW         BIT(21)
#define VMX_PROC_NMI_WINDOW_EXIT    BIT(22)
#define VMX_PROC_MOV_DR_EXIT        BIT(23)
#define VMX_PROC_UNCOND_IO_EXIT     BIT(24)
#define VMX_PROC_USE_IO_BITMAPS     BIT(25)
#define VMX_PROC_MTF                BIT(27)
#define VMX_PROC_USE_MSR_BITMAPS    BIT(28)
#define VMX_PROC_MONITOR_EXIT       BIT(29)
#define VMX_PROC_PAUSE_EXIT         BIT(30)
#define VMX_PROC_SECONDARY_CTLS     BIT(31)

/* VMX Secondary Processor-Based Controls */
#define VMX_PROC2_VIRT_APIC         BIT(0)
#define VMX_PROC2_EPT               BIT(1)      /* Extended Page Tables */
#define VMX_PROC2_DESC_TABLE_EXIT   BIT(2)
#define VMX_PROC2_RDTSCP            BIT(3)
#define VMX_PROC2_VIRT_X2APIC       BIT(4)
#define VMX_PROC2_VPID              BIT(5)      /* Virtual Processor ID */
#define VMX_PROC2_WBINVD_EXIT       BIT(6)
#define VMX_PROC2_UNRESTRICTED      BIT(7)      /* Unrestricted Guest */
#define VMX_PROC2_APIC_REG_VIRT     BIT(8)
#define VMX_PROC2_VIRT_INT_DELIVERY BIT(9)
#define VMX_PROC2_PAUSE_LOOP_EXIT   BIT(10)
#define VMX_PROC2_RDRAND_EXIT       BIT(11)
#define VMX_PROC2_INVPCID           BIT(12)
#define VMX_PROC2_VMFUNC            BIT(13)
#define VMX_PROC2_VMCS_SHADOW       BIT(14)
#define VMX_PROC2_ENCLS_EXIT        BIT(15)
#define VMX_PROC2_RDSEED_EXIT       BIT(16)
#define VMX_PROC2_PML               BIT(17)     /* Page Modification Logging */
#define VMX_PROC2_EPT_VIOLATION_VE  BIT(18)
#define VMX_PROC2_PT_CONCEAL        BIT(19)
#define VMX_PROC2_XSAVES_XRSTORS    BIT(20)
#define VMX_PROC2_MODE_BASED_EPT    BIT(22)
#define VMX_PROC2_SPP               BIT(23)     /* Sub-Page Permission */
#define VMX_PROC2_PT_EPT            BIT(24)
#define VMX_PROC2_TSC_SCALING       BIT(25)
#define VMX_PROC2_USER_WAIT_PAUSE   BIT(26)
#define VMX_PROC2_ENCLV_EXIT        BIT(28)

/* EPT/VPID Capabilities */
#define VMX_EPT_EXEC_ONLY           BIT(0)
#define VMX_EPT_PAGE_WALK_4         BIT(6)
#define VMX_EPT_PAGE_WALK_5         BIT(7)
#define VMX_EPT_UC                  BIT(8)
#define VMX_EPT_WB                  BIT(14)
#define VMX_EPT_2MB_PAGE            BIT(16)
#define VMX_EPT_1GB_PAGE            BIT(17)
#define VMX_EPT_INVEPT              BIT(20)
#define VMX_EPT_AD_BITS             BIT(21)
#define VMX_EPT_ADV_EPT_INFO        BIT(22)
#define VMX_EPT_INVEPT_SINGLE       BIT(25)
#define VMX_EPT_INVEPT_ALL          BIT(26)
#define VMX_VPID_INVVPID            BIT(32)
#define VMX_VPID_INVVPID_INDIVIDUAL BIT(40)
#define VMX_VPID_INVVPID_SINGLE     BIT(41)
#define VMX_VPID_INVVPID_ALL        BIT(42)
#define VMX_VPID_INVVPID_SINGLE_GLOBAL BIT(43)

/* ===========================================================================
 * CPU Information Structures
 * ===========================================================================
 */

/**
 * CPUID result structure
 */
typedef struct {
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
} cpuid_regs_t;

/**
 * CPU identification information
 */
typedef struct {
    cpu_vendor_t vendor;
    char vendor_string[16];     /* Null-terminated vendor string */
    char brand_string[52];      /* CPU brand string (model name) */
    
    /* Version info from CPUID.01H */
    uint8_t stepping;
    uint8_t model;
    uint8_t family;
    uint8_t type;
    uint8_t ext_model;
    uint8_t ext_family;
    
    /* Effective family/model (for easier comparison) */
    uint16_t display_family;
    uint8_t display_model;
    
    /* Maximum CPUID leaves supported */
    uint32_t max_std_leaf;
    uint32_t max_ext_leaf;
} cpu_id_t;

/**
 * CPU feature flags
 */
typedef struct {
    /* Standard features (CPUID.01H) */
    uint32_t ecx;               /* CPUID.01H:ECX */
    uint32_t edx;               /* CPUID.01H:EDX */
    
    /* Extended features (CPUID.80000001H) */
    uint32_t ext_ecx;           /* CPUID.80000001H:ECX */
    uint32_t ext_edx;           /* CPUID.80000001H:EDX */
    
    /* Structured extended features (CPUID.07H) */
    uint32_t feat7_ebx;
    uint32_t feat7_ecx;
    uint32_t feat7_edx;
} cpu_features_t;

/**
 * Intel VMX capabilities
 *
 * This type may also be defined in boot/vmx.h. The dedicated guard macro
 * QUANTAVIRT_VMX_CAPS_DEFINED prevents double-definition regardless of
 * header inclusion order (avoiding circular dependency issues).
 */
#ifndef QUANTAVIRT_VMX_CAPS_DEFINED
#define QUANTAVIRT_VMX_CAPS_DEFINED
typedef struct {
    bool supported;             /* VMX supported by CPU */
    bool enabled;               /* VMX enabled in BIOS/firmware */
    bool locked;                /* IA32_FEATURE_CONTROL locked */

    /* VMX Basic info */
    uint32_t vmcs_revision;
    uint32_t vmcs_size;
    uint8_t vmcs_mem_type;
    bool ins_outs_info;
    bool true_ctls;

    /* Supported controls */
    uint32_t pin_based_ctls_0;      /* Allowed 0-settings */
    uint32_t pin_based_ctls_1;      /* Allowed 1-settings */
    uint32_t proc_based_ctls_0;
    uint32_t proc_based_ctls_1;
    uint32_t proc_based_ctls2_0;
    uint32_t proc_based_ctls2_1;
    uint32_t exit_ctls_0;
    uint32_t exit_ctls_1;
    uint32_t entry_ctls_0;
    uint32_t entry_ctls_1;

    /* EPT/VPID capabilities */
    uint64_t ept_vpid_cap;

    /* Key features */
    bool ept_supported;
    bool vpid_supported;
    bool unrestricted_guest;
    bool posted_interrupts;
    bool preemption_timer;
    bool ept_ad_bits;
    bool ept_1gb_pages;
    bool invept_supported;
    bool invvpid_supported;
    bool vmfunc_supported;

    /* CR0/CR4 fixed bits */
    uint64_t cr0_fixed0;
    uint64_t cr0_fixed1;
    uint64_t cr4_fixed0;
    uint64_t cr4_fixed1;
} vmx_caps_t;
#endif /* !QUANTAVIRT_VMX_CAPS_DEFINED */

/**
 * AMD SVM capabilities
 */
typedef struct {
    bool supported;             /* SVM supported by CPU */
    bool enabled;               /* SVM enabled in EFER */
    bool disabled_by_bios;      /* SVM disabled in BIOS */
    bool locked;                /* SVM lock is set */
    
    /* SVM revision */
    uint8_t svm_revision;
    uint32_t nasid;             /* Number of ASIDs */
    
    /* Features (from CPUID.8000000AH) */
    uint32_t features;
    
    /* Key features */
    bool npt_supported;         /* Nested Page Tables */
    bool nrip_save;             /* Next RIP save */
    bool vmcb_clean;            /* VMCB clean bits */
    bool flush_by_asid;
    bool decode_assists;
    bool pause_filter;
    bool avic_supported;        /* Advanced Virtual Interrupt Controller */
    bool vgif_supported;        /* Virtual GIF */
    bool vnmi_supported;        /* Virtual NMI */
} svm_caps_t;

/**
 * Complete CPU information
 */
typedef struct {
    cpu_id_t id;
    cpu_features_t features;
    vmx_caps_t vmx;
    svm_caps_t svm;
    
    /* Address sizes */
    uint8_t phys_addr_bits;     /* Physical address width */
    uint8_t virt_addr_bits;     /* Virtual address width */
    uint8_t guest_phys_bits;    /* Guest physical address width */
    
    /* Cache info */
    uint32_t cache_line_size;
    
    /* Topology */
    uint32_t max_logical_cpus;
    uint32_t max_cores;
} cpu_info_t;

/* ===========================================================================
 * CPU Detection Functions
 * ===========================================================================
 */

/**
 * Execute CPUID instruction
 * 
 * @param leaf      CPUID leaf (EAX input)
 * @param subleaf   CPUID subleaf (ECX input, use 0 if not needed)
 * @param regs      Output: CPUID result registers
 */
void cpuid(uint32_t leaf, uint32_t subleaf, cpuid_regs_t *regs);

/**
 * Read Model Specific Register (MSR)
 * 
 * @param msr       MSR address
 * @return          64-bit MSR value
 */
uint64_t rdmsr(uint32_t msr);

/**
 * Write Model Specific Register (MSR)
 * 
 * @param msr       MSR address
 * @param value     Value to write
 */
void wrmsr(uint32_t msr, uint64_t value);

/**
 * Initialize CPU detection
 * Detects CPU vendor, features, and virtualization capabilities.
 * 
 * @return          0 on success, negative error code on failure
 */
int cpu_init(void);

/**
 * Get CPU information
 * 
 * @return          Pointer to global CPU info structure
 */
const cpu_info_t *cpu_get_info(void);

/**
 * Check if virtualization is supported
 * 
 * @return          true if VMX or SVM is supported
 */
bool cpu_has_virtualization(void);

/**
 * Check if Intel VMX is available
 * 
 * @return          true if VMX is supported and can be enabled
 */
bool cpu_has_vmx(void);

/**
 * Check if AMD SVM is available
 * 
 * @return          true if SVM is supported and can be enabled
 */
bool cpu_has_svm(void);

/**
 * Check if Extended Page Tables (Intel EPT) is supported
 * 
 * @return          true if EPT is available
 */
bool cpu_has_ept(void);

/**
 * Check if Nested Page Tables (AMD NPT) is supported
 * 
 * @return          true if NPT is available
 */
bool cpu_has_npt(void);

/**
 * Dump CPU information to console
 */
void cpu_dump_info(void);

/**
 * Dump VMX capabilities to console
 */
void cpu_dump_vmx_caps(void);

/**
 * Dump SVM capabilities to console
 */
void cpu_dump_svm_caps(void);

/* ===========================================================================
 * Low-Level CPU Operations
 * ===========================================================================
 */

/**
 * Read CR0 register
 */
static inline uint64_t read_cr0(void)
{
    uint64_t val;
    __asm__ volatile("mov %%cr0, %0" : "=r"(val));
    return val;
}

/**
 * Write CR0 register
 */
static inline void write_cr0(uint64_t val)
{
    __asm__ volatile("mov %0, %%cr0" :: "r"(val) : "memory");
}

/**
 * Read CR3 register
 */
static inline uint64_t read_cr3(void)
{
    uint64_t val;
    __asm__ volatile("mov %%cr3, %0" : "=r"(val));
    return val;
}

/**
 * Write CR3 register
 */
static inline void write_cr3(uint64_t val)
{
    __asm__ volatile("mov %0, %%cr3" :: "r"(val) : "memory");
}

/**
 * Read CR4 register
 */
static inline uint64_t read_cr4(void)
{
    uint64_t val;
    __asm__ volatile("mov %%cr4, %0" : "=r"(val));
    return val;
}

/**
 * Write CR4 register
 */
static inline void write_cr4(uint64_t val)
{
    __asm__ volatile("mov %0, %%cr4" :: "r"(val) : "memory");
}

/**
 * Read RFLAGS register
 */
static inline uint64_t read_rflags(void)
{
    uint64_t val;
    __asm__ volatile("pushfq; pop %0" : "=r"(val));
    return val;
}

/**
 * Read Time Stamp Counter
 */
static inline uint64_t rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/**
 * Enable interrupts
 */
static inline void cpu_enable_interrupts(void)
{
    __asm__ volatile("sti" ::: "memory");
}

/**
 * Disable interrupts
 */
static inline void cpu_disable_interrupts(void)
{
    __asm__ volatile("cli" ::: "memory");
}

/**
 * Halt CPU until next interrupt
 */
static inline void cpu_halt(void)
{
    __asm__ volatile("hlt");
}

/**
 * Pause hint for spin-wait loops
 */
static inline void cpu_pause(void)
{
    __asm__ volatile("pause");
}

#endif /* QUANTAVIRT_BOOT_CPU_H */
