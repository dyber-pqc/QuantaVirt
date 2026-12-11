/* ===========================================================================
 * QuantaVirt Hypervisor - Intel VMX (Virtual Machine Extensions) Support
 * File: boot/include/boot/vmx.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Intel VT-x virtualization support for QuantaVirt.
 *
 * This file defines:
 *   - VMCS (Virtual Machine Control Structure) fields
 *   - VMX capability MSRs
 *   - Exit reasons and handling
 *   - VMX initialization and VM entry/exit
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 3C: System Programming Guide, Part 3
 *            Chapters 23-33: Virtual Machine Extensions
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_VMX_H
#define QUANTAVIRT_BOOT_VMX_H

#include <boot/types.h>
#include <boot/cpu.h>

/* BIT64 macro: same as BIT but explicitly for 64-bit shifts */
#ifndef BIT64
#define BIT64(n) (1ULL << (n))
#endif

/* ===========================================================================
 * Control Register Bits
 * ===========================================================================
 */

#ifndef CR0_PE
#define CR0_PE  (1ULL << 0)   /* Protection Enable */
#define CR0_MP  (1ULL << 1)   /* Monitor Coprocessor */
#define CR0_EM  (1ULL << 2)   /* Emulation */
#define CR0_TS  (1ULL << 3)   /* Task Switched */
#define CR0_ET  (1ULL << 4)   /* Extension Type */
#define CR0_NE  (1ULL << 5)   /* Numeric Error */
#define CR0_WP  (1ULL << 16)  /* Write Protect */
#define CR0_AM  (1ULL << 18)  /* Alignment Mask */
#define CR0_NW  (1ULL << 29)  /* Not Write-through */
#define CR0_CD  (1ULL << 30)  /* Cache Disable */
#define CR0_PG  (1ULL << 31)  /* Paging */
#endif

#ifndef CR4_PAE
#define CR4_PSE  (1ULL << 4)   /* Page Size Extensions */
#define CR4_PAE  (1ULL << 5)   /* Physical Address Extension */
#define CR4_PGE  (1ULL << 7)   /* Page Global Enable */
#define CR4_OSFXSR (1ULL << 9) /* OS FXSAVE/FXRSTOR support */
#define CR4_OSXMMEXCPT (1ULL << 10) /* OS SIMD exception support */
#endif

#ifndef CR4_VMXE
#define CR4_VMXE (1ULL << 13)  /* VMX Enable */
#endif

/* ===========================================================================
 * VMX Region Sizes and Alignment
 * ===========================================================================
 */

/* VMXON and VMCS regions must be 4KB page-aligned */
#define VMX_REGION_SIZE         4096
#define VMX_REGION_ALIGNMENT    4096

/* MSR bitmap must be 4KB page-aligned */
#define VMX_MSR_BITMAP_SIZE     4096
#define VMX_MSR_BITMAP_ALIGN    4096

/* I/O bitmap A (ports 0x0000-0x7FFF) and B (ports 0x8000-0xFFFF) */
#define VMX_IO_BITMAP_SIZE      4096
#define VMX_IO_BITMAP_ALIGN     4096

/* ===========================================================================
 * VMX Capability MSRs (Intel SDM Vol 3C, Appendix A)
 * ===========================================================================
 */

#ifndef MSR_IA32_VMX_BASIC
#define MSR_IA32_VMX_BASIC              0x480
#endif
#ifndef MSR_IA32_VMX_PINBASED_CTLS
#define MSR_IA32_VMX_PINBASED_CTLS      0x481
#endif
#ifndef MSR_IA32_VMX_PROCBASED_CTLS
#define MSR_IA32_VMX_PROCBASED_CTLS     0x482
#endif
#ifndef MSR_IA32_VMX_EXIT_CTLS
#define MSR_IA32_VMX_EXIT_CTLS          0x483
#endif
#ifndef MSR_IA32_VMX_ENTRY_CTLS
#define MSR_IA32_VMX_ENTRY_CTLS         0x484
#endif
#ifndef MSR_IA32_VMX_MISC
#define MSR_IA32_VMX_MISC               0x485
#endif
#ifndef MSR_IA32_VMX_CR0_FIXED0
#define MSR_IA32_VMX_CR0_FIXED0         0x486
#endif
#ifndef MSR_IA32_VMX_CR0_FIXED1
#define MSR_IA32_VMX_CR0_FIXED1         0x487
#endif
#ifndef MSR_IA32_VMX_CR4_FIXED0
#define MSR_IA32_VMX_CR4_FIXED0         0x488
#endif
#ifndef MSR_IA32_VMX_CR4_FIXED1
#define MSR_IA32_VMX_CR4_FIXED1         0x489
#endif
#ifndef MSR_IA32_VMX_VMCS_ENUM
#define MSR_IA32_VMX_VMCS_ENUM          0x48A
#endif
#ifndef MSR_IA32_VMX_PROCBASED_CTLS2
#define MSR_IA32_VMX_PROCBASED_CTLS2    0x48B
#endif
#ifndef MSR_IA32_VMX_EPT_VPID_CAP
#define MSR_IA32_VMX_EPT_VPID_CAP       0x48C
#endif
#ifndef MSR_IA32_VMX_TRUE_PINBASED_CTLS
#define MSR_IA32_VMX_TRUE_PINBASED_CTLS 0x48D
#endif
#ifndef MSR_IA32_VMX_TRUE_PROCBASED_CTLS
#define MSR_IA32_VMX_TRUE_PROCBASED_CTLS 0x48E
#endif
#ifndef MSR_IA32_VMX_TRUE_EXIT_CTLS
#define MSR_IA32_VMX_TRUE_EXIT_CTLS     0x48F
#endif
#ifndef MSR_IA32_VMX_TRUE_ENTRY_CTLS
#define MSR_IA32_VMX_TRUE_ENTRY_CTLS    0x490
#endif
#ifndef MSR_IA32_VMX_VMFUNC
#define MSR_IA32_VMX_VMFUNC             0x491
#endif
#ifndef MSR_IA32_VMX_PROCBASED_CTLS3
#define MSR_IA32_VMX_PROCBASED_CTLS3    0x492
#endif

/* IA32_VMX_BASIC MSR fields */
#define VMX_BASIC_VMCS_REVISION_MASK    0x7FFFFFFF
#define VMX_BASIC_VMCS_SIZE_SHIFT       32
#ifndef VMX_BASIC_VMCS_SIZE_MASK
#define VMX_BASIC_VMCS_SIZE_MASK        (0x1FFFULL << 32)
#endif
#define VMX_BASIC_MEM_TYPE_SHIFT        50
#ifndef VMX_BASIC_MEM_TYPE_MASK
#define VMX_BASIC_MEM_TYPE_MASK         (0xFULL << 50)
#endif
#define VMX_BASIC_DUAL_MON              BIT64(49)
#define VMX_BASIC_INOUT_INFO            BIT64(54)
#ifndef VMX_BASIC_TRUE_CTLS
#define VMX_BASIC_TRUE_CTLS             BIT64(55)
#endif

/* ===========================================================================
 * Pin-Based VM-Execution Controls (VMCS field 0x4000)
 * Intel SDM Vol 3C, Section 24.6.1
 * ===========================================================================
 */

#define VMX_PIN_EXTERNAL_INTR           BIT(0)  /* External-interrupt exiting */
#define VMX_PIN_NMI_EXITING             BIT(3)  /* NMI exiting */
#define VMX_PIN_VIRTUAL_NMIS            BIT(5)  /* Virtual NMIs */
#define VMX_PIN_PREEMPTION_TIMER        BIT(6)  /* VMX-preemption timer */
#define VMX_PIN_POSTED_INTR             BIT(7)  /* Process posted interrupts */

/* ===========================================================================
 * Primary Processor-Based VM-Execution Controls (VMCS field 0x4002)
 * Intel SDM Vol 3C, Section 24.6.2
 * ===========================================================================
 */

#define VMX_PROC_INTR_WINDOW_EXITING    BIT(2)  /* Interrupt-window exiting */
#define VMX_PROC_TSC_OFFSETTING         BIT(3)  /* Use TSC offsetting */
#define VMX_PROC_HLT_EXITING            BIT(7)  /* HLT exiting */
#define VMX_PROC_INVLPG_EXITING         BIT(9)  /* INVLPG exiting */
#define VMX_PROC_MWAIT_EXITING          BIT(10) /* MWAIT exiting */
#define VMX_PROC_RDPMC_EXITING          BIT(11) /* RDPMC exiting */
#define VMX_PROC_RDTSC_EXITING          BIT(12) /* RDTSC exiting */
#define VMX_PROC_CR3_LOAD_EXITING       BIT(15) /* CR3-load exiting */
#define VMX_PROC_CR3_STORE_EXITING      BIT(16) /* CR3-store exiting */
#define VMX_PROC_CR8_LOAD_EXITING       BIT(19) /* CR8-load exiting */
#define VMX_PROC_CR8_STORE_EXITING      BIT(20) /* CR8-store exiting */
#define VMX_PROC_TPR_SHADOW             BIT(21) /* Use TPR shadow */
#define VMX_PROC_NMI_WINDOW_EXITING     BIT(22) /* NMI-window exiting */
#define VMX_PROC_MOV_DR_EXITING         BIT(23) /* MOV-DR exiting */
#define VMX_PROC_UNCOND_IO_EXITING      BIT(24) /* Unconditional I/O exiting */
#define VMX_PROC_USE_IO_BITMAPS         BIT(25) /* Use I/O bitmaps */
#define VMX_PROC_MONITOR_TRAP_FLAG      BIT(27) /* Monitor trap flag */
#define VMX_PROC_USE_MSR_BITMAPS        BIT(28) /* Use MSR bitmaps */
#define VMX_PROC_MONITOR_EXITING        BIT(29) /* MONITOR exiting */
#define VMX_PROC_PAUSE_EXITING          BIT(30) /* PAUSE exiting */
#define VMX_PROC_SECONDARY_CTLS         BIT(31) /* Activate secondary controls */

/* ===========================================================================
 * Secondary Processor-Based VM-Execution Controls (VMCS field 0x401E)
 * Intel SDM Vol 3C, Section 24.6.2
 * ===========================================================================
 */

#define VMX_PROC2_VIRT_APIC_ACCESS      BIT(0)  /* Virtualize APIC accesses */
#define VMX_PROC2_EPT                   BIT(1)  /* Enable EPT */
#define VMX_PROC2_DESC_TABLE_EXITING    BIT(2)  /* Descriptor-table exiting */
#define VMX_PROC2_RDTSCP                BIT(3)  /* Enable RDTSCP */
#define VMX_PROC2_VIRT_X2APIC           BIT(4)  /* Virtualize x2APIC mode */
#define VMX_PROC2_VPID                  BIT(5)  /* Enable VPID */
#define VMX_PROC2_WBINVD_EXITING        BIT(6)  /* WBINVD exiting */
#define VMX_PROC2_UNRESTRICTED_GUEST    BIT(7)  /* Unrestricted guest */
#define VMX_PROC2_APIC_REG_VIRT         BIT(8)  /* APIC-register virtualization */
#define VMX_PROC2_VIRT_INTR_DELIVERY    BIT(9)  /* Virtual-interrupt delivery */
#define VMX_PROC2_PAUSE_LOOP_EXITING    BIT(10) /* PAUSE-loop exiting */
#define VMX_PROC2_RDRAND_EXITING        BIT(11) /* RDRAND exiting */
#define VMX_PROC2_INVPCID               BIT(12) /* Enable INVPCID */
#define VMX_PROC2_VMFUNC                BIT(13) /* Enable VM functions */
#define VMX_PROC2_VMCS_SHADOWING        BIT(14) /* VMCS shadowing */
#define VMX_PROC2_ENCLS_EXITING         BIT(15) /* Enable ENCLS exiting */
#define VMX_PROC2_RDSEED_EXITING        BIT(16) /* RDSEED exiting */
#define VMX_PROC2_PML                   BIT(17) /* Enable PML */
#define VMX_PROC2_EPT_VIOLATION_VE      BIT(18) /* EPT-violation #VE */
#define VMX_PROC2_CONCEAL_FROM_PT       BIT(19) /* Conceal from Intel PT */
#define VMX_PROC2_XSAVES_XRSTORS        BIT(20) /* Enable XSAVES/XRSTORS */
#define VMX_PROC2_MODE_BASED_EPT        BIT(22) /* Mode-based EPT execute */
#define VMX_PROC2_SUB_PAGE_WRITE_PERM   BIT(23) /* Sub-page write permissions */
#define VMX_PROC2_PT_USES_GPA           BIT(24) /* Intel PT uses guest PA */
#define VMX_PROC2_TSC_SCALING           BIT(25) /* Use TSC scaling */
#define VMX_PROC2_UMWAIT_TPAUSE         BIT(26) /* UMWAIT/TPAUSE exiting */
#define VMX_PROC2_ENCLV_EXITING         BIT(28) /* Enable ENCLV exiting */

/* ===========================================================================
 * VM-Exit Controls (VMCS field 0x400C)
 * Intel SDM Vol 3C, Section 24.7.1
 * ===========================================================================
 */

#define VMX_EXIT_SAVE_DEBUG_CTLS        BIT(2)  /* Save debug controls */
#define VMX_EXIT_HOST_ADDR_SPACE_SIZE   BIT(9)  /* Host address-space size (64-bit) */
#define VMX_EXIT_LOAD_PERF_GLOBAL_CTRL  BIT(12) /* Load IA32_PERF_GLOBAL_CTRL */
#define VMX_EXIT_ACK_INTR_ON_EXIT       BIT(15) /* Acknowledge interrupt on exit */
#define VMX_EXIT_SAVE_PAT               BIT(18) /* Save IA32_PAT */
#define VMX_EXIT_LOAD_PAT               BIT(19) /* Load IA32_PAT */
#define VMX_EXIT_SAVE_EFER              BIT(20) /* Save IA32_EFER */
#define VMX_EXIT_LOAD_EFER              BIT(21) /* Load IA32_EFER */
#define VMX_EXIT_SAVE_PREEMPT_TIMER     BIT(22) /* Save preemption timer */
#define VMX_EXIT_CLEAR_BNDCFGS          BIT(23) /* Clear IA32_BNDCFGS */
#define VMX_EXIT_CONCEAL_FROM_PT        BIT(24) /* Conceal from Intel PT */
#define VMX_EXIT_CLEAR_RTIT_CTL         BIT(25) /* Clear IA32_RTIT_CTL */
#define VMX_EXIT_LOAD_CET_STATE         BIT(28) /* Load CET state */
#define VMX_EXIT_LOAD_PKRS              BIT(29) /* Load PKRS */

/* ===========================================================================
 * VM-Entry Controls (VMCS field 0x4012)
 * Intel SDM Vol 3C, Section 24.8.1
 * ===========================================================================
 */

#define VMX_ENTRY_LOAD_DEBUG_CTLS       BIT(2)  /* Load debug controls */
#define VMX_ENTRY_IA32E_MODE            BIT(9)  /* IA-32e mode guest */
#define VMX_ENTRY_SMM                   BIT(10) /* Entry to SMM */
#define VMX_ENTRY_DEACT_DUAL_MON        BIT(11) /* Deactivate dual-monitor */
#define VMX_ENTRY_LOAD_PERF_GLOBAL_CTRL BIT(13) /* Load IA32_PERF_GLOBAL_CTRL */
#define VMX_ENTRY_LOAD_PAT              BIT(14) /* Load IA32_PAT */
#define VMX_ENTRY_LOAD_EFER             BIT(15) /* Load IA32_EFER */
#define VMX_ENTRY_LOAD_BNDCFGS          BIT(16) /* Load IA32_BNDCFGS */
#define VMX_ENTRY_CONCEAL_FROM_PT       BIT(17) /* Conceal from Intel PT */
#define VMX_ENTRY_LOAD_RTIT_CTL         BIT(18) /* Load IA32_RTIT_CTL */
#define VMX_ENTRY_LOAD_CET_STATE        BIT(20) /* Load CET state */
#define VMX_ENTRY_LOAD_PKRS             BIT(22) /* Load PKRS */

/* ===========================================================================
 * VMCS Field Encodings (Intel SDM Vol 3C, Appendix B)
 * 
 * Field encoding format (bits):
 *   [0]     Access type (0=full, 1=high)
 *   [9:1]   Index
 *   [11:10] Type (0=control, 1=exit info, 2=guest state, 3=host state)
 *   [14:13] Width (0=16-bit, 1=64-bit, 2=32-bit, 3=natural width)
 * ===========================================================================
 */

/* 16-bit control fields */
#define VMCS_VPID                       0x0000
#define VMCS_POSTED_INTR_NV             0x0002
#define VMCS_EPTP_INDEX                 0x0004

/* 16-bit guest state fields */
#define VMCS_GUEST_ES_SELECTOR          0x0800
#define VMCS_GUEST_CS_SELECTOR          0x0802
#define VMCS_GUEST_SS_SELECTOR          0x0804
#define VMCS_GUEST_DS_SELECTOR          0x0806
#define VMCS_GUEST_FS_SELECTOR          0x0808
#define VMCS_GUEST_GS_SELECTOR          0x080A
#define VMCS_GUEST_LDTR_SELECTOR        0x080C
#define VMCS_GUEST_TR_SELECTOR          0x080E
#define VMCS_GUEST_INTR_STATUS          0x0810
#define VMCS_PML_INDEX                  0x0812

/* 16-bit host state fields */
#define VMCS_HOST_ES_SELECTOR           0x0C00
#define VMCS_HOST_CS_SELECTOR           0x0C02
#define VMCS_HOST_SS_SELECTOR           0x0C04
#define VMCS_HOST_DS_SELECTOR           0x0C06
#define VMCS_HOST_FS_SELECTOR           0x0C08
#define VMCS_HOST_GS_SELECTOR           0x0C0A
#define VMCS_HOST_TR_SELECTOR           0x0C0C

/* 64-bit control fields */
#define VMCS_IO_BITMAP_A                0x2000
#define VMCS_IO_BITMAP_A_HIGH           0x2001
#define VMCS_IO_BITMAP_B                0x2002
#define VMCS_IO_BITMAP_B_HIGH           0x2003
#define VMCS_MSR_BITMAP                 0x2004
#define VMCS_MSR_BITMAP_HIGH            0x2005
#define VMCS_EXIT_MSR_STORE_ADDR        0x2006
#define VMCS_EXIT_MSR_STORE_ADDR_HIGH   0x2007
#define VMCS_EXIT_MSR_LOAD_ADDR         0x2008
#define VMCS_EXIT_MSR_LOAD_ADDR_HIGH    0x2009
#define VMCS_ENTRY_MSR_LOAD_ADDR        0x200A
#define VMCS_ENTRY_MSR_LOAD_ADDR_HIGH   0x200B
#define VMCS_EXECUTIVE_VMCS_PTR         0x200C
#define VMCS_EXECUTIVE_VMCS_PTR_HIGH    0x200D
#define VMCS_PML_ADDRESS                0x200E
#define VMCS_PML_ADDRESS_HIGH           0x200F
#define VMCS_TSC_OFFSET                 0x2010
#define VMCS_TSC_OFFSET_HIGH            0x2011
#define VMCS_VIRTUAL_APIC_PAGE          0x2012
#define VMCS_VIRTUAL_APIC_PAGE_HIGH     0x2013
#define VMCS_APIC_ACCESS_ADDR           0x2014
#define VMCS_APIC_ACCESS_ADDR_HIGH      0x2015
#define VMCS_POSTED_INTR_DESC           0x2016
#define VMCS_POSTED_INTR_DESC_HIGH      0x2017
#define VMCS_VMFUNC_CONTROLS            0x2018
#define VMCS_VMFUNC_CONTROLS_HIGH       0x2019
#define VMCS_EPTP                       0x201A
#define VMCS_EPTP_HIGH                  0x201B
#define VMCS_EOI_EXIT_BITMAP0           0x201C
#define VMCS_EOI_EXIT_BITMAP0_HIGH      0x201D
#define VMCS_EOI_EXIT_BITMAP1           0x201E
#define VMCS_EOI_EXIT_BITMAP1_HIGH      0x201F
#define VMCS_EOI_EXIT_BITMAP2           0x2020
#define VMCS_EOI_EXIT_BITMAP2_HIGH      0x2021
#define VMCS_EOI_EXIT_BITMAP3           0x2022
#define VMCS_EOI_EXIT_BITMAP3_HIGH      0x2023
#define VMCS_EPTP_LIST_ADDR             0x2024
#define VMCS_EPTP_LIST_ADDR_HIGH        0x2025
#define VMCS_VMREAD_BITMAP              0x2026
#define VMCS_VMREAD_BITMAP_HIGH         0x2027
#define VMCS_VMWRITE_BITMAP             0x2028
#define VMCS_VMWRITE_BITMAP_HIGH        0x2029
#define VMCS_VIRT_EXCP_INFO_ADDR        0x202A
#define VMCS_VIRT_EXCP_INFO_ADDR_HIGH   0x202B
#define VMCS_XSS_EXIT_BITMAP            0x202C
#define VMCS_XSS_EXIT_BITMAP_HIGH       0x202D
#define VMCS_ENCLS_EXIT_BITMAP          0x202E
#define VMCS_ENCLS_EXIT_BITMAP_HIGH     0x202F
#define VMCS_TSC_MULTIPLIER             0x2032
#define VMCS_TSC_MULTIPLIER_HIGH        0x2033

/* 64-bit read-only data fields */
#define VMCS_GUEST_PHYS_ADDR            0x2400
#define VMCS_GUEST_PHYS_ADDR_HIGH       0x2401

/* 64-bit guest state fields */
#define VMCS_VMCS_LINK_PTR              0x2800
#define VMCS_VMCS_LINK_PTR_HIGH         0x2801
#define VMCS_GUEST_DEBUGCTL             0x2802
#define VMCS_GUEST_DEBUGCTL_HIGH        0x2803
#define VMCS_GUEST_PAT                  0x2804
#define VMCS_GUEST_PAT_HIGH             0x2805
#define VMCS_GUEST_EFER                 0x2806
#define VMCS_GUEST_EFER_HIGH            0x2807
#define VMCS_GUEST_PERF_GLOBAL_CTRL     0x2808
#define VMCS_GUEST_PERF_GLOBAL_CTRL_HIGH 0x2809
#define VMCS_GUEST_PDPTE0               0x280A
#define VMCS_GUEST_PDPTE0_HIGH          0x280B
#define VMCS_GUEST_PDPTE1               0x280C
#define VMCS_GUEST_PDPTE1_HIGH          0x280D
#define VMCS_GUEST_PDPTE2               0x280E
#define VMCS_GUEST_PDPTE2_HIGH          0x280F
#define VMCS_GUEST_PDPTE3               0x2810
#define VMCS_GUEST_PDPTE3_HIGH          0x2811
#define VMCS_GUEST_BNDCFGS              0x2812
#define VMCS_GUEST_BNDCFGS_HIGH         0x2813
#define VMCS_GUEST_RTIT_CTL             0x2814
#define VMCS_GUEST_RTIT_CTL_HIGH        0x2815

/* 64-bit host state fields */
#define VMCS_HOST_PAT                   0x2C00
#define VMCS_HOST_PAT_HIGH              0x2C01
#define VMCS_HOST_EFER                  0x2C02
#define VMCS_HOST_EFER_HIGH             0x2C03
#define VMCS_HOST_PERF_GLOBAL_CTRL      0x2C04
#define VMCS_HOST_PERF_GLOBAL_CTRL_HIGH 0x2C05

/* 32-bit control fields */
#define VMCS_PIN_BASED_CTLS             0x4000
#define VMCS_PROC_BASED_CTLS            0x4002
#define VMCS_EXCEPTION_BITMAP           0x4004
#define VMCS_PAGE_FAULT_ERROR_MASK      0x4006
#define VMCS_PAGE_FAULT_ERROR_MATCH     0x4008
#define VMCS_CR3_TARGET_COUNT           0x400A
#define VMCS_EXIT_CTLS                  0x400C
#define VMCS_EXIT_MSR_STORE_COUNT       0x400E
#define VMCS_EXIT_MSR_LOAD_COUNT        0x4010
#define VMCS_ENTRY_CTLS                 0x4012
#define VMCS_ENTRY_MSR_LOAD_COUNT       0x4014
#define VMCS_ENTRY_INTR_INFO            0x4016
#define VMCS_ENTRY_EXCEPTION_ERRCODE    0x4018
#define VMCS_ENTRY_INSTR_LEN            0x401A
#define VMCS_TPR_THRESHOLD              0x401C
#define VMCS_PROC_BASED_CTLS2           0x401E
#define VMCS_PLE_GAP                    0x4020
#define VMCS_PLE_WINDOW                 0x4022

/* 32-bit read-only data fields */
#define VMCS_VM_INSTR_ERROR             0x4400
#define VMCS_EXIT_REASON                0x4402
#define VMCS_EXIT_INTR_INFO             0x4404
#define VMCS_EXIT_INTR_ERROR_CODE       0x4406
#define VMCS_IDT_VECTORING_INFO         0x4408
#define VMCS_IDT_VECTORING_ERROR_CODE   0x440A
#define VMCS_EXIT_INSTR_LEN             0x440C
#define VMCS_EXIT_INSTR_INFO            0x440E

/* 32-bit guest state fields */
#define VMCS_GUEST_ES_LIMIT             0x4800
#define VMCS_GUEST_CS_LIMIT             0x4802
#define VMCS_GUEST_SS_LIMIT             0x4804
#define VMCS_GUEST_DS_LIMIT             0x4806
#define VMCS_GUEST_FS_LIMIT             0x4808
#define VMCS_GUEST_GS_LIMIT             0x480A
#define VMCS_GUEST_LDTR_LIMIT           0x480C
#define VMCS_GUEST_TR_LIMIT             0x480E
#define VMCS_GUEST_GDTR_LIMIT           0x4810
#define VMCS_GUEST_IDTR_LIMIT           0x4812
#define VMCS_GUEST_ES_ACCESS_RIGHTS     0x4814
#define VMCS_GUEST_CS_ACCESS_RIGHTS     0x4816
#define VMCS_GUEST_SS_ACCESS_RIGHTS     0x4818
#define VMCS_GUEST_DS_ACCESS_RIGHTS     0x481A
#define VMCS_GUEST_FS_ACCESS_RIGHTS     0x481C
#define VMCS_GUEST_GS_ACCESS_RIGHTS     0x481E
#define VMCS_GUEST_LDTR_ACCESS_RIGHTS   0x4820
#define VMCS_GUEST_TR_ACCESS_RIGHTS     0x4822
#define VMCS_GUEST_INTERRUPTIBILITY     0x4824
#define VMCS_GUEST_ACTIVITY_STATE       0x4826
#define VMCS_GUEST_SMBASE               0x4828
#define VMCS_GUEST_SYSENTER_CS          0x482A
#define VMCS_PREEMPTION_TIMER           0x482E

/* 32-bit host state fields */
#define VMCS_HOST_SYSENTER_CS           0x4C00

/* Natural-width control fields */
#define VMCS_CR0_GUEST_HOST_MASK        0x6000
#define VMCS_CR4_GUEST_HOST_MASK        0x6002
#define VMCS_CR0_READ_SHADOW            0x6004
#define VMCS_CR4_READ_SHADOW            0x6006
#define VMCS_CR3_TARGET_VALUE0          0x6008
#define VMCS_CR3_TARGET_VALUE1          0x600A
#define VMCS_CR3_TARGET_VALUE2          0x600C
#define VMCS_CR3_TARGET_VALUE3          0x600E

/* Natural-width read-only data fields */
#define VMCS_EXIT_QUALIFICATION         0x6400
#define VMCS_IO_RCX                     0x6402
#define VMCS_IO_RSI                     0x6404
#define VMCS_IO_RDI                     0x6406
#define VMCS_IO_RIP                     0x6408
#define VMCS_GUEST_LINEAR_ADDR          0x640A

/* Natural-width guest state fields */
#define VMCS_GUEST_CR0                  0x6800
#define VMCS_GUEST_CR3                  0x6802
#define VMCS_GUEST_CR4                  0x6804
#define VMCS_GUEST_ES_BASE              0x6806
#define VMCS_GUEST_CS_BASE              0x6808
#define VMCS_GUEST_SS_BASE              0x680A
#define VMCS_GUEST_DS_BASE              0x680C
#define VMCS_GUEST_FS_BASE              0x680E
#define VMCS_GUEST_GS_BASE              0x6810
#define VMCS_GUEST_LDTR_BASE            0x6812
#define VMCS_GUEST_TR_BASE              0x6814
#define VMCS_GUEST_GDTR_BASE            0x6816
#define VMCS_GUEST_IDTR_BASE            0x6818
#define VMCS_GUEST_DR7                  0x681A
#define VMCS_GUEST_RSP                  0x681C
#define VMCS_GUEST_RIP                  0x681E
#define VMCS_GUEST_RFLAGS               0x6820
#define VMCS_GUEST_PENDING_DBG_EXCPS    0x6822
#define VMCS_GUEST_SYSENTER_ESP         0x6824
#define VMCS_GUEST_SYSENTER_EIP         0x6826

/* Natural-width host state fields */
#define VMCS_HOST_CR0                   0x6C00
#define VMCS_HOST_CR3                   0x6C02
#define VMCS_HOST_CR4                   0x6C04
#define VMCS_HOST_FS_BASE               0x6C06
#define VMCS_HOST_GS_BASE               0x6C08
#define VMCS_HOST_TR_BASE               0x6C0A
#define VMCS_HOST_GDTR_BASE             0x6C0C
#define VMCS_HOST_IDTR_BASE             0x6C0E
#define VMCS_HOST_SYSENTER_ESP          0x6C10
#define VMCS_HOST_SYSENTER_EIP          0x6C12
#define VMCS_HOST_RSP                   0x6C14
#define VMCS_HOST_RIP                   0x6C16

/* ===========================================================================
 * VM-Exit Reasons (Intel SDM Vol 3C, Appendix C)
 * ===========================================================================
 */

#define VMX_EXIT_EXCEPTION_NMI          0   /* Exception or NMI */
#define VMX_EXIT_EXTERNAL_INTR          1   /* External interrupt */
#define VMX_EXIT_TRIPLE_FAULT           2   /* Triple fault */
#define VMX_EXIT_INIT_SIGNAL            3   /* INIT signal */
#define VMX_EXIT_SIPI                   4   /* Start-up IPI */
#define VMX_EXIT_IO_SMI                 5   /* I/O SMI */
#define VMX_EXIT_OTHER_SMI              6   /* Other SMI */
#define VMX_EXIT_INTR_WINDOW            7   /* Interrupt window */
#define VMX_EXIT_NMI_WINDOW             8   /* NMI window */
#define VMX_EXIT_TASK_SWITCH            9   /* Task switch */
#define VMX_EXIT_CPUID                  10  /* CPUID */
#define VMX_EXIT_GETSEC                 11  /* GETSEC */
#define VMX_EXIT_HLT                    12  /* HLT */
#define VMX_EXIT_INVD                   13  /* INVD */
#define VMX_EXIT_INVLPG                 14  /* INVLPG */
#define VMX_EXIT_RDPMC                  15  /* RDPMC */
#define VMX_EXIT_RDTSC                  16  /* RDTSC */
#define VMX_EXIT_RSM                    17  /* RSM */
#define VMX_EXIT_VMCALL                 18  /* VMCALL */
#define VMX_EXIT_VMCLEAR                19  /* VMCLEAR */
#define VMX_EXIT_VMLAUNCH               20  /* VMLAUNCH */
#define VMX_EXIT_VMPTRLD                21  /* VMPTRLD */
#define VMX_EXIT_VMPTRST                22  /* VMPTRST */
#define VMX_EXIT_VMREAD                 23  /* VMREAD */
#define VMX_EXIT_VMRESUME               24  /* VMRESUME */
#define VMX_EXIT_VMWRITE                25  /* VMWRITE */
#define VMX_EXIT_VMXOFF                 26  /* VMXOFF */
#define VMX_EXIT_VMXON                  27  /* VMXON */
#define VMX_EXIT_CR_ACCESS              28  /* Control-register access */
#define VMX_EXIT_DR_ACCESS              29  /* MOV DR */
#define VMX_EXIT_IO_INSTR               30  /* I/O instruction */
#define VMX_EXIT_RDMSR                  31  /* RDMSR */
#define VMX_EXIT_WRMSR                  32  /* WRMSR */
#define VMX_EXIT_ENTRY_FAIL_GUEST       33  /* VM-entry failure (guest state) */
#define VMX_EXIT_ENTRY_FAIL_MSR         34  /* VM-entry failure (MSR loading) */
#define VMX_EXIT_MWAIT                  36  /* MWAIT */
#define VMX_EXIT_MONITOR_TRAP_FLAG      37  /* Monitor trap flag */
#define VMX_EXIT_MONITOR                39  /* MONITOR */
#define VMX_EXIT_PAUSE                  40  /* PAUSE */
#define VMX_EXIT_ENTRY_FAIL_MC          41  /* VM-entry failure (machine check) */
#define VMX_EXIT_TPR_BELOW_THRESHOLD    43  /* TPR below threshold */
#define VMX_EXIT_APIC_ACCESS            44  /* APIC access */
#define VMX_EXIT_VIRT_EOI               45  /* Virtualized EOI */
#define VMX_EXIT_GDTR_IDTR_ACCESS       46  /* Access to GDTR/IDTR */
#define VMX_EXIT_LDTR_TR_ACCESS         47  /* Access to LDTR/TR */
#define VMX_EXIT_EPT_VIOLATION          48  /* EPT violation */
#define VMX_EXIT_EPT_MISCONFIG          49  /* EPT misconfiguration */
#define VMX_EXIT_INVEPT                 50  /* INVEPT */
#define VMX_EXIT_RDTSCP                 51  /* RDTSCP */
#define VMX_EXIT_PREEMPTION_TIMER       52  /* VMX-preemption timer expired */
#define VMX_EXIT_INVVPID                53  /* INVVPID */
#define VMX_EXIT_WBINVD                 54  /* WBINVD/WBNOINVD */
#define VMX_EXIT_XSETBV                 55  /* XSETBV */
#define VMX_EXIT_APIC_WRITE             56  /* APIC write */
#define VMX_EXIT_RDRAND                 57  /* RDRAND */
#define VMX_EXIT_INVPCID                58  /* INVPCID */
#define VMX_EXIT_VMFUNC                 59  /* VMFUNC */
#define VMX_EXIT_ENCLS                  60  /* ENCLS */
#define VMX_EXIT_RDSEED                 61  /* RDSEED */
#define VMX_EXIT_PML_FULL               62  /* Page-modification log full */
#define VMX_EXIT_XSAVES                 63  /* XSAVES */
#define VMX_EXIT_XRSTORS                64  /* XRSTORS */
#define VMX_EXIT_UMWAIT                 67  /* UMWAIT */
#define VMX_EXIT_TPAUSE                 68  /* TPAUSE */

#define VMX_EXIT_MAX                    69  /* Maximum exit reason */

/* Exit reason bits */
#define VMX_EXIT_REASON_MASK            0xFFFF
#define VMX_EXIT_ENTRY_FAIL             BIT(31) /* VM-entry failure */

/* ===========================================================================
 * VM-Entry Interruption-Information Field
 * Intel SDM Vol 3C, Section 24.8.3
 * ===========================================================================
 */

#define VMX_INTR_INFO_VECTOR_MASK       0xFF     /* Bits 7:0 - Vector */
#define VMX_INTR_INFO_TYPE_SHIFT        8
#define VMX_INTR_INFO_TYPE_MASK         (7 << 8) /* Bits 10:8 - Type */
#define VMX_INTR_INFO_ERROR_CODE_VALID  BIT(11)  /* Error code valid */
#define VMX_INTR_INFO_NMI_UNBLOCK_IRET  BIT(12)  /* NMI unblocking (exit only) */
#define VMX_INTR_INFO_VALID             BIT(31)  /* Valid */

/* Interruption types */
#define VMX_INTR_TYPE_EXT_INTR          (0 << 8) /* External interrupt */
#define VMX_INTR_TYPE_NMI               (2 << 8) /* NMI */
#define VMX_INTR_TYPE_HW_EXCEPTION      (3 << 8) /* Hardware exception */
#define VMX_INTR_TYPE_SW_INTR           (4 << 8) /* Software interrupt (INTn) */
#define VMX_INTR_TYPE_PRIV_SW_EXCEPTION (5 << 8) /* Privileged software exception */
#define VMX_INTR_TYPE_SW_EXCEPTION      (6 << 8) /* Software exception (#BP, #OF) */

/* Helper macros for event injection */
#define VMX_INTR_INFO_EXCEPTION(vec)    (VMX_INTR_INFO_VALID | VMX_INTR_TYPE_HW_EXCEPTION | (vec))
#define VMX_INTR_INFO_EXCEPTION_EC(vec) (VMX_INTR_INFO_VALID | VMX_INTR_TYPE_HW_EXCEPTION | \
                                         VMX_INTR_INFO_ERROR_CODE_VALID | (vec))
#define VMX_INTR_INFO_INTERRUPT(vec)    (VMX_INTR_INFO_VALID | VMX_INTR_TYPE_EXT_INTR | (vec))
#define VMX_INTR_INFO_NMI_INJECT        (VMX_INTR_INFO_VALID | VMX_INTR_TYPE_NMI | 2)

/* ===========================================================================
 * Guest Activity State (VMCS field 0x4826)
 * Intel SDM Vol 3C, Section 24.4.2
 * ===========================================================================
 */

#define VMX_GUEST_ACTIVITY_ACTIVE       0   /* Active */
#define VMX_GUEST_ACTIVITY_HLT          1   /* HLT */
#define VMX_GUEST_ACTIVITY_SHUTDOWN     2   /* Shutdown */
#define VMX_GUEST_ACTIVITY_WAIT_SIPI    3   /* Wait-for-SIPI */

/* ===========================================================================
 * Guest Interruptibility State (VMCS field 0x4824)
 * Intel SDM Vol 3C, Section 24.4.2
 * ===========================================================================
 */

#define VMX_INTERRUPTIBILITY_STI        BIT(0)  /* Blocking by STI */
#define VMX_INTERRUPTIBILITY_MOV_SS     BIT(1)  /* Blocking by MOV SS */
#define VMX_INTERRUPTIBILITY_SMI        BIT(2)  /* Blocking by SMI */
#define VMX_INTERRUPTIBILITY_NMI        BIT(3)  /* Blocking by NMI */
#define VMX_INTERRUPTIBILITY_ENCLAVE    BIT(4)  /* Enclave interruption */

/* ===========================================================================
 * Segment Access Rights (for VMCS segment fields)
 * Intel SDM Vol 3C, Section 24.4.1
 * ===========================================================================
 */

#define VMX_SEG_AR_TYPE_MASK            0x000F  /* Segment type */
#define VMX_SEG_AR_S                    BIT(4)  /* Descriptor type (1=code/data) */
#define VMX_SEG_AR_DPL_SHIFT            5
#define VMX_SEG_AR_DPL_MASK             (3 << 5) /* Descriptor privilege level */
#define VMX_SEG_AR_P                    BIT(7)  /* Present */
#define VMX_SEG_AR_AVL                  BIT(12) /* Available */
#define VMX_SEG_AR_L                    BIT(13) /* Long mode (CS only) */
#define VMX_SEG_AR_DB                   BIT(14) /* Default size */
#define VMX_SEG_AR_G                    BIT(15) /* Granularity */
#define VMX_SEG_AR_UNUSABLE             BIT(16) /* Unusable */

/* Common segment attributes */
#define VMX_SEG_AR_CODE64               (0xB | VMX_SEG_AR_S | VMX_SEG_AR_P | VMX_SEG_AR_L)
#define VMX_SEG_AR_CODE32               (0xB | VMX_SEG_AR_S | VMX_SEG_AR_P | VMX_SEG_AR_DB)
#define VMX_SEG_AR_DATA                 (0x3 | VMX_SEG_AR_S | VMX_SEG_AR_P)
#define VMX_SEG_AR_DATA32               (0x3 | VMX_SEG_AR_S | VMX_SEG_AR_P | VMX_SEG_AR_DB)
#define VMX_SEG_AR_TSS_BUSY             (0xB | VMX_SEG_AR_P)  /* 64-bit TSS busy */

/* ===========================================================================
 * EPT Pointer (EPTP) Format
 * Intel SDM Vol 3C, Section 24.6.11
 * ===========================================================================
 */

#define VMX_EPTP_MEM_TYPE_SHIFT         0
#define VMX_EPTP_MEM_TYPE_MASK          0x7     /* Memory type (0=UC, 6=WB) */
#define VMX_EPTP_MEM_TYPE_UC            0       /* Uncacheable */
#define VMX_EPTP_MEM_TYPE_WB            6       /* Write-back */
#define VMX_EPTP_PAGE_WALK_LEN_SHIFT    3
#define VMX_EPTP_PAGE_WALK_LEN_MASK     (0x7 << 3)
#define VMX_EPTP_PAGE_WALK_4            (3 << 3) /* 4-level page walk */
#define VMX_EPTP_AD_ENABLE              BIT(6)  /* Enable accessed/dirty flags */
#define VMX_EPTP_PFN_SHIFT              12      /* Page frame number */

/* ===========================================================================
 * Exit Qualification for Various Exits
 * Intel SDM Vol 3C, Section 27.2.1
 * ===========================================================================
 */

/* CR access qualification */
#define VMX_EXIT_QUAL_CR_NUM_MASK       0xF     /* CR number */
#define VMX_EXIT_QUAL_CR_ACCESS_SHIFT   4
#define VMX_EXIT_QUAL_CR_ACCESS_MASK    (3 << 4)
#define VMX_EXIT_QUAL_CR_MOV_TO_CR      (0 << 4) /* MOV to CR */
#define VMX_EXIT_QUAL_CR_MOV_FROM_CR    (1 << 4) /* MOV from CR */
#define VMX_EXIT_QUAL_CR_CLTS           (2 << 4) /* CLTS */
#define VMX_EXIT_QUAL_CR_LMSW           (3 << 4) /* LMSW */
#define VMX_EXIT_QUAL_CR_REG_SHIFT      8
#define VMX_EXIT_QUAL_CR_REG_MASK       (0xF << 8) /* General register */

/* I/O instruction qualification */
#define VMX_EXIT_QUAL_IO_SIZE_MASK      0x7     /* Size (0=1, 1=2, 3=4) */
#define VMX_EXIT_QUAL_IO_IN             BIT(3)  /* Direction (1=IN) */
#define VMX_EXIT_QUAL_IO_STRING         BIT(4)  /* String operation */
#define VMX_EXIT_QUAL_IO_REP            BIT(5)  /* REP prefix */
#define VMX_EXIT_QUAL_IO_IMM            BIT(6)  /* Immediate operand */
#define VMX_EXIT_QUAL_IO_PORT_SHIFT     16
#define VMX_EXIT_QUAL_IO_PORT_MASK      (0xFFFF << 16)

/* EPT violation qualification */
#define VMX_EXIT_QUAL_EPT_READ          BIT(0)  /* Read access */
#define VMX_EXIT_QUAL_EPT_WRITE         BIT(1)  /* Write access */
#define VMX_EXIT_QUAL_EPT_EXEC          BIT(2)  /* Instruction fetch */
#define VMX_EXIT_QUAL_EPT_READABLE      BIT(3)  /* EPT entry allows read */
#define VMX_EXIT_QUAL_EPT_WRITABLE      BIT(4)  /* EPT entry allows write */
#define VMX_EXIT_QUAL_EPT_EXECUTABLE    BIT(5)  /* EPT entry allows exec */
#define VMX_EXIT_QUAL_EPT_USER_EXEC     BIT(6)  /* EPT allows user exec */
#define VMX_EXIT_QUAL_EPT_GVA_VALID     BIT(7)  /* Guest linear addr valid */
#define VMX_EXIT_QUAL_EPT_TRANSLATION   BIT(8)  /* Page walk fault */

/* ===========================================================================
 * VM Instruction Error Numbers
 * Intel SDM Vol 3C, Section 30.4
 * ===========================================================================
 */

#define VMX_INSTR_ERROR_VMCALL_ROOT             1
#define VMX_INSTR_ERROR_VMCLEAR_INVALID_PA      2
#define VMX_INSTR_ERROR_VMCLEAR_VMXON           3
#define VMX_INSTR_ERROR_VMLAUNCH_NONCLEAR       4
#define VMX_INSTR_ERROR_VMRESUME_NONLAUNCHED    5
#define VMX_INSTR_ERROR_VMRESUME_CORRUPTED      6
#define VMX_INSTR_ERROR_VMENTRY_INVALID_CTL     7
#define VMX_INSTR_ERROR_VMENTRY_INVALID_HOST    8
#define VMX_INSTR_ERROR_VMPTRLD_INVALID_PA      9
#define VMX_INSTR_ERROR_VMPTRLD_VMXON           10
#define VMX_INSTR_ERROR_VMPTRLD_WRONG_REVISION  11
#define VMX_INSTR_ERROR_VMREAD_VMWRITE_INVALID  12
#define VMX_INSTR_ERROR_VMWRITE_READONLY        13
#define VMX_INSTR_ERROR_VMXON_ROOT              15
#define VMX_INSTR_ERROR_VMENTRY_INVALID_EXEC    16
#define VMX_INSTR_ERROR_VMENTRY_NONLAUNCHED     17
#define VMX_INSTR_ERROR_VMENTRY_NOT_VMXON       18
#define VMX_INSTR_ERROR_VMCALL_NONCLEAR         19
#define VMX_INSTR_ERROR_VMCALL_INVALID_EXIT_CTL 20
#define VMX_INSTR_ERROR_VMCALL_WRONG_MSEG_REV   22
#define VMX_INSTR_ERROR_VMXOFF_DUAL_MON         23
#define VMX_INSTR_ERROR_VMCALL_INVALID_SMM      24
#define VMX_INSTR_ERROR_VMENTRY_INVALID_EXEC_CTL 25
#define VMX_INSTR_ERROR_VMENTRY_EVENTS_BLOCKED  26
#define VMX_INSTR_ERROR_INVALID_INVEPT_INVVPID  28

/* ===========================================================================
 * VMX Runtime Structures
 * ===========================================================================
 */

/**
 * VMXON region and VMCS region header
 * First 4 bytes contain VMCS revision identifier
 */
typedef struct __attribute__((aligned(VMX_REGION_ALIGNMENT))) {
    uint32_t revision_id;       /* VMCS revision (must match MSR value) */
    uint32_t abort_indicator;   /* VMX-abort indicator */
    uint8_t  data[VMX_REGION_SIZE - 8];  /* VMCS data (implementation-dependent) */
} vmx_region_t;

_Static_assert(sizeof(vmx_region_t) == VMX_REGION_SIZE, "vmx_region_t must be 4KB");

/**
 * VMX vCPU statistics
 */
typedef struct {
    uint64_t    exits;              /* Total VM exits (alias of exit_count) */
    uint64_t    interrupts_injected; /* Interrupts injected into guest */
} vmx_vcpu_stats_t;

/**
 * VMX vCPU context
 * Contains all state needed to run a virtual CPU
 */
typedef struct {
    /* VMCS region for this vCPU */
    vmx_region_t    *vmcs;          /* Virtual address of VMCS */
    uint64_t        vmcs_pa;        /* Physical address of VMCS */

    /* Guest general-purpose registers (not stored in VMCS)
     * Layout must match assembly save/restore order with RSP placeholder
     * at index 7 (offset 56) so that R8-R15 are at offsets 64-120.
     */
    uint64_t        rax;            /* offset  0 from &rax */
    uint64_t        rbx;            /* offset  8 */
    uint64_t        rcx;            /* offset 16 */
    uint64_t        rdx;            /* offset 24 */
    uint64_t        rsi;            /* offset 32 */
    uint64_t        rdi;            /* offset 40 */
    uint64_t        rbp;            /* offset 48 */
    uint64_t        _rsp_placeholder; /* offset 56: RSP slot (managed by VMCS) */
    uint64_t        r8;             /* offset 64 */
    uint64_t        r9;             /* offset 72 */
    uint64_t        r10;            /* offset 80 */
    uint64_t        r11;            /* offset 88 */
    uint64_t        r12;            /* offset 96 */
    uint64_t        r13;            /* offset104 */
    uint64_t        r14;            /* offset112 */
    uint64_t        r15;            /* offset120 */

    /* XCR0 for XSAVE state */
    uint64_t        xcr0;

    /* vCPU identification */
    uint32_t        vcpu_id;        /* vCPU ID */
    uint32_t        vpid;           /* Virtual Processor ID for this vCPU */

    /* State flags */
    bool            launched;       /* Has VMLAUNCH been executed? */
    bool            running;        /* Currently in guest mode? */
    bool            pending_event;  /* Event injection pending? */

    /* vCPU execution state */
    uint32_t        state;          /* VCPU_STATE_RUNNING, _HALTED, etc. */

    /* Exit information */
    uint64_t        exit_count;     /* Total VM exits */
    uint32_t        last_exit_reason; /* Last exit reason */
    uint64_t        last_exit_qual; /* Last exit qualification */

    /* Statistics */
    vmx_vcpu_stats_t stats;         /* Detailed exit statistics */

    /* MSR storage for Linux guest */
    uint64_t msr_star, msr_lstar, msr_cstar, msr_sfmask;
    uint64_t msr_kernel_gs_base;
    uint64_t msr_apic_base, msr_pat, msr_misc_enable, msr_mtrr_def_type;
    uint64_t msr_tsc_aux;

    /* Linux guest mode flag */
    bool            linux_guest;    /* Enables exception reflection, etc. */

    /* EPT guest memory tracking */
    uint64_t        guest_memory_base;  /* HPA of guest memory */
    uint64_t        guest_memory_size;  /* Size in bytes */

    /* x87/SSE/AVX state while the vCPU is not running (boot/guest_fpu.h);
     * allocated on the first VM entry. */
    void           *fpu_area;

    /* Nested VMX state (boot/vmx_nested.h); NULL unless nvmx_enable()
     * turned nested VMX on for this vCPU. */
    void           *nested;
} vmx_vcpu_t;

/**
 * VMX capabilities (decoded from MSRs)
 *
 * Note: vmx_caps_t may already be defined by boot/cpu.h (which is included
 * above). The QUANTAVIRT_VMX_CAPS_DEFINED guard prevents redefinition
 * regardless of header inclusion order.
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
 * Global VMX state
 */
typedef struct {
    bool            initialized;    /* VMX subsystem initialized */
    bool            enabled;        /* VMX root operation active */
    
    /* VMXON region (per physical CPU, using one for uniprocessor) */
    vmx_region_t    *vmxon_region;  /* VMXON region VA */
    uint64_t        vmxon_region_pa; /* VMXON region PA */
    
    /* I/O bitmaps (shared by all vCPUs) */
    void            *io_bitmap_a;   /* I/O bitmap A VA (ports 0x0000-0x7FFF) */
    uint64_t        io_bitmap_a_pa; /* I/O bitmap A PA */
    void            *io_bitmap_b;   /* I/O bitmap B VA (ports 0x8000-0xFFFF) */
    uint64_t        io_bitmap_b_pa; /* I/O bitmap B PA */
    
    /* MSR bitmap (shared by all vCPUs) */
    void            *msr_bitmap;    /* MSR bitmap VA */
    uint64_t        msr_bitmap_pa;  /* MSR bitmap PA */
    
    /* VMX capabilities */
    vmx_caps_t      caps;
    
    /* Next VPID to allocate */
    uint32_t        next_vpid;
    
    /* Statistics */
    uint64_t        vmentry_count;  /* Total VM entries */
    uint64_t        vmexit_count;   /* Total VM exits */
} vmx_state_t;

/* ===========================================================================
 * VMX API Functions
 * ===========================================================================
 */

/**
 * Initialize VMX support
 * - Checks CPU support and capabilities
 * - Adjusts CR0/CR4 for VMX operation
 * - Allocates VMXON region
 * - Executes VMXON
 * 
 * @return  0 on success, negative error code on failure
 *          -ENOTSUP: VMX not supported
 *          -EBUSY: VMX locked by BIOS/other hypervisor
 *          -ENOMEM: Memory allocation failed
 *          -EIO: VMXON failed
 */
int vmx_init(void);

/**
 * Shutdown VMX support
 * Executes VMXOFF and frees allocated resources
 */
void vmx_shutdown(void);

/**
 * Check if VMX is initialized and enabled
 * 
 * @return  true if VMX is ready for use
 */
bool vmx_is_enabled(void);

/**
 * Get VMX global state (read-only)
 * 
 * @return  Pointer to VMX state structure
 */
const vmx_state_t *vmx_get_state(void);

/**
 * Get VMX capabilities (read-only)
 * 
 * @return  Pointer to VMX capabilities structure
 */
const vmx_caps_t *vmx_get_caps(void);

/**
 * Dump VMX state for debugging
 */
void vmx_dump_state(void);

/**
 * Create a new vCPU
 * Allocates VMCS and initializes vCPU state
 * 
 * @return  Pointer to vCPU, or NULL on failure
 */
vmx_vcpu_t *vmx_vcpu_create(void);

/**
 * Destroy a vCPU
 * Frees VMCS and vCPU state
 * 
 * @param vcpu  vCPU to destroy
 */
void vmx_vcpu_destroy(vmx_vcpu_t *vcpu);

/**
 * Initialize VMCS with default values
 * Sets up VMCS for a minimal real-mode guest
 * 
 * @param vcpu  vCPU whose VMCS to initialize
 * @return      0 on success, negative error on failure
 */
int vmx_vmcs_init(vmx_vcpu_t *vcpu);

/**
 * Configure VMCS for 64-bit long mode guest
 * 
 * @param vcpu      vCPU to configure
 * @param entry_rip Guest entry point (RIP)
 * @param entry_rsp Guest stack pointer (RSP)
 * @param cr3       Guest page table root (CR3)
 * @return          0 on success
 */
int vmx_vmcs_setup_long_mode(vmx_vcpu_t *vcpu, uint64_t entry_rip,
                              uint64_t entry_rsp, uint64_t cr3);

/**
 * Configure VMCS for 32-bit protected mode guest
 * 
 * @param vcpu      vCPU to configure
 * @param entry_eip Guest entry point (EIP)
 * @param entry_esp Guest stack pointer (ESP)
 * @return          0 on success
 */
int vmx_vmcs_setup_protected_mode(vmx_vcpu_t *vcpu, uint32_t entry_eip,
                                   uint32_t entry_esp);

/**
 * Launch guest (first entry)
 * Executes VMLAUNCH instruction
 * 
 * @param vcpu  vCPU to launch
 * @return      Exit reason on success, negative error on failure
 */
int vmx_vmlaunch(vmx_vcpu_t *vcpu);

/**
 * Resume guest (subsequent entries)
 * Executes VMRESUME instruction
 * 
 * @param vcpu  vCPU to resume
 * @return      Exit reason on success, negative error on failure
 */
int vmx_vmresume(vmx_vcpu_t *vcpu);

/**
 * Run guest until VM exit
 * Calls VMLAUNCH or VMRESUME as appropriate
 * 
 * @param vcpu  vCPU to run
 * @return      Exit reason on success, negative error on failure
 */
int vmx_run(vmx_vcpu_t *vcpu);

/**
 * Handle a VM exit
 * Called after VM exit occurs
 * 
 * @param vcpu  vCPU that exited
 * @return      0 to resume guest, >0 to stop, <0 on error
 */
int vmx_handle_exit(vmx_vcpu_t *vcpu);

/**
 * Inject an event into the guest
 * Event will be delivered on next VM entry
 * 
 * @param vcpu          vCPU to inject into
 * @param vector        Interrupt/exception vector
 * @param type          Event type (VMX_INTR_TYPE_*)
 * @param error_code    Error code (if applicable)
 * @param has_error     true if error_code is valid
 */
void vmx_inject_event(vmx_vcpu_t *vcpu, uint8_t vector, uint32_t type,
                      uint32_t error_code, bool has_error);

/**
 * Inject an exception into the guest
 *
 * @param vcpu          vCPU to inject into
 * @param vector        Exception vector (0-31)
 * @param error_code    Error code (for exceptions that have one)
 * @param has_error     true if exception delivers an error code
 * @return              0 on success, -1 on error
 */
int vmx_inject_exception(vmx_vcpu_t *vcpu, uint8_t vector,
                          uint32_t error_code, bool has_error);

/**
 * Inject an external interrupt
 *
 * @param vcpu      vCPU to inject into
 * @param vector    Interrupt vector
 * @return          0 on success, -1 on error
 */
int vmx_inject_interrupt(vmx_vcpu_t *vcpu, uint8_t vector);

/**
 * Get human-readable exit reason name
 * 
 * @param exit_reason   Exit reason value
 * @return              String name, or "UNKNOWN"
 */
const char *vmx_exit_reason_name(uint32_t exit_reason);

/**
 * Dump VMCS contents for debugging
 * 
 * @param vcpu  vCPU whose VMCS to dump
 */
void vmx_dump_vmcs(vmx_vcpu_t *vcpu);

/**
 * Dump vCPU state for debugging
 * 
 * @param vcpu  vCPU to dump
 */
void vmx_dump_vcpu(vmx_vcpu_t *vcpu);

/**
 * Run VMX self-test
 * Creates a minimal guest that executes HLT
 * 
 * @return  0 on success, negative error on failure
 */
int vmx_run_test(void);

/* ===========================================================================
 * Low-Level VMX Instructions (implemented in assembly or inline)
 * ===========================================================================
 */

/**
 * Execute VMXON instruction
 * Enters VMX root operation
 * 
 * @param vmxon_pa  Physical address of VMXON region
 * @return          0 on success, error flags on failure
 */
static inline int vmx_on(uint64_t vmxon_pa)
{
    uint8_t error;
    __asm__ __volatile__ (
        "vmxon %[pa]\n\t"
        "setna %[err]\n\t"
        : [err] "=rm" (error)
        : [pa] "m" (vmxon_pa)
        : "cc", "memory"
    );
    return error ? -1 : 0;
}

/**
 * Execute VMXOFF instruction
 * Leaves VMX root operation
 */
static inline void vmx_off(void)
{
    __asm__ __volatile__ ("vmxoff" ::: "cc");
}

/**
 * Execute VMCLEAR instruction
 * Clears VMCS and sets launch state to "clear"
 * 
 * @param vmcs_pa   Physical address of VMCS
 * @return          0 on success, error flags on failure
 */
static inline int vmx_vmclear(uint64_t vmcs_pa)
{
    uint8_t error;
    __asm__ __volatile__ (
        "vmclear %[pa]\n\t"
        "setna %[err]\n\t"
        : [err] "=rm" (error)
        : [pa] "m" (vmcs_pa)
        : "cc", "memory"
    );
    return error ? -1 : 0;
}

/**
 * Execute VMPTRLD instruction
 * Loads VMCS pointer (makes VMCS current)
 * 
 * @param vmcs_pa   Physical address of VMCS
 * @return          0 on success, error flags on failure
 */
static inline int vmx_vmptrld(uint64_t vmcs_pa)
{
    uint8_t error;
    __asm__ __volatile__ (
        "vmptrld %[pa]\n\t"
        "setna %[err]\n\t"
        : [err] "=rm" (error)
        : [pa] "m" (vmcs_pa)
        : "cc", "memory"
    );
    return error ? -1 : 0;
}

/**
 * Execute VMPTRST instruction
 * Stores current VMCS pointer
 * 
 * @param vmcs_pa   Pointer to store VMCS PA
 */
static inline void vmx_vmptrst(uint64_t *vmcs_pa)
{
    __asm__ __volatile__ (
        "vmptrst %[pa]\n\t"
        : [pa] "=m" (*vmcs_pa)
        :
        : "memory"
    );
}

/**
 * Execute VMREAD instruction
 * Reads field from current VMCS
 * 
 * @param field     VMCS field encoding
 * @param value     Pointer to store field value
 * @return          0 on success, error flags on failure
 */
static inline int vmx_vmread(uint64_t field, uint64_t *value)
{
    uint8_t error;
    __asm__ __volatile__ (
        "vmread %[field], %[val]\n\t"
        "setna %[err]\n\t"
        : [val] "=rm" (*value), [err] "=rm" (error)
        : [field] "r" (field)
        : "cc"
    );
    return error ? -1 : 0;
}

/**
 * Execute VMWRITE instruction
 * Writes field to current VMCS
 * 
 * @param field     VMCS field encoding
 * @param value     Value to write
 * @return          0 on success, error flags on failure
 */
static inline int vmx_vmwrite(uint64_t field, uint64_t value)
{
    uint8_t error;
    __asm__ __volatile__ (
        "vmwrite %[val], %[field]\n\t"
        "setna %[err]\n\t"
        : [err] "=rm" (error)
        : [field] "r" (field), [val] "rm" (value)
        : "cc"
    );
    return error ? -1 : 0;
}

/**
 * Execute INVEPT instruction
 * Invalidate EPT-derived translations
 * 
 * @param type      Invalidation type (1=single context, 2=all contexts)
 * @param eptp      EPTP value (for single context)
 */
static inline void vmx_invept(uint64_t type, uint64_t eptp)
{
    struct {
        uint64_t eptp;
        uint64_t reserved;
    } operand = { eptp, 0 };
    
    __asm__ __volatile__ (
        "invept %[op], %[type]\n\t"
        :
        : [op] "m" (operand), [type] "r" (type)
        : "cc", "memory"
    );
}

/**
 * Execute INVVPID instruction
 * Invalidate VPID-tagged translations
 * 
 * @param type      Invalidation type
 * @param vpid      VPID value
 * @param addr      Linear address (for address-specific)
 */
static inline void vmx_invvpid(uint64_t type, uint16_t vpid, uint64_t addr)
{
    struct {
        uint64_t vpid;
        uint64_t addr;
    } operand = { vpid, addr };
    
    __asm__ __volatile__ (
        "invvpid %[op], %[type]\n\t"
        :
        : [op] "m" (operand), [type] "r" (type)
        : "cc", "memory"
    );
}

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

/**
 * Adjust control value to satisfy VMX requirements
 * Controls have "allowed 0" (must be 0) and "allowed 1" (can be 1) bits
 * 
 * @param desired   Desired control value
 * @param allowed0  Bits that may be 0 (from MSR low 32 bits)
 * @param allowed1  Bits that may be 1 (from MSR high 32 bits)
 * @return          Adjusted control value
 */
static inline uint32_t vmx_adjust_controls(uint32_t desired, 
                                           uint32_t allowed0, 
                                           uint32_t allowed1)
{
    /* Set bits that must be 1, clear bits that must be 0 */
    return (desired | allowed0) & allowed1;
}

/**
 * Check if exit was due to exception/NMI
 */
static inline bool vmx_exit_is_exception(uint32_t exit_reason)
{
    return (exit_reason & VMX_EXIT_REASON_MASK) == VMX_EXIT_EXCEPTION_NMI;
}

/**
 * Get exception vector from exit interrupt info
 */
static inline uint8_t vmx_exit_exception_vector(uint32_t intr_info)
{
    return intr_info & VMX_INTR_INFO_VECTOR_MASK;
}

#endif /* QUANTAVIRT_BOOT_VMX_H */
