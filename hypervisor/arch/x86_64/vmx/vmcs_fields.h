/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Intel VMX VMCS Field Encodings
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * VMCS field encodings from Intel SDM Vol 3C, Appendix B.
 * Control bit definitions for pin-based, processor-based, and
 * secondary processor-based VM-execution controls.
 * Utility constants for x86 state (CR0, CR4, EFLAGS, EFER).
 */

#ifndef QUANTAVIRT_VMX_VMCS_FIELDS_H
#define QUANTAVIRT_VMX_VMCS_FIELDS_H

#include <quantavirt/types.h>

/* ===========================================================================
 * VMCS Field Encodings (Intel SDM Vol 3C, Appendix B)
 *
 * Encoding format (bits):
 *   [0]     Access type: 0 = full, 1 = high
 *   [9:1]   Index
 *   [11:10] Type: 0 = control, 1 = read-only, 2 = guest, 3 = host
 *   [14:13] Width: 0 = 16-bit, 1 = 64-bit, 2 = 32-bit, 3 = natural-width
 * ===========================================================================
 */

/* ---- 16-bit Control Fields ---- */
#define VMCS_CTRL_POSTED_INTR_NOTIF_VECTOR  0x0002
#define VMCS_CTRL_EPTP_INDEX                0x0004

/* ---- 16-bit Guest-State Fields ---- */
#define VMCS_GUEST_ES_SELECTOR              0x0800
#define VMCS_GUEST_CS_SELECTOR              0x0802
#define VMCS_GUEST_SS_SELECTOR              0x0804
#define VMCS_GUEST_DS_SELECTOR              0x0806
#define VMCS_GUEST_FS_SELECTOR              0x0808
#define VMCS_GUEST_GS_SELECTOR              0x080A
#define VMCS_GUEST_LDTR_SELECTOR            0x080C
#define VMCS_GUEST_TR_SELECTOR              0x080E
#define VMCS_GUEST_INTR_STATUS              0x0810
#define VMCS_GUEST_PML_INDEX                0x0812

/* ---- 16-bit Host-State Fields ---- */
#define VMCS_HOST_ES_SELECTOR               0x0C00
#define VMCS_HOST_CS_SELECTOR               0x0C02
#define VMCS_HOST_SS_SELECTOR               0x0C04
#define VMCS_HOST_DS_SELECTOR               0x0C06
#define VMCS_HOST_FS_SELECTOR               0x0C08
#define VMCS_HOST_GS_SELECTOR               0x0C0A
#define VMCS_HOST_TR_SELECTOR               0x0C0C

/* ---- 64-bit Control Fields ---- */
#define VMCS_CTRL_IO_BITMAP_A               0x2000
#define VMCS_CTRL_IO_BITMAP_B               0x2002
#define VMCS_CTRL_MSR_BITMAP               0x2004
#define VMCS_CTRL_VMEXIT_MSR_STORE_ADDR     0x2006
#define VMCS_CTRL_VMEXIT_MSR_LOAD_ADDR      0x2008
#define VMCS_CTRL_VMENTRY_MSR_LOAD_ADDR     0x200A
#define VMCS_CTRL_EXECUTIVE_VMCS_PTR        0x200C
#define VMCS_CTRL_PML_ADDRESS               0x200E
#define VMCS_CTRL_TSC_OFFSET                0x2010
#define VMCS_CTRL_VIRTUAL_APIC_ADDR         0x2012
#define VMCS_CTRL_APIC_ACCESS_ADDR          0x2014
#define VMCS_CTRL_POSTED_INTR_DESC_ADDR     0x2016
#define VMCS_CTRL_VM_FUNCTION_CONTROLS      0x2018
#define VMCS_CTRL_EPTP                      0x201A
#define VMCS_CTRL_EOI_EXIT_BITMAP0          0x201C
#define VMCS_CTRL_EOI_EXIT_BITMAP1          0x201E
#define VMCS_CTRL_EOI_EXIT_BITMAP2          0x2020
#define VMCS_CTRL_EOI_EXIT_BITMAP3          0x2022
#define VMCS_CTRL_EPTP_LIST_ADDR            0x2024
#define VMCS_CTRL_VMREAD_BITMAP             0x2026
#define VMCS_CTRL_VMWRITE_BITMAP            0x2028
#define VMCS_CTRL_XSS_EXITING_BITMAP        0x202C

/* ---- 64-bit Read-Only Data Fields ---- */
#define VMCS_RO_GUEST_PHYSICAL_ADDRESS      0x2400

/* ---- 64-bit Guest-State Fields ---- */
#define VMCS_GUEST_VMCS_LINK_POINTER        0x2800
#define VMCS_GUEST_IA32_DEBUGCTL            0x2802
#define VMCS_GUEST_IA32_PAT                 0x2804
#define VMCS_GUEST_IA32_EFER                0x2806
#define VMCS_GUEST_IA32_PERF_GLOBAL_CTRL    0x2808
#define VMCS_GUEST_PDPTE0                   0x280A
#define VMCS_GUEST_PDPTE1                   0x280C
#define VMCS_GUEST_PDPTE2                   0x280E
#define VMCS_GUEST_PDPTE3                   0x2810
#define VMCS_GUEST_IA32_BNDCFGS             0x2812

/* ---- 64-bit Host-State Fields ---- */
#define VMCS_HOST_IA32_PAT                  0x2C00
#define VMCS_HOST_IA32_EFER                 0x2C02
#define VMCS_HOST_IA32_PERF_GLOBAL_CTRL     0x2C04

/* ---- 32-bit Control Fields ---- */
#define VMCS_CTRL_PIN_EXEC                  0x4000
#define VMCS_CTRL_CPU_EXEC                  0x4002
#define VMCS_CTRL_EXCEPTION_BITMAP          0x4004
#define VMCS_CTRL_PAGEFAULT_ERROR_MASK      0x4006
#define VMCS_CTRL_PAGEFAULT_ERROR_MATCH     0x4008
#define VMCS_CTRL_CR3_TARGET_COUNT          0x400A
#define VMCS_CTRL_VMEXIT                    0x400C
#define VMCS_CTRL_VMEXIT_MSR_STORE_COUNT    0x400E
#define VMCS_CTRL_VMEXIT_MSR_LOAD_COUNT     0x4010
#define VMCS_CTRL_VMENTRY                   0x4012
#define VMCS_CTRL_VMENTRY_MSR_LOAD_COUNT    0x4014
#define VMCS_CTRL_VMENTRY_INTR_INFO         0x4016
#define VMCS_CTRL_VMENTRY_EXCEPTION_ERR_CODE 0x4018
#define VMCS_CTRL_VMENTRY_INSTR_LENGTH      0x401A
#define VMCS_CTRL_TPR_THRESHOLD             0x401C
#define VMCS_CTRL_CPU_EXEC2                 0x401E
#define VMCS_CTRL_PLE_GAP                   0x4020
#define VMCS_CTRL_PLE_WINDOW                0x4022

/* ---- 32-bit Read-Only Data Fields ---- */
#define VMCS_RO_VM_INSTR_ERROR              0x4400
#define VMCS_RO_EXIT_REASON                 0x4402
#define VMCS_RO_VMEXIT_INTR_INFO            0x4404
#define VMCS_RO_VMEXIT_INTR_ERR_CODE        0x4406
#define VMCS_RO_IDT_VECTORING_INFO          0x4408
#define VMCS_RO_IDT_VECTORING_ERR_CODE      0x440A
#define VMCS_RO_VMEXIT_INSTR_LENGTH         0x440C
#define VMCS_RO_VMEXIT_INSTR_INFO           0x440E

/* ---- 32-bit Guest-State Fields ---- */
#define VMCS_GUEST_ES_LIMIT                 0x4800
#define VMCS_GUEST_CS_LIMIT                 0x4802
#define VMCS_GUEST_SS_LIMIT                 0x4804
#define VMCS_GUEST_DS_LIMIT                 0x4806
#define VMCS_GUEST_FS_LIMIT                 0x4808
#define VMCS_GUEST_GS_LIMIT                 0x480A
#define VMCS_GUEST_LDTR_LIMIT               0x480C
#define VMCS_GUEST_TR_LIMIT                 0x480E
#define VMCS_GUEST_GDTR_LIMIT               0x4810
#define VMCS_GUEST_IDTR_LIMIT               0x4812
#define VMCS_GUEST_ES_AR                    0x4814
#define VMCS_GUEST_CS_AR                    0x4816
#define VMCS_GUEST_SS_AR                    0x4818
#define VMCS_GUEST_DS_AR                    0x481A
#define VMCS_GUEST_FS_AR                    0x481C
#define VMCS_GUEST_GS_AR                    0x481E
#define VMCS_GUEST_LDTR_AR                  0x4820
#define VMCS_GUEST_TR_AR                    0x4822
#define VMCS_GUEST_INTERRUPTIBILITY_STATE   0x4824
#define VMCS_GUEST_ACTIVITY_STATE           0x4826
#define VMCS_GUEST_SMBASE                   0x4828
#define VMCS_GUEST_IA32_SYSENTER_CS         0x482A
#define VMCS_GUEST_VMX_PREEMPTION_TIMER     0x482E

/* ---- 32-bit Host-State Fields ---- */
#define VMCS_HOST_IA32_SYSENTER_CS          0x4C00

/* ---- Natural-Width Control Fields ---- */
#define VMCS_CTRL_CR0_GUEST_HOST_MASK       0x6000
#define VMCS_CTRL_CR4_GUEST_HOST_MASK       0x6002
#define VMCS_CTRL_CR0_READ_SHADOW           0x6004
#define VMCS_CTRL_CR4_READ_SHADOW           0x6006
#define VMCS_CTRL_CR3_TARGET0               0x6008
#define VMCS_CTRL_CR3_TARGET1               0x600A
#define VMCS_CTRL_CR3_TARGET2               0x600C
#define VMCS_CTRL_CR3_TARGET3               0x600E

/* ---- Natural-Width Read-Only Data Fields ---- */
#define VMCS_RO_EXIT_QUALIFICATION          0x6400
#define VMCS_RO_IO_RCX                      0x6402
#define VMCS_RO_IO_RSI                      0x6404
#define VMCS_RO_IO_RDI                      0x6406
#define VMCS_RO_IO_RIP                      0x6408
#define VMCS_RO_GUEST_LINEAR_ADDRESS        0x640A

/* ---- Natural-Width Guest-State Fields ---- */
#define VMCS_GUEST_CR0                      0x6800
#define VMCS_GUEST_CR3                      0x6802
#define VMCS_GUEST_CR4                      0x6804
#define VMCS_GUEST_ES_BASE                  0x6806
#define VMCS_GUEST_CS_BASE                  0x6808
#define VMCS_GUEST_SS_BASE                  0x680A
#define VMCS_GUEST_DS_BASE                  0x680C
#define VMCS_GUEST_FS_BASE                  0x680E
#define VMCS_GUEST_GS_BASE                  0x6810
#define VMCS_GUEST_LDTR_BASE                0x6812
#define VMCS_GUEST_TR_BASE                  0x6814
#define VMCS_GUEST_GDTR_BASE                0x6816
#define VMCS_GUEST_IDTR_BASE                0x6818
#define VMCS_GUEST_DR7                      0x681A
#define VMCS_GUEST_RSP                      0x681C
#define VMCS_GUEST_RIP                      0x681E
#define VMCS_GUEST_RFLAGS                   0x6820
#define VMCS_GUEST_PENDING_DBG_EXCEPTIONS   0x6822
#define VMCS_GUEST_IA32_SYSENTER_ESP        0x6824
#define VMCS_GUEST_IA32_SYSENTER_EIP        0x6826
/* Note: CR2 is NOT a VMCS field. Write it directly via MOV CR2 instruction. */

/* ---- Natural-Width Host-State Fields ---- */
#define VMCS_HOST_CR0                       0x6C00
#define VMCS_HOST_CR3                       0x6C02
#define VMCS_HOST_CR4                       0x6C04
#define VMCS_HOST_FS_BASE                   0x6C06
#define VMCS_HOST_GS_BASE                   0x6C08
#define VMCS_HOST_TR_BASE                   0x6C0A
#define VMCS_HOST_GDTR_BASE                 0x6C0C
#define VMCS_HOST_IDTR_BASE                 0x6C0E
#define VMCS_HOST_IA32_SYSENTER_ESP         0x6C10
#define VMCS_HOST_IA32_SYSENTER_EIP         0x6C12
#define VMCS_HOST_RSP                       0x6C14
#define VMCS_HOST_RIP                       0x6C16

/* ===========================================================================
 * Aliases for vmcs.c naming convention (VMCS_*_CTLS style)
 * ===========================================================================
 */
#define VMCS_PIN_BASED_CTLS             VMCS_CTRL_PIN_EXEC
#define VMCS_PROC_BASED_CTLS            VMCS_CTRL_CPU_EXEC
#define VMCS_PROC_BASED_CTLS2           VMCS_CTRL_CPU_EXEC2
#define VMCS_EXIT_CTLS                  VMCS_CTRL_VMEXIT
#define VMCS_ENTRY_CTLS                 VMCS_CTRL_VMENTRY

/* ===========================================================================
 * Pin-Based VM-Execution Controls
 * ===========================================================================
 */
#define PIN_BASED_EXT_INTR_EXITING              (1UL << 0)
#define PIN_BASED_NMI_EXITING                   (1UL << 3)
#define PIN_BASED_VIRTUAL_NMIS                  (1UL << 5)
#define PIN_BASED_VMX_PREEMPT_TIMER             (1UL << 6)
#define PIN_BASED_POSTED_INTERRUPTS             (1UL << 7)

/* Alias used by posted_interrupts.c */
#define PIN_BASED_POSTED_INTR                   PIN_BASED_POSTED_INTERRUPTS

/* ===========================================================================
 * Primary Processor-Based VM-Execution Controls
 * ===========================================================================
 */
#define CPU_BASED_INTR_WINDOW_EXITING           (1UL << 2)
#define CPU_BASED_USE_TSC_OFFSETING             (1UL << 3)
#define CPU_BASED_HLT_EXITING                   (1UL << 7)
#define CPU_BASED_INVLPG_EXITING                (1UL << 9)
#define CPU_BASED_MWAIT_EXITING                 (1UL << 10)
#define CPU_BASED_RDPMC_EXITING                 (1UL << 11)
#define CPU_BASED_RDTSC_EXITING                 (1UL << 12)
#define CPU_BASED_CR3_LOAD_EXITING              (1UL << 15)
#define CPU_BASED_CR3_STORE_EXITING             (1UL << 16)
#define CPU_BASED_CR8_LOAD_EXITING              (1UL << 19)
#define CPU_BASED_CR8_STORE_EXITING             (1UL << 20)
#define CPU_BASED_TPR_SHADOW                    (1UL << 21)
#define CPU_BASED_VIRTUAL_NMI_PENDING           (1UL << 22)
#define CPU_BASED_MOV_DR_EXITING                (1UL << 23)
#define CPU_BASED_UNCOND_IO_EXITING             (1UL << 24)
#define CPU_BASED_USE_IO_BITMAPS                (1UL << 25)
#define CPU_BASED_MONITOR_TRAP_FLAG             (1UL << 27)
#define CPU_BASED_USE_MSR_BITMAPS               (1UL << 28)
#define CPU_BASED_MONITOR_EXITING               (1UL << 29)
#define CPU_BASED_PAUSE_EXITING                 (1UL << 30)
#define CPU_BASED_ACTIVATE_SECONDARY_CONTROLS   (1UL << 31)

/* Alias for NMI-window exiting (bit 22 in some usage contexts) */
#define CPU_BASED_NMI_WINDOW_EXITING            CPU_BASED_VIRTUAL_NMI_PENDING

/* ===========================================================================
 * Secondary Processor-Based VM-Execution Controls
 * ===========================================================================
 */
#define CPU_BASED2_VIRTUALIZE_APIC_ACCESSES     (1UL << 0)
#define CPU_BASED2_ENABLE_EPT                   (1UL << 1)
#define CPU_BASED2_DESC_TABLE_EXITING           (1UL << 2)
#define CPU_BASED2_ENABLE_RDTSCP                (1UL << 3)
#define CPU_BASED2_VIRTUALIZE_X2APIC            (1UL << 4)
#define CPU_BASED2_ENABLE_VPID                  (1UL << 5)
#define CPU_BASED2_WBINVD_EXITING               (1UL << 6)
#define CPU_BASED2_UNRESTRICTED_GUEST           (1UL << 7)
#define CPU_BASED2_APIC_REGISTER_VIRT           (1UL << 8)
#define CPU_BASED2_VIRTUAL_INTR_DELIVERY        (1UL << 9)
#define CPU_BASED2_PAUSE_LOOP_EXITING           (1UL << 10)
#define CPU_BASED2_RDRAND_EXITING               (1UL << 11)
#define CPU_BASED2_ENABLE_INVPCID               (1UL << 12)
#define CPU_BASED2_ENABLE_VM_FUNCTIONS          (1UL << 13)
#define CPU_BASED2_VMCS_SHADOWING               (1UL << 14)
#define CPU_BASED2_ENABLE_ENCLS_EXITING         (1UL << 15)
#define CPU_BASED2_RDSEED_EXITING               (1UL << 16)
#define CPU_BASED2_ENABLE_PML                   (1UL << 17)
#define CPU_BASED2_EPT_VIOLATION_VE             (1UL << 18)
#define CPU_BASED2_CONCEAL_VMX_FROM_PT          (1UL << 19)
#define CPU_BASED2_ENABLE_XSAVES_XRSTORS       (1UL << 20)
#define CPU_BASED2_MODE_BASED_EPT_EXEC          (1UL << 22)
#define CPU_BASED2_USE_TSC_SCALING              (1UL << 25)

/* Aliases used by apic.c */
#define CPU_BASED2_VIRT_APIC_ACCESSES           CPU_BASED2_VIRTUALIZE_APIC_ACCESSES
#define CPU_BASED2_APIC_REG_VIRT                CPU_BASED2_APIC_REGISTER_VIRT

/* ===========================================================================
 * Guest Interruptibility State (VMCS 0x4824, bits)
 * ===========================================================================
 */
#define GUEST_INTR_STATE_STI                    (1U << 0)
#define GUEST_INTR_STATE_MOV_SS                 (1U << 1)
#define GUEST_INTR_STATE_SMI                    (1U << 2)
#define GUEST_INTR_STATE_NMI                    (1U << 3)
#define GUEST_INTR_STATE_ENCLAVE                (1U << 4)

/* ===========================================================================
 * x86 EFLAGS / RFLAGS Bits
 * ===========================================================================
 */
#define X86_EFLAGS_CF                           (1UL << 0)
#define X86_EFLAGS_PF                           (1UL << 2)
#define X86_EFLAGS_AF                           (1UL << 4)
#define X86_EFLAGS_ZF                           (1UL << 6)
#define X86_EFLAGS_SF                           (1UL << 7)
#define X86_EFLAGS_TF                           (1UL << 8)
#define X86_EFLAGS_IF                           (1UL << 9)
#define X86_EFLAGS_DF                           (1UL << 10)
#define X86_EFLAGS_OF                           (1UL << 11)
#define X86_EFLAGS_IOPL                         (3UL << 12)
#define X86_EFLAGS_NT                           (1UL << 14)
#define X86_EFLAGS_RF                           (1UL << 16)
#define X86_EFLAGS_VM                           (1UL << 17)
#define X86_EFLAGS_AC                           (1UL << 18)
#define X86_EFLAGS_VIF                          (1UL << 19)
#define X86_EFLAGS_VIP                          (1UL << 20)
#define X86_EFLAGS_ID                           (1UL << 21)

/* ===========================================================================
 * x86 CR0 Bits
 * ===========================================================================
 */
#define X86_CR0_PE                              (1UL << 0)
#define X86_CR0_MP                              (1UL << 1)
#define X86_CR0_EM                              (1UL << 2)
#define X86_CR0_TS                              (1UL << 3)
#define X86_CR0_ET                              (1UL << 4)
#define X86_CR0_NE                              (1UL << 5)
#define X86_CR0_WP                              (1UL << 16)
#define X86_CR0_AM                              (1UL << 18)
#define X86_CR0_NW                              (1UL << 29)
#define X86_CR0_CD                              (1UL << 30)
#define X86_CR0_PG                              (1UL << 31)

/* ===========================================================================
 * x86 CR4 Bits
 * ===========================================================================
 */
#define X86_CR4_VME                             (1UL << 0)
#define X86_CR4_PVI                             (1UL << 1)
#define X86_CR4_TSD                             (1UL << 2)
#define X86_CR4_DE                              (1UL << 3)
#define X86_CR4_PSE                             (1UL << 4)
#define X86_CR4_PAE                             (1UL << 5)
#define X86_CR4_MCE                             (1UL << 6)
#define X86_CR4_PGE                             (1UL << 7)
#define X86_CR4_PCE                             (1UL << 8)
#define X86_CR4_OSFXSR                          (1UL << 9)
#define X86_CR4_OSXMMEXCPT                      (1UL << 10)
#define X86_CR4_UMIP                            (1UL << 11)
#define X86_CR4_VMXE                            (1UL << 13)
#define X86_CR4_SMXE                            (1UL << 14)
#define X86_CR4_FSGSBASE                        (1UL << 16)
#define X86_CR4_PCIDE                           (1UL << 17)
#define X86_CR4_OSXSAVE                         (1UL << 18)
#define X86_CR4_SMEP                            (1UL << 20)
#define X86_CR4_SMAP                            (1UL << 21)
#define X86_CR4_PKE                             (1UL << 22)

/* Valid CR4 bits mask */
#define X86_CR4_VALID_BITS  (X86_CR4_VME | X86_CR4_PVI | X86_CR4_TSD | \
                             X86_CR4_DE | X86_CR4_PSE | X86_CR4_PAE | \
                             X86_CR4_MCE | X86_CR4_PGE | X86_CR4_PCE | \
                             X86_CR4_OSFXSR | X86_CR4_OSXMMEXCPT | \
                             X86_CR4_UMIP | X86_CR4_VMXE | X86_CR4_SMXE | \
                             X86_CR4_FSGSBASE | X86_CR4_PCIDE | \
                             X86_CR4_OSXSAVE | X86_CR4_SMEP | \
                             X86_CR4_SMAP | X86_CR4_PKE)

/* ===========================================================================
 * IA32_EFER MSR Bits
 * ===========================================================================
 */
#ifndef EFER_SCE
#define EFER_SCE                                (1UL << 0)   /* SYSCALL Enable */
#endif
#ifndef EFER_LME
#define EFER_LME                                (1UL << 8)   /* Long Mode Enable */
#endif
#ifndef EFER_LMA
#define EFER_LMA                                (1UL << 10)  /* Long Mode Active */
#endif
#ifndef EFER_NXE
#define EFER_NXE                                (1UL << 11)  /* No-Execute Enable */
#endif

#define EFER_VALID_BITS     (EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE)

/* ===========================================================================
 * MSR Addresses (used across VMX files)
 * ===========================================================================
 */
#ifndef MSR_IA32_VMX_EPT_VPID_CAP
#define MSR_IA32_VMX_EPT_VPID_CAP              0x48C
#endif

#ifndef MSR_IA32_EFER
#define MSR_IA32_EFER                           0xC0000080
#endif

#ifndef MSR_IA32_PAT
#define MSR_IA32_PAT                            0x277
#endif

#ifndef MSR_IA32_SYSENTER_CS
#define MSR_IA32_SYSENTER_CS                    0x174
#endif

#ifndef MSR_IA32_SYSENTER_ESP
#define MSR_IA32_SYSENTER_ESP                   0x175
#endif

#ifndef MSR_IA32_SYSENTER_EIP
#define MSR_IA32_SYSENTER_EIP                   0x176
#endif

#ifndef MSR_IA32_TSC
#define MSR_IA32_TSC                            0x10
#endif

#ifndef MSR_IA32_APIC_BASE
#define MSR_IA32_APIC_BASE                      0x1B
#endif

#ifndef MSR_IA32_FEATURE_CONTROL
#define MSR_IA32_FEATURE_CONTROL                0x3A
#endif

#ifndef MSR_IA32_STAR
#define MSR_IA32_STAR                           0xC0000081
#endif

#ifndef MSR_IA32_LSTAR
#define MSR_IA32_LSTAR                          0xC0000082
#endif

#ifndef MSR_IA32_CSTAR
#define MSR_IA32_CSTAR                          0xC0000083
#endif

#ifndef MSR_IA32_FMASK
#define MSR_IA32_FMASK                          0xC0000084
#endif

#ifndef MSR_IA32_FS_BASE
#define MSR_IA32_FS_BASE                        0xC0000100
#endif

#ifndef MSR_IA32_GS_BASE
#define MSR_IA32_GS_BASE                        0xC0000101
#endif

#ifndef MSR_IA32_KERNEL_GS_BASE
#define MSR_IA32_KERNEL_GS_BASE                 0xC0000102
#endif

/* ===========================================================================
 * VMCS Read/Write Function Declarations
 *
 * These are typically provided by vmcs.c or a low-level VMX operations file.
 * Declared here so all VMX files that include vmcs_fields.h can use them.
 * ===========================================================================
 */
#ifndef VMCS_OPS_DECLARED
#define VMCS_OPS_DECLARED

static inline uint16_t vmcs_read16(uint32_t field)
{
    uint64_t value;
    __asm__ __volatile__("vmread %1, %0" : "=r"(value) : "r"((uint64_t)field) : "cc");
    return (uint16_t)value;
}

static inline uint32_t vmcs_read32(uint32_t field)
{
    uint64_t value;
    __asm__ __volatile__("vmread %1, %0" : "=r"(value) : "r"((uint64_t)field) : "cc");
    return (uint32_t)value;
}

static inline uint64_t vmcs_read64(uint32_t field)
{
    uint64_t value;
    __asm__ __volatile__("vmread %1, %0" : "=r"(value) : "r"((uint64_t)field) : "cc");
    return value;
}

static inline uint64_t vmcs_readl(uint32_t field)
{
    uint64_t value;
    __asm__ __volatile__("vmread %1, %0" : "=r"(value) : "r"((uint64_t)field) : "cc");
    return value;
}

static inline void vmcs_write16(uint32_t field, uint16_t value)
{
    __asm__ __volatile__("vmwrite %1, %0" : : "r"((uint64_t)field), "r"((uint64_t)value) : "cc");
}

static inline void vmcs_write32(uint32_t field, uint32_t value)
{
    __asm__ __volatile__("vmwrite %1, %0" : : "r"((uint64_t)field), "r"((uint64_t)value) : "cc");
}

static inline void vmcs_write64(uint32_t field, uint64_t value)
{
    __asm__ __volatile__("vmwrite %1, %0" : : "r"((uint64_t)field), "r"(value) : "cc");
}

static inline void vmcs_writel(uint32_t field, uint64_t value)
{
    __asm__ __volatile__("vmwrite %1, %0" : : "r"((uint64_t)field), "r"(value) : "cc");
}

#endif /* VMCS_OPS_DECLARED */

/* ===========================================================================
 * Utility Macros
 * ===========================================================================
 */
#ifndef ARRAY_SIZE
#define ARRAY_SIZE(arr)     (sizeof(arr) / sizeof((arr)[0]))
#endif

#endif /* QUANTAVIRT_VMX_VMCS_FIELDS_H */
