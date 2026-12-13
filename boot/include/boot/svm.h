/* ===========================================================================
 * QuantaVirt Hypervisor - AMD SVM (Secure Virtual Machine) Support
 * File: boot/include/boot/svm.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AMD SVM (AMD-V) virtualization support for QuantaVirt.
 *
 * This file defines:
 *   - VMCB (Virtual Machine Control Block) structure
 *   - SVM intercept definitions
 *   - Exit codes and handling
 *   - SVM initialization and VM entry/exit
 *
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2
 *            Chapter 15: Secure Virtual Machine
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_SVM_H
#define QUANTAVIRT_BOOT_SVM_H

#include <boot/types.h>
#include <boot/cpu.h>

/* Forward declaration for NPT context (defined in boot/npt.h)
 * We use a struct pointer to avoid needing the full definition here */
struct npt_context;

/* ===========================================================================
 * VM Exit Result Codes
 * ===========================================================================
 */

/**
 * Exit handler action codes
 * Returned by svm_handle_exit() to indicate what should happen next
 */
typedef enum {
    VMEXIT_CONTINUE         = 0,    /* Continue executing the guest */
    VMEXIT_HALT             = 1,    /* Halt the vCPU (guest executed HLT) */
    VMEXIT_SHUTDOWN         = 2,    /* Shutdown the VM (triple fault) */
    VMEXIT_HYPERCALL_EXIT   = 3,    /* Hypercall requested VM termination */
    VMEXIT_RESET            = 4,    /* Reset the VM */
    VMEXIT_ERROR            = -1,   /* Error occurred during exit handling */
    VMEXIT_UNHANDLED        = -2,   /* Unhandled exit code */
} vmexit_result_t;

/* ===========================================================================
 * VMCB Layout Constants (AMD64 APM Vol 2, Table B-1)
 * ===========================================================================
 */

/* VMCB size must be 4KB page-aligned */
#define VMCB_SIZE               4096
#define VMCB_ALIGNMENT          4096

/* VMCB Control Area (0x000 - 0x3FF) */
#define VMCB_CTRL_OFFSET        0x000
#define VMCB_CTRL_SIZE          0x400

/* VMCB State Save Area (0x400 - 0xFFF) */
#define VMCB_STATE_OFFSET       0x400
#define VMCB_STATE_SIZE         0xC00

/* I/O Permission Map (IOPM) - 12KB, covers all 65536 ports */
#define SVM_IOPM_SIZE           (12 * 1024)
#define SVM_IOPM_ALIGN          4096

/* MSR Permission Map (MSRPM) - 8KB */
#define SVM_MSRPM_SIZE          (8 * 1024)
#define SVM_MSRPM_ALIGN         4096

/* Host Save Area */
#define SVM_HOST_SAVE_SIZE      4096
#define SVM_HOST_SAVE_ALIGN     4096

/* ===========================================================================
 * SVM Intercept Bits - CR/DR Intercepts (Offset 0x000-0x007)
 * 
 * AMD64 APM Vol 2, Table 15-2:
 * - Offset 0x000: Bits[15:0]=CR reads, Bits[31:16]=CR writes
 * - Offset 0x004: Bits[15:0]=DR reads, Bits[31:16]=DR writes
 * ===========================================================================
 */

/* CR read intercepts (bits 0-15 of word at 0x000) */
#define SVM_CR_READ(n)              BIT(n)
#define SVM_INTERCEPT_CR0_READ      BIT(0)
#define SVM_INTERCEPT_CR1_READ      BIT(1)
#define SVM_INTERCEPT_CR2_READ      BIT(2)
#define SVM_INTERCEPT_CR3_READ      BIT(3)
#define SVM_INTERCEPT_CR4_READ      BIT(4)
#define SVM_INTERCEPT_CR5_READ      BIT(5)
#define SVM_INTERCEPT_CR6_READ      BIT(6)
#define SVM_INTERCEPT_CR7_READ      BIT(7)
#define SVM_INTERCEPT_CR8_READ      BIT(8)
#define SVM_INTERCEPT_CR9_READ      BIT(9)
#define SVM_INTERCEPT_CR10_READ     BIT(10)
#define SVM_INTERCEPT_CR11_READ     BIT(11)
#define SVM_INTERCEPT_CR12_READ     BIT(12)
#define SVM_INTERCEPT_CR13_READ     BIT(13)
#define SVM_INTERCEPT_CR14_READ     BIT(14)
#define SVM_INTERCEPT_CR15_READ     BIT(15)

/* CR write intercepts (bits 16-31 of word at 0x000) */
#define SVM_CR_WRITE(n)             BIT((n) + 16)
#define SVM_INTERCEPT_CR0_WRITE     BIT(16)
#define SVM_INTERCEPT_CR1_WRITE     BIT(17)
#define SVM_INTERCEPT_CR2_WRITE     BIT(18)
#define SVM_INTERCEPT_CR3_WRITE     BIT(19)
#define SVM_INTERCEPT_CR4_WRITE     BIT(20)
#define SVM_INTERCEPT_CR5_WRITE     BIT(21)
#define SVM_INTERCEPT_CR6_WRITE     BIT(22)
#define SVM_INTERCEPT_CR7_WRITE     BIT(23)
#define SVM_INTERCEPT_CR8_WRITE     BIT(24)
#define SVM_INTERCEPT_CR9_WRITE     BIT(25)
#define SVM_INTERCEPT_CR10_WRITE    BIT(26)
#define SVM_INTERCEPT_CR11_WRITE    BIT(27)
#define SVM_INTERCEPT_CR12_WRITE    BIT(28)
#define SVM_INTERCEPT_CR13_WRITE    BIT(29)
#define SVM_INTERCEPT_CR14_WRITE    BIT(30)
#define SVM_INTERCEPT_CR15_WRITE    BIT(31)

/* DR read intercepts (bits 0-15 of word at 0x004) */
#define SVM_DR_READ(n)              BIT(n)
#define SVM_INTERCEPT_DR0_READ      BIT(0)
#define SVM_INTERCEPT_DR1_READ      BIT(1)
#define SVM_INTERCEPT_DR2_READ      BIT(2)
#define SVM_INTERCEPT_DR3_READ      BIT(3)
#define SVM_INTERCEPT_DR4_READ      BIT(4)
#define SVM_INTERCEPT_DR5_READ      BIT(5)
#define SVM_INTERCEPT_DR6_READ      BIT(6)
#define SVM_INTERCEPT_DR7_READ      BIT(7)
#define SVM_INTERCEPT_DR8_READ      BIT(8)
#define SVM_INTERCEPT_DR9_READ      BIT(9)
#define SVM_INTERCEPT_DR10_READ     BIT(10)
#define SVM_INTERCEPT_DR11_READ     BIT(11)
#define SVM_INTERCEPT_DR12_READ     BIT(12)
#define SVM_INTERCEPT_DR13_READ     BIT(13)
#define SVM_INTERCEPT_DR14_READ     BIT(14)
#define SVM_INTERCEPT_DR15_READ     BIT(15)

/* DR write intercepts (bits 16-31 of word at 0x004) */
#define SVM_DR_WRITE(n)             BIT((n) + 16)
#define SVM_INTERCEPT_DR0_WRITE     BIT(16)
#define SVM_INTERCEPT_DR1_WRITE     BIT(17)
#define SVM_INTERCEPT_DR2_WRITE     BIT(18)
#define SVM_INTERCEPT_DR3_WRITE     BIT(19)
#define SVM_INTERCEPT_DR4_WRITE     BIT(20)
#define SVM_INTERCEPT_DR5_WRITE     BIT(21)
#define SVM_INTERCEPT_DR6_WRITE     BIT(22)
#define SVM_INTERCEPT_DR7_WRITE     BIT(23)
#define SVM_INTERCEPT_DR8_WRITE     BIT(24)
#define SVM_INTERCEPT_DR9_WRITE     BIT(25)
#define SVM_INTERCEPT_DR10_WRITE    BIT(26)
#define SVM_INTERCEPT_DR11_WRITE    BIT(27)
#define SVM_INTERCEPT_DR12_WRITE    BIT(28)
#define SVM_INTERCEPT_DR13_WRITE    BIT(29)
#define SVM_INTERCEPT_DR14_WRITE    BIT(30)
#define SVM_INTERCEPT_DR15_WRITE    BIT(31)

/* ===========================================================================
 * SVM Intercept Bits - Exception Intercepts (Offset 0x008)
 * One bit per exception vector (0-31)
 * ===========================================================================
 */

#define SVM_INTERCEPT_EXCEPTION(n)  BIT(n)
#define SVM_INTERCEPT_DE            BIT(0)      /* #DE Divide Error */
#define SVM_INTERCEPT_DB            BIT(1)      /* #DB Debug */
#define SVM_INTERCEPT_NMI_EXCP      BIT(2)      /* NMI */
#define SVM_INTERCEPT_BP            BIT(3)      /* #BP Breakpoint */
#define SVM_INTERCEPT_OF            BIT(4)      /* #OF Overflow */
#define SVM_INTERCEPT_BR            BIT(5)      /* #BR Bound Range */
#define SVM_INTERCEPT_UD            BIT(6)      /* #UD Invalid Opcode */
#define SVM_INTERCEPT_NM            BIT(7)      /* #NM Device Not Available */
#define SVM_INTERCEPT_DF            BIT(8)      /* #DF Double Fault */
#define SVM_INTERCEPT_TS            BIT(10)     /* #TS Invalid TSS */
#define SVM_INTERCEPT_NP            BIT(11)     /* #NP Segment Not Present */
#define SVM_INTERCEPT_SS            BIT(12)     /* #SS Stack-Segment Fault */
#define SVM_INTERCEPT_GP            BIT(13)     /* #GP General Protection */
#define SVM_INTERCEPT_PF            BIT(14)     /* #PF Page Fault */
#define SVM_INTERCEPT_MF            BIT(16)     /* #MF x87 FPU Error */
#define SVM_INTERCEPT_AC            BIT(17)     /* #AC Alignment Check */
#define SVM_INTERCEPT_MC            BIT(18)     /* #MC Machine Check */
#define SVM_INTERCEPT_XF            BIT(19)     /* #XF SIMD Exception */
#define SVM_INTERCEPT_VE            BIT(20)     /* #VE Virtualization Exception */
#define SVM_INTERCEPT_CP            BIT(21)     /* #CP Control Protection */
#define SVM_INTERCEPT_SX            BIT(30)     /* #SX Security Exception */

/* ===========================================================================
 * SVM Intercept Bits - Miscellaneous Intercepts 1 (Offset 0x00C)
 * ===========================================================================
 */

#define SVM_INTERCEPT_INTR          BIT(0)      /* Physical INTR */
#define SVM_INTERCEPT_NMI           BIT(1)      /* Physical NMI */
#define SVM_INTERCEPT_SMI           BIT(2)      /* Physical SMI */
#define SVM_INTERCEPT_INIT          BIT(3)      /* Physical INIT */
#define SVM_INTERCEPT_VINTR         BIT(4)      /* Virtual interrupt */
#define SVM_INTERCEPT_CR0_SEL_WRITE BIT(5)      /* CR0 selective write */
#define SVM_INTERCEPT_IDTR_READ     BIT(6)      /* Read IDTR */
#define SVM_INTERCEPT_GDTR_READ     BIT(7)      /* Read GDTR */
#define SVM_INTERCEPT_LDTR_READ     BIT(8)      /* Read LDTR */
#define SVM_INTERCEPT_TR_READ       BIT(9)      /* Read TR */
#define SVM_INTERCEPT_IDTR_WRITE    BIT(10)     /* Write IDTR */
#define SVM_INTERCEPT_GDTR_WRITE    BIT(11)     /* Write GDTR */
#define SVM_INTERCEPT_LDTR_WRITE    BIT(12)     /* Write LDTR */
#define SVM_INTERCEPT_TR_WRITE      BIT(13)     /* Write TR */
#define SVM_INTERCEPT_RDTSC         BIT(14)     /* RDTSC */
#define SVM_INTERCEPT_RDPMC         BIT(15)     /* RDPMC */
#define SVM_INTERCEPT_PUSHF         BIT(16)     /* PUSHF */
#define SVM_INTERCEPT_POPF          BIT(17)     /* POPF */
#define SVM_INTERCEPT_CPUID         BIT(18)     /* CPUID */
#define SVM_INTERCEPT_RSM           BIT(19)     /* RSM */
#define SVM_INTERCEPT_IRET          BIT(20)     /* IRET */
#define SVM_INTERCEPT_INTn          BIT(21)     /* INTn (software interrupt) */
#define SVM_INTERCEPT_INVD          BIT(22)     /* INVD */
#define SVM_INTERCEPT_PAUSE         BIT(23)     /* PAUSE */
#define SVM_INTERCEPT_HLT           BIT(24)     /* HLT */
#define SVM_INTERCEPT_INVLPG        BIT(25)     /* INVLPG */
#define SVM_INTERCEPT_INVLPGA       BIT(26)     /* INVLPGA */
#define SVM_INTERCEPT_IOIO          BIT(27)     /* IN/OUT (per IOPM) */
#define SVM_INTERCEPT_MSR           BIT(28)     /* MSR access (per MSRPM) */
#define SVM_INTERCEPT_TASK_SWITCH   BIT(29)     /* Task switch */
#define SVM_INTERCEPT_FERR_FREEZE   BIT(30)     /* FERR# freeze */
#define SVM_INTERCEPT_SHUTDOWN      BIT(31)     /* Shutdown */

/* ===========================================================================
 * SVM Intercept Bits - Miscellaneous Intercepts 2 (Offset 0x010)
 * ===========================================================================
 */

#define SVM_INTERCEPT_VMRUN         BIT(0)      /* VMRUN */
#define SVM_INTERCEPT_VMMCALL       BIT(1)      /* VMMCALL */
#define SVM_INTERCEPT_VMLOAD        BIT(2)      /* VMLOAD */
#define SVM_INTERCEPT_VMSAVE        BIT(3)      /* VMSAVE */
#define SVM_INTERCEPT_STGI          BIT(4)      /* STGI */
#define SVM_INTERCEPT_CLGI          BIT(5)      /* CLGI */
#define SVM_INTERCEPT_SKINIT        BIT(6)      /* SKINIT */
#define SVM_INTERCEPT_RDTSCP        BIT(7)      /* RDTSCP */
#define SVM_INTERCEPT_ICEBP         BIT(8)      /* ICEBP */
#define SVM_INTERCEPT_WBINVD        BIT(9)      /* WBINVD/WBNOINVD */
#define SVM_INTERCEPT_MONITOR       BIT(10)     /* MONITOR */
#define SVM_INTERCEPT_MWAIT         BIT(11)     /* MWAIT unconditional */
#define SVM_INTERCEPT_MWAIT_ARMED   BIT(12)     /* MWAIT if armed */
#define SVM_INTERCEPT_XSETBV        BIT(13)     /* XSETBV */
#define SVM_INTERCEPT_RDPRU         BIT(14)     /* RDPRU */
#define SVM_INTERCEPT_EFER_WRITE    BIT(15)     /* EFER write trap */
#define SVM_INTERCEPT_CR0_WRITE_ALL BIT(16)     /* All CR0 writes (post) */
#define SVM_INTERCEPT_CR1_WRITE_ALL BIT(17)
#define SVM_INTERCEPT_CR2_WRITE_ALL BIT(18)
#define SVM_INTERCEPT_CR3_WRITE_ALL BIT(19)
#define SVM_INTERCEPT_CR4_WRITE_ALL BIT(20)
#define SVM_INTERCEPT_CR5_WRITE_ALL BIT(21)
#define SVM_INTERCEPT_CR6_WRITE_ALL BIT(22)
#define SVM_INTERCEPT_CR7_WRITE_ALL BIT(23)
#define SVM_INTERCEPT_CR8_WRITE_ALL BIT(24)
#define SVM_INTERCEPT_CR9_WRITE_ALL BIT(25)
#define SVM_INTERCEPT_CR10_WRITE_ALL BIT(26)
#define SVM_INTERCEPT_CR11_WRITE_ALL BIT(27)
#define SVM_INTERCEPT_CR12_WRITE_ALL BIT(28)
#define SVM_INTERCEPT_CR13_WRITE_ALL BIT(29)
#define SVM_INTERCEPT_CR14_WRITE_ALL BIT(30)
#define SVM_INTERCEPT_CR15_WRITE_ALL BIT(31)

/* ===========================================================================
 * SVM Intercept Bits - Miscellaneous Intercepts 3 (Offset 0x014)
 * ===========================================================================
 */

#define SVM_INTERCEPT_INVLPGB       BIT(0)      /* INVLPGB */
#define SVM_INTERCEPT_INVLPGB_ILLEGAL BIT(1)    /* Illegal INVLPGB */
#define SVM_INTERCEPT_INVPCID       BIT(2)      /* INVPCID */
#define SVM_INTERCEPT_MCOMMIT       BIT(3)      /* MCOMMIT */
#define SVM_INTERCEPT_TLBSYNC       BIT(4)      /* TLBSYNC */

/* ===========================================================================
 * SVM Exit Codes (AMD64 APM Vol 2, Appendix C)
 * ===========================================================================
 */

/* CR access exits (0x000 - 0x01F) */
#define SVM_EXIT_CR0_READ           0x000
#define SVM_EXIT_CR1_READ           0x001
#define SVM_EXIT_CR2_READ           0x002
#define SVM_EXIT_CR3_READ           0x003
#define SVM_EXIT_CR4_READ           0x004
#define SVM_EXIT_CR5_READ           0x005
#define SVM_EXIT_CR6_READ           0x006
#define SVM_EXIT_CR7_READ           0x007
#define SVM_EXIT_CR8_READ           0x008
#define SVM_EXIT_CR9_READ           0x009
#define SVM_EXIT_CR10_READ          0x00A
#define SVM_EXIT_CR11_READ          0x00B
#define SVM_EXIT_CR12_READ          0x00C
#define SVM_EXIT_CR13_READ          0x00D
#define SVM_EXIT_CR14_READ          0x00E
#define SVM_EXIT_CR15_READ          0x00F

#define SVM_EXIT_CR0_WRITE          0x010
#define SVM_EXIT_CR1_WRITE          0x011
#define SVM_EXIT_CR2_WRITE          0x012
#define SVM_EXIT_CR3_WRITE          0x013
#define SVM_EXIT_CR4_WRITE          0x014
#define SVM_EXIT_CR5_WRITE          0x015
#define SVM_EXIT_CR6_WRITE          0x016
#define SVM_EXIT_CR7_WRITE          0x017
#define SVM_EXIT_CR8_WRITE          0x018
#define SVM_EXIT_CR9_WRITE          0x019
#define SVM_EXIT_CR10_WRITE         0x01A
#define SVM_EXIT_CR11_WRITE         0x01B
#define SVM_EXIT_CR12_WRITE         0x01C
#define SVM_EXIT_CR13_WRITE         0x01D
#define SVM_EXIT_CR14_WRITE         0x01E
#define SVM_EXIT_CR15_WRITE         0x01F

/* DR access exits (0x020 - 0x03F) */
#define SVM_EXIT_DR0_READ           0x020
#define SVM_EXIT_DR1_READ           0x021
#define SVM_EXIT_DR2_READ           0x022
#define SVM_EXIT_DR3_READ           0x023
#define SVM_EXIT_DR4_READ           0x024
#define SVM_EXIT_DR5_READ           0x025
#define SVM_EXIT_DR6_READ           0x026
#define SVM_EXIT_DR7_READ           0x027
#define SVM_EXIT_DR8_READ           0x028
#define SVM_EXIT_DR9_READ           0x029
#define SVM_EXIT_DR10_READ          0x02A
#define SVM_EXIT_DR11_READ          0x02B
#define SVM_EXIT_DR12_READ          0x02C
#define SVM_EXIT_DR13_READ          0x02D
#define SVM_EXIT_DR14_READ          0x02E
#define SVM_EXIT_DR15_READ          0x02F

#define SVM_EXIT_DR0_WRITE          0x030
#define SVM_EXIT_DR1_WRITE          0x031
#define SVM_EXIT_DR2_WRITE          0x032
#define SVM_EXIT_DR3_WRITE          0x033
#define SVM_EXIT_DR4_WRITE          0x034
#define SVM_EXIT_DR5_WRITE          0x035
#define SVM_EXIT_DR6_WRITE          0x036
#define SVM_EXIT_DR7_WRITE          0x037
#define SVM_EXIT_DR8_WRITE          0x038
#define SVM_EXIT_DR9_WRITE          0x039
#define SVM_EXIT_DR10_WRITE         0x03A
#define SVM_EXIT_DR11_WRITE         0x03B
#define SVM_EXIT_DR12_WRITE         0x03C
#define SVM_EXIT_DR13_WRITE         0x03D
#define SVM_EXIT_DR14_WRITE         0x03E
#define SVM_EXIT_DR15_WRITE         0x03F

/* Exception exits (0x040 - 0x05F) */
#define SVM_EXIT_EXCP_BASE          0x040
#define SVM_EXIT_EXCP(n)            (SVM_EXIT_EXCP_BASE + (n))
#define SVM_EXIT_EXCP_DE            0x040   /* #DE Divide Error */
#define SVM_EXIT_EXCP_DB            0x041   /* #DB Debug */
#define SVM_EXIT_EXCP_NMI           0x042   /* NMI */
#define SVM_EXIT_EXCP_BP            0x043   /* #BP Breakpoint */
#define SVM_EXIT_EXCP_OF            0x044   /* #OF Overflow */
#define SVM_EXIT_EXCP_BR            0x045   /* #BR Bound Range */
#define SVM_EXIT_EXCP_UD            0x046   /* #UD Invalid Opcode */
#define SVM_EXIT_EXCP_NM            0x047   /* #NM Device Not Available */
#define SVM_EXIT_EXCP_DF            0x048   /* #DF Double Fault */
#define SVM_EXIT_EXCP_TS            0x04A   /* #TS Invalid TSS */
#define SVM_EXIT_EXCP_NP            0x04B   /* #NP Segment Not Present */
#define SVM_EXIT_EXCP_SS            0x04C   /* #SS Stack-Segment Fault */
#define SVM_EXIT_EXCP_GP            0x04D   /* #GP General Protection */
#define SVM_EXIT_EXCP_PF            0x04E   /* #PF Page Fault */
#define SVM_EXIT_EXCP_MF            0x050   /* #MF x87 FPU Error */
#define SVM_EXIT_EXCP_AC            0x051   /* #AC Alignment Check */
#define SVM_EXIT_EXCP_MC            0x052   /* #MC Machine Check */
#define SVM_EXIT_EXCP_XF            0x053   /* #XF SIMD Exception */
#define SVM_EXIT_EXCP_VE            0x054   /* #VE Virtualization Exception */
#define SVM_EXIT_EXCP_CP            0x055   /* #CP Control Protection */
#define SVM_EXIT_EXCP_SX            0x05E   /* #SX Security Exception */

/* Other exits (0x060 - 0x0A4) */
#define SVM_EXIT_INTR               0x060
#define SVM_EXIT_NMI                0x061
#define SVM_EXIT_SMI                0x062
#define SVM_EXIT_INIT               0x063
#define SVM_EXIT_VINTR              0x064
#define SVM_EXIT_CR0_SEL_WRITE      0x065
#define SVM_EXIT_IDTR_READ          0x066
#define SVM_EXIT_GDTR_READ          0x067
#define SVM_EXIT_LDTR_READ          0x068
#define SVM_EXIT_TR_READ            0x069
#define SVM_EXIT_IDTR_WRITE         0x06A
#define SVM_EXIT_GDTR_WRITE         0x06B
#define SVM_EXIT_LDTR_WRITE         0x06C
#define SVM_EXIT_TR_WRITE           0x06D
#define SVM_EXIT_RDTSC              0x06E
#define SVM_EXIT_RDPMC              0x06F
#define SVM_EXIT_PUSHF              0x070
#define SVM_EXIT_POPF               0x071
#define SVM_EXIT_CPUID              0x072
#define SVM_EXIT_RSM                0x073
#define SVM_EXIT_IRET               0x074
#define SVM_EXIT_SWINT              0x075
#define SVM_EXIT_INVD               0x076
#define SVM_EXIT_PAUSE              0x077
#define SVM_EXIT_HLT                0x078
#define SVM_EXIT_INVLPG             0x079
#define SVM_EXIT_INVLPGA            0x07A
#define SVM_EXIT_IOIO               0x07B
#define SVM_EXIT_MSR                0x07C
#define SVM_EXIT_TASK_SWITCH        0x07D
#define SVM_EXIT_FERR_FREEZE        0x07E
#define SVM_EXIT_SHUTDOWN           0x07F

#define SVM_EXIT_VMRUN              0x080
#define SVM_EXIT_VMMCALL            0x081
#define SVM_EXIT_VMLOAD             0x082
#define SVM_EXIT_VMSAVE             0x083
#define SVM_EXIT_STGI               0x084
#define SVM_EXIT_CLGI               0x085
#define SVM_EXIT_SKINIT             0x086
#define SVM_EXIT_RDTSCP             0x087
#define SVM_EXIT_ICEBP              0x088
#define SVM_EXIT_WBINVD             0x089
#define SVM_EXIT_MONITOR            0x08A
#define SVM_EXIT_MWAIT              0x08B
#define SVM_EXIT_MWAIT_ARMED        0x08C
#define SVM_EXIT_XSETBV             0x08D
#define SVM_EXIT_RDPRU              0x08E
#define SVM_EXIT_EFER_WRITE         0x08F

/* CR write trap exits (0x090 - 0x09F) */
#define SVM_EXIT_CR0_WRITE_TRAP     0x090
#define SVM_EXIT_CR1_WRITE_TRAP     0x091
#define SVM_EXIT_CR2_WRITE_TRAP     0x092
#define SVM_EXIT_CR3_WRITE_TRAP     0x093
#define SVM_EXIT_CR4_WRITE_TRAP     0x094
#define SVM_EXIT_CR5_WRITE_TRAP     0x095
#define SVM_EXIT_CR6_WRITE_TRAP     0x096
#define SVM_EXIT_CR7_WRITE_TRAP     0x097
#define SVM_EXIT_CR8_WRITE_TRAP     0x098
#define SVM_EXIT_CR9_WRITE_TRAP     0x099
#define SVM_EXIT_CR10_WRITE_TRAP    0x09A
#define SVM_EXIT_CR11_WRITE_TRAP    0x09B
#define SVM_EXIT_CR12_WRITE_TRAP    0x09C
#define SVM_EXIT_CR13_WRITE_TRAP    0x09D
#define SVM_EXIT_CR14_WRITE_TRAP    0x09E
#define SVM_EXIT_CR15_WRITE_TRAP    0x09F

/* More exits (0x0A0 - 0x0A4) */
#define SVM_EXIT_INVLPGB            0x0A0
#define SVM_EXIT_INVLPGB_ILLEGAL    0x0A1
#define SVM_EXIT_INVPCID            0x0A2
#define SVM_EXIT_MCOMMIT            0x0A3
#define SVM_EXIT_TLBSYNC            0x0A4

/* Nested Paging / AVIC exits (0x400+) */
#define SVM_EXIT_NPF                0x400   /* Nested Page Fault */
#define SVM_EXIT_AVIC_INCOMPLETE_IPI 0x401
#define SVM_EXIT_AVIC_NOACCEL       0x402
#define SVM_EXIT_VMGEXIT            0x403   /* SEV-ES guest exit */

/* Invalid exit code */
#define SVM_EXIT_INVALID            (-1ULL)
#define SVM_EXIT_ERR                (-1ULL)

/* ===========================================================================
 * VMCB Clean Bits (AMD64 APM Vol 2, Table B-3)
 * Set bits indicate unchanged fields (skip reloading)
 * ===========================================================================
 */

#define VMCB_CLEAN_INTERCEPTS       BIT(0)   /* Intercept vectors */
#define VMCB_CLEAN_IOPM             BIT(1)   /* IOPM_BASE_PA, MSRPM_BASE_PA */
#define VMCB_CLEAN_ASID             BIT(2)   /* Guest ASID */
#define VMCB_CLEAN_TPR              BIT(3)   /* V_TPR, V_IRQ, V_INTR_* fields */
#define VMCB_CLEAN_NP               BIT(4)   /* Nested paging: N_CR3, NP_ENABLE */
#define VMCB_CLEAN_CR               BIT(5)   /* CR0, CR3, CR4, EFER */
#define VMCB_CLEAN_DR               BIT(6)   /* DR6, DR7 */
#define VMCB_CLEAN_DT               BIT(7)   /* GDT, IDT (limit and base) */
#define VMCB_CLEAN_SEG              BIT(8)   /* CS, DS, SS, ES (user segments) */
#define VMCB_CLEAN_CR2              BIT(9)   /* CR2 */
#define VMCB_CLEAN_LBR              BIT(10)  /* DBGCTL, BR_FROM/TO, LASTEXCP* */
#define VMCB_CLEAN_AVIC             BIT(11)  /* AVIC APIC_BAR, backing/logical/physical pages */
#define VMCB_CLEAN_CET              BIT(12)  /* S_CET, SSP, ISST_ADDR */

#define VMCB_CLEAN_ALL              0x1FFF
#define VMCB_CLEAN_NONE             0x0000

/* ===========================================================================
 * TLB Control Values (VMCB offset 0x058)
 * ===========================================================================
 */

#define SVM_TLB_CTRL_NONE               0x00    /* Do nothing */
#define SVM_TLB_CTRL_FLUSH_ALL          0x01    /* Flush entire TLB */
#define SVM_TLB_CTRL_FLUSH_ASID         0x03    /* Flush this guest's TLB entries */
#define SVM_TLB_CTRL_FLUSH_ASID_NONGLOBAL 0x07  /* Flush non-global guest entries */

/* ===========================================================================
 * Event Injection (VMCB offset 0x0A8)
 * ===========================================================================
 */

#define SVM_EVTINJ_VEC_MASK         0xFF        /* Bits 7:0 - Vector */
#define SVM_EVTINJ_TYPE_SHIFT       8
#define SVM_EVTINJ_TYPE_MASK        (7ULL << 8) /* Bits 10:8 - Type */
#define SVM_EVTINJ_EV               BIT(11)     /* Error code valid */
#define SVM_EVTINJ_VALID            BIT(31)     /* Entry is valid */

/* Event types */
#define SVM_EVTINJ_TYPE_INTR        (0ULL << SVM_EVTINJ_TYPE_SHIFT)  /* External interrupt */
#define SVM_EVTINJ_TYPE_NMI         (2ULL << SVM_EVTINJ_TYPE_SHIFT)  /* NMI */
#define SVM_EVTINJ_TYPE_EXCP        (3ULL << SVM_EVTINJ_TYPE_SHIFT)  /* Exception */
#define SVM_EVTINJ_TYPE_SOFT        (4ULL << SVM_EVTINJ_TYPE_SHIFT)  /* Software interrupt */

/* Error code is in bits 63:32 when SVM_EVTINJ_EV is set */
#define SVM_EVTINJ_ERRORCODE_SHIFT  32

/* Helper macros for event injection */
#define SVM_EVTINJ_EXCEPTION(vec)   (SVM_EVTINJ_VALID | SVM_EVTINJ_TYPE_EXCP | (vec))
#define SVM_EVTINJ_EXCEPTION_EC(vec, ec) \
    (SVM_EVTINJ_VALID | SVM_EVTINJ_TYPE_EXCP | SVM_EVTINJ_EV | (vec) | \
     ((uint64_t)(ec) << SVM_EVTINJ_ERRORCODE_SHIFT))
#define SVM_EVTINJ_INTERRUPT(vec)   (SVM_EVTINJ_VALID | SVM_EVTINJ_TYPE_INTR | (vec))
#define SVM_EVTINJ_NMI              (SVM_EVTINJ_VALID | SVM_EVTINJ_TYPE_NMI | 2)

/* ===========================================================================
 * Exit Info Fields
 * ===========================================================================
 */

/* EXITINFO1 for IOIO exit */
#define SVM_IOIO_TYPE_IN            BIT(0)      /* IN instruction (vs OUT) */
#define SVM_IOIO_STR                BIT(2)      /* String I/O */
#define SVM_IOIO_REP                BIT(3)      /* REP prefix */
#define SVM_IOIO_SIZE_8             BIT(4)      /* 8-bit operation */
#define SVM_IOIO_SIZE_16            BIT(5)      /* 16-bit operation */
#define SVM_IOIO_SIZE_32            BIT(6)      /* 32-bit operation */
#define SVM_IOIO_ADDR_16            BIT(7)      /* 16-bit address */
#define SVM_IOIO_ADDR_32            BIT(8)      /* 32-bit address */
#define SVM_IOIO_ADDR_64            BIT(9)      /* 64-bit address */
#define SVM_IOIO_SEG_SHIFT          10
#define SVM_IOIO_SEG_MASK           (7ULL << 10) /* Effective segment */
#define SVM_IOIO_PORT_SHIFT         16
#define SVM_IOIO_PORT_MASK          (0xFFFFULL << 16) /* I/O port number */

/* EXITINFO1 for MSR exit */
#define SVM_MSR_WRITE               BIT(0)      /* Write (vs read) */

/* EXITINFO1 for NPF exit */
#define SVM_NPF_P                   BIT(0)      /* Page present */
#define SVM_NPF_RW                  BIT(1)      /* Write access */
#define SVM_NPF_US                  BIT(2)      /* User-mode access */
#define SVM_NPF_RSVD                BIT(3)      /* Reserved bit violation */
#define SVM_NPF_ID                  BIT(4)      /* Instruction fetch */
#define SVM_NPF_GPA_VALID           BIT(32)     /* EXITINFO2 contains GPA */
#define SVM_NPF_GPTW_FINAL          BIT(33)     /* Final GPTW access */

/* ===========================================================================
 * Segment Attribute Bits
 * ===========================================================================
 */

#define SVM_SEG_ATTR_TYPE_MASK      0x000F      /* Segment type */
#define SVM_SEG_ATTR_S              BIT(4)      /* Descriptor type (1=code/data) */
#define SVM_SEG_ATTR_DPL_SHIFT      5
#define SVM_SEG_ATTR_DPL_MASK       (3 << 5)    /* Descriptor privilege level */
#define SVM_SEG_ATTR_P              BIT(7)      /* Present */
#define SVM_SEG_ATTR_AVL            BIT(8)      /* Available for system use */
#define SVM_SEG_ATTR_L              BIT(9)      /* 64-bit code segment */
#define SVM_SEG_ATTR_DB             BIT(10)     /* Default operation size */
#define SVM_SEG_ATTR_G              BIT(11)     /* Granularity */

/* Segment type values (for code/data segments, S=1) */
#define SVM_SEG_TYPE_DATA_RO        0x0         /* Read-only */
#define SVM_SEG_TYPE_DATA_RO_A      0x1         /* Read-only, accessed */
#define SVM_SEG_TYPE_DATA_RW        0x2         /* Read/Write */
#define SVM_SEG_TYPE_DATA_RW_A      0x3         /* Read/Write, accessed */
#define SVM_SEG_TYPE_DATA_RO_E      0x4         /* Read-only, expand-down */
#define SVM_SEG_TYPE_DATA_RO_EA     0x5         /* Read-only, expand-down, accessed */
#define SVM_SEG_TYPE_DATA_RW_E      0x6         /* Read/Write, expand-down */
#define SVM_SEG_TYPE_DATA_RW_EA     0x7         /* Read/Write, expand-down, accessed */
#define SVM_SEG_TYPE_CODE_X         0x8         /* Execute-only */
#define SVM_SEG_TYPE_CODE_XA        0x9         /* Execute-only, accessed */
#define SVM_SEG_TYPE_CODE_XR        0xA         /* Execute/Read */
#define SVM_SEG_TYPE_CODE_XRA       0xB         /* Execute/Read, accessed */
#define SVM_SEG_TYPE_CODE_XC        0xC         /* Execute-only, conforming */
#define SVM_SEG_TYPE_CODE_XCA       0xD         /* Execute-only, conforming, accessed */
#define SVM_SEG_TYPE_CODE_XRC       0xE         /* Execute/Read, conforming */
#define SVM_SEG_TYPE_CODE_XRCA      0xF         /* Execute/Read, conforming, accessed */

/* Helper for segment attributes */
#define SVM_SEG_ATTR(type, s, dpl, p, l, db, g) \
    ((type) | ((s) ? SVM_SEG_ATTR_S : 0) | ((dpl) << 5) | \
     ((p) ? SVM_SEG_ATTR_P : 0) | ((l) ? SVM_SEG_ATTR_L : 0) | \
     ((db) ? SVM_SEG_ATTR_DB : 0) | ((g) ? SVM_SEG_ATTR_G : 0))

/* Common segment attributes */
#define SVM_SEG_ATTR_CODE64         (SVM_SEG_TYPE_CODE_XRA | SVM_SEG_ATTR_S | SVM_SEG_ATTR_P | SVM_SEG_ATTR_L)
#define SVM_SEG_ATTR_CODE32         (SVM_SEG_TYPE_CODE_XRA | SVM_SEG_ATTR_S | SVM_SEG_ATTR_P | SVM_SEG_ATTR_DB)
#define SVM_SEG_ATTR_DATA           (SVM_SEG_TYPE_DATA_RW_A | SVM_SEG_ATTR_S | SVM_SEG_ATTR_P)
#define SVM_SEG_ATTR_DATA32         (SVM_SEG_TYPE_DATA_RW_A | SVM_SEG_ATTR_S | SVM_SEG_ATTR_P | SVM_SEG_ATTR_DB)

/* ===========================================================================
 * VMCB Structures (AMD64 APM Vol 2, Appendix B)
 * ===========================================================================
 */

/**
 * VMCB Segment descriptor
 * Used for all segment registers in state save area
 */
typedef struct __attribute__((packed)) {
    uint16_t selector;          /* Segment selector */
    uint16_t attrib;            /* Segment attributes */
    uint32_t limit;             /* Segment limit */
    uint64_t base;              /* Segment base address */
} vmcb_seg_t;

_Static_assert(sizeof(vmcb_seg_t) == 16, "vmcb_seg_t must be 16 bytes");

/**
 * VMCB Control Area (offset 0x000 - 0x3FF)
 * AMD64 APM Vol 2, Table B-1
 */
typedef struct __attribute__((packed)) {
    /* Intercept vectors (0x000 - 0x017) */
    uint32_t intercept_cr;          /* 0x000: CR reads[15:0], CR writes[31:16] */
    uint32_t intercept_dr;          /* 0x004: DR reads[15:0], DR writes[31:16] */
    uint32_t intercept_exceptions;  /* 0x008: Exception bitmap (vectors 0-31) */
    uint32_t intercept_misc1;       /* 0x00C: Misc intercepts 1 */
    uint32_t intercept_misc2;       /* 0x010: Misc intercepts 2 */
    uint32_t intercept_misc3;       /* 0x014: Misc intercepts 3 */
    uint8_t  reserved_1[0x03C - 0x018];  /* 0x018-0x03B: Reserved */
    
    /* Pause filter (0x03C - 0x03F) */
    uint16_t pause_filter_thresh;   /* 0x03C: Pause intercept filter threshold */
    uint16_t pause_filter_count;    /* 0x03E: Pause intercept filter count */
    
    /* I/O and MSR permission maps (0x040 - 0x04F) */
    uint64_t iopm_base_pa;          /* 0x040: I/O Permission Map PA (12KB) */
    uint64_t msrpm_base_pa;         /* 0x048: MSR Permission Map PA (8KB) */
    
    /* TSC offset (0x050 - 0x057) */
    uint64_t tsc_offset;            /* 0x050: TSC offset added to guest TSC */
    
    /* Guest ASID (0x058 - 0x05B) */
    uint32_t guest_asid;            /* 0x058: Guest Address Space ID */
    
    /* TLB control (0x05C) */
    uint8_t  tlb_control;           /* 0x05C: TLB flush control */
    uint8_t  reserved_2[3];         /* 0x05D-0x05F */
    
    /* Virtual interrupt control (0x060 - 0x067) */
    uint8_t  v_tpr;                 /* 0x060: Virtual TPR (Task Priority Register) */
    uint8_t  v_irq    : 1;          /* 0x061[0]: Virtual interrupt pending */
    uint8_t  vgif     : 1;          /* 0x061[1]: Virtual GIF value */
    uint8_t  reserved_3 : 1;        /* 0x061[2]: Reserved */
    uint8_t  v_nmi    : 1;          /* 0x061[3]: Virtual NMI pending (vNMI) */
    uint8_t  v_nmi_mask : 1;        /* 0x061[4]: Virtual NMI blocked (vNMI) */
    uint8_t  reserved_3b : 3;       /* 0x061[7:5]: Reserved */
    uint8_t  v_intr_prio    : 4;    /* 0x062[3:0]: Virtual interrupt priority */
    uint8_t  v_ign_tpr      : 1;    /* 0x062[4]: Ignore V_TPR */
    uint8_t  reserved_4     : 3;    /* 0x062[7:5]: Reserved */
    uint8_t  v_intr_masking : 1;    /* 0x063[0]: Interrupt masking mode */
    uint8_t  vgif_enable    : 1;    /* 0x063[1]: Virtual GIF enable */
    uint8_t  v_nmi_enable   : 1;    /* 0x063[2]: Virtual NMI enable */
    uint8_t  reserved_5     : 4;    /* 0x063[6:3]: Reserved */
    uint8_t  avic_enable    : 1;    /* 0x063[7]: AVIC enable */
    uint8_t  v_intr_vector;         /* 0x064: Virtual interrupt vector */
    uint8_t  reserved_6[3];         /* 0x065-0x067 */
    
    /* Interrupt shadow (0x068 - 0x06F) */
    uint64_t interrupt_shadow : 1;  /* 0x068[0]: Interrupt shadow active */
    uint64_t guest_intr_mask  : 1;  /* 0x068[1]: Guest EFLAGS.IF shadow */
    uint64_t reserved_7       : 62; /* Reserved bits */
    
    /* Exit information (0x070 - 0x08F) */
    uint64_t exit_code;             /* 0x070: Exit code */
    uint64_t exit_info_1;           /* 0x078: Exit info 1 */
    uint64_t exit_info_2;           /* 0x080: Exit info 2 */
    uint64_t exit_int_info;         /* 0x088: Exit interrupt info */
    
    /* Nested paging and SEV (0x090 - 0x097) */
    uint64_t np_enable      : 1;    /* 0x090[0]: Nested paging enable */
    uint64_t sev_enable     : 1;    /* 0x090[1]: SEV enable */
    uint64_t sev_es_enable  : 1;    /* 0x090[2]: SEV-ES enable */
    uint64_t gmet           : 1;    /* 0x090[3]: Guest Mode Execute Trap */
    uint64_t sss_check_en   : 1;    /* 0x090[4]: Supervisor Shadow Stack check */
    uint64_t vte            : 1;    /* 0x090[5]: Virtual Transparent Encryption */
    uint64_t reserved_8     : 58;   /* Reserved bits */
    
    /* AVIC APIC BAR (0x098 - 0x09F) */
    uint64_t avic_apic_bar;         /* 0x098: AVIC APIC BAR (bits 51:12) */
    
    /* GHCB for SEV-ES (0x0A0 - 0x0A7) */
    uint64_t ghcb_gpa;              /* 0x0A0: Guest-Hypervisor Communication Block GPA */
    
    /* Event injection (0x0A8 - 0x0AF) */
    uint64_t event_inj;             /* 0x0A8: Event to inject into guest */
    
    /* Nested page table CR3 (0x0B0 - 0x0B7) */
    uint64_t n_cr3;                 /* 0x0B0: Nested page table base (nCR3) */
    
    /* LBR virtualization enable (0x0B8 - 0x0BF) */
    uint64_t lbr_virt_enable   : 1; /* 0x0B8[0]: LBR virtualization enable */
    uint64_t virt_vmsave_vmload: 1; /* 0x0B8[1]: Virtualize VMSAVE/VMLOAD */
    uint64_t reserved_9        : 62;/* Reserved bits */
    
    /* VMCB clean field (0x0C0 - 0x0C7) */
    uint32_t vmcb_clean;            /* 0x0C0: VMCB clean bits */
    uint32_t reserved_10;           /* 0x0C4 */
    
    /* Next RIP (0x0C8 - 0x0CF) */
    uint64_t nrip;                  /* 0x0C8: Next sequential RIP (for NRIP save) */
    
    /* Instruction fetch info (0x0D0 - 0x0DF) */
    uint8_t  num_bytes_fetched;     /* 0x0D0: Number of instruction bytes fetched */
    uint8_t  guest_inst_bytes[15];  /* 0x0D1-0x0DF: Guest instruction bytes */
    
    /* AVIC backing page (0x0E0 - 0x0E7) */
    uint64_t avic_backing_page;     /* 0x0E0: AVIC backing page pointer (bits 51:12) */
    uint64_t reserved_11;           /* 0x0E8-0x0EF */
    
    /* AVIC logical/physical tables (0x0F0 - 0x0FF) */
    uint64_t avic_logical_table;    /* 0x0F0: AVIC logical table pointer */
    uint64_t avic_physical_table;   /* 0x0F8: AVIC physical table pointer (bits 51:12, max_id[7:0]) */
    
    uint64_t reserved_12;           /* 0x100-0x107 */
    
    /* VMSA pointer for SEV-ES (0x108 - 0x10F) */
    uint64_t vmsa_ptr;              /* 0x108: VM Save Area pointer */
    
    uint8_t  reserved_13[0x400 - 0x110]; /* Pad to 0x400 */
} vmcb_ctrl_t;

_Static_assert(sizeof(vmcb_ctrl_t) == VMCB_CTRL_SIZE, "vmcb_ctrl_t must be 1024 bytes");

/**
 * VMCB State Save Area (offset 0x400 - 0xFFF)
 * AMD64 APM Vol 2, Table B-2
 */
typedef struct __attribute__((packed)) {
    /* Segment registers (0x400 - 0x49F) */
    vmcb_seg_t es;                  /* 0x400 */
    vmcb_seg_t cs;                  /* 0x410 */
    vmcb_seg_t ss;                  /* 0x420 */
    vmcb_seg_t ds;                  /* 0x430 */
    vmcb_seg_t fs;                  /* 0x440 */
    vmcb_seg_t gs;                  /* 0x450 */
    vmcb_seg_t gdtr;                /* 0x460: GDTR (selector ignored) */
    vmcb_seg_t ldtr;                /* 0x470 */
    vmcb_seg_t idtr;                /* 0x480: IDTR (selector ignored) */
    vmcb_seg_t tr;                  /* 0x490 */
    
    uint8_t  reserved_1[0x4CB - 0x4A0]; /* 0x4A0-0x4CA: Reserved */
    
    /* CPL (0x4CB) */
    uint8_t  cpl;                   /* 0x4CB: Current privilege level */
    
    uint32_t reserved_2;            /* 0x4CC-0x4CF */
    
    /* EFER (0x4D0 - 0x4D7) */
    uint64_t efer;                  /* 0x4D0: Extended Feature Enable Register */
    
    uint8_t  reserved_3[0x548 - 0x4D8]; /* 0x4D8-0x547: Reserved */
    
    /* Control registers (0x548 - 0x577) */
    uint64_t cr4;                   /* 0x548: Control Register 4 */
    uint64_t cr3;                   /* 0x550: Control Register 3 (page table base) */
    uint64_t cr0;                   /* 0x558: Control Register 0 */
    uint64_t dr7;                   /* 0x560: Debug Register 7 */
    uint64_t dr6;                   /* 0x568: Debug Register 6 */
    uint64_t rflags;                /* 0x570: RFLAGS register */
    uint64_t rip;                   /* 0x578: Instruction Pointer */
    
    uint8_t  reserved_4[0x5D8 - 0x580]; /* 0x580-0x5D7: Reserved */
    
    /* RSP (0x5D8 - 0x5DF) */
    uint64_t rsp;                   /* 0x5D8: Stack Pointer */
    
    /* CET shadow stack (0x5E0 - 0x5F7) */
    uint64_t s_cet;                 /* 0x5E0: Supervisor CET */
    uint64_t ssp;                   /* 0x5E8: Shadow Stack Pointer */
    uint64_t isst_addr;             /* 0x5F0: Interrupt SSP Table Address */
    
    /* RAX (0x5F8 - 0x5FF) */
    uint64_t rax;                   /* 0x5F8: Accumulator Register */
    
    /* System call MSRs (0x600 - 0x61F) */
    uint64_t star;                  /* 0x600: SYSCALL target address */
    uint64_t lstar;                 /* 0x608: Long mode SYSCALL target */
    uint64_t cstar;                 /* 0x610: Compatibility mode SYSCALL target */
    uint64_t sfmask;                /* 0x618: SYSCALL flag mask */
    
    /* Kernel GS base (0x620 - 0x627) */
    uint64_t kernel_gs_base;        /* 0x620: Kernel GS base (swapped on SWAPGS) */
    
    /* SYSENTER MSRs (0x628 - 0x63F) */
    uint64_t sysenter_cs;           /* 0x628: SYSENTER_CS MSR */
    uint64_t sysenter_esp;          /* 0x630: SYSENTER_ESP MSR */
    uint64_t sysenter_eip;          /* 0x638: SYSENTER_EIP MSR */
    
    /* CR2 (0x640 - 0x647) */
    uint64_t cr2;                   /* 0x640: Control Register 2 (page fault addr) */
    
    uint8_t  reserved_5[0x668 - 0x648]; /* 0x648-0x667: Reserved */
    
    /* PAT (0x668 - 0x66F) */
    uint64_t g_pat;                 /* 0x668: Guest Page Attribute Table */
    
    /* Debug MSRs (0x670 - 0x68F) */
    uint64_t dbgctl;                /* 0x670: Debug Control MSR */
    uint64_t br_from;               /* 0x678: Last Branch From */
    uint64_t br_to;                 /* 0x680: Last Branch To */
    uint64_t last_excp_from;        /* 0x688: Last Exception From */
    
    /* Only saved/restored if LBR virtualization enabled */
    uint64_t last_excp_to;          /* 0x690: Last Exception To */
    
    uint8_t  reserved_6[0x1000 - 0x698]; /* Pad to 4KB total VMCB size */
} vmcb_state_t;

_Static_assert(sizeof(vmcb_state_t) == VMCB_STATE_SIZE, "vmcb_state_t must be 3072 bytes");

/**
 * Complete VMCB structure (4KB, page-aligned)
 */
typedef struct __attribute__((packed, aligned(VMCB_ALIGNMENT))) {
    vmcb_ctrl_t  control;           /* 0x000 - 0x3FF: Control area */
    vmcb_state_t state;             /* 0x400 - 0xFFF: State save area */
} vmcb_t;

_Static_assert(sizeof(vmcb_t) == VMCB_SIZE, "VMCB must be 4KB");

/* ===========================================================================
 * SVM Runtime Structures
 * ===========================================================================
 */

/**
 * SVM Host Save Area
 * Contents are opaque, saved/restored by VMSAVE/VMLOAD
 * Must be page-aligned
 */
typedef struct __attribute__((aligned(SVM_HOST_SAVE_ALIGN))) {
    uint8_t data[SVM_HOST_SAVE_SIZE];
} svm_host_save_t;

/**
 * SVM vCPU context
 * Contains all state needed to run a virtual CPU
 */
typedef struct {
    /* VMCB for this vCPU */
    vmcb_t          *vmcb;          /* Virtual address of VMCB */
    uint64_t        vmcb_pa;        /* Physical address of VMCB */
    
    /* Guest general-purpose registers (not in VMCB state save area) */
    /* RAX is in VMCB, but RBX-R15 must be saved/restored by hypervisor */
    uint64_t        rbx;
    uint64_t        rcx;
    uint64_t        rdx;
    uint64_t        rsi;
    uint64_t        rdi;
    uint64_t        rbp;
    uint64_t        r8;
    uint64_t        r9;
    uint64_t        r10;
    uint64_t        r11;
    uint64_t        r12;
    uint64_t        r13;
    uint64_t        r14;
    uint64_t        r15;
    
    /* XCR0 for XSAVE state */
    uint64_t        xcr0;
    
    /* Host state to restore after VM exit */
    uint64_t        host_cr3;       /* Host page table */
    uint64_t        host_rsp;       /* Host stack pointer for VM exit */
    
    /* vCPU identification */
    uint32_t        vcpu_id;        /* vCPU ID */
    uint32_t        asid;           /* Address Space ID for this vCPU */
    
    /* NPT (Nested Page Tables) context */
    struct npt_context *npt;        /* NPT context (if NPT enabled) */
    
    /* State flags */
    bool            launched;       /* Has VMRUN been executed? */
    bool            running;        /* Currently in guest mode? */
    bool            pending_event;  /* Event injection pending? */
    bool            use_npt;        /* Using NPT for this vCPU? */
    
    /* Exit statistics */
    uint64_t        exit_count;     /* Total VM exits */
    uint64_t        last_exit_code; /* Last exit code */

    /* MSR storage (guest values not saved in VMCB) */
    uint64_t        msr_star;       /* SYSCALL target address */
    uint64_t        msr_lstar;      /* Long mode SYSCALL target */
    uint64_t        msr_cstar;      /* Compat mode SYSCALL target */
    uint64_t        msr_sfmask;     /* SYSCALL flag mask */
    uint64_t        msr_apic_base;  /* IA32_APIC_BASE */
    uint64_t        msr_pat;        /* Page attribute table */
    uint64_t        msr_misc_enable; /* IA32_MISC_ENABLE */
    uint64_t        msr_mtrr_def_type; /* MTRR default type */
    uint64_t        msr_tsc_aux;    /* TSC_AUX (not in the VMCB; RDTSCP is intercepted) */
    uint64_t        msr_hwcr;       /* AMD HWCR, guest-writable bits only */

    /* Linux guest mode flag */
    bool            linux_guest;    /* Running a Linux guest (affects exit handling) */

    /* LAPIC timer emulation (for Linux guests that use LAPIC periodic timer) */
    uint32_t        lapic_lvt_timer;      /* LVT Timer register */
    uint32_t        lapic_timer_initial;  /* Initial count */
    uint32_t        lapic_timer_divide;   /* Divide configuration register */
    uint64_t        lapic_timer_deadline; /* TSC value at which timer fires */
    bool            lapic_timer_armed;    /* Timer is counting down */
    uint32_t        lapic_id;             /* LAPIC ID for this vCPU */

    /* LAPIC registers (non-timer) */
    uint32_t        lapic_svr;            /* Spurious vector register */
    uint32_t        lapic_lvt_lint0;      /* LVT LINT0 */
    uint32_t        lapic_lvt_lint1;      /* LVT LINT1 */
    uint32_t        lapic_lvt_error;      /* LVT Error */
    uint32_t        lapic_esr;            /* Error status register */
    uint32_t        lapic_tpr;            /* Task priority register */

    /* x87/SSE/AVX state while the vCPU is not running (boot/guest_fpu.h);
     * allocated on the first svm_vmrun(). */
    void           *fpu_area;

    /* Nested SVM state (boot/svm_nested.h), NULL unless nested_svm is on
     * for this vCPU. Must stay after the fields svm_asm.asm uses. */
    void           *nested;
} svm_vcpu_t;

/**
 * Global SVM state
 */
typedef struct {
    bool            initialized;    /* SVM subsystem initialized */
    bool            enabled;        /* SVM enabled in EFER */
    
    /* Host save area (per physical CPU, using one for uniprocessor) */
    svm_host_save_t *host_save;     /* Host save area VA */
    uint64_t        host_save_pa;   /* Host save area PA */
    
    /* I/O and MSR permission maps (shared by all vCPUs) */
    void            *iopm;          /* I/O permission map VA */
    uint64_t        iopm_pa;        /* I/O permission map PA */
    void            *msrpm;         /* MSR permission map VA */
    uint64_t        msrpm_pa;       /* MSR permission map PA */
    
    /* SVM hardware capabilities */
    uint8_t         svm_revision;   /* SVM revision number */
    uint32_t        nasid;          /* Number of available ASIDs */
    uint32_t        features;       /* Feature bits from CPUID */
    
    /* Feature flags (decoded from capabilities) */
    bool            has_npt;        /* Nested Page Tables */
    bool            has_nrip;       /* Next RIP save */
    bool            has_vmcb_clean; /* VMCB clean bits */
    bool            has_flush_asid; /* Flush by ASID */
    bool            has_decode_assists; /* Decode assists */
    bool            has_pause_filter;   /* Pause filtering */
    bool            has_avic;       /* AVIC support */
    bool            has_vgif;       /* Virtual GIF */
    bool            has_vnmi;       /* Virtual NMI */
    
    /* Next ASID to allocate */
    uint32_t        next_asid;
    
    /* Statistics */
    uint64_t        vmrun_count;    /* Total VMRUN instructions executed */
    uint64_t        vmexit_count;   /* Total VM exits processed */
} svm_state_t;

/* ===========================================================================
 * SVM API Functions
 * ===========================================================================
 */

/**
 * Initialize SVM support
 * - Checks CPU support and features
 * - Enables EFER.SVME
 * - Allocates host save area and permission maps
 * 
 * @return  0 on success, negative error code on failure
 *          -ENOTSUP: SVM not supported
 *          -EBUSY: SVM locked by BIOS
 *          -ENOMEM: Memory allocation failed
 */
int svm_init(void);

/**
 * Shutdown SVM support
 * Disables SVM and frees allocated resources
 */
void svm_shutdown(void);

/**
 * Check if SVM is initialized and enabled
 * 
 * @return  true if SVM is ready for use
 */
bool svm_is_enabled(void);

/**
 * Get SVM global state (read-only)
 * 
 * @return  Pointer to SVM state structure
 */
const svm_state_t *svm_get_state(void);

/**
 * Allocate a guest ASID (round-robin, never 0). Used for nested SVM's
 * VMCB02.
 */
uint32_t svm_asid_alloc(void);

/**
 * Create a new vCPU
 * Allocates VMCB and initializes vCPU state
 * 
 * @return  Pointer to vCPU, or NULL on failure
 */
svm_vcpu_t *svm_vcpu_create(void);

/**
 * Create a new vCPU with NPT enabled
 * Allocates VMCB, NPT context, and guest memory
 * 
 * @param guest_mem_kb  Guest memory size in KB
 * @return              Pointer to vCPU, or NULL on failure
 */
svm_vcpu_t *svm_vcpu_create_with_npt(uint32_t guest_mem_kb);

/**
 * Create an AP (Application Processor) vCPU sharing BSP's NPT.
 * The AP starts in real mode; its CS:IP will be set when SIPI arrives.
 *
 * @param bsp  BSP vCPU to share NPT with
 * @return     Pointer to AP vCPU, or NULL on failure
 */
svm_vcpu_t *svm_vcpu_create_ap(svm_vcpu_t *bsp);

/**
 * Enable NPT for an existing vCPU
 * Creates NPT context and configures VMCB
 * 
 * @param vcpu          vCPU to enable NPT on
 * @param guest_mem_kb  Guest memory size in KB
 * @return              0 on success, negative on error
 */
int svm_vcpu_enable_npt(svm_vcpu_t *vcpu, uint32_t guest_mem_kb);

/**
 * Destroy a vCPU
 * Frees VMCB and vCPU state
 * 
 * @param vcpu  vCPU to destroy
 */
void svm_vcpu_destroy(svm_vcpu_t *vcpu);

/**
 * Initialize VMCB with default values
 * Sets up VMCB for a minimal real-mode guest
 * 
 * @param vcpu  vCPU whose VMCB to initialize
 */
void svm_vmcb_init(svm_vcpu_t *vcpu);

/**
 * Configure VMCB for 64-bit long mode guest
 * 
 * @param vcpu      vCPU to configure
 * @param entry_rip Guest entry point (RIP)
 * @param entry_rsp Guest stack pointer (RSP)
 * @param cr3       Guest page table root (CR3)
 */
void svm_vmcb_setup_long_mode(svm_vcpu_t *vcpu, uint64_t entry_rip,
                               uint64_t entry_rsp, uint64_t cr3);

/**
 * Configure VMCB for 32-bit protected mode guest
 * 
 * @param vcpu      vCPU to configure
 * @param entry_eip Guest entry point (EIP)
 * @param entry_esp Guest stack pointer (ESP)
 */
void svm_vmcb_setup_protected_mode(svm_vcpu_t *vcpu, uint32_t entry_eip,
                                    uint32_t entry_esp);

/**
 * Run guest until VM exit
 * Saves host state, executes VMRUN, handles exit
 * 
 * @param vcpu  vCPU to run
 * @return      Exit code from VMCB
 */
uint64_t svm_vmrun(svm_vcpu_t *vcpu);

/**
 * Handle a VM exit
 * Called after VMRUN returns
 * 
 * @param vcpu  vCPU that exited
 * @return      vmexit_result_t indicating next action
 */
vmexit_result_t svm_handle_exit(svm_vcpu_t *vcpu);

/**
 * Inject an event into the guest
 * Event will be delivered on next VMRUN
 * 
 * @param vcpu          vCPU to inject into
 * @param vector        Interrupt/exception vector
 * @param type          Event type (SVM_EVTINJ_TYPE_*)
 * @param error_code    Error code (if applicable)
 * @param has_error     true if error_code is valid
 */
void svm_inject_event(svm_vcpu_t *vcpu, uint8_t vector, uint32_t type,
                      uint32_t error_code, bool has_error);

/**
 * Inject an exception into the guest
 * 
 * @param vcpu      vCPU to inject into
 * @param vector    Exception vector (0-31)
 */
void svm_inject_exception(svm_vcpu_t *vcpu, uint8_t vector);

/**
 * Inject an exception with error code
 * 
 * @param vcpu          vCPU to inject into
 * @param vector        Exception vector
 * @param error_code    Error code to push
 */
void svm_inject_exception_ec(svm_vcpu_t *vcpu, uint8_t vector, uint32_t error_code);

/**
 * Inject an external interrupt
 * 
 * @param vcpu      vCPU to inject into
 * @param vector    Interrupt vector
 */
void svm_inject_interrupt(svm_vcpu_t *vcpu, uint8_t vector);

/**
 * Get human-readable exit code name
 * 
 * @param exit_code Exit code value
 * @return          String name, or "UNKNOWN"
 */
const char *svm_exit_code_name(uint64_t exit_code);

/**
 * Dump VMCB contents for debugging
 * 
 * @param vcpu  vCPU whose VMCB to dump
 */
void svm_dump_vmcb(svm_vcpu_t *vcpu);

/**
 * Dump vCPU state for debugging
 * 
 * @param vcpu  vCPU to dump
 */
void svm_dump_vcpu(svm_vcpu_t *vcpu);

/**
 * Run SVM self-test
 * Creates a minimal guest that executes HLT
 * 
 * @return  0 on success, negative error on failure
 */
int svm_run_test(void);

/**
 * Dump global SVM state for debugging
 */
void svm_dump_state(void);

/* ===========================================================================
 * Low-Level SVM Instructions (implemented in assembly)
 * ===========================================================================
 */

/**
 * Execute VMRUN instruction
 * Enters guest mode; returns after VM exit
 * 
 * @param vmcb_pa   Physical address of VMCB
 */
extern void svm_vmrun_raw(uint64_t vmcb_pa);

/**
 * Execute VMSAVE instruction
 * Saves additional host state to memory
 * 
 * @param pa    Physical address of save area
 */
extern void svm_vmsave(uint64_t pa);

/**
 * Execute VMLOAD instruction
 * Loads additional state from VMCB
 * 
 * @param vmcb_pa   Physical address of VMCB
 */
extern void svm_vmload(uint64_t vmcb_pa);

/**
 * Execute STGI instruction
 * Sets Global Interrupt Flag (enables interrupts)
 */
extern void svm_stgi(void);

/**
 * Execute CLGI instruction
 * Clears Global Interrupt Flag (disables interrupts)
 */
extern void svm_clgi(void);

/**
 * Execute INVLPGA instruction
 * Invalidates TLB entries for address+ASID
 * 
 * @param addr  Virtual address
 * @param asid  Address Space ID
 */
extern void svm_invlpga(uint64_t addr, uint32_t asid);

/* ===========================================================================
 * Inline Helper Functions
 * ===========================================================================
 */

/**
 * Check if exit was due to exception
 */
static inline bool svm_exit_is_exception(uint64_t exit_code)
{
    return exit_code >= SVM_EXIT_EXCP_BASE && 
           exit_code <= (SVM_EXIT_EXCP_BASE + 31);
}

/**
 * Get exception vector from exit code
 */
static inline uint8_t svm_exit_exception_vector(uint64_t exit_code)
{
    return (uint8_t)(exit_code - SVM_EXIT_EXCP_BASE);
}

/**
 * Check if exit was due to CR access
 */
static inline bool svm_exit_is_cr_access(uint64_t exit_code)
{
    return exit_code <= SVM_EXIT_CR15_WRITE;
}

/**
 * Check if exit was due to DR access
 */
static inline bool svm_exit_is_dr_access(uint64_t exit_code)
{
    return exit_code >= SVM_EXIT_DR0_READ && exit_code <= SVM_EXIT_DR15_WRITE;
}

/**
 * Set intercept for CR read
 */
static inline void svm_set_cr_read_intercept(vmcb_t *vmcb, int cr)
{
    vmcb->control.intercept_cr |= BIT(cr);
}

/**
 * Set intercept for CR write  
 */
static inline void svm_set_cr_write_intercept(vmcb_t *vmcb, int cr)
{
    vmcb->control.intercept_cr |= BIT(cr + 16);
}

/**
 * Clear VMCB clean bit (mark field as dirty)
 */
static inline void svm_vmcb_mark_dirty(vmcb_t *vmcb, uint32_t field)
{
    vmcb->control.vmcb_clean &= ~field;
}

/**
 * Mark all VMCB fields as dirty
 */
static inline void svm_vmcb_mark_all_dirty(vmcb_t *vmcb)
{
    vmcb->control.vmcb_clean = VMCB_CLEAN_NONE;
}

/**
 * Mark all VMCB fields as clean
 */
static inline void svm_vmcb_mark_all_clean(vmcb_t *vmcb)
{
    vmcb->control.vmcb_clean = VMCB_CLEAN_ALL;
}

#endif /* QUANTAVIRT_BOOT_SVM_H */
