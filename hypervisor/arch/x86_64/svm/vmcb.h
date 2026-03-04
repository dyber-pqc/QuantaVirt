/* ===========================================================================
 * QuantaVirt Hypervisor - VMCB Definitions
 * File: hypervisor/arch/x86_64/svm/vmcb.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Virtual Machine Control Block (VMCB) structures and definitions.
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2, Appendix B
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SVM_VMCB_H
#define QUANTAVIRT_SVM_VMCB_H

#include <boot/types.h>

/* ===========================================================================
 * VMCB Layout Constants
 * ===========================================================================
 */

#ifndef VMCB_SIZE
#define VMCB_SIZE               4096
#endif
#ifndef VMCB_ALIGNMENT
#define VMCB_ALIGNMENT          4096
#endif

#ifndef VMCB_CTRL_OFFSET
#define VMCB_CTRL_OFFSET        0x000
#endif
#ifndef VMCB_CTRL_SIZE
#define VMCB_CTRL_SIZE          0x400
#endif
#ifndef VMCB_STATE_OFFSET
#define VMCB_STATE_OFFSET       0x400
#endif
#ifndef VMCB_STATE_SIZE
#define VMCB_STATE_SIZE         0xC00
#endif

/* Permission map sizes */
#ifndef SVM_IOPM_SIZE
#define SVM_IOPM_SIZE           (12 * 1024)     /* 12 KB for all 65536 I/O ports */
#endif
#ifndef SVM_IOPM_ALIGN
#define SVM_IOPM_ALIGN          4096
#endif
#ifndef SVM_MSRPM_SIZE
#define SVM_MSRPM_SIZE          (8 * 1024)      /* 8 KB for MSR permissions */
#endif
#ifndef SVM_MSRPM_ALIGN
#define SVM_MSRPM_ALIGN         4096
#endif
#ifndef SVM_HOST_SAVE_SIZE
#define SVM_HOST_SAVE_SIZE      4096
#endif
#ifndef SVM_HOST_SAVE_ALIGN
#define SVM_HOST_SAVE_ALIGN     4096
#endif

/* ===========================================================================
 * Intercept Definitions
 * ===========================================================================
 */

/* CR read intercepts (bits 0-15 of word at offset 0x000) */
#ifndef SVM_INTERCEPT_CR0_READ
#define SVM_INTERCEPT_CR0_READ      (1U << 0)
#endif
#ifndef SVM_INTERCEPT_CR3_READ
#define SVM_INTERCEPT_CR3_READ      (1U << 3)
#endif
#ifndef SVM_INTERCEPT_CR4_READ
#define SVM_INTERCEPT_CR4_READ      (1U << 4)
#endif
#ifndef SVM_INTERCEPT_CR8_READ
#define SVM_INTERCEPT_CR8_READ      (1U << 8)
#endif

/* CR write intercepts (bits 16-31 of word at offset 0x000) */
#ifndef SVM_INTERCEPT_CR0_WRITE
#define SVM_INTERCEPT_CR0_WRITE     (1U << 16)
#endif
#ifndef SVM_INTERCEPT_CR3_WRITE
#define SVM_INTERCEPT_CR3_WRITE     (1U << 19)
#endif
#ifndef SVM_INTERCEPT_CR4_WRITE
#define SVM_INTERCEPT_CR4_WRITE     (1U << 20)
#endif
#ifndef SVM_INTERCEPT_CR8_WRITE
#define SVM_INTERCEPT_CR8_WRITE     (1U << 24)
#endif

/* DR read intercepts (bits 0-15 of word at offset 0x004) */
#ifndef SVM_INTERCEPT_DR0_READ
#define SVM_INTERCEPT_DR0_READ      (1U << 0)
#endif
#ifndef SVM_INTERCEPT_DR7_READ
#define SVM_INTERCEPT_DR7_READ      (1U << 7)
#endif

/* DR write intercepts (bits 16-31 of word at offset 0x004) */
#ifndef SVM_INTERCEPT_DR0_WRITE
#define SVM_INTERCEPT_DR0_WRITE     (1U << 16)
#endif
#ifndef SVM_INTERCEPT_DR7_WRITE
#define SVM_INTERCEPT_DR7_WRITE     (1U << 23)
#endif

/* Exception intercepts (offset 0x008) */
#ifndef SVM_INTERCEPT_EXCP_DE
#define SVM_INTERCEPT_EXCP_DE       (1U << 0)
#endif
#ifndef SVM_INTERCEPT_EXCP_DB
#define SVM_INTERCEPT_EXCP_DB       (1U << 1)
#endif
#ifndef SVM_INTERCEPT_EXCP_NMI
#define SVM_INTERCEPT_EXCP_NMI      (1U << 2)
#endif
#ifndef SVM_INTERCEPT_EXCP_BP
#define SVM_INTERCEPT_EXCP_BP       (1U << 3)
#endif
#ifndef SVM_INTERCEPT_EXCP_OF
#define SVM_INTERCEPT_EXCP_OF       (1U << 4)
#endif
#ifndef SVM_INTERCEPT_EXCP_BR
#define SVM_INTERCEPT_EXCP_BR       (1U << 5)
#endif
#ifndef SVM_INTERCEPT_EXCP_UD
#define SVM_INTERCEPT_EXCP_UD       (1U << 6)
#endif
#ifndef SVM_INTERCEPT_EXCP_NM
#define SVM_INTERCEPT_EXCP_NM       (1U << 7)
#endif
#ifndef SVM_INTERCEPT_EXCP_DF
#define SVM_INTERCEPT_EXCP_DF       (1U << 8)
#endif
#ifndef SVM_INTERCEPT_EXCP_TS
#define SVM_INTERCEPT_EXCP_TS       (1U << 10)
#endif
#ifndef SVM_INTERCEPT_EXCP_NP
#define SVM_INTERCEPT_EXCP_NP       (1U << 11)
#endif
#ifndef SVM_INTERCEPT_EXCP_SS
#define SVM_INTERCEPT_EXCP_SS       (1U << 12)
#endif
#ifndef SVM_INTERCEPT_EXCP_GP
#define SVM_INTERCEPT_EXCP_GP       (1U << 13)
#endif
#ifndef SVM_INTERCEPT_EXCP_PF
#define SVM_INTERCEPT_EXCP_PF       (1U << 14)
#endif
#ifndef SVM_INTERCEPT_EXCP_MF
#define SVM_INTERCEPT_EXCP_MF       (1U << 16)
#endif
#ifndef SVM_INTERCEPT_EXCP_AC
#define SVM_INTERCEPT_EXCP_AC       (1U << 17)
#endif
#ifndef SVM_INTERCEPT_EXCP_MC
#define SVM_INTERCEPT_EXCP_MC       (1U << 18)
#endif
#ifndef SVM_INTERCEPT_EXCP_XF
#define SVM_INTERCEPT_EXCP_XF       (1U << 19)
#endif

/* Miscellaneous intercepts 1 (offset 0x00C) */
#ifndef SVM_INTERCEPT_INTR
#define SVM_INTERCEPT_INTR          (1U << 0)
#endif
#ifndef SVM_INTERCEPT_NMI
#define SVM_INTERCEPT_NMI           (1U << 1)
#endif
#ifndef SVM_INTERCEPT_SMI
#define SVM_INTERCEPT_SMI           (1U << 2)
#endif
#ifndef SVM_INTERCEPT_INIT
#define SVM_INTERCEPT_INIT          (1U << 3)
#endif
#ifndef SVM_INTERCEPT_VINTR
#define SVM_INTERCEPT_VINTR         (1U << 4)
#endif
#ifndef SVM_INTERCEPT_CR0_SEL_WRITE
#define SVM_INTERCEPT_CR0_SEL_WRITE (1U << 5)
#endif
#ifndef SVM_INTERCEPT_IDTR_READ
#define SVM_INTERCEPT_IDTR_READ     (1U << 6)
#endif
#ifndef SVM_INTERCEPT_GDTR_READ
#define SVM_INTERCEPT_GDTR_READ     (1U << 7)
#endif
#ifndef SVM_INTERCEPT_LDTR_READ
#define SVM_INTERCEPT_LDTR_READ     (1U << 8)
#endif
#ifndef SVM_INTERCEPT_TR_READ
#define SVM_INTERCEPT_TR_READ       (1U << 9)
#endif
#ifndef SVM_INTERCEPT_IDTR_WRITE
#define SVM_INTERCEPT_IDTR_WRITE    (1U << 10)
#endif
#ifndef SVM_INTERCEPT_GDTR_WRITE
#define SVM_INTERCEPT_GDTR_WRITE    (1U << 11)
#endif
#ifndef SVM_INTERCEPT_LDTR_WRITE
#define SVM_INTERCEPT_LDTR_WRITE    (1U << 12)
#endif
#ifndef SVM_INTERCEPT_TR_WRITE
#define SVM_INTERCEPT_TR_WRITE      (1U << 13)
#endif
#ifndef SVM_INTERCEPT_RDTSC
#define SVM_INTERCEPT_RDTSC         (1U << 14)
#endif
#ifndef SVM_INTERCEPT_RDPMC
#define SVM_INTERCEPT_RDPMC         (1U << 15)
#endif
#ifndef SVM_INTERCEPT_PUSHF
#define SVM_INTERCEPT_PUSHF         (1U << 16)
#endif
#ifndef SVM_INTERCEPT_POPF
#define SVM_INTERCEPT_POPF          (1U << 17)
#endif
#ifndef SVM_INTERCEPT_CPUID
#define SVM_INTERCEPT_CPUID         (1U << 18)
#endif
#ifndef SVM_INTERCEPT_RSM
#define SVM_INTERCEPT_RSM           (1U << 19)
#endif
#ifndef SVM_INTERCEPT_IRET
#define SVM_INTERCEPT_IRET          (1U << 20)
#endif
#ifndef SVM_INTERCEPT_INTn
#define SVM_INTERCEPT_INTn          (1U << 21)
#endif
#ifndef SVM_INTERCEPT_INVD
#define SVM_INTERCEPT_INVD          (1U << 22)
#endif
#ifndef SVM_INTERCEPT_PAUSE
#define SVM_INTERCEPT_PAUSE         (1U << 23)
#endif
#ifndef SVM_INTERCEPT_HLT
#define SVM_INTERCEPT_HLT           (1U << 24)
#endif
#ifndef SVM_INTERCEPT_INVLPG
#define SVM_INTERCEPT_INVLPG        (1U << 25)
#endif
#ifndef SVM_INTERCEPT_INVLPGA
#define SVM_INTERCEPT_INVLPGA       (1U << 26)
#endif
#ifndef SVM_INTERCEPT_IOIO
#define SVM_INTERCEPT_IOIO          (1U << 27)
#endif
#ifndef SVM_INTERCEPT_MSR
#define SVM_INTERCEPT_MSR           (1U << 28)
#endif
#ifndef SVM_INTERCEPT_TASK_SWITCH
#define SVM_INTERCEPT_TASK_SWITCH   (1U << 29)
#endif
#ifndef SVM_INTERCEPT_FERR_FREEZE
#define SVM_INTERCEPT_FERR_FREEZE   (1U << 30)
#endif
#ifndef SVM_INTERCEPT_SHUTDOWN
#define SVM_INTERCEPT_SHUTDOWN      (1U << 31)
#endif

/* Miscellaneous intercepts 2 (offset 0x010) */
#ifndef SVM_INTERCEPT_VMRUN
#define SVM_INTERCEPT_VMRUN         (1U << 0)
#endif
#ifndef SVM_INTERCEPT_VMMCALL
#define SVM_INTERCEPT_VMMCALL       (1U << 1)
#endif
#ifndef SVM_INTERCEPT_VMLOAD
#define SVM_INTERCEPT_VMLOAD        (1U << 2)
#endif
#ifndef SVM_INTERCEPT_VMSAVE
#define SVM_INTERCEPT_VMSAVE        (1U << 3)
#endif
#ifndef SVM_INTERCEPT_STGI
#define SVM_INTERCEPT_STGI          (1U << 4)
#endif
#ifndef SVM_INTERCEPT_CLGI
#define SVM_INTERCEPT_CLGI          (1U << 5)
#endif
#ifndef SVM_INTERCEPT_SKINIT
#define SVM_INTERCEPT_SKINIT        (1U << 6)
#endif
#ifndef SVM_INTERCEPT_RDTSCP
#define SVM_INTERCEPT_RDTSCP        (1U << 7)
#endif
#ifndef SVM_INTERCEPT_ICEBP
#define SVM_INTERCEPT_ICEBP         (1U << 8)
#endif
#ifndef SVM_INTERCEPT_WBINVD
#define SVM_INTERCEPT_WBINVD        (1U << 9)
#endif
#ifndef SVM_INTERCEPT_MONITOR
#define SVM_INTERCEPT_MONITOR       (1U << 10)
#endif
#ifndef SVM_INTERCEPT_MWAIT
#define SVM_INTERCEPT_MWAIT         (1U << 11)
#endif
#ifndef SVM_INTERCEPT_MWAIT_ARMED
#define SVM_INTERCEPT_MWAIT_ARMED   (1U << 12)
#endif
#ifndef SVM_INTERCEPT_XSETBV
#define SVM_INTERCEPT_XSETBV        (1U << 13)
#endif

/* ===========================================================================
 * Exit Codes
 * ===========================================================================
 */

/* CR access exits */
#ifndef SVM_EXIT_CR0_READ
#define SVM_EXIT_CR0_READ           0x000
#endif
#ifndef SVM_EXIT_CR3_READ
#define SVM_EXIT_CR3_READ           0x003
#endif
#ifndef SVM_EXIT_CR4_READ
#define SVM_EXIT_CR4_READ           0x004
#endif
#ifndef SVM_EXIT_CR8_READ
#define SVM_EXIT_CR8_READ           0x008
#endif
#ifndef SVM_EXIT_CR0_WRITE
#define SVM_EXIT_CR0_WRITE          0x010
#endif
#ifndef SVM_EXIT_CR3_WRITE
#define SVM_EXIT_CR3_WRITE          0x013
#endif
#ifndef SVM_EXIT_CR4_WRITE
#define SVM_EXIT_CR4_WRITE          0x014
#endif
#ifndef SVM_EXIT_CR8_WRITE
#define SVM_EXIT_CR8_WRITE          0x018
#endif

/* DR access exits */
#ifndef SVM_EXIT_DR0_READ
#define SVM_EXIT_DR0_READ           0x020
#endif
#ifndef SVM_EXIT_DR0_WRITE
#define SVM_EXIT_DR0_WRITE          0x030
#endif

/* Exception exits (0x040 - 0x05F) */
#ifndef SVM_EXIT_EXCP_BASE
#define SVM_EXIT_EXCP_BASE          0x040
#endif

/* Miscellaneous exits */
#ifndef SVM_EXIT_INTR
#define SVM_EXIT_INTR               0x060
#endif
#ifndef SVM_EXIT_NMI
#define SVM_EXIT_NMI                0x061
#endif
#ifndef SVM_EXIT_SMI
#define SVM_EXIT_SMI                0x062
#endif
#ifndef SVM_EXIT_INIT
#define SVM_EXIT_INIT               0x063
#endif
#ifndef SVM_EXIT_VINTR
#define SVM_EXIT_VINTR              0x064
#endif
#ifndef SVM_EXIT_CR0_SEL_WRITE
#define SVM_EXIT_CR0_SEL_WRITE      0x065
#endif
#ifndef SVM_EXIT_IDTR_READ
#define SVM_EXIT_IDTR_READ          0x066
#endif
#ifndef SVM_EXIT_GDTR_READ
#define SVM_EXIT_GDTR_READ          0x067
#endif
#ifndef SVM_EXIT_LDTR_READ
#define SVM_EXIT_LDTR_READ          0x068
#endif
#ifndef SVM_EXIT_TR_READ
#define SVM_EXIT_TR_READ            0x069
#endif
#ifndef SVM_EXIT_IDTR_WRITE
#define SVM_EXIT_IDTR_WRITE         0x06A
#endif
#ifndef SVM_EXIT_GDTR_WRITE
#define SVM_EXIT_GDTR_WRITE         0x06B
#endif
#ifndef SVM_EXIT_LDTR_WRITE
#define SVM_EXIT_LDTR_WRITE         0x06C
#endif
#ifndef SVM_EXIT_TR_WRITE
#define SVM_EXIT_TR_WRITE           0x06D
#endif
#ifndef SVM_EXIT_RDTSC
#define SVM_EXIT_RDTSC              0x06E
#endif
#ifndef SVM_EXIT_RDPMC
#define SVM_EXIT_RDPMC              0x06F
#endif
#ifndef SVM_EXIT_PUSHF
#define SVM_EXIT_PUSHF              0x070
#endif
#ifndef SVM_EXIT_POPF
#define SVM_EXIT_POPF               0x071
#endif
#ifndef SVM_EXIT_CPUID
#define SVM_EXIT_CPUID              0x072
#endif
#ifndef SVM_EXIT_RSM
#define SVM_EXIT_RSM                0x073
#endif
#ifndef SVM_EXIT_IRET
#define SVM_EXIT_IRET               0x074
#endif
#ifndef SVM_EXIT_SWINT
#define SVM_EXIT_SWINT              0x075
#endif
#ifndef SVM_EXIT_INVD
#define SVM_EXIT_INVD               0x076
#endif
#ifndef SVM_EXIT_PAUSE
#define SVM_EXIT_PAUSE              0x077
#endif
#ifndef SVM_EXIT_HLT
#define SVM_EXIT_HLT                0x078
#endif
#ifndef SVM_EXIT_INVLPG
#define SVM_EXIT_INVLPG             0x079
#endif
#ifndef SVM_EXIT_INVLPGA
#define SVM_EXIT_INVLPGA            0x07A
#endif
#ifndef SVM_EXIT_IOIO
#define SVM_EXIT_IOIO               0x07B
#endif
#ifndef SVM_EXIT_MSR
#define SVM_EXIT_MSR                0x07C
#endif
#ifndef SVM_EXIT_TASK_SWITCH
#define SVM_EXIT_TASK_SWITCH        0x07D
#endif
#ifndef SVM_EXIT_FERR_FREEZE
#define SVM_EXIT_FERR_FREEZE        0x07E
#endif
#ifndef SVM_EXIT_SHUTDOWN
#define SVM_EXIT_SHUTDOWN           0x07F
#endif

#ifndef SVM_EXIT_VMRUN
#define SVM_EXIT_VMRUN              0x080
#endif
#ifndef SVM_EXIT_VMMCALL
#define SVM_EXIT_VMMCALL            0x081
#endif
#ifndef SVM_EXIT_VMLOAD
#define SVM_EXIT_VMLOAD             0x082
#endif
#ifndef SVM_EXIT_VMSAVE
#define SVM_EXIT_VMSAVE             0x083
#endif
#ifndef SVM_EXIT_STGI
#define SVM_EXIT_STGI               0x084
#endif
#ifndef SVM_EXIT_CLGI
#define SVM_EXIT_CLGI               0x085
#endif
#ifndef SVM_EXIT_SKINIT
#define SVM_EXIT_SKINIT             0x086
#endif
#ifndef SVM_EXIT_RDTSCP
#define SVM_EXIT_RDTSCP             0x087
#endif
#ifndef SVM_EXIT_ICEBP
#define SVM_EXIT_ICEBP              0x088
#endif
#ifndef SVM_EXIT_WBINVD
#define SVM_EXIT_WBINVD             0x089
#endif
#ifndef SVM_EXIT_MONITOR
#define SVM_EXIT_MONITOR            0x08A
#endif
#ifndef SVM_EXIT_MWAIT
#define SVM_EXIT_MWAIT              0x08B
#endif
#ifndef SVM_EXIT_MWAIT_ARMED
#define SVM_EXIT_MWAIT_ARMED        0x08C
#endif
#ifndef SVM_EXIT_XSETBV
#define SVM_EXIT_XSETBV             0x08D
#endif

/* Nested paging exit */
#ifndef SVM_EXIT_NPF
#define SVM_EXIT_NPF                0x400
#endif

/* Invalid VMCB */
#ifndef SVM_EXIT_INVALID
#define SVM_EXIT_INVALID            0xFFFFFFFFFFFFFFFFULL
#endif

/* ===========================================================================
 * TLB Control Values
 * ===========================================================================
 */

#ifndef SVM_TLB_CTRL_NONE
#define SVM_TLB_CTRL_NONE           0x00
#endif
#ifndef SVM_TLB_CTRL_FLUSH_ALL
#define SVM_TLB_CTRL_FLUSH_ALL      0x01
#endif
#ifndef SVM_TLB_CTRL_FLUSH_ASID
#define SVM_TLB_CTRL_FLUSH_ASID     0x03
#endif
#ifndef SVM_TLB_CTRL_FLUSH_NON_GLOBAL
#define SVM_TLB_CTRL_FLUSH_NON_GLOBAL 0x07
#endif

/* ===========================================================================
 * Event Injection
 * ===========================================================================
 */

#ifndef SVM_EVTINJ_VALID
#define SVM_EVTINJ_VALID            (1ULL << 31)
#endif
#ifndef SVM_EVTINJ_EV
#define SVM_EVTINJ_EV               (1ULL << 11)
#endif

#ifndef SVM_EVTINJ_TYPE_SHIFT
#define SVM_EVTINJ_TYPE_SHIFT       8
#endif
#ifndef SVM_EVTINJ_TYPE_INTR
#define SVM_EVTINJ_TYPE_INTR        (0ULL << 8)
#endif
#ifndef SVM_EVTINJ_TYPE_NMI
#define SVM_EVTINJ_TYPE_NMI         (2ULL << 8)
#endif
#ifndef SVM_EVTINJ_TYPE_EXCP
#define SVM_EVTINJ_TYPE_EXCP        (3ULL << 8)
#endif
#ifndef SVM_EVTINJ_TYPE_SOFT
#define SVM_EVTINJ_TYPE_SOFT        (4ULL << 8)
#endif

#ifndef SVM_EVTINJ_VEC_MASK
#define SVM_EVTINJ_VEC_MASK         0xFF
#endif
#ifndef SVM_EVTINJ_ERRORCODE_SHIFT
#define SVM_EVTINJ_ERRORCODE_SHIFT  32
#endif

/* ===========================================================================
 * VMCB Clean Bits
 * ===========================================================================
 */

#ifndef VMCB_CLEAN_INTERCEPTS
#define VMCB_CLEAN_INTERCEPTS       (1U << 0)
#endif
#ifndef VMCB_CLEAN_IOPM
#define VMCB_CLEAN_IOPM             (1U << 1)
#endif
#ifndef VMCB_CLEAN_ASID
#define VMCB_CLEAN_ASID             (1U << 2)
#endif
#ifndef VMCB_CLEAN_TPR
#define VMCB_CLEAN_TPR              (1U << 3)
#endif
#ifndef VMCB_CLEAN_NP
#define VMCB_CLEAN_NP               (1U << 4)
#endif
#ifndef VMCB_CLEAN_CR
#define VMCB_CLEAN_CR               (1U << 5)
#endif
#ifndef VMCB_CLEAN_DR
#define VMCB_CLEAN_DR               (1U << 6)
#endif
#ifndef VMCB_CLEAN_DT
#define VMCB_CLEAN_DT               (1U << 7)
#endif
#ifndef VMCB_CLEAN_SEG
#define VMCB_CLEAN_SEG              (1U << 8)
#endif
#ifndef VMCB_CLEAN_CR2
#define VMCB_CLEAN_CR2              (1U << 9)
#endif
#ifndef VMCB_CLEAN_LBR
#define VMCB_CLEAN_LBR              (1U << 10)
#endif
#ifndef VMCB_CLEAN_AVIC
#define VMCB_CLEAN_AVIC             (1U << 11)
#endif
#ifndef VMCB_CLEAN_ALL
#define VMCB_CLEAN_ALL              0x0FFF
#endif
#ifndef VMCB_CLEAN_NONE
#define VMCB_CLEAN_NONE             0x0000
#endif

/* ===========================================================================
 * I/O Exit Info
 * ===========================================================================
 */

#ifndef SVM_IOIO_TYPE_IN
#define SVM_IOIO_TYPE_IN            (1ULL << 0)
#endif
#ifndef SVM_IOIO_STR
#define SVM_IOIO_STR                (1ULL << 2)
#endif
#ifndef SVM_IOIO_REP
#define SVM_IOIO_REP                (1ULL << 3)
#endif
#ifndef SVM_IOIO_SIZE_8
#define SVM_IOIO_SIZE_8             (1ULL << 4)
#endif
#ifndef SVM_IOIO_SIZE_16
#define SVM_IOIO_SIZE_16            (1ULL << 5)
#endif
#ifndef SVM_IOIO_SIZE_32
#define SVM_IOIO_SIZE_32            (1ULL << 6)
#endif
#ifndef SVM_IOIO_ADDR_16
#define SVM_IOIO_ADDR_16            (1ULL << 7)
#endif
#ifndef SVM_IOIO_ADDR_32
#define SVM_IOIO_ADDR_32            (1ULL << 8)
#endif
#ifndef SVM_IOIO_ADDR_64
#define SVM_IOIO_ADDR_64            (1ULL << 9)
#endif
#ifndef SVM_IOIO_SEG_SHIFT
#define SVM_IOIO_SEG_SHIFT          10
#endif
#ifndef SVM_IOIO_SEG_MASK
#define SVM_IOIO_SEG_MASK           (7ULL << 10)
#endif
#ifndef SVM_IOIO_PORT_SHIFT
#define SVM_IOIO_PORT_SHIFT         16
#endif
#ifndef SVM_IOIO_PORT_MASK
#define SVM_IOIO_PORT_MASK          (0xFFFFULL << 16)
#endif

/* ===========================================================================
 * Segment Attributes
 * ===========================================================================
 */

#ifndef SVM_SEG_ATTR_TYPE_MASK
#define SVM_SEG_ATTR_TYPE_MASK      0x000F
#endif
#ifndef SVM_SEG_ATTR_S
#define SVM_SEG_ATTR_S              (1U << 4)
#endif
#ifndef SVM_SEG_ATTR_DPL_SHIFT
#define SVM_SEG_ATTR_DPL_SHIFT      5
#endif
#ifndef SVM_SEG_ATTR_DPL_MASK
#define SVM_SEG_ATTR_DPL_MASK       (3U << 5)
#endif
#ifndef SVM_SEG_ATTR_P
#define SVM_SEG_ATTR_P              (1U << 7)
#endif
#ifndef SVM_SEG_ATTR_AVL
#define SVM_SEG_ATTR_AVL            (1U << 8)
#endif
#ifndef SVM_SEG_ATTR_L
#define SVM_SEG_ATTR_L              (1U << 9)
#endif
#ifndef SVM_SEG_ATTR_DB
#define SVM_SEG_ATTR_DB             (1U << 10)
#endif
#ifndef SVM_SEG_ATTR_G
#define SVM_SEG_ATTR_G              (1U << 11)
#endif

/* Common attribute combinations */
#ifndef SVM_SEG_ATTR_CODE64
#define SVM_SEG_ATTR_CODE64         (0x0B | SVM_SEG_ATTR_S | SVM_SEG_ATTR_P | SVM_SEG_ATTR_L)
#endif
#ifndef SVM_SEG_ATTR_CODE32
#define SVM_SEG_ATTR_CODE32         (0x0B | SVM_SEG_ATTR_S | SVM_SEG_ATTR_P | SVM_SEG_ATTR_DB)
#endif
#ifndef SVM_SEG_ATTR_DATA
#define SVM_SEG_ATTR_DATA           (0x03 | SVM_SEG_ATTR_S | SVM_SEG_ATTR_P)
#endif
#ifndef SVM_SEG_ATTR_DATA32
#define SVM_SEG_ATTR_DATA32         (0x03 | SVM_SEG_ATTR_S | SVM_SEG_ATTR_P | SVM_SEG_ATTR_DB)
#endif
#ifndef SVM_SEG_ATTR_TSS32
#define SVM_SEG_ATTR_TSS32          (0x09 | SVM_SEG_ATTR_P)
#endif
#ifndef SVM_SEG_ATTR_TSS64
#define SVM_SEG_ATTR_TSS64          (0x09 | SVM_SEG_ATTR_P)
#endif

/* ===========================================================================
 * VMCB Structures
 *
 * These types and function declarations are also defined in boot/svm.h.
 * When boot/svm.h has already been included, skip these definitions to
 * avoid conflicting type errors.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_SVM_H

/**
 * Segment register descriptor
 */
typedef struct __attribute__((packed)) {
    uint16_t selector;
    uint16_t attrib;
    uint32_t limit;
    uint64_t base;
} vmcb_seg_t;

_Static_assert(sizeof(vmcb_seg_t) == 16, "vmcb_seg_t must be 16 bytes");

/**
 * VMCB Control Area (offset 0x000 - 0x3FF)
 */
typedef struct __attribute__((packed)) {
    /* 0x000 - Intercept vectors */
    uint32_t intercept_cr;          /* CR read/write intercepts */
    uint32_t intercept_dr;          /* DR read/write intercepts */
    uint32_t intercept_exceptions;  /* Exception bitmap */
    uint32_t intercept_misc1;       /* Misc intercepts 1 */
    uint32_t intercept_misc2;       /* Misc intercepts 2 */
    uint32_t intercept_misc3;       /* Misc intercepts 3 (if supported) */
    
    uint8_t  reserved_1[0x03C - 0x018];
    
    /* 0x03C - Pause filter */
    uint16_t pause_filter_thresh;
    uint16_t pause_filter_count;
    
    /* 0x040 - Permission maps */
    uint64_t iopm_base_pa;          /* I/O Permission Map PA */
    uint64_t msrpm_base_pa;         /* MSR Permission Map PA */
    
    /* 0x050 - TSC offset */
    uint64_t tsc_offset;
    
    /* 0x058 - Guest ASID and TLB control */
    uint32_t guest_asid;
    uint8_t  tlb_control;
    uint8_t  reserved_2[3];
    
    /* 0x060 - Virtual interrupt control */
    uint8_t  v_tpr;
    uint8_t  v_irq        : 1;
    uint8_t  vgif         : 1;
    uint8_t  reserved_3   : 6;
    uint8_t  v_intr_prio  : 4;
    uint8_t  v_ign_tpr    : 1;
    uint8_t  reserved_4   : 3;
    uint8_t  v_intr_mask  : 1;
    uint8_t  vgif_enable  : 1;
    uint8_t  reserved_5   : 5;
    uint8_t  avic_enable  : 1;
    uint8_t  v_intr_vector;
    uint8_t  reserved_6[3];
    
    /* 0x068 - Interrupt shadow */
    uint64_t interrupt_shadow : 1;
    uint64_t guest_intr_mask  : 1;
    uint64_t reserved_7       : 62;
    
    /* 0x070 - Exit info */
    uint64_t exit_code;
    uint64_t exit_info_1;
    uint64_t exit_info_2;
    uint64_t exit_int_info;
    
    /* 0x090 - Nested paging and SEV */
    uint64_t np_enable      : 1;
    uint64_t sev_enable     : 1;
    uint64_t sev_es_enable  : 1;
    uint64_t gmet           : 1;
    uint64_t sss_check_en   : 1;
    uint64_t vte            : 1;
    uint64_t reserved_8     : 58;
    
    /* 0x098 - AVIC APIC BAR */
    uint64_t avic_apic_bar;
    
    /* 0x0A0 - GHCB for SEV-ES */
    uint64_t ghcb_gpa;
    
    /* 0x0A8 - Event injection */
    uint64_t event_inj;
    
    /* 0x0B0 - Nested page table CR3 */
    uint64_t n_cr3;
    
    /* 0x0B8 - LBR virtualization */
    uint64_t lbr_virt_enable   : 1;
    uint64_t virt_vmsave_vmload: 1;
    uint64_t reserved_9        : 62;
    
    /* 0x0C0 - VMCB clean bits */
    uint32_t vmcb_clean;
    uint32_t reserved_10;
    
    /* 0x0C8 - Next RIP (for NRIP save) */
    uint64_t nrip;
    
    /* 0x0D0 - Instruction fetch info */
    uint8_t  num_bytes_fetched;
    uint8_t  guest_inst_bytes[15];
    
    /* 0x0E0 - AVIC backing page */
    uint64_t avic_backing_page;
    uint64_t reserved_11;
    
    /* 0x0F0 - AVIC tables */
    uint64_t avic_logical_table;
    uint64_t avic_physical_table;
    
    uint64_t reserved_12;
    
    /* 0x108 - VMSA pointer (SEV-ES) */
    uint64_t vmsa_ptr;
    
    /* Pad to 0x400 */
    uint8_t  reserved_13[0x400 - 0x110];
} vmcb_ctrl_t;

_Static_assert(sizeof(vmcb_ctrl_t) == VMCB_CTRL_SIZE, "vmcb_ctrl_t must be 1024 bytes");

/**
 * VMCB State Save Area (offset 0x400 - 0xFFF)
 */
typedef struct __attribute__((packed)) {
    /* 0x400 - Segment registers */
    vmcb_seg_t es;
    vmcb_seg_t cs;
    vmcb_seg_t ss;
    vmcb_seg_t ds;
    vmcb_seg_t fs;
    vmcb_seg_t gs;
    vmcb_seg_t gdtr;
    vmcb_seg_t ldtr;
    vmcb_seg_t idtr;
    vmcb_seg_t tr;
    
    uint8_t  reserved_1[0x4CB - 0x4A0];
    
    /* 0x4CB - CPL */
    uint8_t  cpl;
    
    uint32_t reserved_2;
    
    /* 0x4D0 - EFER */
    uint64_t efer;
    
    uint8_t  reserved_3[0x548 - 0x4D8];
    
    /* 0x548 - Control registers */
    uint64_t cr4;
    uint64_t cr3;
    uint64_t cr0;
    uint64_t dr7;
    uint64_t dr6;
    uint64_t rflags;
    uint64_t rip;
    
    uint8_t  reserved_4[0x5D8 - 0x580];
    
    /* 0x5D8 - RSP */
    uint64_t rsp;
    
    /* 0x5E0 - CET shadow stack */
    uint64_t s_cet;
    uint64_t ssp;
    uint64_t isst_addr;
    
    /* 0x5F8 - RAX */
    uint64_t rax;
    
    /* 0x600 - System call MSRs */
    uint64_t star;
    uint64_t lstar;
    uint64_t cstar;
    uint64_t sfmask;
    
    /* 0x620 - Kernel GS base */
    uint64_t kernel_gs_base;
    
    /* 0x628 - SYSENTER MSRs */
    uint64_t sysenter_cs;
    uint64_t sysenter_esp;
    uint64_t sysenter_eip;
    
    /* 0x640 - CR2 */
    uint64_t cr2;
    
    uint8_t  reserved_5[0x668 - 0x648];
    
    /* 0x668 - PAT */
    uint64_t g_pat;
    
    /* 0x670 - Debug MSRs */
    uint64_t dbgctl;
    uint64_t br_from;
    uint64_t br_to;
    uint64_t last_excp_from;
    uint64_t last_excp_to;
    
    /* Pad to 0xC00 (relative to state area start) */
    uint8_t  reserved_6[0x1000 - 0x698];
} vmcb_state_t;

_Static_assert(sizeof(vmcb_state_t) == VMCB_STATE_SIZE, "vmcb_state_t must be 3072 bytes");

/**
 * Complete VMCB structure (4KB)
 */
typedef struct __attribute__((packed, aligned(VMCB_ALIGNMENT))) {
    vmcb_ctrl_t  control;
    vmcb_state_t state;
} vmcb_t;

_Static_assert(sizeof(vmcb_t) == VMCB_SIZE, "vmcb_t must be 4096 bytes");

/* ===========================================================================
 * SVM vCPU Context
 * ===========================================================================
 */

/**
 * Guest GPR state (not saved in VMCB, must be saved by hypervisor)
 */
typedef struct {
    uint64_t rbx;
    uint64_t rcx;
    uint64_t rdx;
    uint64_t rsi;
    uint64_t rdi;
    uint64_t rbp;
    uint64_t r8;
    uint64_t r9;
    uint64_t r10;
    uint64_t r11;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
} svm_gprs_t;

/**
 * SVM vCPU context
 */
typedef struct {
    /* VMCB */
    vmcb_t      *vmcb;
    uint64_t    vmcb_pa;
    
    /* Guest GPRs (RAX is in VMCB) */
    svm_gprs_t  gprs;
    
    /* XCR0 for XSAVE */
    uint64_t    xcr0;
    
    /* Host state */
    uint64_t    host_cr3;
    uint64_t    host_rsp;
    
    /* Identification */
    uint32_t    vcpu_id;
    uint32_t    asid;
    
    /* State flags */
    bool        launched;
    bool        running;
    bool        event_pending;
    
    /* Statistics */
    uint64_t    exit_count;
    uint64_t    last_exit_code;
} svm_vcpu_t;

/**
 * Global SVM state
 */
typedef struct {
    bool        initialized;
    bool        enabled;
    
    /* Host save area */
    void        *host_save;
    uint64_t    host_save_pa;
    
    /* Permission maps */
    void        *iopm;
    uint64_t    iopm_pa;
    void        *msrpm;
    uint64_t    msrpm_pa;
    
    /* Hardware capabilities */
    uint8_t     svm_revision;
    uint32_t    nasid;
    uint32_t    features;
    
    /* Feature flags */
    bool        has_npt;
    bool        has_nrip;
    bool        has_vmcb_clean;
    bool        has_flush_asid;
    bool        has_decode_assists;
    bool        has_pause_filter;
    bool        has_avic;
    bool        has_vgif;
    bool        has_vnmi;
    
    /* ASID allocation */
    uint32_t    next_asid;
    
    /* Statistics */
    uint64_t    vmrun_count;
    uint64_t    vmexit_count;
} svm_state_t;

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/* svm_init.c */
int svm_init(void);
void svm_shutdown(void);
bool svm_is_enabled(void);
const svm_state_t *svm_get_state(void);

/* vmcb.c */
svm_vcpu_t *svm_vcpu_create(void);
void svm_vcpu_destroy(svm_vcpu_t *vcpu);
void vmcb_init(svm_vcpu_t *vcpu);
void vmcb_setup_real_mode(svm_vcpu_t *vcpu);
void vmcb_setup_long_mode(svm_vcpu_t *vcpu, uint64_t entry_rip,
                          uint64_t entry_rsp, uint64_t cr3);
void vmcb_dump(svm_vcpu_t *vcpu);

/* svm_ops.c */
uint64_t svm_vmrun(svm_vcpu_t *vcpu);
void svm_inject_exception(svm_vcpu_t *vcpu, uint8_t vector);
void svm_inject_exception_ec(svm_vcpu_t *vcpu, uint8_t vector, uint32_t error_code);
void svm_inject_interrupt(svm_vcpu_t *vcpu, uint8_t vector);
int svm_run_test(void);

/* vmexit_svm.c */
int svm_handle_exit(svm_vcpu_t *vcpu);
const char *svm_exit_code_name(uint64_t exit_code);

#endif /* !QUANTAVIRT_BOOT_SVM_H */

/*
 * Function declarations needed when boot/svm.h is already included.
 * svm_vcpu_t is defined in boot/svm.h in that case.
 */
#ifdef QUANTAVIRT_BOOT_SVM_H
void vmcb_init(svm_vcpu_t *vcpu);
void vmcb_setup_real_mode(svm_vcpu_t *vcpu);
void vmcb_setup_long_mode(svm_vcpu_t *vcpu, uint64_t entry_rip,
                          uint64_t entry_rsp, uint64_t cr3);
void vmcb_dump(svm_vcpu_t *vcpu);
#endif

#endif /* QUANTAVIRT_SVM_VMCB_H */
