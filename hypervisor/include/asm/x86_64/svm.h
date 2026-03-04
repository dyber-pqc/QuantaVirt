/* ===========================================================================
 * QuantaVirt Hypervisor - AMD SVM Types and Definitions
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AMD Secure Virtual Machine (SVM) structures, intercept definitions,
 * VMCB layout, and exit codes.
 * Reference: AMD64 APM Vol 2, Chapter 15.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ASM_X86_64_SVM_H
#define QUANTAVIRT_ASM_X86_64_SVM_H

#include <quantavirt/types.h>

/* ===========================================================================
 * SVM Intercept Bits
 * ===========================================================================
 */

/* intercept_misc1 (VMCB offset 0x00C) */
#define SVM_INTERCEPT_INTR          (1ULL << 0)
#define SVM_INTERCEPT_NMI           (1ULL << 1)
#define SVM_INTERCEPT_SMI           (1ULL << 2)
#define SVM_INTERCEPT_INIT          (1ULL << 3)
#define SVM_INTERCEPT_VINTR         (1ULL << 4)
#define SVM_INTERCEPT_CPUID         (1ULL << 18)
#define SVM_INTERCEPT_HLT           (1ULL << 24)
#define SVM_INTERCEPT_IOIO          (1ULL << 27)
#define SVM_INTERCEPT_MSR           (1ULL << 28)
#define SVM_INTERCEPT_SHUTDOWN      (1ULL << 31)

/* intercept_misc2 (VMCB offset 0x010) */
#define SVM_INTERCEPT_VMRUN         (1ULL << 0)
#define SVM_INTERCEPT_VMMCALL       (1ULL << 1)
#define SVM_INTERCEPT_VMLOAD        (1ULL << 2)
#define SVM_INTERCEPT_VMSAVE        (1ULL << 3)
#define SVM_INTERCEPT_STGI          (1ULL << 4)
#define SVM_INTERCEPT_CLGI          (1ULL << 5)
#define SVM_INTERCEPT_SKINIT        (1ULL << 6)

/* TLB control values */
#define SVM_TLB_CTRL_NONE           0
#define SVM_TLB_CTRL_FLUSH_ALL      1
#define SVM_TLB_CTRL_FLUSH_ASID     3
#define SVM_TLB_CTRL_FLUSH_NON_GLOBAL 7

/* VMCB clean bits */
#define VMCB_CLEAN_NONE             0x00000000
#define VMCB_CLEAN_I                (1 << 0)
#define VMCB_CLEAN_IOPM             (1 << 1)
#define VMCB_CLEAN_ASID             (1 << 2)
#define VMCB_CLEAN_TPR              (1 << 3)
#define VMCB_CLEAN_NP               (1 << 4)
#define VMCB_CLEAN_CR               (1 << 5)
#define VMCB_CLEAN_DR               (1 << 6)
#define VMCB_CLEAN_DT               (1 << 7)
#define VMCB_CLEAN_SEG              (1 << 8)
#define VMCB_CLEAN_CR2              (1 << 9)
#define VMCB_CLEAN_LBR              (1 << 10)
#define VMCB_CLEAN_AVIC             (1 << 11)
#define VMCB_CLEAN_ALL              0x00000FFF

/* Segment attribute constants */
#define SVM_SEG_ATTR_CODE64         0x029B
#define SVM_SEG_ATTR_DATA           0x0093
#define SVM_SEG_ATTR_TSS64          0x008B

/* SVM permission map sizes */
#define SVM_IOPM_SIZE               (3 * 4096)  /* 12 KB */
#define SVM_MSRPM_SIZE              (2 * 4096)  /* 8 KB */

/* ===========================================================================
 * SVM Exit Codes
 * ===========================================================================
 */

#define SVM_EXIT_CR0_READ           0x000
#define SVM_EXIT_CR3_READ           0x003
#define SVM_EXIT_CR4_READ           0x004
#define SVM_EXIT_CR8_READ           0x008
#define SVM_EXIT_CR0_WRITE          0x010
#define SVM_EXIT_CR3_WRITE          0x013
#define SVM_EXIT_CR4_WRITE          0x014
#define SVM_EXIT_CR8_WRITE          0x018
#define SVM_EXIT_EXCP_BASE          0x040
#define SVM_EXIT_INTR               0x060
#define SVM_EXIT_NMI                0x061
#define SVM_EXIT_SMI                0x062
#define SVM_EXIT_INIT               0x063
#define SVM_EXIT_VINTR              0x064
#define SVM_EXIT_CPUID              0x072
#define SVM_EXIT_HLT                0x078
#define SVM_EXIT_INVLPG             0x079
#define SVM_EXIT_IOIO               0x07B
#define SVM_EXIT_MSR                0x07C
#define SVM_EXIT_SHUTDOWN           0x07F
#define SVM_EXIT_VMRUN              0x080
#define SVM_EXIT_VMMCALL            0x081
#define SVM_EXIT_VMLOAD             0x082
#define SVM_EXIT_VMSAVE             0x083
#define SVM_EXIT_NPF                0x400
#define SVM_EXIT_AVIC_INCOMPLETE    0x401
#define SVM_EXIT_AVIC_NOACCEL       0x402
#define SVM_EXIT_INVALID            -1

/* ===========================================================================
 * VMCB Structures
 * ===========================================================================
 */

/* VMCB segment register */
typedef struct {
    uint16_t selector;
    uint16_t attrib;
    uint32_t limit;
    uint64_t base;
} __attribute__((packed)) vmcb_seg_t;

/* VMCB control area (offset 0x000 - 0x3FF) */
typedef struct {
    uint32_t intercept_cr;              /* 0x000 */
    uint32_t intercept_dr;              /* 0x004 */
    uint32_t intercept_exceptions;      /* 0x008 */
    uint32_t intercept_misc1;           /* 0x00C */
    uint32_t intercept_misc2;           /* 0x010 */
    uint8_t  reserved1[0x03C - 0x014];  /* 0x014 */
    uint16_t pause_filter_threshold;    /* 0x03C */
    uint16_t pause_filter_count;        /* 0x03E */
    uint64_t iopm_base_pa;             /* 0x040 */
    uint64_t msrpm_base_pa;            /* 0x048 */
    uint64_t tsc_offset;               /* 0x050 */
    uint32_t guest_asid;               /* 0x058 */
    uint32_t tlb_control;              /* 0x05C */
    uint64_t v_intr;                   /* 0x060 */
    uint64_t interrupt_shadow;         /* 0x068 */
    uint64_t exit_code;                /* 0x070 */
    uint64_t exit_info_1;              /* 0x078 */
    uint64_t exit_info_2;              /* 0x080 */
    uint64_t exit_int_info;            /* 0x088 */
    uint64_t np_enable;                /* 0x090 */
    uint64_t avic_vapic_bar;           /* 0x098 */
    uint64_t ghcb_gpa;                 /* 0x0A0 */
    uint64_t event_injection;          /* 0x0A8 */
    uint64_t n_cr3;                    /* 0x0B0 */
    uint64_t virt_ext;                 /* 0x0B8 */
    uint32_t vmcb_clean;               /* 0x0C0 */
    uint32_t reserved2;               /* 0x0C4 */
    uint64_t nrip;                     /* 0x0C8 */
    uint8_t  num_bytes_fetched;        /* 0x0D0 */
    uint8_t  guest_inst_bytes[15];     /* 0x0D1 */
    uint64_t avic_backing_page;        /* 0x0E0 */
    uint8_t  reserved3[0x0F0 - 0x0E8]; /* 0x0E8 */
    uint64_t avic_logical_table;       /* 0x0F0 */
    uint64_t avic_physical_table;      /* 0x0F8 */
    uint8_t  reserved4[0x108 - 0x100]; /* 0x100 */
    uint64_t vmsa_pa;                  /* 0x108 */
    uint8_t  reserved5[0x400 - 0x110]; /* 0x110 */
} __attribute__((packed)) vmcb_ctrl_t;

/* VMCB state save area (offset 0x400 - 0x67F) */
typedef struct {
    vmcb_seg_t es;                      /* 0x400 */
    vmcb_seg_t cs;                      /* 0x410 */
    vmcb_seg_t ss;                      /* 0x420 */
    vmcb_seg_t ds;                      /* 0x430 */
    vmcb_seg_t fs;                      /* 0x440 */
    vmcb_seg_t gs;                      /* 0x450 */
    vmcb_seg_t gdtr;                    /* 0x460 */
    vmcb_seg_t ldtr;                    /* 0x470 */
    vmcb_seg_t idtr;                    /* 0x480 */
    vmcb_seg_t tr;                      /* 0x490 */
    uint8_t    reserved1[0x4CB - 0x4A0];/* 0x4A0 */
    uint8_t    cpl;                     /* 0x4CB */
    uint32_t   reserved2;              /* 0x4CC */
    uint64_t   efer;                    /* 0x4D0 */
    uint8_t    reserved3[0x548 - 0x4D8];/* 0x4D8 */
    uint64_t   cr4;                     /* 0x548 */
    uint64_t   cr3;                     /* 0x550 */
    uint64_t   cr0;                     /* 0x558 */
    uint64_t   dr7;                     /* 0x560 */
    uint64_t   dr6;                     /* 0x568 */
    uint64_t   rflags;                  /* 0x570 */
    uint64_t   rip;                     /* 0x578 */
    uint8_t    reserved4[0x5D8 - 0x580];/* 0x580 */
    uint64_t   rsp;                     /* 0x5D8 */
    uint64_t   s_cet;                   /* 0x5E0 */
    uint64_t   ssp;                     /* 0x5E8 */
    uint64_t   isst_addr;              /* 0x5F0 */
    uint64_t   rax;                     /* 0x5F8 */
    uint64_t   star;                    /* 0x600 */
    uint64_t   lstar;                   /* 0x608 */
    uint64_t   cstar;                   /* 0x610 */
    uint64_t   sfmask;                  /* 0x618 */
    uint64_t   kernel_gs_base;          /* 0x620 */
    uint64_t   sysenter_cs;             /* 0x628 */
    uint64_t   sysenter_esp;            /* 0x630 */
    uint64_t   sysenter_eip;            /* 0x638 */
    uint64_t   cr2;                     /* 0x640 */
    uint8_t    reserved5[0x668 - 0x648];/* 0x648 */
    uint64_t   g_pat;                   /* 0x668 */
    uint64_t   dbgctl;                  /* 0x670 */
    uint64_t   br_from;                 /* 0x678 */
    uint64_t   br_to;                   /* 0x680 */
    uint64_t   last_excp_from;          /* 0x688 */
    uint64_t   last_excp_to;            /* 0x690 */
} __attribute__((packed)) vmcb_state_t;

/* Complete VMCB (4 KB, page-aligned) */
typedef struct {
    vmcb_ctrl_t  control;               /* 0x000 */
    vmcb_state_t state;                 /* 0x400 */
    uint8_t      padding[4096 - sizeof(vmcb_ctrl_t) - sizeof(vmcb_state_t)];
} __attribute__((packed, aligned(4096))) vmcb_t;

/* ===========================================================================
 * SVM vCPU Context
 * ===========================================================================
 */

typedef struct {
    vmcb_t      *vmcb;
    uint64_t    vmcb_pa;

    /* Guest GPRs not in VMCB (saved/restored by VMRUN/VMEXIT) */
    uint64_t    rbx, rcx, rdx;
    uint64_t    rsi, rdi, rbp;
    uint64_t    r8,  r9,  r10, r11;
    uint64_t    r12, r13, r14, r15;

    /* Management */
    uint32_t    vcpu_id;
    uint32_t    asid;
    bool        launched;
    bool        running;
    bool        event_pending;

    /* Statistics */
    uint64_t    exit_count;
    uint64_t    last_exit_code;
} svm_vcpu_t;

/* ===========================================================================
 * SVM Global State
 * ===========================================================================
 */

typedef struct {
    bool        initialized;
    bool        enabled;
    void        *host_save;
    uint64_t    host_save_pa;
    void        *iopm;
    uint64_t    iopm_pa;
    void        *msrpm;
    uint64_t    msrpm_pa;
    uint32_t    svm_revision;
    uint32_t    nasid;
    uint32_t    features;
    bool        has_npt;
    bool        has_nrip;
    bool        has_vmcb_clean;
    bool        has_flush_asid;
    bool        has_decode_assists;
    bool        has_pause_filter;
    bool        has_avic;
    bool        has_vgif;
    bool        has_vnmi;
    uint32_t    next_asid;
    uint64_t    vmrun_count;
    uint64_t    vmexit_count;
} svm_state_t;

/* ===========================================================================
 * SVM API
 * ===========================================================================
 */

int              svm_init(void);
void             svm_shutdown(void);
bool             svm_is_enabled(void);
const svm_state_t *svm_get_state(void);
svm_vcpu_t      *svm_vcpu_create(void);
void             svm_vcpu_destroy(svm_vcpu_t *vcpu);
void             vmcb_init(svm_vcpu_t *vcpu);
void             vmcb_setup_real_mode(svm_vcpu_t *vcpu);
void             vmcb_setup_long_mode(svm_vcpu_t *vcpu, uint64_t entry_rip,
                                      uint64_t entry_rsp, uint64_t cr3);
uint32_t         svm_alloc_asid(void);
void             svm_free_asid(uint32_t asid);
const char      *svm_exit_code_name(uint64_t exit_code);
void             svm_dump_state(void);
void             svm_dump_vcpu(svm_vcpu_t *vcpu);
void             vmcb_dump(svm_vcpu_t *vcpu);

#endif /* QUANTAVIRT_ASM_X86_64_SVM_H */
