/* ===========================================================================
 * QuantaVirt Hypervisor - Intel VMX Types and Definitions
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Intel Virtual Machine Extensions (VT-x): VMCS fields, capability MSRs,
 * VM exit reasons, and control structures.
 * Reference: Intel SDM Vol 3, Chapters 24-33.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ASM_X86_64_VMX_H
#define QUANTAVIRT_ASM_X86_64_VMX_H

#include <quantavirt/types.h>

/* ===========================================================================
 * VMCS Field Encodings
 * ===========================================================================
 */

/* 16-bit control fields */
#define VMCS_VPID                       0x00000000
#define VMCS_POSTED_INT_NOTIFY          0x00000002
#define VMCS_EPTP_INDEX                 0x00000004

/* 16-bit guest state */
#define VMCS_GUEST_ES_SEL               0x00000800
#define VMCS_GUEST_CS_SEL               0x00000802
#define VMCS_GUEST_SS_SEL               0x00000804
#define VMCS_GUEST_DS_SEL               0x00000806
#define VMCS_GUEST_FS_SEL               0x00000808
#define VMCS_GUEST_GS_SEL              0x0000080A
#define VMCS_GUEST_LDTR_SEL             0x0000080C
#define VMCS_GUEST_TR_SEL               0x0000080E

/* 64-bit control fields */
#define VMCS_IO_BITMAP_A                0x00002000
#define VMCS_IO_BITMAP_B                0x00002002
#define VMCS_MSR_BITMAP                 0x00002004
#define VMCS_EXIT_MSR_STORE_ADDR        0x00002006
#define VMCS_EXIT_MSR_LOAD_ADDR         0x00002008
#define VMCS_ENTRY_MSR_LOAD_ADDR        0x0000200A
#define VMCS_EXEC_VMCS_PTR              0x0000200C
#define VMCS_TSC_OFFSET                 0x00002010
#define VMCS_VIRTUAL_APIC_ADDR          0x00002012
#define VMCS_APIC_ACCESS_ADDR           0x00002014
#define VMCS_POSTED_INT_DESC            0x00002016
#define VMCS_EPTP                       0x0000201A
#define VMCS_XSS_EXIT_BITMAP            0x0000202C

/* 32-bit control fields */
#define VMCS_PIN_BASED_CTLS             0x00004000
#define VMCS_PROC_BASED_CTLS            0x00004002
#define VMCS_EXCEPTION_BITMAP           0x00004004
#define VMCS_PF_ERROR_CODE_MASK         0x00004006
#define VMCS_PF_ERROR_CODE_MATCH        0x00004008
#define VMCS_CR3_TARGET_COUNT           0x0000400A
#define VMCS_EXIT_CTLS                  0x0000400C
#define VMCS_EXIT_MSR_STORE_COUNT       0x0000400E
#define VMCS_EXIT_MSR_LOAD_COUNT        0x00004010
#define VMCS_ENTRY_CTLS                 0x00004012
#define VMCS_ENTRY_MSR_LOAD_COUNT       0x00004014
#define VMCS_ENTRY_INT_INFO             0x00004016
#define VMCS_ENTRY_EXCEPTION_ERROR      0x00004018
#define VMCS_ENTRY_INST_LEN             0x0000401A
#define VMCS_TPR_THRESHOLD              0x0000401C
#define VMCS_PROC_BASED_CTLS2           0x0000401E
#define VMCS_PLE_GAP                    0x00004020
#define VMCS_PLE_WINDOW                 0x00004022

/* 32-bit read-only fields */
#define VMCS_VM_INST_ERROR              0x00004400
#define VMCS_EXIT_REASON                0x00004402
#define VMCS_EXIT_INT_INFO              0x00004404
#define VMCS_EXIT_INT_ERROR_CODE        0x00004406
#define VMCS_IDT_VECTORING_INFO         0x00004408
#define VMCS_IDT_VECTORING_ERROR        0x0000440A
#define VMCS_EXIT_INST_LEN              0x0000440C
#define VMCS_EXIT_INST_INFO             0x0000440E

/* Natural-width guest state */
#define VMCS_GUEST_CR0                  0x00006800
#define VMCS_GUEST_CR3                  0x00006802
#define VMCS_GUEST_CR4                  0x00006804
#define VMCS_GUEST_ES_BASE              0x00006806
#define VMCS_GUEST_CS_BASE              0x00006808
#define VMCS_GUEST_SS_BASE              0x0000680A
#define VMCS_GUEST_DS_BASE              0x0000680C
#define VMCS_GUEST_FS_BASE              0x0000680E
#define VMCS_GUEST_GS_BASE              0x00006810
#define VMCS_GUEST_LDTR_BASE            0x00006812
#define VMCS_GUEST_TR_BASE              0x00006814
#define VMCS_GUEST_GDTR_BASE            0x00006816
#define VMCS_GUEST_IDTR_BASE            0x00006818
#define VMCS_GUEST_DR7                  0x0000681A
#define VMCS_GUEST_RSP                  0x0000681C
#define VMCS_GUEST_RIP                  0x0000681E
#define VMCS_GUEST_RFLAGS               0x00006820
#define VMCS_GUEST_PENDING_DBG          0x00006822
#define VMCS_GUEST_SYSENTER_ESP         0x00006824
#define VMCS_GUEST_SYSENTER_EIP         0x00006826

/* Natural-width host state */
#define VMCS_HOST_CR0                   0x00006C00
#define VMCS_HOST_CR3                   0x00006C02
#define VMCS_HOST_CR4                   0x00006C04
#define VMCS_HOST_RSP                   0x00006C14
#define VMCS_HOST_RIP                   0x00006C16

/* 64-bit guest state */
#define VMCS_GUEST_IA32_EFER            0x00002806
#define VMCS_GUEST_IA32_PAT             0x00002804

/* ===========================================================================
 * VM Exit Reasons
 * ===========================================================================
 */

#define VMX_EXIT_EXCEPTION_NMI          0
#define VMX_EXIT_EXTERNAL_INT           1
#define VMX_EXIT_TRIPLE_FAULT           2
#define VMX_EXIT_INIT_SIGNAL            3
#define VMX_EXIT_SIPI                   4
#define VMX_EXIT_IO_SMI                 5
#define VMX_EXIT_OTHER_SMI              6
#define VMX_EXIT_INT_WINDOW             7
#define VMX_EXIT_NMI_WINDOW             8
#define VMX_EXIT_TASK_SWITCH            9
#define VMX_EXIT_CPUID                  10
#define VMX_EXIT_GETSEC                 11
#define VMX_EXIT_HLT                    12
#define VMX_EXIT_INVD                   13
#define VMX_EXIT_INVLPG                 14
#define VMX_EXIT_RDPMC                  15
#define VMX_EXIT_RDTSC                  16
#define VMX_EXIT_RSM                    17
#define VMX_EXIT_VMCALL                 18
#define VMX_EXIT_VMCLEAR                19
#define VMX_EXIT_VMLAUNCH               20
#define VMX_EXIT_VMPTRLD                21
#define VMX_EXIT_VMPTRST                22
#define VMX_EXIT_VMREAD                 23
#define VMX_EXIT_VMRESUME               24
#define VMX_EXIT_VMWRITE                25
#define VMX_EXIT_VMXOFF                 26
#define VMX_EXIT_VMXON                  27
#define VMX_EXIT_CR_ACCESS              28
#define VMX_EXIT_DR_ACCESS              29
#define VMX_EXIT_IO_INST                30
#define VMX_EXIT_RDMSR                  31
#define VMX_EXIT_WRMSR                  32
#define VMX_EXIT_INVALID_GUEST_STATE    33
#define VMX_EXIT_MSR_LOADING            34
#define VMX_EXIT_MWAIT                  36
#define VMX_EXIT_MONITOR_TRAP           37
#define VMX_EXIT_MONITOR                39
#define VMX_EXIT_PAUSE                  40
#define VMX_EXIT_MCE_DURING_ENTRY       41
#define VMX_EXIT_TPR_BELOW_THRESHOLD    43
#define VMX_EXIT_APIC_ACCESS            44
#define VMX_EXIT_VIRTUALIZED_EOI        45
#define VMX_EXIT_GDTR_IDTR_ACCESS       46
#define VMX_EXIT_LDTR_TR_ACCESS         47
#define VMX_EXIT_EPT_VIOLATION          48
#define VMX_EXIT_EPT_MISCONFIG          49
#define VMX_EXIT_INVEPT                 50
#define VMX_EXIT_RDTSCP                 51
#define VMX_EXIT_PREEMPTION_TIMER       52
#define VMX_EXIT_INVVPID                53
#define VMX_EXIT_WBINVD                 54
#define VMX_EXIT_XSETBV                 55
#define VMX_EXIT_APIC_WRITE             56
#define VMX_EXIT_RDRAND                 57
#define VMX_EXIT_INVPCID                58
#define VMX_EXIT_VMFUNC                 59
#define VMX_EXIT_ENCLS                  60
#define VMX_EXIT_RDSEED                 61
#define VMX_EXIT_PML_FULL               62
#define VMX_EXIT_XSAVES                 63
#define VMX_EXIT_XRSTORS                64

/* ===========================================================================
 * VMX vCPU State
 * ===========================================================================
 */

typedef struct {
    void        *vmcs_region;       /* VMCS region (4 KB, page-aligned) */
    uint64_t    vmcs_pa;            /* Physical address of VMCS */
    uint32_t    vmcs_revision;      /* VMCS revision identifier */

    /* Guest GPRs (not stored in VMCS) */
    uint64_t    rax, rbx, rcx, rdx;
    uint64_t    rsi, rdi, rbp;
    uint64_t    r8,  r9,  r10, r11;
    uint64_t    r12, r13, r14, r15;

    /* Management */
    uint32_t    vcpu_id;
    uint16_t    vpid;
    bool        launched;
    bool        running;

    /* Statistics */
    uint64_t    exit_count;
    uint32_t    last_exit_reason;
} vmx_vcpu_t;

/* ===========================================================================
 * VMX API
 * ===========================================================================
 */

int          vmx_init(void);
void         vmx_shutdown(void);
bool         vmx_is_enabled(void);
vmx_vcpu_t  *vmx_vcpu_create(void);
void         vmx_vcpu_destroy(vmx_vcpu_t *vcpu);

/* VMCS access */
uint64_t     vmcs_read(uint32_t field);
void         vmcs_write(uint32_t field, uint64_t value);
int          vmcs_clear(uint64_t vmcs_pa);
int          vmcs_load(uint64_t vmcs_pa);

/* VM entry/exit */
int          vmx_vmlaunch(void);
int          vmx_vmresume(void);

const char  *vmx_exit_reason_name(uint32_t reason);

#endif /* QUANTAVIRT_ASM_X86_64_VMX_H */
