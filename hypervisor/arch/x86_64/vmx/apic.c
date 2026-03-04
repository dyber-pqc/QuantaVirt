/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - APIC Virtualization
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * Local APIC virtualization for VMX guests.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include "vmcs_fields.h"

/* APIC registers (offsets from base) */
#define APIC_ID         0x20
#define APIC_LVR        0x30
#define APIC_TASKPRI    0x80
#define APIC_EOI        0xB0
#define APIC_LDR        0xD0
#define APIC_DFR        0xE0
#define APIC_SPIV       0xF0
#define APIC_ISR        0x100
#define APIC_TMR        0x180
#define APIC_IRR        0x200
#define APIC_ESR        0x280
#define APIC_ICR        0x300
#define APIC_ICR2       0x310
#define APIC_LVTT       0x320
#define APIC_LVTTHMR    0x330
#define APIC_LVTPC      0x340
#define APIC_LVT0       0x350
#define APIC_LVT1       0x360
#define APIC_LVTERR     0x370
#define APIC_TMICT      0x380
#define APIC_TMCCT      0x390
#define APIC_TDCR       0x3E0

/* APIC base MSR */
#define APIC_BASE_MSR           0x1B
#define APIC_BASE_ENABLE        (1ULL << 11)
#define APIC_BASE_X2APIC        (1ULL << 10)
#define APIC_BASE_BSP           (1ULL << 8)
#define APIC_BASE_ADDR_MASK     0xFFFFF000ULL

/* Default APIC base address */
#define APIC_DEFAULT_BASE       0xFEE00000ULL

/* Virtual APIC page (4KB) */
struct vapic_page {
    uint32_t regs[1024];  /* APIC register space */
} __attribute__((aligned(4096)));

/* Initialize virtual APIC for vCPU */
int vmx_apic_init(struct vcpu *vcpu)
{
    struct vapic_page *vapic;
    uint64_t apic_base;

    /* Allocate virtual APIC page (zeroed, identity-mapped) */
    vapic = (struct vapic_page *)page_alloc();
    if (!vapic)
        return -ENOMEM;

    vcpu->lapic.apic_page = vapic;
    
    /* Set APIC ID */
    vcpu->lapic.apic_id = vcpu->vcpu_id;
    vapic->regs[APIC_ID / 4] = vcpu->lapic.apic_id << 24;
    
    /* Set version register (version 0x14, 6 LVT entries) */
    vapic->regs[APIC_LVR / 4] = 0x50014;
    
    /* Set spurious interrupt vector (initially disabled) */
    vapic->regs[APIC_SPIV / 4] = 0xFF;
    
    /* Set default APIC base */
    apic_base = APIC_DEFAULT_BASE | APIC_BASE_ENABLE;
    if (vcpu->vcpu_id == 0)
        apic_base |= APIC_BASE_BSP;
    
    vcpu->lapic.apic_base = apic_base;
    
    /* Configure VMCS for APIC virtualization (identity-mapped: virt == phys) */
    vmcs_write64(VMCS_CTRL_VIRTUAL_APIC_ADDR, (uint64_t)vapic);
    vmcs_write64(VMCS_CTRL_APIC_ACCESS_ADDR, apic_base);
    
    pr_debug("Virtual APIC initialized for vCPU %u (ID=%u)\n",
             vcpu->vcpu_id, vcpu->lapic.apic_id);
    
    return 0;
}

/* Cleanup virtual APIC */
void vmx_apic_cleanup(struct vcpu *vcpu)
{
    if (vcpu->lapic.apic_page) {
        page_free(vcpu->lapic.apic_page);
        vcpu->lapic.apic_page = NULL;
    }
}

/* Read APIC register */
static uint32_t apic_read_reg(struct vcpu *vcpu, uint32_t offset)
{
    struct vapic_page *vapic = vcpu->lapic.apic_page;
    
    if (!vapic || offset >= 0x400)
        return 0;
    
    return vapic->regs[offset / 4];
}

/* Write APIC register */
static void apic_write_reg(struct vcpu *vcpu, uint32_t offset, uint32_t value)
{
    struct vapic_page *vapic = vcpu->lapic.apic_page;
    
    if (!vapic || offset >= 0x400)
        return;
    
    vapic->regs[offset / 4] = value;
}

/* Handle APIC access VM exit */
int handle_apic_access(struct vcpu *vcpu)
{
    uint64_t qual = vcpu->exit.qualification;
    uint32_t offset = qual & 0xFFF;
    uint32_t access_type = (qual >> 12) & 0xF;
    uint32_t value;
    
    pr_debug("APIC access: offset=0x%x type=%u\n", offset, access_type);
    
    if (access_type == 0) {
        /* Linear read */
        value = apic_read_reg(vcpu, offset);
        /* Store in guest RAX */
        vcpu->regs.rax = value;
    } else if (access_type == 1) {
        /* Linear write */
        value = vcpu->regs.rax;
        
        /* Handle special registers */
        switch (offset) {
        case APIC_EOI:
            /* End of Interrupt */
            pr_debug("APIC EOI\n");
            /* Clear highest priority ISR bit */
            /* TODO: Implement ISR clearing */
            break;
            
        case APIC_ICR:
            /* Interrupt Command Register */
            pr_debug("APIC ICR write: 0x%x\n", value);
            /* TODO: Implement IPI delivery */
            break;
            
        case APIC_SPIV:
            /* Spurious Interrupt Vector */
            apic_write_reg(vcpu, offset, value);
            
            if (value & 0x100) {
                /* APIC enabled */
                pr_debug("APIC enabled\n");
            } else {
                /* APIC disabled */
                pr_debug("APIC disabled\n");
            }
            break;
            
        default:
            apic_write_reg(vcpu, offset, value);
            break;
        }
    }
    
    return 0;
}

/* Handle APIC write VM exit */
int handle_apic_write(struct vcpu *vcpu)
{
    uint64_t qual = vcpu->exit.qualification;
    uint32_t offset = qual & 0xFFF;
    
    pr_debug("APIC write: offset=0x%x\n", offset);
    
    /* Virtual APIC write already completed by hardware */
    /* Just handle special cases */
    
    switch (offset) {
    case APIC_EOI:
        /* EOI virtualization */
        pr_debug("Virtual EOI\n");
        break;
        
    case APIC_TASKPRI:
        /* TPR virtualization */
        pr_debug("Virtual TPR write\n");
        break;
    }
    
    return 0;
}

/* Enable APIC access virtualization */
void vmx_enable_apic_virtualization(struct vcpu *vcpu)
{
    uint32_t cpu_exec_ctrl2;
    
    /* Enable APIC-register virtualization and virtual-interrupt delivery */
    cpu_exec_ctrl2 = vmcs_read32(VMCS_CTRL_CPU_EXEC2);
    cpu_exec_ctrl2 |= CPU_BASED2_VIRT_APIC_ACCESSES;
    cpu_exec_ctrl2 |= CPU_BASED2_APIC_REG_VIRT;
    vmcs_write32(VMCS_CTRL_CPU_EXEC2, cpu_exec_ctrl2);
}

/* Set TPR threshold for interrupt delivery */
void vmx_set_tpr_threshold(struct vcpu *vcpu, uint8_t threshold)
{
    vmcs_write32(VMCS_CTRL_TPR_THRESHOLD, threshold);
}

/* Get virtual TPR */
uint8_t vmx_get_virtual_tpr(struct vcpu *vcpu)
{
    return apic_read_reg(vcpu, APIC_TASKPRI) >> 4;
}

/* Set virtual TPR */
void vmx_set_virtual_tpr(struct vcpu *vcpu, uint8_t tpr)
{
    apic_write_reg(vcpu, APIC_TASKPRI, tpr << 4);
}
