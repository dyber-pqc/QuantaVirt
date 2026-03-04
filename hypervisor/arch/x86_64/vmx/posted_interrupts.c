/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Posted Interrupt Processing
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * Posted interrupts allow external interrupts to be delivered to guests
 * without causing VM exits, improving performance significantly.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include "vmcs_fields.h"

/* Forward declaration */
extern void apic_send_ipi(int cpu, uint8_t vector);

/* APIC register offsets (from apic.c) */
#define APIC_IRR    0x200

/* Virtual APIC page (mirrors definition from apic.c) */
struct vapic_page {
    uint32_t regs[1024];  /* APIC register space */
} __attribute__((aligned(4096)));

/* Posted interrupt descriptor (512 bits = 64 bytes) */
struct pi_desc {
    uint32_t pir[8];        /* Posted Interrupt Requests (256 bits) */
    uint32_t control;       /* Control field */
    uint32_t reserved[7];   /* Reserved */
} __attribute__((aligned(64)));

/* Posted interrupt control bits */
#define PI_CONTROL_ON           (1U << 0)   /* Outstanding Notification */
#define PI_CONTROL_SN           (1U << 1)   /* Suppress Notification */

/* Notification vectors */
#define POSTED_INTR_VECTOR          0xF0
#define POSTED_INTR_WAKEUP_VECTOR   0xF1

static bool posted_interrupts_supported = false;

/* Check if posted interrupts are supported */
bool vmx_posted_interrupts_supported(void)
{
    return posted_interrupts_supported;
}

/* Initialize posted interrupts subsystem */
int vmx_posted_interrupts_init(void)
{
    uint32_t pin_based_ctrl;
    
    /* Check if posted interrupts are available */
    pin_based_ctrl = vmcs_read32(VMCS_CTRL_PIN_EXEC);
    
    if (!(pin_based_ctrl & PIN_BASED_POSTED_INTR)) {
        pr_info("Posted interrupts not supported\n");
        return 0;
    }
    
    posted_interrupts_supported = true;
    pr_info("Posted interrupts enabled\n");
    
    return 0;
}

/* Initialize posted interrupt descriptor for vCPU */
int vmx_pi_desc_init(struct vcpu *vcpu)
{
    struct pi_desc *pi_desc;
    
    if (!posted_interrupts_supported)
        return 0;
    
    /* Allocate PI descriptor (identity-mapped, zeroed) */
    pi_desc = (struct pi_desc *)page_alloc();
    if (!pi_desc)
        return -ENOMEM;

    vcpu->vmx.pi_desc = pi_desc;

    /* Set notification vector */
    pi_desc->control = POSTED_INTR_VECTOR;

    /* Configure VMCS (identity-mapped: virt == phys) */
    vmcs_write64(VMCS_CTRL_POSTED_INTR_DESC_ADDR, (uint64_t)pi_desc);
    vmcs_write16(VMCS_CTRL_POSTED_INTR_NOTIF_VECTOR, POSTED_INTR_VECTOR);
    
    /* Enable posted interrupt processing */
    vmcs_write32(VMCS_CTRL_PIN_EXEC, 
                 vmcs_read32(VMCS_CTRL_PIN_EXEC) | PIN_BASED_POSTED_INTR);
    
    pr_debug("Posted interrupts initialized for vCPU %u\n", vcpu->vcpu_id);
    
    return 0;
}

/* Cleanup posted interrupt descriptor */
void vmx_pi_desc_cleanup(struct vcpu *vcpu)
{
    if (vcpu->vmx.pi_desc) {
        page_free(vcpu->vmx.pi_desc);
        vcpu->vmx.pi_desc = NULL;
    }
}

/* Post interrupt to vCPU */
int vmx_post_interrupt(struct vcpu *vcpu, uint8_t vector)
{
    struct pi_desc *pi_desc = vcpu->vmx.pi_desc;
    uint32_t old, new;
    int word, bit;
    
    if (!pi_desc)
        return -EINVAL;
    
    /* Set bit in PIR */
    word = vector / 32;
    bit = vector % 32;
    
    __sync_fetch_and_or(&pi_desc->pir[word], (1U << bit));
    
    /* Set outstanding notification */
    do {
        old = pi_desc->control;
        new = old | PI_CONTROL_ON;
    } while (__sync_val_compare_and_swap(&pi_desc->control, old, new) != old);
    
    /* Send notification if needed */
    if (!(old & PI_CONTROL_ON) && !(old & PI_CONTROL_SN)) {
        /* Send IPI to target vCPU */
        int target_cpu = vcpu->pcpu_id;
        
        if (target_cpu >= 0) {
            /* Send posted interrupt notification */
            apic_send_ipi(target_cpu, POSTED_INTR_VECTOR);
        }
    }
    
    pr_debug("Posted interrupt %u to vCPU %u\n", vector, vcpu->vcpu_id);
    
    return 0;
}

/* Handle posted interrupt notification */
void vmx_handle_posted_interrupt(void)
{
    /* Posted interrupt notification received */
    /* Hardware will automatically process PIR and update vIRR */
    
    pr_debug("Posted interrupt notification received\n");
}

/* Sync PIR to vIRR (for migration or suspend) */
void vmx_sync_pir_to_irr(struct vcpu *vcpu)
{
    struct pi_desc *pi_desc = vcpu->vmx.pi_desc;
    struct vapic_page *vapic = vcpu->lapic.apic_page;
    int i, bit;
    uint32_t pir_val;
    
    if (!pi_desc || !vapic)
        return;
    
    /* Copy PIR to IRR */
    for (i = 0; i < 8; i++) {
        pir_val = __sync_fetch_and_and(&pi_desc->pir[i], 0);
        
        if (pir_val) {
            for (bit = 0; bit < 32; bit++) {
                if (pir_val & (1U << bit)) {
                    int vector = i * 32 + bit;
                    int irr_word = vector / 32;
                    int irr_bit = vector % 32;
                    
                    /* Set in IRR */
                    vapic->regs[(APIC_IRR + irr_word * 0x10) / 4] |= (1U << irr_bit);
                }
            }
        }
    }
    
    /* Clear outstanding notification */
    __sync_fetch_and_and(&pi_desc->control, ~PI_CONTROL_ON);
}

/* Enable suppression of posted interrupt notifications */
void vmx_pi_set_sn(struct vcpu *vcpu)
{
    struct pi_desc *pi_desc = vcpu->vmx.pi_desc;
    
    if (pi_desc)
        __sync_fetch_and_or(&pi_desc->control, PI_CONTROL_SN);
}

/* Disable suppression of posted interrupt notifications */
void vmx_pi_clear_sn(struct vcpu *vcpu)
{
    struct pi_desc *pi_desc = vcpu->vmx.pi_desc;
    
    if (pi_desc)
        __sync_fetch_and_and(&pi_desc->control, ~PI_CONTROL_SN);
}

/* Check if there are posted interrupts pending */
bool vmx_pi_has_pending(struct vcpu *vcpu)
{
    struct pi_desc *pi_desc = vcpu->vmx.pi_desc;
    int i;
    
    if (!pi_desc)
        return false;
    
    /* Check PIR bitmap */
    for (i = 0; i < 8; i++) {
        if (pi_desc->pir[i])
            return true;
    }
    
    return false;
}

/* Update PI descriptor for vCPU migration */
void vmx_pi_update_cpu(struct vcpu *vcpu, int new_cpu)
{
    struct pi_desc *pi_desc = vcpu->vmx.pi_desc;
    
    if (!pi_desc)
        return;
    
    /* Suppress notifications during migration */
    vmx_pi_set_sn(vcpu);
    
    /* Sync PIR to IRR */
    vmx_sync_pir_to_irr(vcpu);
    
    /* Update notification destination */
    /* This would involve updating APIC routing */
    
    /* Re-enable notifications */
    vmx_pi_clear_sn(vcpu);
}
