/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Interrupt Virtualization
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * Virtual interrupt delivery and handling for VMX guests.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/mm.h>
#include <quantavirt/irq.h>
#include <quantavirt/sync.h>
#include <quantavirt/debug.h>
#include "vmcs_fields.h"

extern void vmx_queue_interrupt(struct vcpu *vcpu, uint32_t vector);
extern void vmx_queue_nmi(struct vcpu *vcpu);
extern bool vmx_event_blocked(struct vcpu *vcpu);

/* Pending interrupt queue per vCPU */
#define MAX_PENDING_INTERRUPTS  256

struct interrupt_queue {
    spinlock_t lock;
    uint8_t vectors[MAX_PENDING_INTERRUPTS];
    uint32_t head;
    uint32_t tail;
    uint32_t count;
};

/* Initialize interrupt queue for vCPU */
int vmx_interrupt_queue_init(struct vcpu *vcpu)
{
    struct interrupt_queue *queue;
    
    queue = kzalloc(sizeof(*queue));
    if (!queue)
        return -ENOMEM;
    
    spin_lock_init(&queue->lock);
    vcpu->vmx.interrupt_queue = queue;
    
    return 0;
}

/* Cleanup interrupt queue */
void vmx_interrupt_queue_cleanup(struct vcpu *vcpu)
{
    kfree(vcpu->vmx.interrupt_queue);
    vcpu->vmx.interrupt_queue = NULL;
}

/* Queue interrupt for delivery */
int vmx_queue_pending_interrupt(struct vcpu *vcpu, uint8_t vector)
{
    struct interrupt_queue *queue = vcpu->vmx.interrupt_queue;
    unsigned long flags;
    
    if (!queue)
        return -EINVAL;
    
    spin_lock_irqsave(&queue->lock, flags);
    
    if (queue->count >= MAX_PENDING_INTERRUPTS) {
        spin_unlock_irqrestore(&queue->lock, flags);
        pr_warn("Interrupt queue full for vCPU %u\n", vcpu->vcpu_id);
        return -ENOSPC;
    }
    
    queue->vectors[queue->tail] = vector;
    queue->tail = (queue->tail + 1) % MAX_PENDING_INTERRUPTS;
    queue->count++;
    
    spin_unlock_irqrestore(&queue->lock, flags);
    
    /* Kick vCPU to deliver interrupt */
    vcpu_kick(vcpu);
    
    return 0;
}

/* Get next pending interrupt */
static int get_pending_interrupt(struct vcpu *vcpu, uint8_t *vector)
{
    struct interrupt_queue *queue = vcpu->vmx.interrupt_queue;
    unsigned long flags;
    
    if (!queue)
        return -EINVAL;
    
    spin_lock_irqsave(&queue->lock, flags);
    
    if (queue->count == 0) {
        spin_unlock_irqrestore(&queue->lock, flags);
        return -ENOENT;
    }
    
    *vector = queue->vectors[queue->head];
    queue->head = (queue->head + 1) % MAX_PENDING_INTERRUPTS;
    queue->count--;
    
    spin_unlock_irqrestore(&queue->lock, flags);
    
    return 0;
}

/* Inject pending interrupts before VM entry */
int vmx_inject_pending_interrupts(struct vcpu *vcpu)
{
    uint8_t vector;
    uint64_t rflags;
    uint32_t intr_state;
    
    /* Check if interrupts are enabled in guest */
    rflags = vmcs_readl(VMCS_GUEST_RFLAGS);
    if (!(rflags & X86_EFLAGS_IF))
        return 0;  /* Interrupts disabled */
    
    /* Check interruptibility state */
    intr_state = vmcs_read32(VMCS_GUEST_INTERRUPTIBILITY_STATE);
    if (intr_state & (GUEST_INTR_STATE_STI | GUEST_INTR_STATE_MOV_SS))
        return 0;  /* Blocked by STI or MOV SS */
    
    /* Get next pending interrupt */
    if (get_pending_interrupt(vcpu, &vector) < 0)
        return 0;  /* No pending interrupts */
    
    /* Queue for injection */
    vmx_queue_interrupt(vcpu, vector);
    
    pr_debug("Injecting interrupt %u to vCPU %u\n", vector, vcpu->vcpu_id);
    
    return 0;
}

/* Handle external interrupt VM exit */
int handle_external_interrupt(struct vcpu *vcpu)
{
    uint32_t intr_info;
    uint32_t vector;
    
    /* Read interrupt information */
    intr_info = vmcs_read32(VMCS_RO_VMEXIT_INTR_INFO);
    vector = intr_info & 0xFF;

    pr_debug("External interrupt: vector=%u\n", vector);
    (void)vector;
    
    /* Acknowledge interrupt and handle it in host */
    /* This is typically handled by the host's interrupt handler */
    
    return 0;
}

/* Handle interrupt window opening */
int handle_interrupt_window(struct vcpu *vcpu)
{
    uint32_t cpu_exec_ctrl;
    
    /* Clear interrupt-window exiting */
    cpu_exec_ctrl = vmcs_read32(VMCS_CTRL_CPU_EXEC);
    cpu_exec_ctrl &= ~CPU_BASED_INTR_WINDOW_EXITING;
    vmcs_write32(VMCS_CTRL_CPU_EXEC, cpu_exec_ctrl);
    
    /* Try to inject pending interrupts */
    vmx_inject_pending_interrupts(vcpu);
    
    return 0;
}

/* Enable interrupt window exiting */
void vmx_enable_interrupt_window(struct vcpu *vcpu)
{
    uint32_t cpu_exec_ctrl;
    
    cpu_exec_ctrl = vmcs_read32(VMCS_CTRL_CPU_EXEC);
    cpu_exec_ctrl |= CPU_BASED_INTR_WINDOW_EXITING;
    vmcs_write32(VMCS_CTRL_CPU_EXEC, cpu_exec_ctrl);
}

/* Disable interrupt window exiting */
void vmx_disable_interrupt_window(struct vcpu *vcpu)
{
    uint32_t cpu_exec_ctrl;
    
    cpu_exec_ctrl = vmcs_read32(VMCS_CTRL_CPU_EXEC);
    cpu_exec_ctrl &= ~CPU_BASED_INTR_WINDOW_EXITING;
    vmcs_write32(VMCS_CTRL_CPU_EXEC, cpu_exec_ctrl);
}

/* Handle NMI window opening */
int handle_nmi_window(struct vcpu *vcpu)
{
    uint32_t cpu_exec_ctrl;
    
    /* Clear NMI-window exiting */
    cpu_exec_ctrl = vmcs_read32(VMCS_CTRL_CPU_EXEC);
    cpu_exec_ctrl &= ~CPU_BASED_NMI_WINDOW_EXITING;
    vmcs_write32(VMCS_CTRL_CPU_EXEC, cpu_exec_ctrl);
    
    /* Inject pending NMI if any */
    if (vcpu->vmx.nmi_pending) {
        vmx_queue_nmi(vcpu);
        vcpu->vmx.nmi_pending = false;
    }
    
    return 0;
}

/* Queue NMI for delivery */
void vmx_inject_nmi(struct vcpu *vcpu)
{
    uint32_t intr_state;
    uint32_t cpu_exec_ctrl;
    
    /* Check if NMI is blocked */
    intr_state = vmcs_read32(VMCS_GUEST_INTERRUPTIBILITY_STATE);
    
    if (intr_state & GUEST_INTR_STATE_NMI) {
        /* NMI blocked, enable NMI window */
        vcpu->vmx.nmi_pending = true;
        
        cpu_exec_ctrl = vmcs_read32(VMCS_CTRL_CPU_EXEC);
        cpu_exec_ctrl |= CPU_BASED_NMI_WINDOW_EXITING;
        vmcs_write32(VMCS_CTRL_CPU_EXEC, cpu_exec_ctrl);
        
        return;
    }
    
    /* Inject NMI immediately */
    vmx_queue_nmi(vcpu);
}

/* Check if there are pending interrupts */
bool vmx_has_pending_interrupts(struct vcpu *vcpu)
{
    struct interrupt_queue *queue = vcpu->vmx.interrupt_queue;
    bool pending;
    unsigned long flags;
    
    if (!queue)
        return false;
    
    spin_lock_irqsave(&queue->lock, flags);
    pending = (queue->count > 0);
    spin_unlock_irqrestore(&queue->lock, flags);
    
    return pending;
}

/* Interrupt delivery callback from IRQ subsystem */
void vmx_deliver_interrupt(struct vcpu *vcpu, uint32_t vector)
{
    vmx_queue_pending_interrupt(vcpu, vector);
}
