/* ===========================================================================
 * QuantaVirt Hypervisor - Intel VMX VMCS Management
 * File: hypervisor/arch/x86_64/vmx/vmcs.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VMCS (Virtual Machine Control Structure) management for QuantaVirt.
 *
 * This module handles:
 *   - vCPU creation and destruction
 *   - VMCS initialization and field setup
 *   - Guest state configuration (real mode, protected mode, long mode)
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 3C: System Programming Guide, Part 3
 *            Chapter 24: Virtual Machine Control Structures
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#include <boot/vmx.h>
#include <boot/vmx_nested.h>
#include <boot/cpu.h>
#include <boot/mm.h>
#include <boot/page_alloc.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/gdt.h>
#include <boot/idt.h>
#include <boot/tss.h>

/* Forward declarations for heap allocator (defined in hypervisor/core/mm/) */
extern void *heap_alloc(size_t size);
extern void heap_free(void *ptr);

/* Forward declarations for CPU descriptor table helpers */
extern void *get_tss(void);
extern uint64_t get_gdt_base(void);
extern uint64_t get_idt_base(void);

/* ===========================================================================
 * External References
 * ===========================================================================
 */

extern const vmx_state_t *vmx_get_state(void);
extern const vmx_caps_t *vmx_get_caps(void);

/* Forward declaration for VM entry/exit handlers */
extern void vmx_guest_entry(void);
extern void vmx_vmexit_handler(void);

/* ===========================================================================
 * vCPU ID Allocation
 * ===========================================================================
 */

static uint32_t g_next_vcpu_id = 0;
static uint32_t g_next_vpid = 1;  /* VPID 0 is reserved */

/* ===========================================================================
 * vCPU Creation/Destruction
 * ===========================================================================
 */

/**
 * Create a new vCPU
 * 
 * Allocates VMCS region and initializes vCPU state structure.
 * 
 * @return Pointer to vCPU, or NULL on failure
 */
vmx_vcpu_t *vmx_vcpu_create(void)
{
    vmx_vcpu_t *vcpu;
    vmx_region_t *vmcs;
    uint64_t vmcs_pa;
    const vmx_state_t *vmx_state = vmx_get_state();
    const vmx_caps_t *caps = vmx_get_caps();
    int ret;
    
    if (!vmx_state->enabled) {
        kprintf("[VMCS] Error: VMX not enabled\n");
        return NULL;
    }
    
    /* Allocate vCPU structure */
    vcpu = (vmx_vcpu_t *)heap_alloc(sizeof(vmx_vcpu_t));
    if (!vcpu) {
        kprintf("[VMCS] Error: Failed to allocate vCPU structure\n");
        return NULL;
    }
    memset(vcpu, 0, sizeof(vmx_vcpu_t));
    
    /* Allocate VMCS region (page-aligned) */
    vmcs = (vmx_region_t *)page_alloc_zero();
    if (!vmcs) {
        kprintf("[VMCS] Error: Failed to allocate VMCS region\n");
        heap_free(vcpu);
        return NULL;
    }
    
    vmcs_pa = virt_to_phys(vmcs);
    
    /* Initialize VMCS with revision ID */
    vmcs->revision_id = caps->vmcs_revision;
    vmcs->abort_indicator = 0;
    
    /* Store in vCPU */
    vcpu->vmcs = vmcs;
    vcpu->vmcs_pa = vmcs_pa;
    vcpu->vcpu_id = g_next_vcpu_id++;
    vcpu->vpid = g_next_vpid++;
    vcpu->launched = false;
    vcpu->running = false;
    vcpu->pending_event = false;
    vcpu->exit_count = 0;
    vcpu->last_exit_reason = 0;
    
    kprintf("[VMCS] Created vCPU %u: VMCS VA=0x%lx PA=0x%lx VPID=%u\n",
            vcpu->vcpu_id, (uint64_t)vmcs, vmcs_pa, vcpu->vpid);
    
    /* Clear VMCS and make it current */
    ret = vmx_vmclear(vmcs_pa);
    if (ret != 0) {
        kprintf("[VMCS] Error: VMCLEAR failed\n");
        page_free(vmcs);
        heap_free(vcpu);
        return NULL;
    }
    
    ret = vmx_vmptrld(vmcs_pa);
    if (ret != 0) {
        kprintf("[VMCS] Error: VMPTRLD failed\n");
        page_free(vmcs);
        heap_free(vcpu);
        return NULL;
    }
    
    kprintf("[VMCS] VMCS cleared and loaded\n");
    
    return vcpu;
}

/**
 * Destroy a vCPU
 * 
 * Clears VMCS and frees all allocated resources.
 * 
 * @param vcpu vCPU to destroy
 */
void vmx_vcpu_destroy(vmx_vcpu_t *vcpu)
{
    /* security/side_channel: a later vCPU may reuse this address, so its
     * first VM entry must still issue IBPB */
    extern void mitigations_forget_guest(const void *guest);
    extern void guest_fpu_free(void *area);     /* boot/guest_fpu.h */

    if (!vcpu) {
        return;
    }

    mitigations_forget_guest(vcpu);
    nvmx_free(vcpu);                            /* nested VMX state, if any */
    guest_fpu_free(vcpu->fpu_area);
    vcpu->fpu_area = NULL;
    kprintf("[VMCS] Destroying vCPU %u\n", vcpu->vcpu_id);
    
    /* Clear VMCS before freeing */
    if (vcpu->vmcs) {
        vmx_vmclear(vcpu->vmcs_pa);
        page_free(vcpu->vmcs);
    }
    
    heap_free(vcpu);
}

/* ===========================================================================
 * VMCS Initialization
 * ===========================================================================
 */

/**
 * Initialize VMCS with default values
 * 
 * Sets up control fields, host state, and minimal guest state for real mode.
 * 
 * @param vcpu vCPU whose VMCS to initialize
 * @return 0 on success, negative error on failure
 */
int vmx_vmcs_init(vmx_vcpu_t *vcpu)
{
    const vmx_state_t *vmx_state = vmx_get_state();
    const vmx_caps_t *caps = vmx_get_caps();
    uint32_t pin_ctls, proc_ctls, proc_ctls2, exit_ctls, entry_ctls;
    uint64_t cr0, cr3, cr4;
    int ret;
    
    if (!vcpu || !vcpu->vmcs) {
        return -1;
    }
    
    kprintf("[VMCS] Initializing VMCS for vCPU %u...\n", vcpu->vcpu_id);
    
    /* Make sure this VMCS is current */
    ret = vmx_vmptrld(vcpu->vmcs_pa);
    if (ret != 0) {
        kprintf("[VMCS] Error: VMPTRLD failed\n");
        return -1;
    }
    
    /* ====================================
     * VM-Execution Control Fields
     * ==================================== */
    
    /* Pin-based controls */
    pin_ctls = 0;
    /* External interrupt exiting - handle interrupts in hypervisor */
    pin_ctls |= VMX_PIN_EXTERNAL_INTR;
    /* NMI exiting */
    pin_ctls |= VMX_PIN_NMI_EXITING;
    
    pin_ctls = vmx_adjust_controls(pin_ctls,
                                   caps->pin_based_ctls_0,
                                   caps->pin_based_ctls_1);
    vmx_vmwrite(VMCS_PIN_BASED_CTLS, pin_ctls);
    
    /* Primary processor-based controls */
    proc_ctls = 0;
    /* HLT exiting - handle HLT in hypervisor */
    proc_ctls |= VMX_PROC_HLT_EXITING;
    /* Use I/O bitmaps for port I/O */
    if (caps->proc_based_ctls_1 & VMX_PROC_USE_IO_BITMAPS) {
        proc_ctls |= VMX_PROC_USE_IO_BITMAPS;
    } else {
        /* Fall back to unconditional I/O exiting */
        proc_ctls |= VMX_PROC_UNCOND_IO_EXITING;
    }
    /* Use MSR bitmaps */
    if (caps->proc_based_ctls_1 & VMX_PROC_USE_MSR_BITMAPS) {
        proc_ctls |= VMX_PROC_USE_MSR_BITMAPS;
    }
    /* Enable secondary controls if available */
    if (caps->proc_based_ctls_1 & VMX_PROC_SECONDARY_CTLS) {
        proc_ctls |= VMX_PROC_SECONDARY_CTLS;
    }
    
    proc_ctls = vmx_adjust_controls(proc_ctls,
                                    caps->proc_based_ctls_0,
                                    caps->proc_based_ctls_1);
    vmx_vmwrite(VMCS_PROC_BASED_CTLS, proc_ctls);
    
    /* Secondary processor-based controls */
    if (proc_ctls & VMX_PROC_SECONDARY_CTLS) {
        proc_ctls2 = 0;
        /* Enable unrestricted guest if available (allows real mode) */
        if (caps->unrestricted_guest) {
            proc_ctls2 |= VMX_PROC2_UNRESTRICTED_GUEST;
        }
        /* Enable VPID if available */
        if (caps->vpid_supported) {
            proc_ctls2 |= VMX_PROC2_VPID;
        }
        /* Enable EPT if available */
        if (caps->ept_supported) {
            proc_ctls2 |= VMX_PROC2_EPT;
        }
        
        proc_ctls2 = vmx_adjust_controls(proc_ctls2,
                                         caps->proc_based_ctls2_0,
                                         caps->proc_based_ctls2_1);
        vmx_vmwrite(VMCS_PROC_BASED_CTLS2, proc_ctls2);
    }
    
    /* Exception bitmap - intercept specific exceptions */
    /* For now, intercept #UD (undefined opcode) for testing */
    vmx_vmwrite(VMCS_EXCEPTION_BITMAP, BIT(6));  /* #UD */
    
    /* Page fault error mask/match - don't use for now */
    vmx_vmwrite(VMCS_PAGE_FAULT_ERROR_MASK, 0);
    vmx_vmwrite(VMCS_PAGE_FAULT_ERROR_MATCH, 0);
    
    /* CR3 target count (for CR3-load exiting) */
    vmx_vmwrite(VMCS_CR3_TARGET_COUNT, 0);
    
    /* ====================================
     * VM-Exit Control Fields
     * ==================================== */
    
    exit_ctls = 0;
    /* 64-bit host mode */
    exit_ctls |= VMX_EXIT_HOST_ADDR_SPACE_SIZE;
    /* Save/load EFER for mode transitions */
    if (caps->exit_ctls_1 & VMX_EXIT_SAVE_EFER) {
        exit_ctls |= VMX_EXIT_SAVE_EFER;
    }
    if (caps->exit_ctls_1 & VMX_EXIT_LOAD_EFER) {
        exit_ctls |= VMX_EXIT_LOAD_EFER;
    }
    /* Acknowledge interrupt on exit */
    exit_ctls |= VMX_EXIT_ACK_INTR_ON_EXIT;
    /* Save the guest's DR7 and IA32_DEBUGCTL (VM exit then sets DR7 to
     * 0x400 and clears IA32_DEBUGCTL for the host); entry loads them back */
    exit_ctls |= VMX_EXIT_SAVE_DEBUG_CTLS;
    
    exit_ctls = vmx_adjust_controls(exit_ctls,
                                    caps->exit_ctls_0,
                                    caps->exit_ctls_1);
    vmx_vmwrite(VMCS_EXIT_CTLS, exit_ctls);
    
    /* MSR store/load counts */
    vmx_vmwrite(VMCS_EXIT_MSR_STORE_COUNT, 0);
    vmx_vmwrite(VMCS_EXIT_MSR_LOAD_COUNT, 0);
    
    /* ====================================
     * VM-Entry Control Fields
     * ==================================== */
    
    entry_ctls = VMX_ENTRY_LOAD_DEBUG_CTLS;
    /* Don't set IA-32e mode guest yet - will be set for long mode guests */
    if (caps->entry_ctls_1 & VMX_ENTRY_LOAD_EFER) {
        entry_ctls |= VMX_ENTRY_LOAD_EFER;
    }
    
    entry_ctls = vmx_adjust_controls(entry_ctls,
                                     caps->entry_ctls_0,
                                     caps->entry_ctls_1);
    vmx_vmwrite(VMCS_ENTRY_CTLS, entry_ctls);
    
    /* MSR load count */
    vmx_vmwrite(VMCS_ENTRY_MSR_LOAD_COUNT, 0);
    
    /* No event injection initially */
    vmx_vmwrite(VMCS_ENTRY_INTR_INFO, 0);
    
    /* ====================================
     * I/O and MSR Bitmaps
     * ==================================== */
    
    if (proc_ctls & VMX_PROC_USE_IO_BITMAPS) {
        vmx_vmwrite(VMCS_IO_BITMAP_A, vmx_state->io_bitmap_a_pa);
        vmx_vmwrite(VMCS_IO_BITMAP_B, vmx_state->io_bitmap_b_pa);
    }
    
    if (proc_ctls & VMX_PROC_USE_MSR_BITMAPS) {
        vmx_vmwrite(VMCS_MSR_BITMAP, vmx_state->msr_bitmap_pa);
    }
    
    /* VPID if enabled */
    if (proc_ctls2 & VMX_PROC2_VPID) {
        vmx_vmwrite(VMCS_VPID, vcpu->vpid);
    }
    
    /* ====================================
     * Host State Fields
     * ==================================== */
    
    /* Host CR0, CR3, CR4 */
    cr0 = read_cr0();
    cr3 = read_cr3();
    cr4 = read_cr4();
    
    vmx_vmwrite(VMCS_HOST_CR0, cr0);
    vmx_vmwrite(VMCS_HOST_CR3, cr3);
    vmx_vmwrite(VMCS_HOST_CR4, cr4);
    
    /* Host segment selectors */
    vmx_vmwrite(VMCS_HOST_CS_SELECTOR, GDT_KERNEL_CODE);
    vmx_vmwrite(VMCS_HOST_SS_SELECTOR, GDT_KERNEL_DATA);
    vmx_vmwrite(VMCS_HOST_DS_SELECTOR, GDT_KERNEL_DATA);
    vmx_vmwrite(VMCS_HOST_ES_SELECTOR, GDT_KERNEL_DATA);
    vmx_vmwrite(VMCS_HOST_FS_SELECTOR, 0);
    vmx_vmwrite(VMCS_HOST_GS_SELECTOR, 0);
    vmx_vmwrite(VMCS_HOST_TR_SELECTOR, GDT_TSS);
    
    /* Host FS/GS/TR base */
    vmx_vmwrite(VMCS_HOST_FS_BASE, 0);
    vmx_vmwrite(VMCS_HOST_GS_BASE, 0);
    vmx_vmwrite(VMCS_HOST_TR_BASE, (uint64_t)get_tss());
    
    /* Host GDTR/IDTR base */
    vmx_vmwrite(VMCS_HOST_GDTR_BASE, (uint64_t)get_gdt_base());
    vmx_vmwrite(VMCS_HOST_IDTR_BASE, (uint64_t)get_idt_base());
    
    /* Host SYSENTER MSRs */
    vmx_vmwrite(VMCS_HOST_SYSENTER_CS, 0);
    vmx_vmwrite(VMCS_HOST_SYSENTER_ESP, 0);
    vmx_vmwrite(VMCS_HOST_SYSENTER_EIP, 0);
    
    /* Host EFER */
    vmx_vmwrite(VMCS_HOST_EFER, rdmsr(MSR_EFER));
    
    /* Host RSP and RIP will be set at VM entry time */
    
    /* ====================================
     * Guest State Fields (Real Mode)
     * ==================================== */
    
    /* Start in real mode at address 0x0000:0x7C00 (typical boot) */
    vmx_vmwrite(VMCS_GUEST_CS_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_CS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_CS_LIMIT, 0xFFFF);
    vmx_vmwrite(VMCS_GUEST_CS_ACCESS_RIGHTS, 0x9B);  /* Present, code, read/exec */
    
    vmx_vmwrite(VMCS_GUEST_SS_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_SS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_SS_LIMIT, 0xFFFF);
    vmx_vmwrite(VMCS_GUEST_SS_ACCESS_RIGHTS, 0x93);  /* Present, data, read/write */
    
    vmx_vmwrite(VMCS_GUEST_DS_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_DS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFF);
    vmx_vmwrite(VMCS_GUEST_DS_ACCESS_RIGHTS, 0x93);
    
    vmx_vmwrite(VMCS_GUEST_ES_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_ES_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFF);
    vmx_vmwrite(VMCS_GUEST_ES_ACCESS_RIGHTS, 0x93);
    
    vmx_vmwrite(VMCS_GUEST_FS_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_FS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_FS_LIMIT, 0xFFFF);
    vmx_vmwrite(VMCS_GUEST_FS_ACCESS_RIGHTS, 0x93);
    
    vmx_vmwrite(VMCS_GUEST_GS_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_GS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_GS_LIMIT, 0xFFFF);
    vmx_vmwrite(VMCS_GUEST_GS_ACCESS_RIGHTS, 0x93);
    
    /* LDTR - unusable */
    vmx_vmwrite(VMCS_GUEST_LDTR_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_LDTR_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_LDTR_LIMIT, 0xFFFF);
    vmx_vmwrite(VMCS_GUEST_LDTR_ACCESS_RIGHTS, VMX_SEG_AR_UNUSABLE);
    
    /* TR - 16-bit busy TSS */
    vmx_vmwrite(VMCS_GUEST_TR_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_TR_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_TR_LIMIT, 0xFFFF);
    vmx_vmwrite(VMCS_GUEST_TR_ACCESS_RIGHTS, 0x8B);  /* Present, 32-bit TSS busy */
    
    /* GDTR/IDTR */
    vmx_vmwrite(VMCS_GUEST_GDTR_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_GDTR_LIMIT, 0xFFFF);
    vmx_vmwrite(VMCS_GUEST_IDTR_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, 0xFFFF);
    
    /* Guest CR0 - real mode: PE=0, PG=0 */
    /* Note: If unrestricted guest is not supported, we need PE=1 */
    if (caps->unrestricted_guest) {
        vmx_vmwrite(VMCS_GUEST_CR0, caps->cr0_fixed0 & ~(CR0_PE | CR0_PG));
    } else {
        /* Without unrestricted guest, we need protected mode */
        vmx_vmwrite(VMCS_GUEST_CR0, caps->cr0_fixed0 | CR0_PE);
    }
    
    /* Guest CR3, CR4 */
    vmx_vmwrite(VMCS_GUEST_CR3, 0);
    vmx_vmwrite(VMCS_GUEST_CR4, caps->cr4_fixed0);
    
    /* CR0/CR4 read shadows */
    vmx_vmwrite(VMCS_CR0_READ_SHADOW, 0);
    vmx_vmwrite(VMCS_CR4_READ_SHADOW, 0);
    
    /* CR0/CR4 guest/host masks - intercept all CR0/CR4 writes */
    vmx_vmwrite(VMCS_CR0_GUEST_HOST_MASK, ~0ULL);
    vmx_vmwrite(VMCS_CR4_GUEST_HOST_MASK, ~0ULL);
    
    /* Guest DR7 and IA32_DEBUGCTL: their reset values */
    vmx_vmwrite(VMCS_GUEST_DR7, 0x400);
    vmx_vmwrite(VMCS_GUEST_DEBUGCTL, 0);
    
    /* Guest RSP, RIP, RFLAGS */
    vmx_vmwrite(VMCS_GUEST_RSP, 0x7C00);  /* Stack below code */
    vmx_vmwrite(VMCS_GUEST_RIP, 0x7C00);  /* Entry point */
    vmx_vmwrite(VMCS_GUEST_RFLAGS, 0x2);  /* Reserved bit 1 set */
    
    /* Guest activity state: Active */
    vmx_vmwrite(VMCS_GUEST_ACTIVITY_STATE, VMX_GUEST_ACTIVITY_ACTIVE);
    
    /* Guest interruptibility: none */
    vmx_vmwrite(VMCS_GUEST_INTERRUPTIBILITY, 0);
    
    /* Guest pending debug exceptions */
    vmx_vmwrite(VMCS_GUEST_PENDING_DBG_EXCPS, 0);
    
    /* VMCS link pointer: invalid */
    vmx_vmwrite(VMCS_VMCS_LINK_PTR, ~0ULL);
    
    /* Guest EFER */
    vmx_vmwrite(VMCS_GUEST_EFER, 0);
    
    /* Guest SYSENTER MSRs */
    vmx_vmwrite(VMCS_GUEST_SYSENTER_CS, 0);
    vmx_vmwrite(VMCS_GUEST_SYSENTER_ESP, 0);
    vmx_vmwrite(VMCS_GUEST_SYSENTER_EIP, 0);
    
    kprintf("[VMCS] VMCS initialized for real mode guest\n");
    
    return 0;
}

/* ===========================================================================
 * Long Mode Guest Setup
 * ===========================================================================
 */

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
                              uint64_t entry_rsp, uint64_t cr3)
{
    const vmx_caps_t *caps = vmx_get_caps();
    uint32_t entry_ctls;
    uint64_t guest_efer;
    
    if (!vcpu) {
        return -1;
    }
    
    kprintf("[VMCS] Configuring vCPU %u for 64-bit long mode\n", vcpu->vcpu_id);
    kprintf("[VMCS]   RIP=0x%lx RSP=0x%lx CR3=0x%lx\n", 
            entry_rip, entry_rsp, cr3);
    
    /* Make this VMCS current */
    vmx_vmptrld(vcpu->vmcs_pa);
    
    /* Update entry controls for IA-32e mode guest */
    vmx_vmread(VMCS_ENTRY_CTLS, (uint64_t *)&entry_ctls);
    entry_ctls |= VMX_ENTRY_IA32E_MODE;
    entry_ctls = vmx_adjust_controls(entry_ctls,
                                     caps->entry_ctls_0,
                                     caps->entry_ctls_1);
    vmx_vmwrite(VMCS_ENTRY_CTLS, entry_ctls);
    
    /* Guest CR0: Protected mode + Paging enabled */
    vmx_vmwrite(VMCS_GUEST_CR0, caps->cr0_fixed0 | CR0_PE | CR0_PG);
    
    /* Guest CR3: Page table root */
    vmx_vmwrite(VMCS_GUEST_CR3, cr3);
    
    /* Guest CR4: PAE required for long mode */
    vmx_vmwrite(VMCS_GUEST_CR4, (caps->cr4_fixed0 | CR4_PAE) & ~CR4_VMXE);
    
    /* Guest EFER: LME + LMA enabled */
    guest_efer = EFER_LME | EFER_LMA | EFER_SCE;
    vmx_vmwrite(VMCS_GUEST_EFER, guest_efer);
    
    /* Guest CS: 64-bit code segment */
    vmx_vmwrite(VMCS_GUEST_CS_SELECTOR, 0x08);  /* GDT entry 1 */
    vmx_vmwrite(VMCS_GUEST_CS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_CS_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_CS_ACCESS_RIGHTS, VMX_SEG_AR_CODE64);
    
    /* Guest SS: 64-bit data segment */
    vmx_vmwrite(VMCS_GUEST_SS_SELECTOR, 0x10);  /* GDT entry 2 */
    vmx_vmwrite(VMCS_GUEST_SS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_SS_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_SS_ACCESS_RIGHTS, VMX_SEG_AR_DATA);
    
    /* Guest DS/ES/FS/GS */
    vmx_vmwrite(VMCS_GUEST_DS_SELECTOR, 0x10);
    vmx_vmwrite(VMCS_GUEST_DS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_DS_ACCESS_RIGHTS, VMX_SEG_AR_DATA);
    
    vmx_vmwrite(VMCS_GUEST_ES_SELECTOR, 0x10);
    vmx_vmwrite(VMCS_GUEST_ES_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_ES_ACCESS_RIGHTS, VMX_SEG_AR_DATA);
    
    vmx_vmwrite(VMCS_GUEST_FS_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_FS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_FS_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_FS_ACCESS_RIGHTS, VMX_SEG_AR_DATA);
    
    vmx_vmwrite(VMCS_GUEST_GS_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_GS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_GS_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_GS_ACCESS_RIGHTS, VMX_SEG_AR_DATA);
    
    /* Guest RIP, RSP, RFLAGS */
    vmx_vmwrite(VMCS_GUEST_RIP, entry_rip);
    vmx_vmwrite(VMCS_GUEST_RSP, entry_rsp);
    vmx_vmwrite(VMCS_GUEST_RFLAGS, 0x2);  /* Reserved bit 1 */
    
    kprintf("[VMCS] Long mode configuration complete\n");
    
    return 0;
}

/* ===========================================================================
 * Protected Mode Guest Setup  
 * ===========================================================================
 */

/**
 * Configure VMCS for 32-bit protected mode guest
 * 
 * @param vcpu      vCPU to configure
 * @param entry_eip Guest entry point (EIP)
 * @param entry_esp Guest stack pointer (ESP)
 * @return          0 on success
 */
int vmx_vmcs_setup_protected_mode(vmx_vcpu_t *vcpu, uint32_t entry_eip,
                                   uint32_t entry_esp)
{
    const vmx_caps_t *caps = vmx_get_caps();
    
    if (!vcpu) {
        return -1;
    }
    
    kprintf("[VMCS] Configuring vCPU %u for 32-bit protected mode\n", vcpu->vcpu_id);
    kprintf("[VMCS]   EIP=0x%x ESP=0x%x\n", entry_eip, entry_esp);
    
    /* Make this VMCS current */
    vmx_vmptrld(vcpu->vmcs_pa);
    
    /* Guest CR0: Protected mode enabled, no paging */
    vmx_vmwrite(VMCS_GUEST_CR0, caps->cr0_fixed0 | CR0_PE);
    
    /* Guest CR3: Not used without paging */
    vmx_vmwrite(VMCS_GUEST_CR3, 0);
    
    /* Guest CR4 */
    vmx_vmwrite(VMCS_GUEST_CR4, caps->cr4_fixed0);
    
    /* Guest EFER: No long mode */
    vmx_vmwrite(VMCS_GUEST_EFER, 0);
    
    /* Guest CS: 32-bit code segment */
    vmx_vmwrite(VMCS_GUEST_CS_SELECTOR, 0x08);
    vmx_vmwrite(VMCS_GUEST_CS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_CS_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_CS_ACCESS_RIGHTS, VMX_SEG_AR_CODE32);
    
    /* Guest SS: 32-bit data segment */
    vmx_vmwrite(VMCS_GUEST_SS_SELECTOR, 0x10);
    vmx_vmwrite(VMCS_GUEST_SS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_SS_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_SS_ACCESS_RIGHTS, VMX_SEG_AR_DATA32);
    
    /* Guest DS/ES/FS/GS */
    vmx_vmwrite(VMCS_GUEST_DS_SELECTOR, 0x10);
    vmx_vmwrite(VMCS_GUEST_DS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_DS_ACCESS_RIGHTS, VMX_SEG_AR_DATA32);
    
    vmx_vmwrite(VMCS_GUEST_ES_SELECTOR, 0x10);
    vmx_vmwrite(VMCS_GUEST_ES_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_ES_ACCESS_RIGHTS, VMX_SEG_AR_DATA32);
    
    vmx_vmwrite(VMCS_GUEST_FS_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_FS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_FS_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_FS_ACCESS_RIGHTS, VMX_SEG_AR_DATA32);
    
    vmx_vmwrite(VMCS_GUEST_GS_SELECTOR, 0);
    vmx_vmwrite(VMCS_GUEST_GS_BASE, 0);
    vmx_vmwrite(VMCS_GUEST_GS_LIMIT, 0xFFFFFFFF);
    vmx_vmwrite(VMCS_GUEST_GS_ACCESS_RIGHTS, VMX_SEG_AR_DATA32);
    
    /* Guest EIP, ESP, EFLAGS */
    vmx_vmwrite(VMCS_GUEST_RIP, entry_eip);
    vmx_vmwrite(VMCS_GUEST_RSP, entry_esp);
    vmx_vmwrite(VMCS_GUEST_RFLAGS, 0x2);
    
    kprintf("[VMCS] Protected mode configuration complete\n");
    
    return 0;
}

/* ===========================================================================
 * VMCS Dump for Debugging
 * ===========================================================================
 */

/**
 * Dump VMCS contents for debugging
 * 
 * @param vcpu vCPU whose VMCS to dump
 */
void vmx_dump_vmcs(vmx_vcpu_t *vcpu)
{
    uint64_t val;
    
    if (!vcpu) {
        return;
    }
    
    /* Make this VMCS current */
    vmx_vmptrld(vcpu->vmcs_pa);
    
    kprintf("\n[VMCS] VMCS Dump for vCPU %u:\n", vcpu->vcpu_id);
    kprintf("========================================\n");
    
    /* Control fields */
    kprintf("Control Fields:\n");
    vmx_vmread(VMCS_PIN_BASED_CTLS, &val);
    kprintf("  Pin-based: 0x%08lx\n", val);
    vmx_vmread(VMCS_PROC_BASED_CTLS, &val);
    kprintf("  Proc-based: 0x%08lx\n", val);
    vmx_vmread(VMCS_PROC_BASED_CTLS2, &val);
    kprintf("  Proc-based2: 0x%08lx\n", val);
    vmx_vmread(VMCS_EXIT_CTLS, &val);
    kprintf("  Exit: 0x%08lx\n", val);
    vmx_vmread(VMCS_ENTRY_CTLS, &val);
    kprintf("  Entry: 0x%08lx\n", val);
    
    /* Guest state */
    kprintf("\nGuest State:\n");
    vmx_vmread(VMCS_GUEST_CR0, &val);
    kprintf("  CR0: 0x%016lx\n", val);
    vmx_vmread(VMCS_GUEST_CR3, &val);
    kprintf("  CR3: 0x%016lx\n", val);
    vmx_vmread(VMCS_GUEST_CR4, &val);
    kprintf("  CR4: 0x%016lx\n", val);
    vmx_vmread(VMCS_GUEST_EFER, &val);
    kprintf("  EFER: 0x%016lx\n", val);
    
    vmx_vmread(VMCS_GUEST_RIP, &val);
    kprintf("  RIP: 0x%016lx\n", val);
    vmx_vmread(VMCS_GUEST_RSP, &val);
    kprintf("  RSP: 0x%016lx\n", val);
    vmx_vmread(VMCS_GUEST_RFLAGS, &val);
    kprintf("  RFLAGS: 0x%016lx\n", val);
    
    vmx_vmread(VMCS_GUEST_CS_SELECTOR, &val);
    kprintf("  CS: 0x%04lx", val);
    vmx_vmread(VMCS_GUEST_CS_BASE, &val);
    kprintf(" base=0x%016lx", val);
    vmx_vmread(VMCS_GUEST_CS_LIMIT, &val);
    kprintf(" limit=0x%08lx", val);
    vmx_vmread(VMCS_GUEST_CS_ACCESS_RIGHTS, &val);
    kprintf(" ar=0x%08lx\n", val);
    
    vmx_vmread(VMCS_GUEST_SS_SELECTOR, &val);
    kprintf("  SS: 0x%04lx", val);
    vmx_vmread(VMCS_GUEST_SS_BASE, &val);
    kprintf(" base=0x%016lx", val);
    vmx_vmread(VMCS_GUEST_SS_LIMIT, &val);
    kprintf(" limit=0x%08lx", val);
    vmx_vmread(VMCS_GUEST_SS_ACCESS_RIGHTS, &val);
    kprintf(" ar=0x%08lx\n", val);
    
    vmx_vmread(VMCS_GUEST_ACTIVITY_STATE, &val);
    kprintf("  Activity: %lu\n", val);
    vmx_vmread(VMCS_GUEST_INTERRUPTIBILITY, &val);
    kprintf("  Interruptibility: 0x%08lx\n", val);
    
    kprintf("========================================\n");
}

/**
 * Dump vCPU state for debugging
 * 
 * @param vcpu vCPU to dump
 */
void vmx_dump_vcpu(vmx_vcpu_t *vcpu)
{
    if (!vcpu) {
        return;
    }
    
    kprintf("\n[VMCS] vCPU %u State:\n", vcpu->vcpu_id);
    kprintf("  VMCS: VA=0x%lx PA=0x%lx\n", 
            (uint64_t)vcpu->vmcs, vcpu->vmcs_pa);
    kprintf("  VPID: %u\n", vcpu->vpid);
    kprintf("  Launched: %s\n", vcpu->launched ? "Yes" : "No");
    kprintf("  Running: %s\n", vcpu->running ? "Yes" : "No");
    kprintf("  Exit count: %lu\n", vcpu->exit_count);
    kprintf("  Last exit: %s (0x%x)\n", 
            vmx_exit_reason_name(vcpu->last_exit_reason),
            vcpu->last_exit_reason);
    
    kprintf("\n  Guest GPRs:\n");
    kprintf("    RAX=0x%016lx RBX=0x%016lx\n", vcpu->rax, vcpu->rbx);
    kprintf("    RCX=0x%016lx RDX=0x%016lx\n", vcpu->rcx, vcpu->rdx);
    kprintf("    RSI=0x%016lx RDI=0x%016lx\n", vcpu->rsi, vcpu->rdi);
    kprintf("    RBP=0x%016lx R8 =0x%016lx\n", vcpu->rbp, vcpu->r8);
    kprintf("    R9 =0x%016lx R10=0x%016lx\n", vcpu->r9, vcpu->r10);
    kprintf("    R11=0x%016lx R12=0x%016lx\n", vcpu->r11, vcpu->r12);
    kprintf("    R13=0x%016lx R14=0x%016lx\n", vcpu->r13, vcpu->r14);
    kprintf("    R15=0x%016lx\n", vcpu->r15);
}
