/* ===========================================================================
 * QuantaVirt Hypervisor - AMD SVM Intercept Configuration
 * File: hypervisor/arch/x86_64/svm/intercepts.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Centralized intercept configuration for AMD SVM.
 *
 * This module provides helper functions to configure VMCB intercepts
 * in a consistent and maintainable way.
 *
 * Reference: AMD64 Architecture Programmer's Manual, Volume 2, Section 15.10
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/string.h>
#include "vmcb.h"

/* ===========================================================================
 * Intercept Configuration Profiles
 * ===========================================================================
 */

/**
 * Intercept profile for minimal interception (performance)
 */
typedef struct {
    uint32_t cr_intercepts;
    uint32_t dr_intercepts;
    uint32_t exception_intercepts;
    uint32_t misc1_intercepts;
    uint32_t misc2_intercepts;
    uint16_t pause_filter_thresh;
    uint16_t pause_filter_count;
} intercept_profile_t;

/* Minimal profile - only essential intercepts */
static const intercept_profile_t profile_minimal = {
    .cr_intercepts = 0,  /* Allow all CR access */
    .dr_intercepts = 0,  /* Allow all DR access */
    .exception_intercepts = 0,  /* No exception intercepts */
    .misc1_intercepts = 
        SVM_INTERCEPT_CPUID |       /* Virtualize CPUID */
        SVM_INTERCEPT_HLT |         /* Catch HLT for idle */
        SVM_INTERCEPT_SHUTDOWN,     /* Catch shutdown */
    .misc2_intercepts =
        SVM_INTERCEPT_VMRUN |       /* Nested virt not supported */
        SVM_INTERCEPT_VMMCALL,      /* Hypercalls */
    .pause_filter_thresh = 0,
    .pause_filter_count = 0,
};

/* Standard profile - balanced security/performance */
static const intercept_profile_t profile_standard = {
    .cr_intercepts =
        SVM_INTERCEPT_CR0_WRITE |   /* Track CR0 changes */
        SVM_INTERCEPT_CR3_WRITE |   /* Track page table changes */
        SVM_INTERCEPT_CR4_WRITE,    /* Track CR4 changes */
    .dr_intercepts = 0,             /* Allow DR access */
    .exception_intercepts =
        SVM_INTERCEPT_EXCP_NMI |    /* Handle NMI */
        SVM_INTERCEPT_EXCP_MC,      /* Handle machine check */
    .misc1_intercepts =
        SVM_INTERCEPT_INTR |        /* External interrupts */
        SVM_INTERCEPT_NMI |         /* NMI delivery */
        SVM_INTERCEPT_CPUID |       /* Virtualize CPUID */
        SVM_INTERCEPT_HLT |         /* Catch HLT */
        SVM_INTERCEPT_INVLPG |      /* Track TLB invalidations */
        SVM_INTERCEPT_IOIO |        /* I/O via IOPM */
        SVM_INTERCEPT_MSR |         /* MSR via MSRPM */
        SVM_INTERCEPT_SHUTDOWN,     /* Catch shutdown */
    .misc2_intercepts =
        SVM_INTERCEPT_VMRUN |       /* Prevent nested */
        SVM_INTERCEPT_VMMCALL |     /* Hypercalls */
        SVM_INTERCEPT_VMLOAD |      /* Prevent nested */
        SVM_INTERCEPT_VMSAVE |      /* Prevent nested */
        SVM_INTERCEPT_STGI |        /* Prevent GIF manipulation */
        SVM_INTERCEPT_CLGI,         /* Prevent GIF manipulation */
    .pause_filter_thresh = 1000,
    .pause_filter_count = 1000,
};

/* Paranoid profile - maximum interception for debugging/security */
static const intercept_profile_t profile_paranoid = {
    .cr_intercepts =
        SVM_INTERCEPT_CR0_READ | SVM_INTERCEPT_CR0_WRITE |
        SVM_INTERCEPT_CR3_READ | SVM_INTERCEPT_CR3_WRITE |
        SVM_INTERCEPT_CR4_READ | SVM_INTERCEPT_CR4_WRITE |
        SVM_INTERCEPT_CR8_READ | SVM_INTERCEPT_CR8_WRITE,
    .dr_intercepts =
        SVM_INTERCEPT_DR0_READ | SVM_INTERCEPT_DR0_WRITE |
        SVM_INTERCEPT_DR7_READ | SVM_INTERCEPT_DR7_WRITE,
    .exception_intercepts =
        SVM_INTERCEPT_EXCP_DE |     /* Divide error */
        SVM_INTERCEPT_EXCP_DB |     /* Debug */
        SVM_INTERCEPT_EXCP_NMI |    /* NMI */
        SVM_INTERCEPT_EXCP_BP |     /* Breakpoint */
        SVM_INTERCEPT_EXCP_UD |     /* Invalid opcode */
        SVM_INTERCEPT_EXCP_GP |     /* General protection */
        SVM_INTERCEPT_EXCP_PF |     /* Page fault */
        SVM_INTERCEPT_EXCP_MC,      /* Machine check */
    .misc1_intercepts =
        SVM_INTERCEPT_INTR |
        SVM_INTERCEPT_NMI |
        SVM_INTERCEPT_SMI |
        SVM_INTERCEPT_INIT |
        SVM_INTERCEPT_VINTR |
        SVM_INTERCEPT_CR0_SEL_WRITE |
        SVM_INTERCEPT_IDTR_READ | SVM_INTERCEPT_IDTR_WRITE |
        SVM_INTERCEPT_GDTR_READ | SVM_INTERCEPT_GDTR_WRITE |
        SVM_INTERCEPT_LDTR_READ | SVM_INTERCEPT_LDTR_WRITE |
        SVM_INTERCEPT_TR_READ | SVM_INTERCEPT_TR_WRITE |
        SVM_INTERCEPT_RDTSC |
        SVM_INTERCEPT_RDPMC |
        SVM_INTERCEPT_CPUID |
        SVM_INTERCEPT_IRET |
        SVM_INTERCEPT_INTn |
        SVM_INTERCEPT_INVD |
        SVM_INTERCEPT_PAUSE |
        SVM_INTERCEPT_HLT |
        SVM_INTERCEPT_INVLPG |
        SVM_INTERCEPT_INVLPGA |
        SVM_INTERCEPT_IOIO |
        SVM_INTERCEPT_MSR |
        SVM_INTERCEPT_TASK_SWITCH |
        SVM_INTERCEPT_SHUTDOWN,
    .misc2_intercepts =
        SVM_INTERCEPT_VMRUN |
        SVM_INTERCEPT_VMMCALL |
        SVM_INTERCEPT_VMLOAD |
        SVM_INTERCEPT_VMSAVE |
        SVM_INTERCEPT_STGI |
        SVM_INTERCEPT_CLGI |
        SVM_INTERCEPT_SKINIT |
        SVM_INTERCEPT_RDTSCP |
        SVM_INTERCEPT_WBINVD |
        SVM_INTERCEPT_MONITOR |
        SVM_INTERCEPT_MWAIT |
        SVM_INTERCEPT_XSETBV,
    .pause_filter_thresh = 100,
    .pause_filter_count = 100,
};

/* ===========================================================================
 * Intercept Profile Application
 * ===========================================================================
 */

/**
 * Apply an intercept profile to a VMCB
 */
static void apply_profile(vmcb_t *vmcb, const intercept_profile_t *profile)
{
    vmcb->control.intercept_cr = profile->cr_intercepts;
    vmcb->control.intercept_dr = profile->dr_intercepts;
    vmcb->control.intercept_exceptions = profile->exception_intercepts;
    vmcb->control.intercept_misc1 = profile->misc1_intercepts;
    vmcb->control.intercept_misc2 = profile->misc2_intercepts;
    vmcb->control.pause_filter_thresh = profile->pause_filter_thresh;
    vmcb->control.pause_filter_count = profile->pause_filter_count;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Apply minimal intercept configuration
 *
 * Use when performance is critical and guest is trusted.
 */
void intercept_setup_minimal(vmcb_t *vmcb)
{
    if (!vmcb) return;
    apply_profile(vmcb, &profile_minimal);
    print_str("[Intercept] Applied minimal profile\n");
}

/**
 * Apply standard intercept configuration
 *
 * Recommended for most use cases.
 */
void intercept_setup_standard(vmcb_t *vmcb)
{
    if (!vmcb) return;
    apply_profile(vmcb, &profile_standard);
    print_str("[Intercept] Applied standard profile\n");
}

/**
 * Apply paranoid intercept configuration
 *
 * Use for debugging or maximum security.
 */
void intercept_setup_paranoid(vmcb_t *vmcb)
{
    if (!vmcb) return;
    apply_profile(vmcb, &profile_paranoid);
    print_str("[Intercept] Applied paranoid profile\n");
}

/* ===========================================================================
 * Individual Intercept Control
 * ===========================================================================
 */

/**
 * Enable CR read intercept
 */
void intercept_cr_read(vmcb_t *vmcb, int cr)
{
    if (!vmcb || cr < 0 || cr > 15) return;
    vmcb->control.intercept_cr |= (1U << cr);
}

/**
 * Disable CR read intercept
 */
void intercept_cr_read_disable(vmcb_t *vmcb, int cr)
{
    if (!vmcb || cr < 0 || cr > 15) return;
    vmcb->control.intercept_cr &= ~(1U << cr);
}

/**
 * Enable CR write intercept
 */
void intercept_cr_write(vmcb_t *vmcb, int cr)
{
    if (!vmcb || cr < 0 || cr > 15) return;
    vmcb->control.intercept_cr |= (1U << (cr + 16));
}

/**
 * Disable CR write intercept
 */
void intercept_cr_write_disable(vmcb_t *vmcb, int cr)
{
    if (!vmcb || cr < 0 || cr > 15) return;
    vmcb->control.intercept_cr &= ~(1U << (cr + 16));
}

/**
 * Enable DR read intercept
 */
void intercept_dr_read(vmcb_t *vmcb, int dr)
{
    if (!vmcb || dr < 0 || dr > 15) return;
    vmcb->control.intercept_dr |= (1U << dr);
}

/**
 * Disable DR read intercept
 */
void intercept_dr_read_disable(vmcb_t *vmcb, int dr)
{
    if (!vmcb || dr < 0 || dr > 15) return;
    vmcb->control.intercept_dr &= ~(1U << dr);
}

/**
 * Enable DR write intercept
 */
void intercept_dr_write(vmcb_t *vmcb, int dr)
{
    if (!vmcb || dr < 0 || dr > 15) return;
    vmcb->control.intercept_dr |= (1U << (dr + 16));
}

/**
 * Disable DR write intercept
 */
void intercept_dr_write_disable(vmcb_t *vmcb, int dr)
{
    if (!vmcb || dr < 0 || dr > 15) return;
    vmcb->control.intercept_dr &= ~(1U << (dr + 16));
}

/**
 * Enable exception intercept
 */
void intercept_exception(vmcb_t *vmcb, int vector)
{
    if (!vmcb || vector < 0 || vector > 31) return;
    vmcb->control.intercept_exceptions |= (1U << vector);
}

/**
 * Disable exception intercept
 */
void intercept_exception_disable(vmcb_t *vmcb, int vector)
{
    if (!vmcb || vector < 0 || vector > 31) return;
    vmcb->control.intercept_exceptions &= ~(1U << vector);
}

/**
 * Enable misc1 intercept by flag
 */
void intercept_misc1_enable(vmcb_t *vmcb, uint32_t flag)
{
    if (!vmcb) return;
    vmcb->control.intercept_misc1 |= flag;
}

/**
 * Disable misc1 intercept by flag
 */
void intercept_misc1_disable(vmcb_t *vmcb, uint32_t flag)
{
    if (!vmcb) return;
    vmcb->control.intercept_misc1 &= ~flag;
}

/**
 * Enable misc2 intercept by flag
 */
void intercept_misc2_enable(vmcb_t *vmcb, uint32_t flag)
{
    if (!vmcb) return;
    vmcb->control.intercept_misc2 |= flag;
}

/**
 * Disable misc2 intercept by flag
 */
void intercept_misc2_disable(vmcb_t *vmcb, uint32_t flag)
{
    if (!vmcb) return;
    vmcb->control.intercept_misc2 &= ~flag;
}

/* ===========================================================================
 * I/O Permission Map Helpers
 * ===========================================================================
 */

/**
 * Set I/O port intercept in IOPM
 *
 * @param iopm      Pointer to 12KB IOPM
 * @param port      I/O port number (0-65535)
 * @param intercept true to intercept, false to allow
 */
void intercept_io_port(void *iopm, uint16_t port, bool intercept)
{
    if (!iopm) return;
    
    uint8_t *bitmap = (uint8_t *)iopm;
    uint32_t byte_offset = port / 8;
    uint8_t bit_mask = 1U << (port % 8);

    if (byte_offset >= SVM_IOPM_SIZE) return;

    if (intercept) {
        bitmap[byte_offset] |= bit_mask;
    } else {
        bitmap[byte_offset] &= ~bit_mask;
    }
}

/**
 * Set I/O port range intercept in IOPM
 */
void intercept_io_range(void *iopm, uint16_t start_port, uint16_t count,
                        bool intercept)
{
    for (uint32_t i = 0; i < count; i++) {
        intercept_io_port(iopm, start_port + i, intercept);
    }
}

/**
 * Allow specific I/O port (disable intercept)
 */
void intercept_io_allow(void *iopm, uint16_t port)
{
    intercept_io_port(iopm, port, false);
}

/**
 * Block specific I/O port (enable intercept)
 */
void intercept_io_block(void *iopm, uint16_t port)
{
    intercept_io_port(iopm, port, true);
}

/* ===========================================================================
 * MSR Permission Map Helpers
 * ===========================================================================
 */

/**
 * Calculate MSRPM offset and bit for an MSR
 *
 * MSRPM layout:
 *   0x0000-0x1FFF: Offset 0x000 (8192 MSRs)
 *   0xC0000000-0xC0001FFF: Offset 0x800
 *   0xC0010000-0xC0011FFF: Offset 0x1000
 *
 * Each MSR uses 2 bits: bit 0 = read intercept, bit 1 = write intercept
 *
 * @param msr           MSR number
 * @param byte_offset   Output: byte offset in MSRPM
 * @param bit_offset    Output: bit offset within byte (0, 2, 4, or 6)
 * @return              true if MSR is covered by MSRPM
 */
static bool msrpm_offset(uint32_t msr, uint32_t *byte_offset, uint8_t *bit_offset)
{
    uint32_t base_offset;
    uint32_t msr_index;

    if (msr <= 0x1FFF) {
        base_offset = 0x000;
        msr_index = msr;
    } else if (msr >= 0xC0000000 && msr <= 0xC0001FFF) {
        base_offset = 0x800;
        msr_index = msr - 0xC0000000;
    } else if (msr >= 0xC0010000 && msr <= 0xC0011FFF) {
        base_offset = 0x1000;
        msr_index = msr - 0xC0010000;
    } else {
        return false;  /* MSR not covered by MSRPM */
    }

    /* Each MSR uses 2 bits, so 4 MSRs per byte */
    *byte_offset = base_offset + (msr_index / 4);
    *bit_offset = (msr_index % 4) * 2;

    return (*byte_offset < SVM_MSRPM_SIZE);
}

/**
 * Set MSR intercept in MSRPM
 *
 * @param msrpm             Pointer to 8KB MSRPM
 * @param msr               MSR number
 * @param intercept_read    true to intercept reads
 * @param intercept_write   true to intercept writes
 */
void intercept_msr(void *msrpm, uint32_t msr, bool intercept_read,
                   bool intercept_write)
{
    uint32_t byte_offset;
    uint8_t bit_offset;
    uint8_t *bitmap;
    uint8_t mask;

    if (!msrpm) return;

    if (!msrpm_offset(msr, &byte_offset, &bit_offset)) {
        return;  /* MSR not in MSRPM range */
    }

    bitmap = (uint8_t *)msrpm;
    mask = 0x3 << bit_offset;  /* Both read and write bits */

    /* Clear existing bits */
    bitmap[byte_offset] &= ~mask;

    /* Set new bits */
    if (intercept_read) {
        bitmap[byte_offset] |= (1 << bit_offset);
    }
    if (intercept_write) {
        bitmap[byte_offset] |= (1 << (bit_offset + 1));
    }
}

/**
 * Allow MSR read and write (disable intercepts)
 */
void intercept_msr_allow(void *msrpm, uint32_t msr)
{
    intercept_msr(msrpm, msr, false, false);
}

/**
 * Block MSR read and write (enable intercepts)
 */
void intercept_msr_block(void *msrpm, uint32_t msr)
{
    intercept_msr(msrpm, msr, true, true);
}

/**
 * Allow MSR read only
 */
void intercept_msr_allow_read(void *msrpm, uint32_t msr)
{
    uint32_t byte_offset;
    uint8_t bit_offset;
    uint8_t *bitmap;

    if (!msrpm || !msrpm_offset(msr, &byte_offset, &bit_offset)) return;

    bitmap = (uint8_t *)msrpm;
    bitmap[byte_offset] &= ~(1 << bit_offset);  /* Clear read bit */
}

/**
 * Allow MSR write only
 */
void intercept_msr_allow_write(void *msrpm, uint32_t msr)
{
    uint32_t byte_offset;
    uint8_t bit_offset;
    uint8_t *bitmap;

    if (!msrpm || !msrpm_offset(msr, &byte_offset, &bit_offset)) return;

    bitmap = (uint8_t *)msrpm;
    bitmap[byte_offset] &= ~(1 << (bit_offset + 1));  /* Clear write bit */
}

/* ===========================================================================
 * Debugging
 * ===========================================================================
 */

/**
 * Dump intercept configuration
 */
void intercept_dump(vmcb_t *vmcb)
{
    if (!vmcb) return;

    print_str("\n=== Intercept Configuration ===\n");
    
    print_str("CR intercepts: 0x");
    print_hex(vmcb->control.intercept_cr);
    print_str("\n");
    
    print_str("DR intercepts: 0x");
    print_hex(vmcb->control.intercept_dr);
    print_str("\n");
    
    print_str("Exception intercepts: 0x");
    print_hex(vmcb->control.intercept_exceptions);
    print_str("\n");
    
    print_str("Misc1 intercepts: 0x");
    print_hex(vmcb->control.intercept_misc1);
    print_str("\n");
    
    if (vmcb->control.intercept_misc1 & SVM_INTERCEPT_CPUID)
        print_str("  - CPUID\n");
    if (vmcb->control.intercept_misc1 & SVM_INTERCEPT_HLT)
        print_str("  - HLT\n");
    if (vmcb->control.intercept_misc1 & SVM_INTERCEPT_IOIO)
        print_str("  - I/O\n");
    if (vmcb->control.intercept_misc1 & SVM_INTERCEPT_MSR)
        print_str("  - MSR\n");
    if (vmcb->control.intercept_misc1 & SVM_INTERCEPT_INTR)
        print_str("  - INTR\n");
    if (vmcb->control.intercept_misc1 & SVM_INTERCEPT_NMI)
        print_str("  - NMI\n");
    if (vmcb->control.intercept_misc1 & SVM_INTERCEPT_SHUTDOWN)
        print_str("  - Shutdown\n");
    
    print_str("Misc2 intercepts: 0x");
    print_hex(vmcb->control.intercept_misc2);
    print_str("\n");
    
    if (vmcb->control.intercept_misc2 & SVM_INTERCEPT_VMRUN)
        print_str("  - VMRUN\n");
    if (vmcb->control.intercept_misc2 & SVM_INTERCEPT_VMMCALL)
        print_str("  - VMMCALL\n");
    
    print_str("Pause filter: thresh=");
    print_dec(vmcb->control.pause_filter_thresh);
    print_str(" count=");
    print_dec(vmcb->control.pause_filter_count);
    print_str("\n");
    
    print_str("===============================\n\n");
}
