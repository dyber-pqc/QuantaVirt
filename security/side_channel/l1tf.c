/* ===========================================================================
 * QuantaVirt Hypervisor - L1TF (L1 Terminal Fault) Mitigations
 * File: security/side_channel/l1tf.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * L1 Terminal Fault (CVE-2018-3615/3620/3646) mitigation:
 *
 * When a page table entry is not present, the CPU may still speculatively
 * access L1 data cache using the physical address bits in the PTE. This
 * allows an attacker to read data from the L1 cache that belongs to
 * another security domain (guest, SGX enclave, etc.).
 *
 * Mitigations:
 * - L1D flush on vmentry: Flush the entire L1 data cache before entering
 *   a guest VM. Written to IA32_FLUSH_CMD MSR (0x10B).
 * - EPT inversion: Set high physical address bits in non-present EPT
 *   entries so speculative accesses go to non-existent memory.
 *
 * Reference: Intel L1TF mitigation guidance (August 2018)
 */

#include "side_channel.h"

#include <stdio.h>
#include <stdint.h>

/* ===========================================================================
 * MSR Definitions
 * ===========================================================================
 */

#define MSR_IA32_FLUSH_CMD          0x10B
#define L1D_FLUSH                   (1ULL << 0)

#define MSR_IA32_ARCH_CAPABILITIES  0x10A
#define ARCH_CAP_RDCL_NO            (1ULL << 0)     /* Not affected by L1TF */
#define ARCH_CAP_SKIP_L1DFL_VMENTRY (1ULL << 3)     /* L1D flush not needed */

/* ===========================================================================
 * x86 Helpers
 * ===========================================================================
 */

static inline void wrmsr(uint32_t msr, uint64_t value)
{
    uint32_t lo = (uint32_t)value;
    uint32_t hi = (uint32_t)(value >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

static inline uint64_t rdmsr_val(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

/* ===========================================================================
 * Detection
 * ===========================================================================
 */

/**
 * Detect L1TF mitigation capabilities.
 *
 * @return  Capability bitmask with MITIGATION_CAP_L1D_FLUSH if supported
 */
uint32_t l1tf_detect(void)
{
    uint32_t eax, ebx, ecx, edx;
    uint32_t caps = 0;

    /* Check for IA32_FLUSH_CMD support via CPUID leaf 7 */
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(7), "c"(0));

    /* L1D_FLUSH is indicated by EDX bit 28 */
    if (edx & (1U << 28)) {
        caps |= MITIGATION_CAP_L1D_FLUSH;
    }

    /* Check IA32_ARCH_CAPABILITIES for L1TF immunity */
    if (edx & (1U << 29)) {    /* ARCH_CAPABILITIES MSR exists */
        uint64_t arch_caps = rdmsr_val(MSR_IA32_ARCH_CAPABILITIES);

        /* RDCL_NO: CPU is not affected by L1TF */
        if (arch_caps & ARCH_CAP_RDCL_NO) {
            /* No mitigation needed */
            caps = 0;
        }

        /* SKIP_L1DFL_VMENTRY: L1D flush not needed on vmentry */
        if (arch_caps & ARCH_CAP_SKIP_L1DFL_VMENTRY) {
            caps &= ~MITIGATION_CAP_L1D_FLUSH;
        }
    }

    return caps;
}

/* ===========================================================================
 * Mitigation Application
 * ===========================================================================
 */

/**
 * Flush the L1 data cache.
 *
 * Writes to IA32_FLUSH_CMD MSR to flush all L1D cache lines.
 * This prevents L1TF attacks by ensuring no stale data remains
 * in L1 when entering a guest VM.
 *
 * Performance impact: ~20 microseconds per flush.
 */
void l1tf_flush_l1d(void)
{
    wrmsr(MSR_IA32_FLUSH_CMD, L1D_FLUSH);
}

/**
 * Apply L1TF mitigation on vmentry.
 *
 * Flushes L1D cache before entering the guest VM if the policy
 * requires it and the CPU supports the flush command.
 */
void l1tf_on_vmentry(const mitigation_policy_t *policy, uint32_t caps)
{
    if (!policy) return;

    if (policy->l1d_flush && (caps & MITIGATION_CAP_L1D_FLUSH)) {
        l1tf_flush_l1d();
    }
}

/**
 * Invert non-present EPT entries to prevent L1TF speculation.
 *
 * For non-present EPT entries (where the present bit is clear), set
 * the physical address bits to point to high memory that doesn't exist.
 * This ensures that any speculative access via the PTE misses the cache
 * entirely instead of reading stale L1D data.
 *
 * @param pte           Original EPT page table entry
 * @param phys_bits     Number of physical address bits (from CPUID)
 * @return              Inverted PTE (or original if already present)
 */
uint64_t l1tf_invert_ept_entry(uint64_t pte, uint32_t phys_bits)
{
    /* Only invert non-present entries */
    if (pte & 0x07) {   /* Read/write/execute bits */
        return pte;     /* Entry is present — don't modify */
    }

    /* Set high physical address bits to point to nonexistent memory.
     * This prevents speculative reads from hitting L1D. */
    uint64_t inversion_mask = ((1ULL << phys_bits) - 1) & ~0xFFFULL;
    return pte | inversion_mask;
}

/**
 * Restore an inverted EPT entry to its original form.
 *
 * @param pte           Potentially inverted EPT entry
 * @param phys_bits     Number of physical address bits
 * @return              Restored PTE
 */
uint64_t l1tf_restore_ept_entry(uint64_t pte, uint32_t phys_bits)
{
    /* Only restore non-present entries */
    if (pte & 0x07) {
        return pte;     /* Present — not inverted */
    }

    uint64_t inversion_mask = ((1ULL << phys_bits) - 1) & ~0xFFFULL;
    return pte & ~inversion_mask;
}
