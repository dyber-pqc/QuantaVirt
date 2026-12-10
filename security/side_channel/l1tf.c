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
#include "sc_x86.h"

#define L1D_FLUSH                   (1ULL << 0)

/* ===========================================================================
 * Detection
 * ===========================================================================
 */

/**
 * Detect L1TF-related capabilities: IA32_FLUSH_CMD (CPUID.7.EDX[28]) and the
 * IA32_ARCH_CAPABILITIES bits that say no flush is needed. Whether the CPU
 * is affected at all (Intel only) is decided in mitigations_init().
 */
uint32_t l1tf_detect(void)
{
    uint32_t caps = 0;
    uint64_t arch_caps = sc_arch_capabilities();

    if (sc_cpuid7_edx() & CPUID7_EDX_L1D_FLUSH)
        caps |= MITIGATION_CAP_L1D_FLUSH;
    if (arch_caps & ARCH_CAP_RDCL_NO)
        caps |= MITIGATION_CAP_RDCL_NO;
    if (arch_caps & ARCH_CAP_SKIP_L1DFL_VMENTRY)
        caps |= MITIGATION_CAP_SKIP_L1DFL;

    return caps;
}

/* ===========================================================================
 * Mitigation Application
 * ===========================================================================
 */

/**
 * Flush the L1 data cache (IA32_FLUSH_CMD.L1D_FLUSH), so no host data is
 * left in L1D for a guest to read through a non-present guest PTE.
 * Callers check MITIGATION_CAP_L1D_FLUSH first. On CPUs with MD_CLEAR it
 * also overwrites the buffers VERW would clear.
 */
void l1tf_flush_l1d(void)
{
    sc_wrmsr(MSR_IA32_FLUSH_CMD, L1D_FLUSH);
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
