/* ===========================================================================
 * QuantaVirt Hypervisor - SEV-SNP Reverse Map Table (RMP) Management
 * File: security/confidential_computing/sev_snp_rmp.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * The Reverse Map Table (RMP) is a system-wide data structure that tracks
 * the ownership and security attributes of every physical page. Each
 * 4KB page has a corresponding RMP entry that records:
 * - Whether the page is assigned to a guest (and which guest)
 * - The VMPL (VM Permission Level) restrictions
 * - Whether the page is validated by the guest
 * - The GPA (Guest Physical Address) mapping
 *
 * The RMP base address is discovered via CPUID Fn8000001F:EBX[5:0] which
 * gives the physical address width for encrypted memory. The actual RMP
 * base is obtained from MSR C001_0132h (SEV_STATUS) on SNP-capable systems.
 *
 * Reference: AMD SEV-SNP ABI Specification, Section 2 (RMP)
 * Reference: AMD64 APM Vol 2, Section 15.36
 */

#include <stdint.h>
#include <stddef.h>
#include <errno.h>

/* ===========================================================================
 * RMP Entry Format (16 bytes per 4KB page)
 * ===========================================================================
 */

typedef struct __attribute__((packed)) {
    uint64_t    assigned    : 1;    /* Page is assigned to a guest */
    uint64_t    validated   : 1;    /* Page has been validated by guest */
    uint64_t    vmpl0_perms : 4;    /* VMPL0 permission mask */
    uint64_t    vmpl1_perms : 4;    /* VMPL1 permission mask */
    uint64_t    vmpl2_perms : 4;    /* VMPL2 permission mask */
    uint64_t    vmpl3_perms : 4;    /* VMPL3 permission mask */
    uint64_t    gpa_pfn     : 40;   /* Guest physical page frame number */
    uint64_t    immutable   : 1;    /* Page cannot be reassigned */
    uint64_t    vmsa        : 1;    /* Page is a VMSA (VM Save Area) */
    uint64_t    reserved1   : 4;
    /* Second quadword */
    uint64_t    asid        : 10;   /* Address Space ID */
    uint64_t    page_size   : 1;    /* 0=4KB, 1=2MB */
    uint64_t    reserved2   : 53;
} rmp_entry_t;

/* VMPL permission bits */
#define RMP_PERM_READ           (1U << 0)
#define RMP_PERM_WRITE          (1U << 1)
#define RMP_PERM_EXEC_USER      (1U << 2)
#define RMP_PERM_EXEC_SUPER     (1U << 3)

/* RMP page states */
#define RMP_STATE_HYPERVISOR    0   /* Not assigned — hypervisor-owned */
#define RMP_STATE_GUEST         1   /* Assigned to a guest */

/* MSR for RMP base address */
#define MSR_RMP_BASE            0xC0010132
#define MSR_RMP_END             0xC0010133

/* ===========================================================================
 * x86 Instruction Wrappers
 * ===========================================================================
 */

/* Read MSR */
static inline uint64_t rdmsr(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

/**
 * RMPUPDATE instruction — update an RMP entry
 *
 * Updates the RMP entry for the physical page at the given address.
 * Only the hypervisor (VMPL0) can execute RMPUPDATE.
 *
 * @param paddr     Physical address of the target page (4KB aligned)
 * @param entry     New RMP entry values
 * @return          0 on success, non-zero error code on failure
 *                  1 = FAIL_INPUT (bad parameters)
 *                  2 = FAIL_PERMISSION (wrong VMPL)
 *                  4 = FAIL_OVERLAP (2MB/4KB conflict)
 *                  6 = FAIL_SIZEMISMATCH
 */
static inline int rmpupdate(uint64_t paddr, const rmp_entry_t *entry)
{
    int ret;

    /* RMPUPDATE: opcode F2 0F 01 FE
     * RAX = physical address of target page
     * RCX = pointer to 16-byte RMP entry descriptor */
    __asm__ volatile(
        ".byte 0xF2, 0x0F, 0x01, 0xFE\n"
        : "=a"(ret)
        : "a"(paddr), "c"(entry)
        : "memory"
    );

    return ret;
}

/**
 * PVALIDATE instruction — guest-side page validation
 *
 * Executed by the guest to validate pages assigned to it.
 * Sets the 'validated' bit in the RMP entry.
 *
 * @param vaddr     Virtual address of the page to validate
 * @param page_size 0 = 4KB, 1 = 2MB
 * @param validate  1 = validate, 0 = invalidate
 * @return          0 on success, non-zero on failure
 *                  6 = FAIL_SIZEMISMATCH (4KB/2MB conflict)
 */
static inline int pvalidate(uint64_t vaddr, int page_size, int validate)
{
    int ret;
    int carry;

    /* PVALIDATE: opcode F2 0F 01 FF
     * RAX = virtual address
     * ECX = page size (0=4K, 1=2M)
     * EDX = validate (0=invalidate, 1=validate) */
    __asm__ volatile(
        ".byte 0xF2, 0x0F, 0x01, 0xFF\n"
        "setc %1\n"
        : "=a"(ret), "=r"(carry)
        : "a"(vaddr), "c"(page_size), "d"(validate)
        : "memory", "cc"
    );

    if (carry) {
        return 6;   /* FAIL_SIZEMISMATCH */
    }
    return ret;
}

/**
 * RMPADJUST instruction — adjust RMP permissions
 *
 * Executed by the guest to adjust VMPL permissions on its own pages.
 * A higher-privilege VMPL can restrict the permissions of lower VMPLs.
 *
 * @param vaddr     Virtual address of the target page
 * @param entry     Permission adjustment descriptor
 * @return          0 on success, non-zero error code on failure
 */
static inline int rmpadjust(uint64_t vaddr, const rmp_entry_t *entry)
{
    int ret;

    /* RMPADJUST: opcode F3 0F 01 FE
     * RAX = virtual address
     * RCX = pointer to adjustment descriptor */
    __asm__ volatile(
        ".byte 0xF3, 0x0F, 0x01, 0xFE\n"
        : "=a"(ret)
        : "a"(vaddr), "c"(entry)
        : "memory"
    );

    return ret;
}

/* ===========================================================================
 * RMP Management State
 * ===========================================================================
 */

static struct {
    int         initialized;
    uint64_t    rmp_base;       /* Physical base address of RMP */
    uint64_t    rmp_end;        /* Physical end address of RMP */
    uint64_t    rmp_size;       /* Size in bytes */
    uint64_t    max_pfn;        /* Maximum page frame number covered */
} g_rmp = {0};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize the RMP subsystem.
 * Discovers the RMP base address from MSRs.
 *
 * @return  0 on success, -ENOTSUP if SNP not available
 */
int snp_rmp_init(void)
{
    uint32_t eax, ebx, ecx, edx;

    if (g_rmp.initialized) {
        return 0;
    }

    /* Check for SEV-SNP support via CPUID */
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(0x8000001F), "c"(0));

    if (!(eax & (1U << 4))) {   /* SEV-SNP bit */
        return -ENOTSUP;
    }

    /* Read RMP base and end from MSRs */
    g_rmp.rmp_base = rdmsr(MSR_RMP_BASE) & ~0xFFFULL;  /* Page-aligned */
    g_rmp.rmp_end = rdmsr(MSR_RMP_END) & ~0xFFFULL;

    if (g_rmp.rmp_base == 0 || g_rmp.rmp_end <= g_rmp.rmp_base) {
        /* RMP not configured by firmware — SNP not usable */
        return -ENOTSUP;
    }

    g_rmp.rmp_size = g_rmp.rmp_end - g_rmp.rmp_base;
    g_rmp.max_pfn = g_rmp.rmp_size / sizeof(rmp_entry_t);

    g_rmp.initialized = 1;
    return 0;
}

/**
 * Look up the RMP entry for a physical page.
 *
 * @param pfn       Physical page frame number
 * @param entry     Output: current RMP entry
 * @return          0 on success, negative errno on failure
 */
int snp_rmp_lookup(uint64_t pfn, rmp_entry_t *entry)
{
    volatile rmp_entry_t *rmp_table;

    if (!g_rmp.initialized) {
        return -ENOTSUP;
    }

    if (pfn >= g_rmp.max_pfn) {
        return -EINVAL;
    }

    /* Direct read from the RMP table in physical memory */
    rmp_table = (volatile rmp_entry_t *)(uintptr_t)g_rmp.rmp_base;
    __builtin_memcpy(entry, (const void *)&rmp_table[pfn],
                     sizeof(rmp_entry_t));

    return 0;
}

/**
 * Assign a physical page to a guest via RMPUPDATE.
 *
 * @param pfn       Physical page frame number
 * @param asid      Guest ASID (from SEV launch)
 * @param gpa_pfn   Guest physical address page frame number
 * @param perms     VMPL0 permission mask
 * @return          0 on success, negative errno on failure
 */
int snp_rmp_assign_page(uint64_t pfn, uint32_t asid, uint64_t gpa_pfn,
                        uint32_t perms)
{
    rmp_entry_t entry = {0};
    int ret;

    if (!g_rmp.initialized) {
        return -ENOTSUP;
    }

    entry.assigned = 1;
    entry.asid = asid;
    entry.gpa_pfn = gpa_pfn;
    entry.vmpl0_perms = perms & 0xF;
    entry.vmpl1_perms = perms & 0xF;   /* Same as VMPL0 by default */
    entry.vmpl2_perms = perms & 0xF;
    entry.vmpl3_perms = perms & 0xF;

    ret = rmpupdate(pfn << 12, &entry);
    if (ret != 0) {
        return -EIO;
    }

    return 0;
}

/**
 * Release a physical page back to the hypervisor via RMPUPDATE.
 *
 * @param pfn       Physical page frame number
 * @return          0 on success, negative errno on failure
 */
int snp_rmp_release_page(uint64_t pfn)
{
    rmp_entry_t entry = {0};    /* All zeros = hypervisor-owned */
    int ret;

    if (!g_rmp.initialized) {
        return -ENOTSUP;
    }

    ret = rmpupdate(pfn << 12, &entry);
    if (ret != 0) {
        return -EIO;
    }

    return 0;
}

/**
 * Check if a physical page is assigned to a specific guest.
 *
 * @param pfn       Physical page frame number
 * @param asid      Expected guest ASID
 * @return          1 if assigned to the guest, 0 otherwise, negative on error
 */
int snp_rmp_check_ownership(uint64_t pfn, uint32_t asid)
{
    rmp_entry_t entry;
    int ret;

    ret = snp_rmp_lookup(pfn, &entry);
    if (ret < 0) {
        return ret;
    }

    return (entry.assigned && entry.asid == asid) ? 1 : 0;
}
