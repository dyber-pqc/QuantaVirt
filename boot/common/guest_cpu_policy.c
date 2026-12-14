/* ===========================================================================
 * QuantaVirt Hypervisor - Guest CPU state policy (SVM and VMX)
 * File: boot/common/guest_cpu_policy.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * See boot/include/boot/guest_cpu_policy.h. The rules follow the Intel SDM
 * (MOV CR, WRMSR, XSETBV) and AMD APM vol. 2/3, and match what KVM accepts.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/cpu.h>
#include <boot/guest_cpu_policy.h>

static gcp_host_caps_t g_gcp_caps;
static bool g_gcp_caps_ready;

/* XCR0 value currently in the hardware register; 0 = not known. Also
 * written by guest_fpu.c, which switches XCR0 around XSAVE/XRSTOR. */
uint64_t g_gcp_loaded_xcr0;

const gcp_host_caps_t *gcp_host_caps(void)
{
    cpuid_regs_t r;
    uint32_t max_basic, max_ext;
    uint32_t edx1, ecx1;
    uint32_t ebx7 = 0, ecx7 = 0;
    uint64_t cr4 = 0;

    if (g_gcp_caps_ready)
        return &g_gcp_caps;

    cpuid(0, 0, &r);
    max_basic = r.eax;
    cpuid(1, 0, &r);
    edx1 = r.edx;
    ecx1 = r.ecx;
    if (max_basic >= 7) {
        cpuid(7, 0, &r);
        ebx7 = r.ebx;
        ecx7 = r.ecx;
    }
    cpuid(0x80000000, 0, &r);
    max_ext = r.eax;

    g_gcp_caps.maxphyaddr = 36;
    if (max_ext >= 0x80000001) {
        cpuid(0x80000001, 0, &r);
        g_gcp_caps.nx = (r.edx & BIT(20)) != 0;
    }
    if (max_ext >= 0x80000008) {
        cpuid(0x80000008, 0, &r);
        if ((r.eax & 0xFF) != 0)
            g_gcp_caps.maxphyaddr = (uint8_t)(r.eax & 0xFF);
    }

    g_gcp_caps.xsave = (ecx1 & BIT(26)) != 0;
    g_gcp_caps.pcid  = (ecx1 & BIT(17)) != 0;
    g_gcp_caps.smep  = (ebx7 & BIT(7)) != 0;
    g_gcp_caps.smap  = (ebx7 & BIT(20)) != 0;
    g_gcp_caps.la57  = (ecx7 & BIT(16)) != 0;
    g_gcp_caps.bus_lock_detect = (ecx7 & BIT(24)) != 0;

    if (g_gcp_caps.xsave && max_basic >= 0xD) {
        cpuid(0xD, 0, &r);
        g_gcp_caps.xcr0_supported = (uint64_t)r.eax | ((uint64_t)r.edx << 32);
    }

    /* CR4 bits a guest may set: each one only if the CPU has the feature.
     * Never VMXE/SMXE (VMX and SMX are hidden from guests), and none of
     * the bits whose state this hypervisor does not manage (CET, PKS,
     * Key Locker, UINTR, LAM). */
    if (edx1 & BIT(1))  cr4 |= GCP_CR4_VME | GCP_CR4_PVI;
    if (edx1 & BIT(4))  cr4 |= GCP_CR4_TSD;
    if (edx1 & BIT(2))  cr4 |= GCP_CR4_DE;
    if (edx1 & BIT(3))  cr4 |= GCP_CR4_PSE;
    if (edx1 & BIT(6))  cr4 |= GCP_CR4_PAE;
    if (edx1 & BIT(7))  cr4 |= GCP_CR4_MCE;
    if (edx1 & BIT(13)) cr4 |= GCP_CR4_PGE;
    cr4 |= GCP_CR4_PCE;
    if (edx1 & BIT(24)) cr4 |= GCP_CR4_OSFXSR;
    if (edx1 & BIT(25)) cr4 |= GCP_CR4_OSXMMEXCPT;
    if (ecx7 & BIT(2))  cr4 |= GCP_CR4_UMIP;
    if (ecx7 & BIT(16)) cr4 |= GCP_CR4_LA57;
    if (ebx7 & BIT(0))  cr4 |= GCP_CR4_FSGSBASE;
    if (ecx1 & BIT(17)) cr4 |= GCP_CR4_PCIDE;
    if (ecx1 & BIT(26)) cr4 |= GCP_CR4_OSXSAVE;
    if (ebx7 & BIT(7))  cr4 |= GCP_CR4_SMEP;
    if (ebx7 & BIT(20)) cr4 |= GCP_CR4_SMAP;
    if (ecx7 & BIT(3))  cr4 |= GCP_CR4_PKE;
    g_gcp_caps.cr4_supported = cr4;

    g_gcp_caps_ready = true;
    return &g_gcp_caps;
}

bool gcp_is_canonical(uint64_t va)
{
    unsigned shift = gcp_host_caps()->la57 ? 7 : 16;
    return (uint64_t)(((int64_t)(va << shift)) >> shift) == va;
}

uint64_t gcp_phys_rsvd_mask(void)
{
    uint8_t bits = gcp_host_caps()->maxphyaddr;
    if (bits >= 64)
        return 0;
    return ~((1ULL << bits) - 1);
}

bool gcp_pat_valid(uint64_t pat)
{
    for (int i = 0; i < 8; i++) {
        uint8_t type = (uint8_t)(pat >> (i * 8));
        if (type > 7 || type == 2 || type == 3)
            return false;
    }
    return true;
}

bool gcp_mtrr_def_type_valid(uint64_t val)
{
    uint8_t type = (uint8_t)val;

    if (val & ~0xCFFULL)                /* only type, FE (10), E (11) */
        return false;
    return type == 0 || type == 1 || type == 4 || type == 5 || type == 6;
}

uint32_t gcp_xsave_size(uint64_t xcr0, bool compacted)
{
    uint32_t size = 512 + 64;           /* legacy area + XSAVE header */

    for (unsigned i = 2; i < 63; i++) {
        cpuid_regs_t r;

        if (!(xcr0 & (1ULL << i)))
            continue;
        cpuid(0xD, i, &r);
        if (r.eax == 0)                 /* not a component of this CPU */
            continue;
        if (compacted) {
            if (r.ecx & BIT(1))         /* 64-byte aligned when compacted */
                size = (size + 63) & ~63u;
            size += r.eax;
        } else if (r.ebx + r.eax > size) {
            size = r.ebx + r.eax;       /* offset + size */
        }
    }
    return size;
}

bool gcp_debugctl_write(uint64_t value, bool bld, uint64_t *out)
{
    uint64_t allowed = GCP_DEBUGCTL_BTF | (bld ? GCP_DEBUGCTL_BLD : 0);

    value &= ~GCP_DEBUGCTL_LBR;
    if (value & ~allowed)
        return false;
    *out = value;
    return true;
}

bool gcp_efer_write(uint64_t old, uint64_t new_val, uint64_t cr0,
                    uint64_t *out)
{
    uint64_t allowed = GCP_EFER_SCE | GCP_EFER_LME | GCP_EFER_LMA;

    if (gcp_host_caps()->nx)
        allowed |= GCP_EFER_NXE;

    /* Reserved, or a feature not offered to guests (SVME, LMSLE, FFXSR,
     * TCE, ...): #GP. */
    if (new_val & ~allowed)
        return false;

    /* LME may not change while paging is on. */
    if ((cr0 & GCP_CR0_PG) && ((new_val ^ old) & GCP_EFER_LME))
        return false;

    /* LMA is read-only to WRMSR: keep the current value. */
    *out = (new_val & ~GCP_EFER_LMA) | (old & GCP_EFER_LMA);
    return true;
}

bool gcp_xsetbv_valid(uint32_t index, uint64_t value, uint64_t supported,
                      unsigned cpl)
{
    supported &= gcp_host_caps()->xcr0_supported;

    if (cpl != 0)
        return false;
    if (index != 0)                             /* only XCR0 exists */
        return false;
    if (!(value & GCP_XFEATURE_FP))             /* x87 must stay on */
        return false;
    if (value & ~supported)                     /* unsupported feature */
        return false;
    if ((value & GCP_XFEATURE_YMM) && !(value & GCP_XFEATURE_SSE))
        return false;                           /* AVX needs SSE */
    if (!(value & GCP_XFEATURE_BNDREGS) != !(value & GCP_XFEATURE_BNDCSR))
        return false;                           /* MPX: both or neither */
    if (value & GCP_XFEATURE_AVX512) {          /* AVX-512: all or none, */
        if ((value & GCP_XFEATURE_AVX512) != GCP_XFEATURE_AVX512)
            return false;
        if (!(value & GCP_XFEATURE_YMM))        /* and needs AVX */
            return false;
    }
    if ((value & GCP_XFEATURE_XTILE) &&
        (value & GCP_XFEATURE_XTILE) != GCP_XFEATURE_XTILE)
        return false;                           /* AMX: both or neither */
    return true;
}

bool gcp_cr0_write(uint64_t old_cr0, uint64_t new_cr0, uint64_t efer,
                   uint64_t cr4, bool long64, uint64_t *out)
{
    const uint64_t defined = GCP_CR0_PE | GCP_CR0_MP | GCP_CR0_EM |
                             GCP_CR0_TS | GCP_CR0_ET | GCP_CR0_NE |
                             GCP_CR0_WP | GCP_CR0_AM | GCP_CR0_NW |
                             GCP_CR0_CD | GCP_CR0_PG;

    if (new_cr0 >> 32)                          /* bits 63:32 reserved */
        return false;

    /* Reserved bits in 31:0 are ignored by MOV CR0; ET is hardwired. */
    new_cr0 = (new_cr0 & defined) | GCP_CR0_ET;

    if ((new_cr0 & GCP_CR0_NW) && !(new_cr0 & GCP_CR0_CD))
        return false;
    if ((new_cr0 & GCP_CR0_PG) && !(new_cr0 & GCP_CR0_PE))
        return false;

    /* Turning paging on with EFER.LME enters long mode: needs PAE. */
    if (!(old_cr0 & GCP_CR0_PG) && (new_cr0 & GCP_CR0_PG) &&
        (efer & GCP_EFER_LME) && !(cr4 & GCP_CR4_PAE))
        return false;

    /* Turning paging off: not from 64-bit code, not with PCIDE on. */
    if ((old_cr0 & GCP_CR0_PG) && !(new_cr0 & GCP_CR0_PG)) {
        if (long64)
            return false;
        if (cr4 & GCP_CR4_PCIDE)
            return false;
    }

    *out = new_cr0;
    return true;
}

bool gcp_cr4_write(uint64_t old_cr4, uint64_t new_cr4, uint64_t efer,
                   uint64_t cr3, uint64_t allowed)
{
    if (new_cr4 & ~allowed)
        return false;

    if (efer & GCP_EFER_LMA) {
        if (!(new_cr4 & GCP_CR4_PAE))           /* long mode needs PAE */
            return false;
        if ((new_cr4 ^ old_cr4) & GCP_CR4_LA57) /* no paging-depth change */
            return false;
    }

    if ((new_cr4 & GCP_CR4_PCIDE) && !(old_cr4 & GCP_CR4_PCIDE)) {
        if (!(efer & GCP_EFER_LMA))
            return false;
        if (cr3 & 0xFFF)
            return false;
    }
    return true;
}

bool gcp_cr3_write(uint64_t new_cr3, uint64_t efer, uint64_t cr4,
                   uint64_t *out)
{
    if (efer & GCP_EFER_LMA) {
        if (cr4 & GCP_CR4_PCIDE)
            new_cr3 &= ~(1ULL << 63);           /* no-flush hint */
        if (new_cr3 & gcp_phys_rsvd_mask())
            return false;
    } else {
        new_cr3 &= 0xFFFFFFFFULL;               /* 32-bit operand */
    }
    *out = new_cr3;
    return true;
}

void gcp_guest_xcr0_load(uint64_t xcr0)
{
    uint64_t cr4;

    if (!gcp_host_caps()->xsave)
        return;
    if (xcr0 == 0)
        xcr0 = GCP_XFEATURE_FP;                 /* reset value */
    if (xcr0 == g_gcp_loaded_xcr0)
        return;

    /* XSETBV needs CR4.OSXSAVE. The hypervisor runs with it clear (and
     * VM exit restores the host CR4 from the VMCS/host-save area), so set
     * it only around the XSETBV. The value persists in XCR0 and takes
     * effect for the guest, whose own CR4.OSXSAVE gates its use. */
    cr4 = read_cr4();
    write_cr4(cr4 | GCP_CR4_OSXSAVE);
    __asm__ volatile("xsetbv" :: "c"(0), "a"((uint32_t)xcr0),
                     "d"((uint32_t)(xcr0 >> 32)) : "memory");
    write_cr4(cr4);
    g_gcp_loaded_xcr0 = xcr0;
}
