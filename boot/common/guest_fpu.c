/* ===========================================================================
 * QuantaVirt Hypervisor - Guest FPU/SIMD state switching
 * File: boot/common/guest_fpu.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * See boot/include/boot/guest_fpu.h.
 *
 * This file is compiled with -mgeneral-regs-only (boot/CMakeLists.txt):
 * between a VM exit and guest_fpu_exit()'s XSAVE the registers still hold
 * the guest's values, and between guest_fpu_enter()'s XRSTOR and the VM
 * entry they hold the next guest's, so nothing on these paths may use an
 * x87, SSE or AVX instruction. For the same reason enter/exit call no
 * function outside this file: everything they need is computed by
 * guest_fpu_setup() on the first allocation.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/cpu.h>
#include <boot/heap.h>
#include <boot/print.h>
#include <boot/guest_cpu_policy.h>
#include <boot/guest_fpu.h>

#define FPU_FCW_INIT        0x037Fu     /* x87 control word after FNINIT */
#define FPU_MXCSR_INIT      0x1F80u     /* all SIMD exceptions masked */
#define FXSAVE_SIZE         512u
#define XSAVE_HEADER_SIZE   64u
#define XSAVE_ALIGN         64u

static struct {
    bool     ready;
    bool     xsave;         /* XSAVE/XRSTOR, else FXSAVE/FXRSTOR */
    uint64_t mask;          /* XCR0 while saving/restoring: all supported */
    uint32_t size;          /* bytes per area */
} g_fpu;

/* All components in their initial state. XRSTOR with XSTATE_BV = 0 resets
 * every component it is asked for and reads only this legacy region and
 * header; MXCSR is still loaded from it, and FXRSTOR uses FCW as well. */
static uint8_t g_fpu_init_image[FXSAVE_SIZE + XSAVE_HEADER_SIZE]
    __attribute__((aligned(XSAVE_ALIGN)));

static void fpu_init_legacy(uint8_t *area)
{
    *(uint16_t *)(area + 0)  = FPU_FCW_INIT;    /* FCW */
    *(uint32_t *)(area + 24) = FPU_MXCSR_INIT;  /* MXCSR */
}

static void guest_fpu_setup(void)
{
    const gcp_host_caps_t *caps = gcp_host_caps();
    cpuid_regs_t r;

    if (g_fpu.ready)
        return;

    g_fpu.xsave = caps->xsave && caps->xcr0_supported;
    if (g_fpu.xsave) {
        g_fpu.mask = caps->xcr0_supported;
        /* ECX: the area size for every feature XCR0 can enable. */
        cpuid(0xD, 0, &r);
        g_fpu.size = r.ecx;
        if (g_fpu.size < FXSAVE_SIZE + XSAVE_HEADER_SIZE)
            g_fpu.size = FXSAVE_SIZE + XSAVE_HEADER_SIZE;
    } else {
        g_fpu.mask = GCP_XFEATURE_FP | GCP_XFEATURE_SSE;
        g_fpu.size = FXSAVE_SIZE;
    }
    fpu_init_legacy(g_fpu_init_image);
    g_fpu.ready = true;

    kprintf("[FPU] guest state: %s, mask=0x%llx, %u bytes per vCPU\n",
            g_fpu.xsave ? "XSAVE" : "FXSAVE",
            (unsigned long long)g_fpu.mask, (unsigned int)g_fpu.size);
}

void *guest_fpu_alloc(void)
{
    uint8_t *area;
    uint32_t i;

    guest_fpu_setup();
    area = kmalloc_aligned(g_fpu.size, XSAVE_ALIGN);
    if (!area)
        return NULL;
    for (i = 0; i < g_fpu.size; i++)
        area[i] = 0;
    /* XSTATE_BV = 0 in the header: XRSTOR starts every component in its
     * initial state. */
    fpu_init_legacy(area);
    return area;
}

void guest_fpu_free(void *area)
{
    if (area)
        kfree(area);
}

uint32_t guest_fpu_area_size(void)
{
    return g_fpu.ready ? g_fpu.size : 0;
}

/* ---------------------------------------------------------------------------
 * The switch itself: inline assembly only from here on.
 * ---------------------------------------------------------------------------
 */

static inline void fpu_xsetbv(uint64_t xcr0)
{
    if (xcr0 == g_gcp_loaded_xcr0)
        return;
    __asm__ volatile("xsetbv" :: "c"(0), "a"((uint32_t)xcr0),
                     "d"((uint32_t)(xcr0 >> 32)) : "memory");
    g_gcp_loaded_xcr0 = xcr0;
}

static inline void fpu_xsave(void *area, uint64_t mask)
{
    __asm__ volatile("xsave64 (%0)" :: "r"(area), "a"((uint32_t)mask),
                     "d"((uint32_t)(mask >> 32)) : "memory");
}

static inline void fpu_xrstor(const void *area, uint64_t mask)
{
    __asm__ volatile("xrstor64 (%0)" :: "r"(area), "a"((uint32_t)mask),
                     "d"((uint32_t)(mask >> 32)) : "memory");
}

static inline void fpu_fxsave(void *area)
{
    __asm__ volatile("fxsave64 (%0)" :: "r"(area) : "memory");
}

static inline void fpu_fxrstor(const void *area)
{
    __asm__ volatile("fxrstor64 (%0)" :: "r"(area) : "memory");
}

void guest_fpu_enter(void *area, uint64_t guest_xcr0)
{
    uint64_t cr4;

    if (!area || !g_fpu.ready)
        return;
    if (!g_fpu.xsave) {
        fpu_fxrstor(area);
        return;
    }

    /* XSETBV/XRSTOR need CR4.OSXSAVE, which the host runs without; the
     * guest's own CR4 comes from its VMCB/VMCS. Restore under the full
     * mask, so state the guest's XCR0 leaves out is reset too, then load
     * the guest's XCR0. */
    cr4 = read_cr4();
    write_cr4(cr4 | GCP_CR4_OSXSAVE);
    fpu_xsetbv(g_fpu.mask);
    fpu_xrstor(area, g_fpu.mask);
    fpu_xsetbv(guest_xcr0 ? guest_xcr0 : GCP_XFEATURE_FP);
    write_cr4(cr4);
}

void guest_fpu_exit(void *area)
{
    uint64_t cr4;

    if (!g_fpu.ready)
        return;
    if (!g_fpu.xsave) {
        if (area)
            fpu_fxsave(area);
        fpu_fxrstor(g_fpu_init_image);
        return;
    }

    cr4 = read_cr4();
    write_cr4(cr4 | GCP_CR4_OSXSAVE);
    fpu_xsetbv(g_fpu.mask);
    if (area)
        fpu_xsave(area, g_fpu.mask);
    fpu_xrstor(g_fpu_init_image, g_fpu.mask);
    write_cr4(cr4);
}

void guest_fpu_svm_enter(svm_vcpu_t *vcpu)
{
    guest_fpu_enter(vcpu->fpu_area, vcpu->xcr0);
}

void guest_fpu_svm_exit(svm_vcpu_t *vcpu)
{
    guest_fpu_exit(vcpu->fpu_area);
}
