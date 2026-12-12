/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Nested VMX Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Compiles the real nested-VMX core (boot/common/vmx_nested_core.c) on the
 * host: VMCS12 field encoding and VMREAD/VMWRITE, the capability MSRs, the
 * VM-entry checks, the VMCS02 control merge, the L2-exit routing decision,
 * the L1 host-state load and the EPT12 x EPT01 composition.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../boot/common/vmx_nested_core.c"

static int g_checks;
#define CHECK(c) do { assert(c); g_checks++; } while (0)

/* A Haswell-like L0: what Bochs' corei7_haswell_4770 reports. */
static void host_caps(nvmx_host_caps_t *h)
{
    memset(h, 0, sizeof(*h));
    h->pin1 = 0x7F;
    h->proc1 = 0xFFF9FFFE;
    h->proc2_1 = 0x000010FF;
    h->exit1 = 0x007FFFFF;           /* with "save preemption timer" */
    h->entry1 = 0x0000FFFF;
    h->ept = h->vpid = h->unrestricted_guest = true;
    h->cr0_fixed0 = 0x80000021;
    h->cr0_fixed1 = 0xFFFFFFFF;
    h->cr4_fixed0 = 0x2000;
    h->cr4_fixed1 = 0x3727FF;
    h->cr4_guest_allowed = 0x1006FF & ~0x2000ULL;
    h->maxphyaddr = 39;
    h->linear_bits = 48;
}

static nvmx_caps_t g_caps;

/* Fake L1 memory for bitmap and EPT12 reads. */
static uint8_t *g_l1mem;
#define L1MEM_SIZE (8u << 20)
static bool l1_read(void *ctx, uint64_t pa, void *dst, uint64_t len)
{
    (void)ctx;
    if (pa >= L1MEM_SIZE || len > L1MEM_SIZE - pa)
        return false;
    memcpy(dst, g_l1mem + pa, len);
    return true;
}
static void l1_put64(uint64_t pa, uint64_t v) { memcpy(g_l1mem + pa, &v, 8); }

/* A VMCS12 that passes every check: L2 in real mode (unrestricted guest)
 * on EPT12, L1 a 64-bit host. */
static void baseline(nvmx_vmcs12_t *v)
{
    memset(v, 0, sizeof(*v));
    v->revision_id = NVMX_VMCS12_REVISION;
    nvmx_set(v, VMCS_PIN_BASED_CTLS, g_caps.pin0 | VMX_PIN_EXTERNAL_INTR);
    /* Primary: the default1 settings (CR3-load/store exiting on). */
    nvmx_set(v, VMCS_PROC_BASED_CTLS, 0x0401E172 | VMX_PROC_HLT_EXITING |
                                      VMX_PROC_SECONDARY_CTLS);
    nvmx_set(v, VMCS_PROC_BASED_CTLS2, VMX_PROC2_EPT | VMX_PROC2_VPID |
                                       VMX_PROC2_UNRESTRICTED_GUEST);
    nvmx_set(v, VMCS_EXIT_CTLS, g_caps.exit0 | VMX_EXIT_HOST_ADDR_SPACE_SIZE);
    nvmx_set(v, VMCS_ENTRY_CTLS, g_caps.entry0);
    nvmx_set(v, VMCS_EPTP, 0x26000 | 6 | (3 << 3));
    nvmx_set(v, VMCS_VPID, 1);
    nvmx_set(v, VMCS_VMCS_LINK_PTR, ~0ULL);

    nvmx_set(v, VMCS_HOST_CR0, 0x80000031);
    nvmx_set(v, VMCS_HOST_CR3, 0x10000);
    nvmx_set(v, VMCS_HOST_CR4, 0x2020);
    nvmx_set(v, VMCS_HOST_CS_SELECTOR, 0x08);
    nvmx_set(v, VMCS_HOST_SS_SELECTOR, 0x10);
    nvmx_set(v, VMCS_HOST_DS_SELECTOR, 0x10);
    nvmx_set(v, VMCS_HOST_ES_SELECTOR, 0x10);
    nvmx_set(v, VMCS_HOST_TR_SELECTOR, 0x18);
    nvmx_set(v, VMCS_HOST_RIP, 0x20400);
    nvmx_set(v, VMCS_HOST_RSP, 0x23000);

    nvmx_set(v, VMCS_GUEST_CR0, 0x30);
    nvmx_set(v, VMCS_GUEST_CR4, 0x2000);
    nvmx_set(v, VMCS_GUEST_DR7, 0x400);
    nvmx_set(v, VMCS_GUEST_RFLAGS, 2);
    nvmx_set(v, VMCS_GUEST_RIP, 0x1000);
    nvmx_set(v, VMCS_GUEST_CS_LIMIT, 0xFFFF);
    nvmx_set(v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x9B);
    nvmx_set(v, VMCS_GUEST_SS_ACCESS_RIGHTS, 0x93);
    nvmx_set(v, VMCS_GUEST_DS_ACCESS_RIGHTS, 0x93);
    nvmx_set(v, VMCS_GUEST_ES_ACCESS_RIGHTS, 0x93);
    nvmx_set(v, VMCS_GUEST_FS_ACCESS_RIGHTS, 0x93);
    nvmx_set(v, VMCS_GUEST_GS_ACCESS_RIGHTS, 0x93);
    nvmx_set(v, VMCS_GUEST_ES_LIMIT, 0xFFFF);
    nvmx_set(v, VMCS_GUEST_SS_LIMIT, 0xFFFF);
    nvmx_set(v, VMCS_GUEST_DS_LIMIT, 0xFFFF);
    nvmx_set(v, VMCS_GUEST_FS_LIMIT, 0xFFFF);
    nvmx_set(v, VMCS_GUEST_GS_LIMIT, 0xFFFF);
    nvmx_set(v, VMCS_GUEST_TR_LIMIT, 0x67);
    nvmx_set(v, VMCS_GUEST_LDTR_ACCESS_RIGHTS, 0x10000);
    nvmx_set(v, VMCS_GUEST_TR_ACCESS_RIGHTS, 0x8B);
    nvmx_set(v, VMCS_GUEST_GDTR_LIMIT, 0xFFFF);
    nvmx_set(v, VMCS_GUEST_IDTR_LIMIT, 0xFFFF);
}

/* ---------------------------------------------------------------------- */

static void test_field_table(void)
{
    unsigned n = nvmx_field_count();
    CHECK(n > 100 && n <= NVMX_MAX_FIELDS);
    for (unsigned i = 0; i < n; i++) {
        if (i)
            CHECK(nvmx_field_at(i - 1) < nvmx_field_at(i));   /* sorted */
        CHECK(nvmx_field_index(nvmx_field_at(i)) == (int)i);
        CHECK((nvmx_field_at(i) & 1) == 0);                   /* full form */
    }
    for (unsigned i = 0; i < nvmx_guest_copy_count; i++)
        CHECK(nvmx_field_index(nvmx_guest_copy_fields[i]) >= 0);
}

static void test_field_encoding(void)
{
    CHECK(nvmx_field_index(VMCS_GUEST_RIP) >= 0);
    CHECK(nvmx_field_index(VMCS_GUEST_RIP | 1) < 0);        /* natural: no high */
    CHECK(nvmx_field_index(VMCS_GUEST_CS_LIMIT | 1) < 0);   /* 32-bit: no high */
    CHECK(nvmx_field_index(VMCS_IO_BITMAP_A_HIGH) == nvmx_field_index(VMCS_IO_BITMAP_A));
    CHECK(nvmx_field_index(0x0004) < 0);                    /* EPTP index: not supported */
    CHECK(nvmx_field_index(VMCS_POSTED_INTR_NV) >= 0);
    CHECK(nvmx_field_index(VMCS_GUEST_INTR_STATUS) >= 0);
    CHECK(nvmx_field_index(VMCS_EOI_EXIT_BITMAP3_HIGH) >= 0);
    CHECK(nvmx_field_index(VMCS_POSTED_INTR_DESC) >= 0);
    CHECK(nvmx_field_index(0x100000000ULL | VMCS_GUEST_RIP) < 0);  /* bits 63:32 */
    CHECK(nvmx_field_index(VMCS_GUEST_RIP | 0x1000) < 0);   /* bit 12 */
    CHECK(nvmx_field_index(VMCS_GUEST_RIP | 0x8000) < 0);   /* bit 15 */
}

static void test_vmread_vmwrite(void)
{
    nvmx_vmcs12_t v;
    uint64_t x;
    memset(&v, 0, sizeof(v));

    /* Widths: 16-bit and 32-bit fields truncate, natural keeps 64 bits. */
    CHECK(nvmx_vmwrite(&v, VMCS_GUEST_ES_SELECTOR, 0x12345) == 0);
    CHECK(nvmx_vmread(&v, VMCS_GUEST_ES_SELECTOR, &x) == 0 && x == 0x2345);
    CHECK(nvmx_vmwrite(&v, VMCS_GUEST_CS_LIMIT, 0x1FFFFFFFFULL) == 0);
    CHECK(nvmx_vmread(&v, VMCS_GUEST_CS_LIMIT, &x) == 0 && x == 0xFFFFFFFF);
    CHECK(nvmx_vmwrite(&v, VMCS_GUEST_RIP, 0xFFFF800000001000ULL) == 0);
    CHECK(nvmx_vmread(&v, VMCS_GUEST_RIP, &x) == 0 && x == 0xFFFF800000001000ULL);

    /* 64-bit field: full and high accesses. */
    CHECK(nvmx_vmwrite(&v, VMCS_EPTP, 0x1122334455667788ULL) == 0);
    CHECK(nvmx_vmread(&v, VMCS_EPTP_HIGH, &x) == 0 && x == 0x11223344);
    CHECK(nvmx_vmwrite(&v, VMCS_EPTP_HIGH, 0xAABBCCDD) == 0);
    CHECK(nvmx_vmread(&v, VMCS_EPTP, &x) == 0 && x == 0xAABBCCDD55667788ULL);

    /* Errors: unsupported field 12, read-only field 13. */
    CHECK(nvmx_vmwrite(&v, 0x0004, 1) == VMX_INSTR_ERROR_VMREAD_VMWRITE_INVALID);
    CHECK(nvmx_vmread(&v, 0x0004, &x) == VMX_INSTR_ERROR_VMREAD_VMWRITE_INVALID);
    CHECK(nvmx_vmwrite(&v, VMCS_EXIT_REASON, 1) == VMX_INSTR_ERROR_VMWRITE_READONLY);
    CHECK(nvmx_vmwrite(&v, VMCS_GUEST_PHYS_ADDR, 1) == VMX_INSTR_ERROR_VMWRITE_READONLY);
    nvmx_set(&v, VMCS_EXIT_REASON, 48);                   /* L0 may */
    CHECK(nvmx_vmread(&v, VMCS_EXIT_REASON, &x) == 0 && x == 48);

    /* Every field has its own slot (the scaffold keyed slots on type and
     * index only, so e.g. 0x0800 and 0x6800 shared one). */
    unsigned n = nvmx_field_count();
    for (unsigned i = 0; i < n; i++)
        nvmx_set(&v, nvmx_field_at(i), 0x1000 + i);
    for (unsigned i = 0; i < n; i++)
        CHECK(nvmx_get(&v, nvmx_field_at(i)) == 0x1000 + i);
    CHECK(nvmx_get(&v, VMCS_GUEST_ES_SELECTOR) != nvmx_get(&v, VMCS_GUEST_CR0));
}

static void test_caps(void)
{
    nvmx_host_caps_t h;
    nvmx_caps_t c;
    uint64_t x;

    host_caps(&h);
    nvmx_caps_build(&h, &c);

    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_BASIC, &x) == 1);
    CHECK((x & 0x7FFFFFFF) == NVMX_VMCS12_REVISION);
    CHECK(((x >> 32) & 0x1FFF) == 4096);
    CHECK(((x >> 50) & 0xF) == 6);
    CHECK(x & (1ULL << 55));                    /* the TRUE_* MSRs exist */
    CHECK(!(x & (1ULL << 54)));                 /* no INS/OUTS info */
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_VMFUNC, &x) == -1);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_PROCBASED_CTLS3, &x) == -1);
    CHECK(nvmx_caps_rdmsr(&c, 0x10, &x) == 0);   /* not a VMX MSR */

    /* Non-TRUE MSRs: every default1 control is must-be-1. */
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_PINBASED_CTLS, &x) == 1);
    CHECK((uint32_t)x == 0x16 && (x >> 32) == (0x16 | 0x9 | VMX_PIN_VIRTUAL_NMIS |
                                               VMX_PIN_PREEMPTION_TIMER));
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_PROCBASED_CTLS, &x) == 1);
    CHECK((uint32_t)x == 0x0401E172);
    CHECK((x >> 32) & VMX_PROC_SECONDARY_CTLS);
    CHECK((x >> 32) & VMX_PROC_TPR_SHADOW);             /* L0's processor has it */
    CHECK(!((x >> 32) & VMX_PROC_MONITOR_TRAP_FLAG));
    CHECK((x >> 32) & VMX_PROC_NMI_WINDOW_EXITING);     /* with virtual NMIs */
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_EXIT_CTLS, &x) == 1);
    CHECK((uint32_t)x == 0x36DFF);
    CHECK(((x >> 32) & (VMX_EXIT_SAVE_PAT | VMX_EXIT_LOAD_PAT)) ==
          (VMX_EXIT_SAVE_PAT | VMX_EXIT_LOAD_PAT));     /* virtual PAT */
    CHECK((x >> 32) & VMX_EXIT_SAVE_PREEMPT_TIMER);        /* L0 has the timer */
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_ENTRY_CTLS, &x) == 1);
    CHECK((uint32_t)x == 0x11FF && ((x >> 32) & VMX_ENTRY_LOAD_PAT));

    /* TRUE MSRs: CR3-load/store exiting and the debug controls may be 0;
     * every other default1 control stays must-be-1; allowed-1 equals the
     * non-TRUE MSR's. */
    uint64_t t, n;
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_TRUE_PINBASED_CTLS, &t) == 1);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_PINBASED_CTLS, &n) == 1);
    CHECK(t == n);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_TRUE_PROCBASED_CTLS, &t) == 1);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_PROCBASED_CTLS, &n) == 1);
    CHECK((uint32_t)t == 0x04006172 && (t >> 32) == (n >> 32));
    CHECK(((uint32_t)n & ~(uint32_t)t) ==
          (VMX_PROC_CR3_LOAD_EXITING | VMX_PROC_CR3_STORE_EXITING));
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_TRUE_EXIT_CTLS, &t) == 1);
    CHECK((uint32_t)t == 0x36DFB && (t >> 32) == c.exit1);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_TRUE_ENTRY_CTLS, &t) == 1);
    CHECK((uint32_t)t == 0x11FB && (t >> 32) == c.entry1);
    /* The TRUE allowed-0 bits are a subset of the non-TRUE ones, and
     * every must-be-1 bit is also allowed to be 1. */
    CHECK((c.pin0 & c.pin1) == c.pin0 && (c.proc0 & c.proc1) == c.proc0);
    CHECK((c.exit0 & c.exit1) == c.exit0 && (c.entry0 & c.entry1) == c.entry0);

    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_PROCBASED_CTLS2, &x) == 1);
    CHECK((uint32_t)x == 0);
    CHECK((x >> 32) == (VMX_PROC2_EPT | VMX_PROC2_VPID | VMX_PROC2_UNRESTRICTED_GUEST |
                        VMX_PROC2_VMCS_SHADOWING |      /* emulated, no host bit */
                        VMX_PROC2_VIRT_X2APIC |         /* emulated, no host bit */
                        VMX_PROC2_VIRT_APIC_ACCESS));   /* the host's */
    /* This host has no APIC-register virtualization or virtual-interrupt
     * delivery, so neither they nor posted interrupts are offered. */
    CHECK(!((x >> 32) & (VMX_PROC2_APIC_REG_VIRT | VMX_PROC2_VIRT_INTR_DELIVERY)));
    CHECK(!(c.pin1 & VMX_PIN_POSTED_INTR));
    {
        nvmx_host_caps_t h3 = h;
        nvmx_caps_t c3;
        h3.proc2_1 |= VMX_PROC2_APIC_REG_VIRT | VMX_PROC2_VIRT_INTR_DELIVERY;
        nvmx_caps_build(&h3, &c3);
        CHECK(c3.proc2_1 & VMX_PROC2_APIC_REG_VIRT);
        CHECK(c3.proc2_1 & VMX_PROC2_VIRT_INTR_DELIVERY);
        CHECK(c3.pin1 & VMX_PIN_POSTED_INTR);       /* emulated, with VID */
        h3.pin1 &= ~(uint32_t)VMX_PIN_POSTED_INTR;
        nvmx_caps_build(&h3, &c3);
        CHECK(c3.pin1 & VMX_PIN_POSTED_INTR);       /* not the host's */
        h3.ept = false;
        nvmx_caps_build(&h3, &c3);
        CHECK(!(c3.proc2_1 & (VMX_PROC2_VIRT_X2APIC | VMX_PROC2_VIRT_INTR_DELIVERY)));
        CHECK(!(c3.pin1 & VMX_PIN_POSTED_INTR));
    }
    {
        nvmx_host_caps_t h2 = h;
        nvmx_caps_t c2;
        h2.proc1 &= ~(uint32_t)VMX_PROC_TPR_SHADOW;
        h2.proc2_1 &= ~(uint32_t)VMX_PROC2_VIRT_APIC_ACCESS;
        nvmx_caps_build(&h2, &c2);
        CHECK(!(c2.proc1 & VMX_PROC_TPR_SHADOW));
        CHECK(!(c2.proc2_1 & VMX_PROC2_VIRT_APIC_ACCESS));
        CHECK(!(c2.pin1 & VMX_PIN_POSTED_INTR));
    }
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_MISC, &x) == 1);
    CHECK((x & 0x1C0) == 0);                    /* L0 has no HLT state here */
    CHECK(!(x & (1ULL << 29)));                 /* no VMWRITE to RO fields */
    CHECK(((x >> 16) & 0x1FF) == 4);
    CHECK(((x >> 25) & 7) == 0);                /* 512-entry MSR lists */
    CHECK((x & 0x1F) == 0);                     /* L0's timer rate (0 here) */
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_CR0_FIXED0, &x) == 1 && x == 0x80000021);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_CR4_FIXED0, &x) == 1 && x == 0x2000);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_CR4_FIXED1, &x) == 1);
    CHECK((x & 0x2000) && !(x & (1ULL << 14)));         /* VMXE yes, SMXE no */
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_VMCS_ENUM, &x) == 1 && x == (0x17 << 1));
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_EPT_VPID_CAP, &x) == 1);
    CHECK(x & NVMX_EPT_CAP_WALK4 && x & NVMX_EPT_CAP_WB && x & NVMX_EPT_CAP_INVEPT_SINGLE);
    CHECK(!(x & NVMX_EPT_CAP_AD) && !(x & NVMX_EPT_CAP_EXEC_ONLY));
    CHECK(x & NVMX_VPID_CAP_INVVPID && x & NVMX_VPID_CAP_SINGLE);

    /* The HLT activity state is reported when L0's processor has it, and
     * the timer runs at L0's rate. */
    h.misc = (1ULL << 6) | (1ULL << 7) | (1ULL << 8) | 5;    /* HLT, shutdown, SIPI */
    nvmx_caps_build(&h, &c);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_MISC, &x) == 1 && (x & 0x1C0) == 0x40);
    CHECK((x & 0x1F) == 5);
    host_caps(&h);

    /* No preemption timer without L0's "save timer value"; no NMI-window
     * exiting without virtual NMIs. */
    h.exit1 &= ~(uint32_t)VMX_EXIT_SAVE_PREEMPT_TIMER;
    h.pin1 &= ~(uint32_t)VMX_PIN_VIRTUAL_NMIS;
    h.misc = 5;
    nvmx_caps_build(&h, &c);
    CHECK(!(c.pin1 & (VMX_PIN_PREEMPTION_TIMER | VMX_PIN_VIRTUAL_NMIS)));
    CHECK(!(c.exit1 & VMX_EXIT_SAVE_PREEMPT_TIMER));
    CHECK(!(c.proc1 & VMX_PROC_NMI_WINDOW_EXITING));
    CHECK((c.misc & 0x1F) == 0);
    host_caps(&h);

    /* EPT A/D and execute-only follow L0's EPT capabilities. */
    h.ept_cap = NVMX_EPT_CAP_AD | NVMX_EPT_CAP_EXEC_ONLY;
    nvmx_caps_build(&h, &c);
    CHECK((c.ept_vpid_cap & (NVMX_EPT_CAP_AD | NVMX_EPT_CAP_EXEC_ONLY)) ==
          (NVMX_EPT_CAP_AD | NVMX_EPT_CAP_EXEC_ONLY));
    host_caps(&h);

    /* Without VPID in L0: no VPID control, no INVVPID. */
    h.vpid = false;
    nvmx_caps_build(&h, &c);
    CHECK(!(c.proc2_1 & VMX_PROC2_VPID) && !(c.ept_vpid_cap & NVMX_VPID_CAP_INVVPID));

    /* Without EPT in L0: no secondary controls at all. */
    host_caps(&h);
    h.ept = false;
    nvmx_caps_build(&h, &c);
    CHECK(!(c.proc1 & VMX_PROC_SECONDARY_CTLS));
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_PROCBASED_CTLS2, &x) == -1);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_EPT_VPID_CAP, &x) == -1);
}

static void test_insn_checks(void)
{
    nvmx_cpu_t s = { .vmxon = false, .cr0_pe = true, .cr4_vmxe = true,
                     .efer_lma = true, .cs_l = true, .cpl = 0 };

    CHECK(nvmx_insn_precheck(&s, VMX_EXIT_VMXON) == NVMX_INSN_OK);
    CHECK(nvmx_insn_precheck(&s, VMX_EXIT_VMPTRLD) == NVMX_INSN_UD);  /* not in VMX op */
    s.cr4_vmxe = false;
    CHECK(nvmx_insn_precheck(&s, VMX_EXIT_VMXON) == NVMX_INSN_UD);
    s.cr4_vmxe = true;
    s.cs_l = false;                                 /* compatibility mode */
    CHECK(nvmx_insn_precheck(&s, VMX_EXIT_VMXON) == NVMX_INSN_UD);
    s.cs_l = true;
    s.cpl = 3;
    CHECK(nvmx_insn_precheck(&s, VMX_EXIT_VMXON) == NVMX_INSN_GP);
    s.vmxon = true;
    CHECK(nvmx_insn_precheck(&s, VMX_EXIT_VMREAD) == NVMX_INSN_GP);
    s.cpl = 0;
    CHECK(nvmx_insn_precheck(&s, VMX_EXIT_VMREAD) == NVMX_INSN_OK);
    s.cr0_pe = false;
    CHECK(nvmx_insn_precheck(&s, VMX_EXIT_VMLAUNCH) == NVMX_INSN_UD);

    CHECK(nvmx_vmxon_cr_ok(&g_caps, 0x80000031, 0x2020));
    CHECK(!nvmx_vmxon_cr_ok(&g_caps, 0x80000011, 0x2020));   /* NE clear */
    CHECK(!nvmx_vmxon_cr_ok(&g_caps, 0x80000031, 0x0020));   /* VMXE clear */
    CHECK(!nvmx_vmxon_cr_ok(&g_caps, 0x80000031, 0x6020));   /* SMXE not allowed */

    CHECK(nvmx_vmcs_ptr_ok(&g_caps, 0x24000));
    CHECK(!nvmx_vmcs_ptr_ok(&g_caps, 0x24008));
    CHECK(!nvmx_vmcs_ptr_ok(&g_caps, 1ULL << 39));           /* > MAXPHYADDR */
    CHECK(nvmx_revision_ok(NVMX_VMCS12_REVISION));
    CHECK(!nvmx_revision_ok(NVMX_VMCS12_REVISION | 0x80000000u));  /* shadow */
    CHECK(!nvmx_revision_ok(0x12345678));
    CHECK(nvmx_vmptrld_revision_ok(&g_caps, NVMX_VMCS12_REVISION));
    CHECK(nvmx_vmptrld_revision_ok(&g_caps, NVMX_VMCS12_REVISION | 0x80000000u));
    CHECK(!nvmx_vmptrld_revision_ok(&g_caps, 0x12345678));
    {
        nvmx_caps_t noshadow = g_caps;
        noshadow.proc2_1 &= ~(uint32_t)VMX_PROC2_VMCS_SHADOWING;
        CHECK(!nvmx_vmptrld_revision_ok(&noshadow, NVMX_VMCS12_REVISION | 0x80000000u));
        CHECK(nvmx_vmptrld_revision_ok(&noshadow, NVMX_VMCS12_REVISION));
    }

    uint64_t d[2] = { 0x26000 | 6 | (3 << 3), 0 };
    CHECK(nvmx_invept_check(&g_caps, 1, d) == 0);
    CHECK(nvmx_invept_check(&g_caps, 2, d) == 0);
    CHECK(nvmx_invept_check(&g_caps, 0, d) == VMX_INSTR_ERROR_INVALID_INVEPT_INVVPID);
    CHECK(nvmx_invept_check(&g_caps, 3, d) == VMX_INSTR_ERROR_INVALID_INVEPT_INVVPID);
    d[0] = 0x26000 | 6 | (2 << 3);                  /* 3-level walk */
    CHECK(nvmx_invept_check(&g_caps, 1, d) == VMX_INSTR_ERROR_INVALID_INVEPT_INVVPID);
    CHECK(nvmx_invept_check(&g_caps, 2, d) == 0);   /* global ignores the EPTP */

    uint64_t q[2] = { 1, 0x1000 };
    CHECK(nvmx_invvpid_check(&g_caps, 0, q) == 0);
    CHECK(nvmx_invvpid_check(&g_caps, 1, q) == 0);
    CHECK(nvmx_invvpid_check(&g_caps, 2, q) == 0);
    CHECK(nvmx_invvpid_check(&g_caps, 3, q) == 0);
    CHECK(nvmx_invvpid_check(&g_caps, 4, q) == VMX_INSTR_ERROR_INVALID_INVEPT_INVVPID);
    q[1] = 0x0000800000000000ULL;                   /* not canonical */
    CHECK(nvmx_invvpid_check(&g_caps, 0, q) == VMX_INSTR_ERROR_INVALID_INVEPT_INVVPID);
    q[0] = 0; q[1] = 0;
    CHECK(nvmx_invvpid_check(&g_caps, 1, q) == VMX_INSTR_ERROR_INVALID_INVEPT_INVVPID);
    CHECK(nvmx_invvpid_check(&g_caps, 2, q) == 0);  /* all-context: VPID 0 fine */
    q[0] = 1ULL << 16;                              /* reserved bits */
    CHECK(nvmx_invvpid_check(&g_caps, 2, q) == VMX_INSTR_ERROR_INVALID_INVEPT_INVVPID);
}

#define CC(v)   nvmx_check_controls(&g_caps, (v), l1_read, NULL)
#define HS(v)   nvmx_check_host_state(&g_caps, (v), true)
#define GS(v)   nvmx_check_guest_state(&g_caps, (v), l1_read, NULL)

static void test_entry_checks(void)
{
    nvmx_vmcs12_t v;
    const int ctl = VMX_INSTR_ERROR_VMENTRY_INVALID_CTL;
    const int host = VMX_INSTR_ERROR_VMENTRY_INVALID_HOST;

    baseline(&v);
    CHECK(CC(&v) == 0);
    CHECK(HS(&v) == 0);
    CHECK(GS(&v) == 0);

    /* ---- 26.2.1.1 execution controls ---- */
    baseline(&v);
    nvmx_set(&v, VMCS_PIN_BASED_CTLS, g_caps.pin0 | VMX_PIN_POSTED_INTR);
    CHECK(CC(&v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, VMX_PROC_SECONDARY_CTLS);   /* default1 missing */
    CHECK(CC(&v) == ctl);
    /* TRUE controls: CR3-load/store exiting may be 0, the others may not */
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) &
             ~(uint64_t)(VMX_PROC_CR3_LOAD_EXITING | VMX_PROC_CR3_STORE_EXITING));
    CHECK(CC(&v) == 0);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) &
             ~(uint64_t)0x2);                   /* default1 bit 1: must be 1 */
    CHECK(CC(&v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_EXIT_CTLS, nvmx_get(&v, VMCS_EXIT_CTLS) & ~(uint64_t)VMX_EXIT_SAVE_DEBUG_CTLS);
    nvmx_set(&v, VMCS_ENTRY_CTLS, nvmx_get(&v, VMCS_ENTRY_CTLS) & ~(uint64_t)VMX_ENTRY_LOAD_DEBUG_CTLS);
    CHECK(CC(&v) == 0);
    nvmx_set(&v, VMCS_EXIT_CTLS, nvmx_get(&v, VMCS_EXIT_CTLS) & ~1ULL);  /* default1 bit 0 */
    CHECK(CC(&v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, VMX_PROC2_EPT | VMX_PROC2_VMCS_SHADOWING);
    CHECK(CC(&v) == 0);                                            /* emulated */
    nvmx_set(&v, VMCS_VMREAD_BITMAP, 1ULL << 39);                  /* > MAXPHYADDR */
    CHECK(CC(&v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_EPTP, 0x26000 | 6 | (2 << 3));               /* walk length */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_EPTP, 0x26000 | 6 | (3 << 3) | (1 << 6));    /* A/D */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_EPTP, 0x26000 | 1 | (3 << 3));               /* WC memtype */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_EPTP, 0x26000 | 6 | (3 << 3) | (1 << 7));    /* bits 11:7 */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_EPTP, 0x26000 | 0 | (3 << 3));               /* UC: fine */
    CHECK(CC(&v) == 0);
    baseline(&v);
    nvmx_set(&v, VMCS_VPID, 0);
    CHECK(CC(&v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, VMX_PROC2_UNRESTRICTED_GUEST);  /* no EPT */
    CHECK(CC(&v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_CR3_TARGET_COUNT, 5);
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_CR3_TARGET_COUNT, 4);
    CHECK(CC(&v) == 0);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                       VMX_PROC_USE_MSR_BITMAPS);
    nvmx_set(&v, VMCS_MSR_BITMAP, 0x5010);                         /* misaligned */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_MSR_BITMAP, 1ULL << 39);                     /* > MAXPHYADDR */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_MSR_BITMAP, 0x5000);
    CHECK(CC(&v) == 0);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                       VMX_PROC_USE_IO_BITMAPS);
    nvmx_set(&v, VMCS_IO_BITMAP_A, 0x6000);
    nvmx_set(&v, VMCS_IO_BITMAP_B, 0x7800);                        /* misaligned */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_IO_BITMAP_B, 0x7000);
    CHECK(CC(&v) == 0);

    /* NMI controls: virtual NMIs need NMI exiting, NMI-window needs
     * virtual NMIs (both fail the allowed-1 check first here; the
     * dependency rules are checked against a caps that allows them). */
    {
        nvmx_caps_t keep = g_caps;
        g_caps.pin1 |= VMX_PIN_VIRTUAL_NMIS;
        g_caps.proc1 |= VMX_PROC_NMI_WINDOW_EXITING | VMX_PROC_TPR_SHADOW;
        g_caps.proc2_1 |= VMX_PROC2_VIRT_APIC_ACCESS | VMX_PROC2_VIRT_X2APIC;
        baseline(&v);
        nvmx_set(&v, VMCS_PIN_BASED_CTLS, g_caps.pin0 | VMX_PIN_VIRTUAL_NMIS);
        CHECK(CC(&v) == ctl);
        nvmx_set(&v, VMCS_PIN_BASED_CTLS, g_caps.pin0 | VMX_PIN_VIRTUAL_NMIS |
                                          VMX_PIN_NMI_EXITING);
        CHECK(CC(&v) == 0);
        nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                           VMX_PROC_NMI_WINDOW_EXITING);
        CHECK(CC(&v) == 0);
        nvmx_set(&v, VMCS_PIN_BASED_CTLS, g_caps.pin0 | VMX_PIN_NMI_EXITING);
        CHECK(CC(&v) == ctl);

        /* TPR shadow: virtual-APIC page; TPR threshold bits 31:4 are 0
         * and bits 3:0 not above VTPR[7:4] */
        baseline(&v);
        nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                           VMX_PROC_TPR_SHADOW);
        nvmx_set(&v, VMCS_VIRTUAL_APIC_PAGE, 0x8000);
        g_l1mem[0x8080] = 0x50;                                    /* VTPR */
        nvmx_set(&v, VMCS_TPR_THRESHOLD, 5);
        CHECK(CC(&v) == 0);
        nvmx_set(&v, VMCS_TPR_THRESHOLD, 6);
        CHECK(CC(&v) == ctl);
        nvmx_set(&v, VMCS_TPR_THRESHOLD, 0x10);
        CHECK(CC(&v) == ctl);
        nvmx_set(&v, VMCS_TPR_THRESHOLD, 0);
        nvmx_set(&v, VMCS_VIRTUAL_APIC_PAGE, 0x8800);
        CHECK(CC(&v) == ctl);
        nvmx_set(&v, VMCS_VIRTUAL_APIC_PAGE, L1MEM_SIZE);          /* unreadable */
        nvmx_set(&v, VMCS_TPR_THRESHOLD, 0);
        CHECK(CC(&v) == ctl);
        nvmx_set(&v, VMCS_VIRTUAL_APIC_PAGE, 0x8000);
        g_l1mem[0x8080] = 0;
        /* x2APIC mode and APIC accesses exclude each other */
        nvmx_set(&v, VMCS_PROC_BASED_CTLS2, nvmx_get(&v, VMCS_PROC_BASED_CTLS2) |
                 VMX_PROC2_VIRT_APIC_ACCESS);
        nvmx_set(&v, VMCS_APIC_ACCESS_ADDR, 0x9000);
        CHECK(CC(&v) == 0);
        nvmx_set(&v, VMCS_APIC_ACCESS_ADDR, 0x9001);
        CHECK(CC(&v) == ctl);
        nvmx_set(&v, VMCS_APIC_ACCESS_ADDR, 0x9000);
        nvmx_set(&v, VMCS_PROC_BASED_CTLS2, nvmx_get(&v, VMCS_PROC_BASED_CTLS2) |
                 VMX_PROC2_VIRT_X2APIC);
        CHECK(CC(&v) == ctl);
        /* x2APIC virtualization without TPR shadow */
        baseline(&v);
        nvmx_set(&v, VMCS_PROC_BASED_CTLS2, nvmx_get(&v, VMCS_PROC_BASED_CTLS2) |
                 VMX_PROC2_VIRT_X2APIC);
        CHECK(CC(&v) == ctl);
        g_caps = keep;
    }

    /* ---- 26.2.1.2 exit controls ---- */
    {
        nvmx_caps_t keep = g_caps;
        g_caps.exit1 |= VMX_EXIT_SAVE_PREEMPT_TIMER;
        baseline(&v);
        nvmx_set(&v, VMCS_EXIT_CTLS, nvmx_get(&v, VMCS_EXIT_CTLS) |
                                     VMX_EXIT_SAVE_PREEMPT_TIMER);
        CHECK(CC(&v) == ctl);                   /* timer not activated */
        g_caps = keep;
    }
    baseline(&v);
    nvmx_set(&v, VMCS_PIN_BASED_CTLS, g_caps.pin0 | VMX_PIN_PREEMPTION_TIMER);
    nvmx_set(&v, VMCS_EXIT_CTLS, nvmx_get(&v, VMCS_EXIT_CTLS) |
                                 VMX_EXIT_SAVE_PREEMPT_TIMER);
    CHECK(CC(&v) == 0);
    /* MSR areas: 16-byte aligned, inside MAXPHYADDR */
    baseline(&v);
    nvmx_set(&v, VMCS_ENTRY_MSR_LOAD_COUNT, 2);
    nvmx_set(&v, VMCS_ENTRY_MSR_LOAD_ADDR, 0xC000);
    CHECK(CC(&v) == 0);
    nvmx_set(&v, VMCS_ENTRY_MSR_LOAD_ADDR, 0xC008);
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_MSR_LOAD_ADDR, (1ULL << 39) - 16);   /* last entry above */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_MSR_LOAD_COUNT, 1);
    CHECK(CC(&v) == 0);
    baseline(&v);
    nvmx_set(&v, VMCS_EXIT_MSR_STORE_COUNT, 1);
    nvmx_set(&v, VMCS_EXIT_MSR_STORE_ADDR, 0xC004);
    CHECK(CC(&v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_EXIT_MSR_LOAD_COUNT, 1);
    nvmx_set(&v, VMCS_EXIT_MSR_LOAD_ADDR, 0xC00C);
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_EXIT_MSR_LOAD_COUNT, 0);                     /* count 0: address ignored */
    CHECK(CC(&v) == 0);

    /* ---- 26.2.1.3 entry controls: event injection ---- */
    baseline(&v);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (2 << 8) | 3);   /* NMI, vec 3 */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (1 << 8) | 32);  /* reserved type */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (7 << 8));       /* MTF, no MTF */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (3 << 8) | 32);  /* HW exc > 31 */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (1u << 20) | 32);/* bits 30:12 */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (3 << 8) | 13 |
                                       VMX_INTR_INFO_ERROR_CODE_VALID);       /* #GP, real mode */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_GUEST_CR0, 0x31);                                       /* PE=1 */
    CHECK(CC(&v) == 0);
    nvmx_set(&v, VMCS_ENTRY_EXCEPTION_ERRCODE, 0x10000);                      /* bits 31:16 */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_EXCEPTION_ERRCODE, 0);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (3 << 8) | 13);  /* missing EC */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (3 << 8) | 6 |
                                       VMX_INTR_INFO_ERROR_CODE_VALID);       /* #UD has none */
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (4 << 8) | 0x80);/* INT n */
    CHECK(CC(&v) == ctl);                                                     /* length 0 */
    nvmx_set(&v, VMCS_ENTRY_INSTR_LEN, 16);
    CHECK(CC(&v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_INSTR_LEN, 2);
    CHECK(CC(&v) == 0);

    /* ---- 26.2.2-26.2.4 host state ---- */
    baseline(&v);
    CHECK(nvmx_check_host_state(&g_caps, &v, false) == host);      /* 64-bit host, 32-bit L1 */
    nvmx_set(&v, VMCS_HOST_CS_SELECTOR, 0);
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_SS_SELECTOR, 0x13);                     /* RPL 3 */
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_FS_SELECTOR, 0x14);                     /* TI */
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_SS_SELECTOR, 0);                        /* fine for a 64-bit host */
    CHECK(HS(&v) == 0);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_TR_SELECTOR, 0);
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_RIP, 0x0000800000000000ULL);
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_CR4, 0x0020);                           /* VMXE clear */
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_CR3, 1ULL << 39);                       /* > MAXPHYADDR */
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_CR4, 0x2020 | (1ULL << 23));            /* CET without WP */
    nvmx_set(&v, VMCS_HOST_CR0, 0x80000031);
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_SYSENTER_EIP, 0x0000800000000000ULL);
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_GDTR_BASE, 0x0000800000000000ULL);
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_EXIT_CTLS, nvmx_get(&v, VMCS_EXIT_CTLS) | VMX_EXIT_LOAD_PAT);
    nvmx_set(&v, VMCS_HOST_PAT, 0x0007040600070406ULL);
    CHECK(HS(&v) == 0);
    nvmx_set(&v, VMCS_HOST_PAT, 0x0007040600070402ULL);            /* type 2 */
    CHECK(HS(&v) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_EXIT_CTLS, nvmx_get(&v, VMCS_EXIT_CTLS) | VMX_EXIT_LOAD_EFER);
    nvmx_set(&v, VMCS_HOST_EFER, 0x500);                           /* LME|LMA */
    CHECK(HS(&v) == 0);
    nvmx_set(&v, VMCS_HOST_EFER, 0x100);                           /* LME only */
    CHECK(HS(&v) == host);
    nvmx_set(&v, VMCS_HOST_EFER, 0x502);                           /* reserved bit */
    CHECK(HS(&v) == host);
    /* 32-bit host: no PCIDE, RIP below 4 GiB, SS not null */
    baseline(&v);
    nvmx_set(&v, VMCS_EXIT_CTLS, g_caps.exit0);
    nvmx_set(&v, VMCS_HOST_CR4, 0x2000);
    nvmx_set(&v, VMCS_HOST_CR0, 0x80000031);
    CHECK(nvmx_check_host_state(&g_caps, &v, false) == 0);
    nvmx_set(&v, VMCS_HOST_SS_SELECTOR, 0);
    CHECK(nvmx_check_host_state(&g_caps, &v, false) == host);
    nvmx_set(&v, VMCS_HOST_SS_SELECTOR, 0x10);
    nvmx_set(&v, VMCS_HOST_RIP, 0x100000000ULL);
    CHECK(nvmx_check_host_state(&g_caps, &v, false) == host);
    nvmx_set(&v, VMCS_HOST_RIP, 0x1000);
    nvmx_set(&v, VMCS_HOST_CR4, 0x2000 | (1ULL << 17));            /* PCIDE */
    CHECK(nvmx_check_host_state(&g_caps, &v, false) == host);

    /* ---- 26.3.1.1 guest control registers, debug registers, MSRs ---- */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_CR0, 0x10);                            /* NE clear */
    CHECK(GS(&v) == NV_GS_CR0);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, VMX_PROC2_EPT);            /* no UG: PE/PG fixed */
    CHECK(GS(&v) == NV_GS_CR0);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_CR0, 0x80000030);                      /* PG without PE */
    CHECK(GS(&v) == NV_GS_PG_PE);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_CR4, 0);                               /* VMXE fixed */
    CHECK(GS(&v) == NV_GS_CR4);
    baseline(&v);
    nvmx_set(&v, VMCS_ENTRY_CTLS, g_caps.entry0 | VMX_ENTRY_LOAD_DEBUG_CTLS);
    nvmx_set(&v, VMCS_GUEST_DEBUGCTL, 1ULL << 2);                  /* reserved */
    CHECK(GS(&v) == NV_GS_DEBUGCTL);
    nvmx_set(&v, VMCS_GUEST_DEBUGCTL, 0x3);                        /* LBR | BTF */
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_DR7, 1ULL << 32);
    CHECK(GS(&v) == NV_GS_DR7);
    nvmx_set(&v, VMCS_ENTRY_CTLS, g_caps.entry0);                  /* not loaded: ignored */
    CHECK(GS(&v) == 0);
    baseline(&v);
    nvmx_set(&v, VMCS_ENTRY_CTLS, g_caps.entry0 | VMX_ENTRY_IA32E_MODE);
    CHECK(GS(&v) == NV_GS_IA32E_PAGING);                           /* paging off */
    nvmx_set(&v, VMCS_GUEST_CR0, 0x80000031);
    CHECK(GS(&v) == NV_GS_IA32E_PAGING);                           /* no PAE */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_CR4, 0x2000 | (1ULL << 17));           /* PCIDE outside IA-32e */
    CHECK(GS(&v) == NV_GS_CR4);                                    /* not in CR4_FIXED1 here */
    g_caps.cr4_fixed1 |= 1ULL << 17;
    CHECK(GS(&v) == NV_GS_PCIDE);
    g_caps.cr4_fixed1 &= ~(1ULL << 17);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_CR3, 1ULL << 39);
    CHECK(GS(&v) == NV_GS_CR3);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_SYSENTER_ESP, 0x0000800000000000ULL);
    CHECK(GS(&v) == NV_GS_SYSENTER);
    baseline(&v);
    nvmx_set(&v, VMCS_ENTRY_CTLS, g_caps.entry0 | VMX_ENTRY_LOAD_PAT);
    nvmx_set(&v, VMCS_GUEST_PAT, 0x0007040600070406ULL);
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_PAT, 0x0807040600070406ULL);           /* type 8 */
    CHECK(GS(&v) == NV_GS_PAT);
    baseline(&v);
    nvmx_set(&v, VMCS_ENTRY_CTLS, g_caps.entry0 | VMX_ENTRY_LOAD_EFER);
    nvmx_set(&v, VMCS_GUEST_EFER, 0x400);                          /* LMA, not IA-32e */
    CHECK(GS(&v) == NV_GS_EFER);
    nvmx_set(&v, VMCS_GUEST_EFER, 0x801);                          /* NXE|SCE */
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_EFER, 0x2);                            /* reserved */
    CHECK(GS(&v) == NV_GS_EFER);

    /* ---- 26.3.1.2 segment registers ---- */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_TR_ACCESS_RIGHTS, 0x10000);            /* TR unusable */
    CHECK(GS(&v) == NV_GS_TR);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_TR_SELECTOR, 0x0C);                    /* TI */
    CHECK(GS(&v) == NV_GS_TR);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_TR_ACCESS_RIGHTS, 0x89);               /* available TSS */
    CHECK(GS(&v) == NV_GS_TR);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_TR_ACCESS_RIGHTS, 0x8B | (1u << 15));  /* G=1, limit 0x67 */
    CHECK(GS(&v) == NV_GS_TR);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_LDTR_ACCESS_RIGHTS, 0x82);
    nvmx_set(&v, VMCS_GUEST_LDTR_SELECTOR, 0x28);
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_LDTR_SELECTOR, 0x2C);                  /* TI */
    CHECK(GS(&v) == NV_GS_LDTR);
    nvmx_set(&v, VMCS_GUEST_LDTR_SELECTOR, 0x28);
    nvmx_set(&v, VMCS_GUEST_LDTR_ACCESS_RIGHTS, 0x83);             /* not an LDT */
    CHECK(GS(&v) == NV_GS_LDTR);
    nvmx_set(&v, VMCS_GUEST_LDTR_ACCESS_RIGHTS, 0x82);
    nvmx_set(&v, VMCS_GUEST_LDTR_BASE, 0x0000800000000000ULL);
    CHECK(GS(&v) == NV_GS_BASE);
    /* CS */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x93);               /* data, DPL 0: UG only */
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x93 | (3 << 5));    /* type 3, DPL 3 */
    CHECK(GS(&v) == NV_GS_CS);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x91);               /* type 1 */
    CHECK(GS(&v) == NV_GS_CS);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x1B);               /* not present */
    CHECK(GS(&v) == NV_GS_CS);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x9B | 0x100);       /* reserved bit 8 */
    CHECK(GS(&v) == NV_GS_CS);
    nvmx_set(&v, VMCS_GUEST_CS_LIMIT, 0xFFFE);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x9B | (1u << 15));  /* G=1, limit 11:0 not ones */
    CHECK(GS(&v) == NV_GS_CS);
    nvmx_set(&v, VMCS_GUEST_CS_LIMIT, 0xFFFF);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x9B);
    nvmx_set(&v, VMCS_GUEST_CS_LIMIT, 0x100000);                   /* G=0, limit 31:20 set */
    CHECK(GS(&v) == NV_GS_CS);
    nvmx_set(&v, VMCS_GUEST_CS_LIMIT, 0xFFFFFFFF);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x9B | (1u << 15));
    CHECK(GS(&v) == 0);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x9B | (1 << 5));    /* non-conforming DPL != SS */
    CHECK(GS(&v) == NV_GS_CS);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x9F | (1 << 5));    /* conforming, DPL 1 > SS 0 */
    CHECK(GS(&v) == NV_GS_CS);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_CS_BASE, 0x100000000ULL);
    CHECK(GS(&v) == NV_GS_BASE);
    /* SS */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_SS_ACCESS_RIGHTS, 0x9B);               /* code */
    CHECK(GS(&v) == NV_GS_SS);
    nvmx_set(&v, VMCS_GUEST_SS_ACCESS_RIGHTS, 0x97);               /* expand-down: fine */
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_SS_ACCESS_RIGHTS, 0x10000);            /* unusable: fine */
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_SS_ACCESS_RIGHTS, 0x93 | (3 << 5));    /* DPL 3 in real mode */
    CHECK(GS(&v) == NV_GS_CS);                                     /* CS DPL != SS DPL first */
    /* Data segments */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_DS_ACCESS_RIGHTS, 0x92);               /* not accessed */
    CHECK(GS(&v) == NV_GS_DS);
    nvmx_set(&v, VMCS_GUEST_DS_ACCESS_RIGHTS, 0x99);               /* exec-only code */
    CHECK(GS(&v) == NV_GS_DS);
    nvmx_set(&v, VMCS_GUEST_DS_ACCESS_RIGHTS, 0x9B);               /* readable code: fine */
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_DS_ACCESS_RIGHTS, 0x10000);
    nvmx_set(&v, VMCS_GUEST_DS_BASE, 0x100000000ULL);              /* unusable: base ignored */
    CHECK(GS(&v) == 0);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_ES_ACCESS_RIGHTS, 0x13);               /* not present */
    CHECK(GS(&v) == NV_GS_ES);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_FS_ACCESS_RIGHTS, 0x93 | 0x40000);     /* reserved bit 18 */
    CHECK(GS(&v) == NV_GS_FS);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_GS_BASE, 0x0000800000000000ULL);
    CHECK(GS(&v) == NV_GS_BASE);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_ES_BASE, 0x100000000ULL);
    CHECK(GS(&v) == NV_GS_BASE);
    /* Protected mode without UG: RPL rules */
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, VMX_PROC2_EPT | VMX_PROC2_VPID);
    nvmx_set(&v, VMCS_GUEST_CR0, 0x80000031);
    nvmx_set(&v, VMCS_GUEST_CS_SELECTOR, 0x08);
    nvmx_set(&v, VMCS_GUEST_SS_SELECTOR, 0x10);
    nvmx_set(&v, VMCS_GUEST_DS_SELECTOR, 0x10);
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_SS_SELECTOR, 0x13);                    /* SS.RPL != CS.RPL */
    CHECK(GS(&v) == NV_GS_SS);
    nvmx_set(&v, VMCS_GUEST_SS_SELECTOR, 0x10);
    nvmx_set(&v, VMCS_GUEST_DS_SELECTOR, 0x13);                    /* DPL 0 < RPL 3 */
    CHECK(GS(&v) == NV_GS_DS);
    /* Virtual-8086 mode */
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, VMX_PROC2_EPT | VMX_PROC2_VPID);
    nvmx_set(&v, VMCS_GUEST_CR0, 0x80000031);
    nvmx_set(&v, VMCS_GUEST_RFLAGS, 0x20002);                      /* VM */
    for (unsigned i = 0; i < 6; i++) {
        nvmx_set(&v, VMCS_GUEST_ES_SELECTOR + 2 * i, 0x1000 + i);
        nvmx_set(&v, VMCS_GUEST_ES_BASE + 2 * i, (0x1000 + i) << 4);
        nvmx_set(&v, VMCS_GUEST_ES_LIMIT + 2 * i, 0xFFFF);
        nvmx_set(&v, VMCS_GUEST_ES_ACCESS_RIGHTS + 2 * i, 0xF3);
    }
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_DS_BASE, 0x1234);
    CHECK(GS(&v) == NV_GS_V86);
    nvmx_set(&v, VMCS_GUEST_DS_BASE, 0x10030);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0xFB);
    CHECK(GS(&v) == NV_GS_V86);
    nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0xF3);
    nvmx_set(&v, VMCS_GUEST_SS_LIMIT, 0xFFFFF);
    CHECK(GS(&v) == NV_GS_V86);
    nvmx_set(&v, VMCS_GUEST_SS_LIMIT, 0xFFFF);
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_CR0, 0x30);                            /* VM in real mode */
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, VMX_PROC2_EPT | VMX_PROC2_VPID |
                                        VMX_PROC2_UNRESTRICTED_GUEST);
    CHECK(GS(&v) == NV_GS_RFLAGS_VM);

    /* ---- 26.3.1.3 descriptor tables, 26.3.1.4 RIP and RFLAGS ---- */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_IDTR_BASE, 0x0000800000000000ULL);
    CHECK(GS(&v) == NV_GS_BASE);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_GDTR_LIMIT, 0x10000);
    CHECK(GS(&v) == NV_GS_DTR);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_RIP, 0x100000000ULL);                  /* not 64-bit code */
    CHECK(GS(&v) == NV_GS_RIP);
    CHECK(strcmp(nvmx_guest_check_name(NV_GS_RIP), "RIP") == 0);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_RFLAGS, 0);                            /* bit 1 clear */
    CHECK(GS(&v) == NV_GS_RFLAGS);
    nvmx_set(&v, VMCS_GUEST_RFLAGS, 0x8002);                       /* bit 15 */
    CHECK(GS(&v) == NV_GS_RFLAGS);
    nvmx_set(&v, VMCS_GUEST_RFLAGS, 0x400002);                     /* bit 22 */
    CHECK(GS(&v) == NV_GS_RFLAGS);
    nvmx_set(&v, VMCS_GUEST_RFLAGS, 2);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | 0x20);    /* ext intr, IF=0 */
    CHECK(GS(&v) == NV_GS_RFLAGS_IF);
    nvmx_set(&v, VMCS_GUEST_RFLAGS, 0x202);
    CHECK(GS(&v) == 0);

    /* ---- 26.3.1.5 non-register state ---- */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_ACTIVITY_STATE, VMX_GUEST_ACTIVITY_HLT);
    CHECK(GS(&v) == NV_GS_ACTIVITY);                               /* HLT not reported */
    {
        nvmx_caps_t keep = g_caps;
        g_caps.misc |= 1ULL << 6;
        CHECK(GS(&v) == 0);
        nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (3 << 8) | 1);  /* #DB */
        CHECK(GS(&v) == 0);
        nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (6 << 8) | 3);  /* INT3 */
        nvmx_set(&v, VMCS_ENTRY_INSTR_LEN, 1);
        CHECK(GS(&v) == NV_GS_ACTIVITY);
        nvmx_set(&v, VMCS_ENTRY_INTR_INFO, 0);
        nvmx_set(&v, VMCS_GUEST_INTERRUPTIBILITY, VMX_INTERRUPTIBILITY_MOV_SS);
        CHECK(GS(&v) == NV_GS_ACTIVITY);                           /* HLT with MOV-SS */
        nvmx_set(&v, VMCS_GUEST_INTERRUPTIBILITY, 0);
        nvmx_set(&v, VMCS_GUEST_SS_ACCESS_RIGHTS, 0x93 | (3 << 5));
        nvmx_set(&v, VMCS_GUEST_CS_ACCESS_RIGHTS, 0x9B | (3 << 5));
        nvmx_set(&v, VMCS_GUEST_CR0, 0x31);
        nvmx_set(&v, VMCS_GUEST_SS_SELECTOR, 3);
        nvmx_set(&v, VMCS_GUEST_CS_SELECTOR, 3);
        nvmx_set(&v, VMCS_GUEST_DS_SELECTOR, 3);
        nvmx_set(&v, VMCS_GUEST_ES_SELECTOR, 3);
        nvmx_set(&v, VMCS_GUEST_FS_SELECTOR, 3);
        nvmx_set(&v, VMCS_GUEST_GS_SELECTOR, 3);
        CHECK(GS(&v) == NV_GS_ACTIVITY);                           /* HLT at CPL 3 */
        g_caps = keep;
    }
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_ACTIVITY_STATE, VMX_GUEST_ACTIVITY_SHUTDOWN);
    CHECK(GS(&v) == NV_GS_ACTIVITY);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_INTERRUPTIBILITY, 3);                  /* STI + MOV SS */
    CHECK(GS(&v) == NV_GS_INTR_STATE);
    nvmx_set(&v, VMCS_GUEST_INTERRUPTIBILITY, 0x20);               /* reserved */
    CHECK(GS(&v) == NV_GS_INTR_STATE);
    nvmx_set(&v, VMCS_GUEST_INTERRUPTIBILITY, VMX_INTERRUPTIBILITY_SMI);
    CHECK(GS(&v) == NV_GS_INTR_STATE);                             /* not in SMM */
    nvmx_set(&v, VMCS_GUEST_INTERRUPTIBILITY, VMX_INTERRUPTIBILITY_STI);
    CHECK(GS(&v) == NV_GS_INTR_STATE);                             /* STI with IF=0 */
    nvmx_set(&v, VMCS_GUEST_RFLAGS, 0x202);
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | 0x20);    /* ext intr */
    CHECK(GS(&v) == NV_GS_INTR_STATE);
    nvmx_set(&v, VMCS_GUEST_INTERRUPTIBILITY, VMX_INTERRUPTIBILITY_MOV_SS);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (2 << 8) | 2);  /* NMI */
    CHECK(GS(&v) == NV_GS_INTR_STATE);
    nvmx_set(&v, VMCS_GUEST_INTERRUPTIBILITY, VMX_INTERRUPTIBILITY_NMI);
    CHECK(GS(&v) == 0);                                            /* no virtual NMIs */
    nvmx_set(&v, VMCS_PIN_BASED_CTLS, g_caps.pin0 | VMX_PIN_NMI_EXITING |
                                      VMX_PIN_VIRTUAL_NMIS);
    CHECK(GS(&v) == NV_GS_VNMI);
    CHECK(nvmx_guest_check_qual(NV_GS_VNMI) == 3);
    /* Pending debug exceptions */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_PENDING_DBG_EXCPS, 0x10);              /* reserved */
    CHECK(GS(&v) == NV_GS_PENDING_DBG);
    nvmx_set(&v, VMCS_GUEST_PENDING_DBG_EXCPS, 0x4000);            /* BS, TF=0, no blocking */
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_RFLAGS, 0x202);
    nvmx_set(&v, VMCS_GUEST_INTERRUPTIBILITY, VMX_INTERRUPTIBILITY_STI);
    CHECK(GS(&v) == NV_GS_PENDING_DBG);                            /* BS but TF=0 */
    nvmx_set(&v, VMCS_GUEST_RFLAGS, 0x302);                        /* TF */
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_PENDING_DBG_EXCPS, 0);
    CHECK(GS(&v) == NV_GS_PENDING_DBG);                            /* TF but no BS */
    nvmx_set(&v, VMCS_ENTRY_CTLS, g_caps.entry0 | VMX_ENTRY_LOAD_DEBUG_CTLS);
    nvmx_set(&v, VMCS_GUEST_DEBUGCTL, 2);                          /* BTF: BS must be 0 */
    CHECK(GS(&v) == 0);
    /* VMCS link pointer: -1, or a VMCS with the right revision whose
     * shadow indicator matches "VMCS shadowing" */
    baseline(&v);
    nvmx_set(&v, VMCS_VMCS_LINK_PTR, 0);
    CHECK(GS(&v) == NV_GS_LINK_PTR);
    CHECK(nvmx_guest_check_qual(NV_GS_LINK_PTR) == 4);
    {
        uint32_t rev = NVMX_VMCS12_REVISION;
        memcpy(g_l1mem + 0xA000, &rev, 4);
        nvmx_set(&v, VMCS_VMCS_LINK_PTR, 0xA000);
        CHECK(GS(&v) == 0);
        rev |= 0x80000000u;                     /* a shadow VMCS, shadowing off */
        memcpy(g_l1mem + 0xA000, &rev, 4);
        CHECK(GS(&v) == NV_GS_LINK_PTR);
        nvmx_set(&v, VMCS_VMCS_LINK_PTR, 0xA008);
        CHECK(GS(&v) == NV_GS_LINK_PTR);
        nvmx_set(&v, VMCS_VMCS_LINK_PTR, L1MEM_SIZE);
        CHECK(GS(&v) == NV_GS_LINK_PTR);
    }

    /* ---- 26.3.1.6 PDPTEs (PAE paging, not IA-32e) ---- */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_CR0, 0x80000031);
    nvmx_set(&v, VMCS_GUEST_CR4, 0x2020);
    nvmx_set(&v, VMCS_GUEST_PDPTE1, 0x5001);
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_PDPTE1, 0x5003);                       /* bit 1 reserved */
    CHECK(GS(&v) == NV_GS_PDPTE);
    CHECK(nvmx_guest_check_qual(NV_GS_PDPTE) == 2);
    nvmx_set(&v, VMCS_GUEST_PDPTE1, 0x5002);                       /* not present: fine */
    CHECK(GS(&v) == 0);
    nvmx_set(&v, VMCS_GUEST_PDPTE2, (1ULL << 39) | 1);             /* > MAXPHYADDR */
    CHECK(GS(&v) == NV_GS_PDPTE);
    /* Without EPT12 the PDPTEs come from L1 memory at CR3 */
    {
        uint64_t pd[4];
        baseline(&v);
        nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) &
                 ~(uint64_t)VMX_PROC_SECONDARY_CTLS);
        nvmx_set(&v, VMCS_GUEST_CR0, 0x80000031);
        nvmx_set(&v, VMCS_GUEST_CR4, 0x2020);
        nvmx_set(&v, VMCS_GUEST_CR3, 0xB020);                      /* 32-byte aligned PDPT */
        nvmx_set(&v, VMCS_GUEST_PDPTE0, 0x123);                    /* ignored */
        l1_put64(0xB020, 0x1001);
        l1_put64(0xB028, 0x2001);
        l1_put64(0xB030, 0);
        l1_put64(0xB038, 0x4001);
        CHECK(nvmx_guest_pdptes(&g_caps, &v, l1_read, NULL, pd));
        CHECK(pd[0] == 0x1001 && pd[1] == 0x2001 && pd[2] == 0 && pd[3] == 0x4001);
        CHECK(GS(&v) == 0);
        l1_put64(0xB030, 0x3081);                                  /* bit 7 reserved */
        CHECK(GS(&v) == NV_GS_PDPTE);
        CHECK(nvmx_check_guest_state(&g_caps, &v, NULL, NULL) == NV_GS_PDPTE);
        nvmx_set(&v, VMCS_GUEST_CR4, 0x2000);                      /* 32-bit paging */
        CHECK(nvmx_guest_pdptes(&g_caps, &v, NULL, NULL, pd) && pd[0] == 0);
        CHECK(GS(&v) == 0);
    }
}

static void test_merge(void)
{
    nvmx_vmcs12_t v;
    nvmx_l0_ctls_t l0;
    nvmx_ctls02_t o;

    memset(&l0, 0, sizeof(l0));
    l0.pin = VMX_PIN_EXTERNAL_INTR | VMX_PIN_NMI_EXITING | 0x16;
    l0.proc = VMX_PROC_HLT_EXITING | VMX_PROC_USE_IO_BITMAPS |
              VMX_PROC_USE_MSR_BITMAPS | VMX_PROC_SECONDARY_CTLS;
    l0.proc2 = VMX_PROC2_EPT | VMX_PROC2_VPID | VMX_PROC2_UNRESTRICTED_GUEST;
    l0.exit = VMX_EXIT_HOST_ADDR_SPACE_SIZE | VMX_EXIT_SAVE_EFER |
              VMX_EXIT_LOAD_EFER | VMX_EXIT_ACK_INTR_ON_EXIT | 0x36DFF;
    l0.entry = VMX_ENTRY_LOAD_EFER | VMX_ENTRY_IA32E_MODE | 0x11FF;
    l0.pin0 = 0x16; l0.pin1 = 0x7F;
    l0.proc0 = 0x04006172; l0.proc1 = 0xFFF9FFFE;
    l0.proc2_0 = 0; l0.proc2_1 = 0x10FF;
    l0.exit0 = 0x36DFF; l0.exit1 = 0x3FFFFF;
    l0.entry0 = 0x11FF; l0.entry1 = 0xFFFF;
    l0.vpid02 = true;

    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
             VMX_PROC_USE_IO_BITMAPS | VMX_PROC_USE_MSR_BITMAPS |
             VMX_PROC_RDTSC_EXITING | VMX_PROC_TSC_OFFSETTING);
    nvmx_set(&v, VMCS_TSC_OFFSET, 1000);
    nvmx_set(&v, VMCS_EXCEPTION_BITMAP, 1u << 6);
    nvmx_set(&v, VMCS_PAGE_FAULT_ERROR_MASK, 2);
    nvmx_set(&v, VMCS_PAGE_FAULT_ERROR_MATCH, 2);
    nvmx_set(&v, VMCS_CR0_GUEST_HOST_MASK, 0x1);          /* L1 owns PE */
    nvmx_set(&v, VMCS_CR0_READ_SHADOW, 0x1);              /* L2 reads PE=1 */
    nvmx_set(&v, VMCS_GUEST_CR0, 0x30);
    nvmx_set(&v, VMCS_CR4_GUEST_HOST_MASK, 0x2000);
    nvmx_set(&v, VMCS_CR4_READ_SHADOW, 0);

    l0.tsc_offset = 5;
    l0.proc |= VMX_PROC_TSC_OFFSETTING;
    nvmx_merge_controls(&v, &l0, &o);

    /* L0's bitmaps are not used in VMCS02: every port and MSR exits. */
    CHECK(o.proc & VMX_PROC_UNCOND_IO_EXITING);
    CHECK(!(o.proc & VMX_PROC_USE_IO_BITMAPS) && !(o.proc & VMX_PROC_USE_MSR_BITMAPS));
    CHECK(o.proc & VMX_PROC_HLT_EXITING);
    CHECK(o.proc & VMX_PROC_RDTSC_EXITING);               /* L1's exit */
    CHECK(o.proc & VMX_PROC_TSC_OFFSETTING && o.tsc_offset == 1005);
    CHECK(o.proc2 & VMX_PROC2_EPT && o.proc2 & VMX_PROC2_VPID);
    CHECK(o.proc2 & VMX_PROC2_UNRESTRICTED_GUEST);
    CHECK(o.use_ept12);
    CHECK(o.pin & VMX_PIN_EXTERNAL_INTR && o.pin & VMX_PIN_NMI_EXITING);
    CHECK(o.exception_bitmap == (1u << 6) && o.pf_mask == 2 && o.pf_match == 2);
    CHECK(o.cr0_mask == ~0ULL && o.cr4_mask == ~0ULL);
    CHECK(o.cr0_shadow == 0x31);          /* PE from L1's shadow, rest L2's */
    CHECK(o.cr4_shadow == 0);             /* VMXE hidden by L1 */
    CHECK(!(o.entry & VMX_ENTRY_IA32E_MODE));             /* L2 not 64-bit */
    CHECK(o.entry & VMX_ENTRY_LOAD_EFER);
    CHECK(o.exit == l0.exit);

    /* L1 without EPT, without unrestricted guest: VMCS02 still uses EPT
     * (EPT01), and never unrestricted guest. */
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, 0);
    nvmx_set(&v, VMCS_ENTRY_CTLS, g_caps.entry0 | VMX_ENTRY_IA32E_MODE);
    l0.vpid02 = false;
    l0.exception_bitmap = 1u << 14;
    nvmx_merge_controls(&v, &l0, &o);
    CHECK(o.proc2 & VMX_PROC2_EPT);
    CHECK(!(o.proc2 & VMX_PROC2_UNRESTRICTED_GUEST) && !(o.proc2 & VMX_PROC2_VPID));
    CHECK(!o.use_ept12);
    CHECK(o.entry & VMX_ENTRY_IA32E_MODE);
    CHECK(o.exception_bitmap & (1u << 14) && o.pf_mask == 0 && o.pf_match == 0);

    /* Virtual NMIs are L1's choice (L0's own setting is dropped); the
     * timer runs when L1 asks; L1's NMI-window exiting goes through. */
    l0.pin |= VMX_PIN_VIRTUAL_NMIS;
    baseline(&v);
    nvmx_merge_controls(&v, &l0, &o);
    CHECK(!(o.pin & VMX_PIN_VIRTUAL_NMIS) && !(o.pin & VMX_PIN_PREEMPTION_TIMER));
    nvmx_set(&v, VMCS_PIN_BASED_CTLS, g_caps.pin0 | VMX_PIN_NMI_EXITING |
                                      VMX_PIN_VIRTUAL_NMIS | VMX_PIN_PREEMPTION_TIMER);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                       VMX_PROC_NMI_WINDOW_EXITING);
    nvmx_merge_controls(&v, &l0, &o);
    CHECK((o.pin & (VMX_PIN_VIRTUAL_NMIS | VMX_PIN_PREEMPTION_TIMER | VMX_PIN_NMI_EXITING)) ==
          (VMX_PIN_VIRTUAL_NMIS | VMX_PIN_PREEMPTION_TIMER | VMX_PIN_NMI_EXITING));
    CHECK(o.proc & VMX_PROC_NMI_WINDOW_EXITING);

    /* TPR shadow and APIC-access virtualization go to VMCS02 only when L1
     * sets them; with the TPR shadow, L0's CR8 exits are dropped. */
    baseline(&v);
    l0.proc |= VMX_PROC_CR8_LOAD_EXITING | VMX_PROC_CR8_STORE_EXITING;
    nvmx_merge_controls(&v, &l0, &o);
    CHECK(!(o.proc & VMX_PROC_TPR_SHADOW) && !(o.proc2 & VMX_PROC2_VIRT_APIC_ACCESS));
    CHECK(o.proc & VMX_PROC_CR8_LOAD_EXITING);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                       VMX_PROC_TPR_SHADOW | VMX_PROC_CR8_STORE_EXITING);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, nvmx_get(&v, VMCS_PROC_BASED_CTLS2) |
                                        VMX_PROC2_VIRT_APIC_ACCESS);
    nvmx_merge_controls(&v, &l0, &o);
    CHECK((o.proc & VMX_PROC_TPR_SHADOW) && (o.proc2 & VMX_PROC2_VIRT_APIC_ACCESS));
    CHECK(!(o.proc & VMX_PROC_CR8_LOAD_EXITING) && (o.proc & VMX_PROC_CR8_STORE_EXITING));
    l0.proc &= ~(uint32_t)(VMX_PROC_CR8_LOAD_EXITING | VMX_PROC_CR8_STORE_EXITING);
}


static void test_exit_owner(void)
{
    nvmx_vmcs12_t v;
    nvmx_exit_t e;

    baseline(&v);
    memset(&e, 0, sizeof(e));

    e.reason = VMX_EXIT_CPUID;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.reason = VMX_EXIT_VMCALL;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.reason = VMX_EXIT_VMREAD;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    /* TPR below threshold / APIC access: L1's when it set the control. */
    e.reason = VMX_EXIT_TPR_BELOW_THRESHOLD;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    e.reason = VMX_EXIT_APIC_ACCESS;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                       VMX_PROC_TPR_SHADOW);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, nvmx_get(&v, VMCS_PROC_BASED_CTLS2) |
                                        VMX_PROC2_VIRT_APIC_ACCESS);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.reason = VMX_EXIT_TPR_BELOW_THRESHOLD;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    baseline(&v);
    e.reason = VMX_EXIT_EXTERNAL_INTR;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    e.reason = VMX_EXIT_HLT;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) &
                                       ~(uint64_t)VMX_PROC_HLT_EXITING);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    e.reason = VMX_EXIT_ENTRY_FAIL_GUEST;
    e.entry_failure = true;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.entry_failure = false;

    /* EPT: walked when L1 uses EPT, L0's otherwise. */
    e.reason = VMX_EXIT_EPT_VIOLATION;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_EPT);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, 0);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    baseline(&v);

    /* Exceptions: bitmap, #PF error-code mask/match, NMIs stay with L0. */
    e.reason = VMX_EXIT_EXCEPTION_NMI;
    e.intr_info = VMX_INTR_INFO_VALID | (3 << 8) | 6;           /* #UD */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    nvmx_set(&v, VMCS_EXCEPTION_BITMAP, 1u << 6);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.intr_info = VMX_INTR_INFO_VALID | (3 << 8) | 14;          /* #PF */
    e.intr_error = 2;                                            /* write */
    nvmx_set(&v, VMCS_PAGE_FAULT_ERROR_MASK, 2);
    nvmx_set(&v, VMCS_PAGE_FAULT_ERROR_MATCH, 2);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);   /* bit 0, match */
    nvmx_set(&v, VMCS_EXCEPTION_BITMAP, 1u << 14);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);   /* bit 1, match */
    e.intr_error = 0;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);   /* bit 1, no match */
    e.intr_info = VMX_INTR_INFO_VALID | (2 << 8) | 2;           /* NMI */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);

    /* I/O: unconditional exiting, then bitmaps in L1 memory. */
    baseline(&v);
    e.reason = VMX_EXIT_IO_INSTR;
    e.qual = (0x3F8ULL << 16) | 0;                               /* OUT 0x3F8, 1 byte */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                       VMX_PROC_UNCOND_IO_EXITING);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                       VMX_PROC_USE_IO_BITMAPS);
    nvmx_set(&v, VMCS_IO_BITMAP_A, 0x40000);
    nvmx_set(&v, VMCS_IO_BITMAP_B, 0x41000);
    memset(g_l1mem + 0x40000, 0, 0x2000);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);   /* bit clear */
    g_l1mem[0x40000 + 0x3F9 / 8] |= 1 << (0x3F9 % 8);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);   /* other port */
    e.qual = (0x3F8ULL << 16) | 1;                               /* 2 bytes: 0x3F8-9 */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.qual = (0x8000ULL << 16) | 0;
    g_l1mem[0x41000] = 1;                                        /* port 0x8000 in B */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.qual = (0xFFFFULL << 16) | 1;                              /* wraps */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    nvmx_set(&v, VMCS_IO_BITMAP_A, 0x7FF000);                    /* unreadable */
    e.qual = (0x60ULL << 16);
    nvmx_set(&v, VMCS_IO_BITMAP_A, L1MEM_SIZE);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);

    /* MSRs */
    baseline(&v);
    e.reason = VMX_EXIT_RDMSR;
    e.msr = 0x10;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);   /* no bitmap */
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                       VMX_PROC_USE_MSR_BITMAPS);
    nvmx_set(&v, VMCS_MSR_BITMAP, 0x42000);
    memset(g_l1mem + 0x42000, 0, 0x1000);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    g_l1mem[0x42000 + 0x800 + 0x10 / 8] |= 1 << (0x10 % 8);     /* write-low TSC */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    e.reason = VMX_EXIT_WRMSR;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.reason = VMX_EXIT_RDMSR;
    e.msr = 0xC0000080;                                          /* EFER */
    g_l1mem[0x42000 + 0x400 + 0x80 / 8] |= 1 << (0x80 % 8);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.msr = 0x40000000;                                          /* outside ranges */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);

    /* CR accesses */
    baseline(&v);
    e.reason = VMX_EXIT_CR_ACCESS;
    nvmx_set(&v, VMCS_CR0_GUEST_HOST_MASK, 0x1);
    nvmx_set(&v, VMCS_CR0_READ_SHADOW, 0x0);
    e.qual = 0;                                                  /* MOV to CR0 */
    e.cr_src = 0x30;                                             /* PE unchanged */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    e.cr_src = 0x31;                                             /* PE flips */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.qual = 3;                                                  /* MOV to CR3 */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    nvmx_set(&v, VMCS_CR3_TARGET_COUNT, 2);
    nvmx_set(&v, VMCS_CR3_TARGET_VALUE1, 0x5000);
    e.cr_src = 0x5000;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    e.qual = 3 | (1 << 4);                                       /* MOV from CR3 */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.qual = 2 << 4;                                             /* CLTS */
    nvmx_set(&v, VMCS_CR0_GUEST_HOST_MASK, 0x8);
    nvmx_set(&v, VMCS_CR0_READ_SHADOW, 0x8);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    nvmx_set(&v, VMCS_CR0_READ_SHADOW, 0x0);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    e.qual = (3 << 4) | (1ULL << 16);                            /* LMSW PE=1 */
    nvmx_set(&v, VMCS_CR0_GUEST_HOST_MASK, 0x1);
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    nvmx_set(&v, VMCS_CR0_READ_SHADOW, 0x1);                     /* PE already 1 */
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
}

/* EPT entries */
#define EPT_RWX 7
#define EPT_WB  (6 << 3)

static uint64_t l0_base;        /* EPT01 maps L1 GPA g -> HPA g + l0_base */
static uint8_t *g_l0mem;
#define L0MEM_SIZE (1u << 20)
static bool l0_read(void *ctx, uint64_t pa, void *dst, uint64_t len)
{
    (void)ctx;
    if (pa >= L0MEM_SIZE || len > L0MEM_SIZE - pa)
        return false;
    memcpy(dst, g_l0mem + pa, len);
    return true;
}
static void l0_put64(uint64_t pa, uint64_t v) { memcpy(g_l0mem + pa, &v, 8); }

static void test_ept(void)
{
    const uint64_t cap = g_caps.ept_vpid_cap;
    const unsigned maxphy = 39;
    nvmx_ept_walk_t w;
    nvmx_ept_comp_t r;

    /* EPT12 in L1 memory: PML4 0x100000, PDPT 0x101000, PD 0x102000,
     * PT 0x103000.
     *   L2 0x0000-0x0FFF -> L1 0x300000 (RWX)
     *   L2 0x1000        -> L1 0x301000 (R only)
     *   L2 0x2000        -> L1 0x302000 (W without R: misconfig)
     *   L2 0x3000        -> L1 0x7F0000 (RWX, not RAM in EPT01)
     *   L2 0x200000 (2 MiB page) -> L1 0x400000
     *   L2 0x40000000 (1 GiB page) -> L1 0x0 */
    memset(g_l1mem, 0, L1MEM_SIZE);
    uint64_t eptp12 = 0x100000 | 6 | (3 << 3);
    l1_put64(0x100000, 0x101000 | EPT_RWX);
    l1_put64(0x101000, 0x102000 | EPT_RWX);
    l1_put64(0x101000 + 8, 0x0 | 0x80 | EPT_RWX | EPT_WB);      /* 1 GiB */
    l1_put64(0x102000, 0x103000 | EPT_RWX);
    l1_put64(0x102000 + 8, 0x400000 | 0x80 | EPT_RWX | EPT_WB); /* 2 MiB */
    l1_put64(0x103000 + 0 * 8, 0x300000 | EPT_RWX | EPT_WB);
    l1_put64(0x103000 + 1 * 8, 0x301000 | 1 | EPT_WB);
    l1_put64(0x103000 + 2 * 8, 0x302000 | 2 | EPT_WB);
    l1_put64(0x103000 + 3 * 8, 0x7F0000 | EPT_RWX | EPT_WB);

    /* EPT01 in L0 memory: L1 -> HPA 0x10000000 + g (2 MiB pages, 0-6 MiB);
     * 0x7F0000 is not mapped (L1 MMIO). */
    memset(g_l0mem, 0, L0MEM_SIZE);
    l0_base = 0x10000000;
    uint64_t eptp01 = 0x1000 | 6 | (3 << 3);
    l0_put64(0x1000, 0x2000 | EPT_RWX);
    l0_put64(0x2000, 0x3000 | EPT_RWX);
    l0_put64(0x3000 + 0 * 8, (l0_base + 0x000000) | 0x80 | EPT_RWX | EPT_WB);
    l0_put64(0x3000 + 1 * 8, (l0_base + 0x200000) | 0x80 | EPT_RWX | EPT_WB);
    l0_put64(0x3000 + 2 * 8, (l0_base + 0x400000) | 0x80 | EPT_RWX | EPT_WB);
    uint64_t cap01 = NVMX_EPT_CAP_2M | NVMX_EPT_CAP_1G;

    /* Plain walks */
    nvmx_ept_walk(l1_read, NULL, eptp12, 0x0ABC, maxphy, cap, &w);
    CHECK(w.status == NVMX_EPT_OK && w.pa == 0x300ABC && w.perms == 7 && w.level == 1);
    nvmx_ept_walk(l1_read, NULL, eptp12, 0x212345, maxphy, cap, &w);
    CHECK(w.status == NVMX_EPT_OK && w.pa == 0x412345 && w.level == 2);
    nvmx_ept_walk(l1_read, NULL, eptp12, 0x40001234, maxphy, cap, &w);
    CHECK(w.status == NVMX_EPT_OK && w.pa == 0x1234 && w.level == 3);
    nvmx_ept_walk(l1_read, NULL, eptp12, 0x5000, maxphy, cap, &w);
    CHECK(w.status == NVMX_EPT_VIOLATION && w.perms == 0);
    nvmx_ept_walk(l1_read, NULL, eptp12, 0x2000, maxphy, cap, &w);
    CHECK(w.status == NVMX_EPT_MISCONFIG);
    /* 1 GiB pages need the capability */
    nvmx_ept_walk(l1_read, NULL, eptp12, 0x40001234, maxphy, NVMX_EPT_CAP_2M, &w);
    CHECK(w.status == NVMX_EPT_MISCONFIG);
    /* Bad memory type, reserved address bits, non-leaf bits 7:3 */
    l1_put64(0x103000 + 4 * 8, 0x304000 | EPT_RWX | (2 << 3));
    nvmx_ept_walk(l1_read, NULL, eptp12, 0x4000, maxphy, cap, &w);
    CHECK(w.status == NVMX_EPT_MISCONFIG);
    l1_put64(0x103000 + 4 * 8, (1ULL << 45) | EPT_RWX | EPT_WB);
    nvmx_ept_walk(l1_read, NULL, eptp12, 0x4000, maxphy, cap, &w);
    CHECK(w.status == NVMX_EPT_MISCONFIG);
    l1_put64(0x103000 + 4 * 8, 0);
    l1_put64(0x100000 + 8, 0x101000 | EPT_RWX | 0x10);          /* PML4E bit 4 */
    nvmx_ept_walk(l1_read, NULL, eptp12, 0x8000000000ULL, maxphy, cap, &w);
    CHECK(w.status == NVMX_EPT_MISCONFIG);
    l1_put64(0x100000 + 8, 0);

    /* Composition */
    nvmx_ept_compose(l1_read, NULL, eptp12, cap, l0_read, NULL, eptp01, cap01,
                     maxphy, 0x0ABC, 1, &r);
    CHECK(r.status == NVMX_EPT_OK);
    CHECK(r.gpa1 == 0x300ABC && r.hpa == l0_base + 0x300000 && r.perms == 7);
    CHECK(r.memtype == 6);
    nvmx_ept_compose(l1_read, NULL, eptp12, cap, l0_read, NULL, eptp01, cap01,
                     maxphy, 0x1010, 1, &r);                     /* read of R page */
    CHECK(r.status == NVMX_EPT_OK && r.perms == 1 && r.hpa == l0_base + 0x301000);
    nvmx_ept_compose(l1_read, NULL, eptp12, cap, l0_read, NULL, eptp01, cap01,
                     maxphy, 0x1010, 2, &r);                     /* write of R page */
    CHECK(r.status == NVMX_EPT_VIOLATION && r.perms12 == 1);
    nvmx_ept_compose(l1_read, NULL, eptp12, cap, l0_read, NULL, eptp01, cap01,
                     maxphy, 0x5000, 1, &r);                     /* not in EPT12 */
    CHECK(r.status == NVMX_EPT_VIOLATION && r.perms12 == 0);
    nvmx_ept_compose(l1_read, NULL, eptp12, cap, l0_read, NULL, eptp01, cap01,
                     maxphy, 0x2000, 1, &r);
    CHECK(r.status == NVMX_EPT_MISCONFIG);
    nvmx_ept_compose(l1_read, NULL, eptp12, cap, l0_read, NULL, eptp01, cap01,
                     maxphy, 0x3000, 1, &r);                     /* L1 MMIO */
    CHECK(r.status == NVMX_EPT_L0_MISS && r.gpa1 == 0x7F0000);
    nvmx_ept_compose(l1_read, NULL, eptp12, cap, l0_read, NULL, eptp01, cap01,
                     maxphy, 0x212345, 4, &r);                   /* 2M in EPT12 */
    CHECK(r.status == NVMX_EPT_OK && r.hpa == l0_base + 0x412000);
    nvmx_ept_compose(l1_read, NULL, eptp12, cap, l0_read, NULL, eptp01, cap01,
                     maxphy, 0x40201000, 1, &r);                 /* 1G in EPT12 */
    CHECK(r.status == NVMX_EPT_OK && r.gpa1 == 0x201000 && r.hpa == l0_base + 0x201000);

    /* EPT01 read-only for an L1 page: EPT02 gets the intersection. */
    l0_put64(0x3000 + 2 * 8, (l0_base + 0x400000) | 0x80 | 5 | EPT_WB);   /* R+X */
    nvmx_ept_compose(l1_read, NULL, eptp12, cap, l0_read, NULL, eptp01, cap01,
                     maxphy, 0x212345, 1, &r);
    CHECK(r.status == NVMX_EPT_OK && r.perms == 5);
    nvmx_ept_compose(l1_read, NULL, eptp12, cap, l0_read, NULL, eptp01, cap01,
                     maxphy, 0x212345, 2, &r);
    CHECK(r.status == NVMX_EPT_L0_MISS);

    /* Exit qualification for L1 */
    uint64_t hwq = 0x1 | (1 << 7) | (1 << 8) | (0x7 << 3) | (1 << 9);
    CHECK(nvmx_ept_violation_qual(hwq, 0) == (0x1 | (1 << 7) | (1 << 8)));
    CHECK(nvmx_ept_violation_qual(0x2, 1) == (0x2 | (1 << 3)));
}

static void test_exit_record_and_host_load(void)
{
    nvmx_vmcs12_t v;
    nvmx_exit_rec_t r;
    nvmx_l1_state_t s;

    baseline(&v);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | 0x30);
    memset(&r, 0, sizeof(r));
    r.reason = VMX_EXIT_EPT_VIOLATION;
    r.qual = 0x181;
    r.guest_phys = 0x5000;
    r.instr_len = 3;
    nvmx_vmexit_record(&v, &r);
    CHECK(nvmx_get(&v, VMCS_EXIT_REASON) == 48);
    CHECK(nvmx_get(&v, VMCS_EXIT_QUALIFICATION) == 0x181);
    CHECK(nvmx_get(&v, VMCS_GUEST_PHYS_ADDR) == 0x5000);
    CHECK(nvmx_get(&v, VMCS_EXIT_INSTR_LEN) == 3);
    CHECK(nvmx_get(&v, VMCS_ENTRY_INTR_INFO) == 0x30);          /* valid cleared */

    nvmx_set(&v, VMCS_HOST_FS_BASE, 0x7000);
    nvmx_set(&v, VMCS_HOST_TR_BASE, 0x2E800);
    nvmx_load_host_state(&v, 0x60000030 /* CD|NW|ET|NE */, 0x801 /* NXE|SCE */, &s);
    CHECK(s.cr0 == (0x80000031 | 0x60000000));                  /* CD, NW kept */
    CHECK(s.cr3 == 0x10000 && s.cr4 == 0x2020);
    CHECK(s.ia32e && s.efer == (0x801 | 0x500));                /* LME|LMA from size */
    CHECK(s.seg[1].sel == 0x08 && s.seg[1].ar == 0xA09B);       /* 64-bit CS */
    CHECK(s.seg[2].ar == 0xC093);                               /* SS */
    CHECK(s.seg[4].ar == 0x10000 && s.seg[4].base == 0x7000);   /* FS: null, base */
    CHECK(s.seg[6].ar == 0x10000);                              /* LDTR unusable */
    CHECK(s.seg[7].sel == 0x18 && s.seg[7].ar == 0x8B && s.seg[7].limit == 0x67);
    CHECK(s.seg[7].base == 0x2E800);
    CHECK(s.rip == 0x20400 && s.rsp == 0x23000 && s.rflags == 2 && s.dr7 == 0x400);

    nvmx_set(&v, VMCS_EXIT_CTLS, nvmx_get(&v, VMCS_EXIT_CTLS) | VMX_EXIT_LOAD_EFER);
    nvmx_set(&v, VMCS_HOST_EFER, 0x500);
    nvmx_load_host_state(&v, 0x30, 0x801, &s);
    CHECK(s.efer == 0x500);
}

/* MSR areas: a fake MSR file. */
static uint64_t g_msr[4];
static const uint32_t g_msr_idx[4] = { 0x174, 0xC0000080, 0x277, 0x10 };
static int g_msr_sets;

static bool msr_get(void *ctx, uint32_t msr, uint64_t *val)
{
    (void)ctx;
    for (int i = 0; i < 4; i++)
        if (g_msr_idx[i] == msr) { *val = g_msr[i]; return true; }
    return false;                               /* #GP */
}

static bool msr_set(void *ctx, uint32_t msr, uint64_t val)
{
    (void)ctx;
    if (msr == 0x277 && (val & 0xF8F8F8F8F8F8F8F8ULL))
        return false;                           /* PAT reserved bits: #GP */
    for (int i = 0; i < 4; i++)
        if (g_msr_idx[i] == msr) { g_msr[i] = val; g_msr_sets++; return true; }
    return false;
}

static bool l1_write(void *ctx, uint64_t pa, const void *src, uint64_t len)
{
    (void)ctx;
    if (pa >= L1MEM_SIZE || len > L1MEM_SIZE - pa)
        return false;
    memcpy(g_l1mem + pa, src, len);
    return true;
}

static void msr_entry(uint64_t pa, uint64_t idx, uint64_t data)
{
    l1_put64(pa, idx);
    l1_put64(pa + 8, data);
}

static void test_msr_areas(void)
{
    uint64_t x;

    CHECK(nvmx_msr_index_ok(0x174, true) && nvmx_msr_index_ok(0x174, false));
    CHECK(!nvmx_msr_index_ok(0x808, true) && !nvmx_msr_index_ok(0x8FF, false));
    CHECK(!nvmx_msr_index_ok(0x9E, true) && !nvmx_msr_index_ok(0x9E, false));
    CHECK(!nvmx_msr_index_ok(0xC0000100, true) && nvmx_msr_index_ok(0xC0000100, false));
    CHECK(!nvmx_msr_index_ok(0xC0000101, true) && nvmx_msr_index_ok(0xC0000101, false));
    CHECK(!nvmx_msr_index_ok(0x9B, true) && nvmx_msr_index_ok(0x9B, false));

    /* Load: in order; the 1-based index of the first bad entry; the ones
     * before it stay loaded. */
    memset(g_msr, 0, sizeof(g_msr));
    g_msr_sets = 0;
    msr_entry(0xD000, 0x174, 0x10);
    msr_entry(0xD010, 0x277, 0x0007040600070406ULL);
    msr_entry(0xD020, 0x174, 0x20);
    CHECK(nvmx_msr_load(0xD000, 3, l1_read, NULL, msr_set, NULL) == 0);
    CHECK(g_msr[0] == 0x20 && g_msr[2] == 0x0007040600070406ULL && g_msr_sets == 3);
    CHECK(nvmx_msr_load(0xD000, 0, l1_read, NULL, msr_set, NULL) == 0);
    msr_entry(0xD010, 0xC0000100, 0);                   /* FS base */
    g_msr_sets = 0;
    CHECK(nvmx_msr_load(0xD000, 3, l1_read, NULL, msr_set, NULL) == 2);
    CHECK(g_msr_sets == 1);
    msr_entry(0xD010, 0x277, 0x0707040600070406ULL | (1ULL << 63)); /* refused */
    CHECK(nvmx_msr_load(0xD000, 3, l1_read, NULL, msr_set, NULL) == 2);
    msr_entry(0xD010, 0x277 | (1ULL << 32), 0);         /* reserved bits */
    CHECK(nvmx_msr_load(0xD000, 3, l1_read, NULL, msr_set, NULL) == 2);
    msr_entry(0xD010, 0x1234, 0);                       /* no such MSR */
    CHECK(nvmx_msr_load(0xD000, 3, l1_read, NULL, msr_set, NULL) == 2);
    msr_entry(0xD010, 0x830, 0);                        /* x2APIC ICR */
    CHECK(nvmx_msr_load(0xD000, 3, l1_read, NULL, msr_set, NULL) == 2);
    msr_entry(L1MEM_SIZE - 16, 0x174, 5);               /* the 2nd is outside RAM */
    CHECK(nvmx_msr_load(L1MEM_SIZE - 16, 2, l1_read, NULL, msr_set, NULL) == 2);
    CHECK(nvmx_msr_load(0xD000, NVMX_MSR_AREA_MAX + 1, l1_read, NULL,
                        msr_set, NULL) != 0);

    /* Store: each entry's data gets the MSR; a bad index fails there. */
    g_msr[0] = 0x1111;
    g_msr[1] = 0x500;
    msr_entry(0xE000, 0x174, 0);
    msr_entry(0xE010, 0xC0000080, 0);
    msr_entry(0xE020, 0xC0000100, 0);                   /* FS base: may be stored */
    CHECK(nvmx_msr_store(0xE000, 2, l1_read, l1_write, NULL, msr_get, NULL) == 0);
    memcpy(&x, g_l1mem + 0xE008, 8);
    CHECK(x == 0x1111);
    memcpy(&x, g_l1mem + 0xE018, 8);
    CHECK(x == 0x500);
    CHECK(nvmx_msr_store(0xE000, 3, l1_read, l1_write, NULL, msr_get, NULL) == 3);
    msr_entry(0xE010, 0x9E, 0);                         /* SMBASE */
    CHECK(nvmx_msr_store(0xE000, 2, l1_read, l1_write, NULL, msr_get, NULL) == 2);
    msr_entry(0xE010, 0x174 | (1ULL << 40), 0);
    CHECK(nvmx_msr_store(0xE000, 2, l1_read, l1_write, NULL, msr_get, NULL) == 2);
}

static bool l1_or64(void *ctx, uint64_t pa, uint64_t bits)
{
    uint64_t e;
    (void)ctx;
    if ((pa & 7) || pa + 8 > L1MEM_SIZE)
        return false;
    memcpy(&e, g_l1mem + pa, 8);
    e |= bits;
    memcpy(g_l1mem + pa, &e, 8);
    return true;
}

static uint64_t l1_get64(uint64_t pa)
{
    uint64_t v;
    memcpy(&v, g_l1mem + pa, 8);
    return v;
}

static void test_ept_ad(void)
{
    /* EPT12: L2 0x0000 -> L1 0x60000 (4 KiB), L2 0x200000 -> 2 MiB page */
    const uint64_t pml4 = 0x50000, pdpt = 0x51000, pd = 0x52000, pt = 0x53000;
    memset(g_l1mem + pml4, 0, 0x4000);
    l1_put64(pml4, pdpt | 7);
    l1_put64(pdpt, pd | 7);
    l1_put64(pd, pt | 7);
    l1_put64(pd + 8, 0x400000 | 0x80 | 0x37);           /* 2 MiB leaf */
    l1_put64(pt, 0x60000 | 0x37);

    const uint64_t eptp = pml4 | (3 << 3) | 6;
    /* Without EPTP bit 6: nothing changes, writes allowed. */
    CHECK(nvmx_ept_set_ad(l1_read, l1_or64, NULL, eptp, 0x10, 39, 2));
    CHECK(!(l1_get64(pml4) & 0x300) && !(l1_get64(pt) & 0x300));

    /* A read sets A along the walk; the leaf stays clean. */
    CHECK(!nvmx_ept_set_ad(l1_read, l1_or64, NULL, eptp | 0x40, 0x10, 39, 1));
    CHECK((l1_get64(pml4) & 0x300) == 0x100 && (l1_get64(pdpt) & 0x300) == 0x100);
    CHECK((l1_get64(pd) & 0x300) == 0x100 && (l1_get64(pt) & 0x300) == 0x100);
    /* A write sets D in the leaf only. */
    CHECK(nvmx_ept_set_ad(l1_read, l1_or64, NULL, eptp | 0x40, 0x10, 39, 3));
    CHECK((l1_get64(pt) & 0x300) == 0x300 && (l1_get64(pd) & 0x300) == 0x100);
    /* Once dirty, a read reports it. */
    CHECK(nvmx_ept_set_ad(l1_read, l1_or64, NULL, eptp | 0x40, 0x20, 39, 1));
    /* A 2 MiB leaf */
    CHECK(nvmx_ept_set_ad(l1_read, l1_or64, NULL, eptp | 0x40, 0x201000, 39, 2));
    CHECK((l1_get64(pd + 8) & 0x300) == 0x300);
    /* Not mapped: false, nothing set */
    CHECK(!nvmx_ept_set_ad(l1_read, l1_or64, NULL, eptp | 0x40, 0x40000000, 39, 1));
    CHECK(!(l1_get64(pdpt + 8) & 0x100));

    /* Execute-only leaves are a misconfiguration unless advertised. */
    nvmx_ept_walk_t w;
    l1_put64(pt + 8, 0x61000 | 0x34);                   /* X only, WB */
    nvmx_ept_walk(l1_read, NULL, eptp, 0x1000, 39, 0, &w);
    CHECK(w.status == NVMX_EPT_MISCONFIG);
    nvmx_ept_walk(l1_read, NULL, eptp, 0x1000, 39, NVMX_EPT_CAP_EXEC_ONLY, &w);
    CHECK(w.status == NVMX_EPT_OK && w.perms == 4 && w.pa == 0x61000);
}

static void test_shadow_route(void)
{
    nvmx_vmcs12_t v;
    const uint64_t rbm = 0x70000, wbm = 0x71000;

    CHECK(g_caps.proc2_1 & VMX_PROC2_VMCS_SHADOWING);
    memset(g_l1mem + rbm, 0, 0x2000);
    baseline(&v);
    /* Shadowing off: every VMREAD/VMWRITE exits to L1. */
    CHECK(nvmx_shadow_route(&v, false, VMCS_GUEST_RIP, l1_read, NULL) == NVMX_SHADOW_EXIT);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, nvmx_get(&v, VMCS_PROC_BASED_CTLS2) |
                                        VMX_PROC2_VMCS_SHADOWING);
    nvmx_set(&v, VMCS_VMREAD_BITMAP, rbm);
    nvmx_set(&v, VMCS_VMWRITE_BITMAP, wbm);
    CHECK(nvmx_shadow_route(&v, false, VMCS_GUEST_RIP, l1_read, NULL) == NVMX_SHADOW_EMULATE);
    CHECK(nvmx_shadow_route(&v, true, VMCS_GUEST_RIP, l1_read, NULL) == NVMX_SHADOW_EMULATE);
    /* The field's bit: bits 14:0 of the encoding index the bitmap. */
    g_l1mem[rbm + (VMCS_GUEST_RIP >> 3)] |= (uint8_t)(1u << (VMCS_GUEST_RIP & 7));
    CHECK(nvmx_shadow_route(&v, false, VMCS_GUEST_RIP, l1_read, NULL) == NVMX_SHADOW_EXIT);
    CHECK(nvmx_shadow_route(&v, true, VMCS_GUEST_RIP, l1_read, NULL) == NVMX_SHADOW_EMULATE);
    CHECK(nvmx_shadow_route(&v, false, VMCS_GUEST_RSP, l1_read, NULL) == NVMX_SHADOW_EMULATE);
    g_l1mem[wbm + (0x4402 >> 3)] |= (uint8_t)(1u << (0x4402 & 7));
    CHECK(nvmx_shadow_route(&v, true, 0x4402, l1_read, NULL) == NVMX_SHADOW_EXIT);
    CHECK(nvmx_shadow_route(&v, false, 0x4402, l1_read, NULL) == NVMX_SHADOW_EMULATE);
    /* Bits 63:15 not 0: always an exit. */
    CHECK(nvmx_shadow_route(&v, false, 0x8000 | VMCS_GUEST_RSP, l1_read, NULL) == NVMX_SHADOW_EXIT);
    CHECK(nvmx_shadow_route(&v, false, (1ULL << 32) | VMCS_GUEST_RSP, l1_read, NULL) ==
          NVMX_SHADOW_EXIT);
    /* Without secondary controls the control is off. */
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) &
                                       ~(uint64_t)VMX_PROC_SECONDARY_CTLS);
    CHECK(nvmx_shadow_route(&v, false, VMCS_GUEST_RSP, l1_read, NULL) == NVMX_SHADOW_EXIT);
    /* A bitmap outside L1 RAM: the exit (L1 sees the access). */
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, nvmx_get(&v, VMCS_PROC_BASED_CTLS2) |
                                        VMX_PROC2_VMCS_SHADOWING);
    nvmx_set(&v, VMCS_VMREAD_BITMAP, 1ULL << 38);
    CHECK(nvmx_shadow_route(&v, false, VMCS_GUEST_RSP, l1_read, NULL) == NVMX_SHADOW_EXIT);

    /* VM entry: shadowing needs both bitmaps; the link pointer's shadow
     * indicator must match the control. */
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, nvmx_get(&v, VMCS_PROC_BASED_CTLS2) |
                                        VMX_PROC2_VMCS_SHADOWING);
    nvmx_set(&v, VMCS_VMREAD_BITMAP, rbm);
    nvmx_set(&v, VMCS_VMWRITE_BITMAP, wbm);
    CHECK(nvmx_check_controls(&g_caps, &v, l1_read, NULL) == 0);
    nvmx_set(&v, VMCS_VMWRITE_BITMAP, wbm + 8);
    CHECK(nvmx_check_controls(&g_caps, &v, l1_read, NULL) != 0);
    nvmx_set(&v, VMCS_VMWRITE_BITMAP, wbm);
    uint32_t rev = NVMX_VMCS12_REVISION | 0x80000000u;
    memcpy(g_l1mem + 0x72000, &rev, 4);
    nvmx_set(&v, VMCS_VMCS_LINK_PTR, 0x72000);
    CHECK(nvmx_check_guest_state(&g_caps, &v, l1_read, NULL) == 0);
    rev = NVMX_VMCS12_REVISION;
    memcpy(g_l1mem + 0x72000, &rev, 4);
    CHECK(nvmx_check_guest_state(&g_caps, &v, l1_read, NULL) != 0);
}

/* APIC virtualization for L2: the VMCS02 merge, exit routing, posted
 * interrupts and x2APIC virtualization on the virtual-APIC page. */
static uint32_t vp_rd(const uint8_t *p, unsigned off)
{
    uint32_t v;
    memcpy(&v, p + off, 4);
    return v;
}

static void test_apicv(void)
{
    nvmx_vmcs12_t v;
    nvmx_exit_t e;
    nvmx_l0_ctls_t l0;
    nvmx_ctls02_t o;

    /* Merge: APIC-register virtualization and virtual-interrupt delivery
     * pass to VMCS02 (the processor runs them on L1's page); virtualize
     * x2APIC mode never does (L0 emulates it on the MSR exits). */
    memset(&l0, 0, sizeof(l0));
    l0.pin = VMX_PIN_EXTERNAL_INTR | VMX_PIN_NMI_EXITING | 0x16;
    l0.proc = VMX_PROC_HLT_EXITING | VMX_PROC_SECONDARY_CTLS;
    l0.proc2 = VMX_PROC2_EPT;
    l0.exit = 0x36DFF | VMX_EXIT_HOST_ADDR_SPACE_SIZE | VMX_EXIT_ACK_INTR_ON_EXIT;
    l0.entry = 0x11FF | VMX_ENTRY_IA32E_MODE;
    l0.pin0 = 0x16; l0.pin1 = 0xFF;
    l0.proc0 = 0x04006172; l0.proc1 = 0xFFF9FFFE;
    l0.proc2_0 = 0; l0.proc2_1 = 0x37FF;
    l0.exit0 = 0x36DFF; l0.exit1 = 0x3FFFFF;
    l0.entry0 = 0x11FF; l0.entry1 = 0xFFFF;
    baseline(&v);
    nvmx_set(&v, VMCS_PIN_BASED_CTLS, nvmx_get(&v, VMCS_PIN_BASED_CTLS) |
                                      VMX_PIN_EXTERNAL_INTR | VMX_PIN_POSTED_INTR);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                       VMX_PROC_TPR_SHADOW);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, nvmx_get(&v, VMCS_PROC_BASED_CTLS2) |
             VMX_PROC2_APIC_REG_VIRT | VMX_PROC2_VIRT_INTR_DELIVERY | VMX_PROC2_VIRT_X2APIC);
    nvmx_merge_controls(&v, &l0, &o);
    CHECK(o.proc2 & VMX_PROC2_APIC_REG_VIRT);
    CHECK(o.proc2 & VMX_PROC2_VIRT_INTR_DELIVERY);
    CHECK(!(o.proc2 & VMX_PROC2_VIRT_X2APIC));
    CHECK(!(o.pin & VMX_PIN_POSTED_INTR));      /* emulated by L0 */
    CHECK(o.pin & VMX_PIN_EXTERNAL_INTR);

    /* Exit routing: EOI-induced and APIC-write exits are L1's when it set
     * the controls that cause them. */
    memset(&e, 0, sizeof(e));
    e.reason = VMX_EXIT_VIRT_EOI;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    e.reason = VMX_EXIT_APIC_WRITE;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L1);
    baseline(&v);
    e.reason = VMX_EXIT_VIRT_EOI;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);
    e.reason = VMX_EXIT_APIC_WRITE;
    CHECK(nvmx_exit_owner(&v, &e, l1_read, NULL) == NVMX_EXIT_TO_L0);

    /* Posted-interrupt processing */
    static uint8_t page[4096];
    uint8_t pid[64];
    uint16_t st;
    memset(page, 0, sizeof(page));
    memset(pid, 0, sizeof(pid));
    st = 0x0030;
    CHECK(nvmx_pi_process(page, pid, &st) == -1 && st == 0x0030);
    pid[0x51 / 8] |= 1u << (0x51 % 8);
    pid[0xE3 / 8] |= 1u << (0xE3 % 8);
    pid[32] = 1;                                /* ON */
    page[0x200 + 0x10 * 2] = 0x01;              /* VIRR 0x40 already set */
    CHECK(nvmx_pi_process(page, pid, &st) == 0xE3);
    CHECK(st == 0x00E3);                        /* RVI raised */
    CHECK(pid[32] == 0);
    for (unsigned i = 0; i < 32; i++)
        CHECK(pid[i] == 0);
    CHECK(vp_rd(page, 0x220) == (1u | (1u << 0x11)));     /* 0x40, 0x51 */
    CHECK(vp_rd(page, 0x270) == 1u << 3);                 /* 0xE3 */
    pid[0x40 / 8] |= 1;                         /* below RVI: RVI stays */
    CHECK(nvmx_pi_process(page, pid, &st) == 0x40 && st == 0x00E3);

    /* x2APIC virtualization */
    nvmx_apicv_t a;
    uint64_t val;
    memset(&a, 0, sizeof(a));
    memset(page, 0, sizeof(page));
    page[0x80] = 0x20;                          /* VTPR */
    page[0x20 + 3] = 0x05;                      /* ID 0x05000000 */
    page[0x300] = 0x11; page[0x310] = 0x22;     /* ICR */
    st = 0;
    val = 0;
    CHECK(nvmx_x2apic_msr(&a, false, 0x808, &val, page, &st) == NVMX_X2_NORMAL);
    a.proc2 = VMX_PROC2_VIRT_X2APIC;
    CHECK(nvmx_x2apic_msr(&a, false, 0x808, &val, page, &st) == NVMX_X2_DONE && val == 0x20);
    CHECK(nvmx_x2apic_msr(&a, false, 0x802, &val, page, &st) == NVMX_X2_NORMAL);
    CHECK(nvmx_x2apic_msr(&a, false, 0x7FF, &val, page, &st) == NVMX_X2_NORMAL);
    CHECK(nvmx_x2apic_msr(&a, false, 0x900, &val, page, &st) == NVMX_X2_NORMAL);
    val = 0x80B;
    CHECK(nvmx_x2apic_msr(&a, true, 0x80B, &val, page, &st) == NVMX_X2_NORMAL); /* no VID */
    /* TPR write: bits 63:8 #GP; below the threshold a trap-like exit */
    val = 0x100;
    CHECK(nvmx_x2apic_msr(&a, true, 0x808, &val, page, &st) == NVMX_X2_GP);
    a.tpr_threshold = 3;
    val = 0x30;
    CHECK(nvmx_x2apic_msr(&a, true, 0x808, &val, page, &st) == NVMX_X2_DONE);
    CHECK(page[0x80] == 0x30);
    val = 0x2F;
    CHECK(nvmx_x2apic_msr(&a, true, 0x808, &val, page, &st) == NVMX_X2_TPR_EXIT);
    CHECK(page[0x80] == 0x2F);
    /* APIC-register virtualization: reads from the page */
    a.proc2 |= VMX_PROC2_APIC_REG_VIRT;
    CHECK(nvmx_x2apic_msr(&a, false, 0x802, &val, page, &st) == NVMX_X2_DONE &&
          val == 0x05000000);
    CHECK(nvmx_x2apic_msr(&a, false, 0x830, &val, page, &st) == NVMX_X2_DONE &&
          val == 0x0000002200000011ULL);
    CHECK(nvmx_x2apic_msr(&a, false, 0x839, &val, page, &st) == NVMX_X2_NORMAL);
    CHECK(nvmx_x2apic_msr(&a, false, 0x80B, &val, page, &st) == NVMX_X2_NORMAL);
    /* Virtual-interrupt delivery: self-IPI, EOI */
    a.proc2 |= VMX_PROC2_VIRT_INTR_DELIVERY;
    val = 0x2F;                                 /* no threshold exit with VID */
    CHECK(nvmx_x2apic_msr(&a, true, 0x808, &val, page, &st) == NVMX_X2_DONE);
    val = 0x152;
    CHECK(nvmx_x2apic_msr(&a, true, 0x83F, &val, page, &st) == NVMX_X2_GP);
    val = 0x52;
    CHECK(nvmx_x2apic_msr(&a, true, 0x83F, &val, page, &st) == NVMX_X2_DONE);
    CHECK(vp_rd(page, 0x220) == 1u << 0x12 && st == 0x0052);
    val = 0x31;                                 /* lower: RVI stays */
    CHECK(nvmx_x2apic_msr(&a, true, 0x83F, &val, page, &st) == NVMX_X2_DONE && st == 0x0052);
    /* EOI: ISR 0x52 and 0x31 in service, SVI 0x52 */
    page[0x100 + 0x20 + 2] = 0x04;              /* VISR 0x52 */
    page[0x100 + 0x10 + 2] = 0x02;              /* VISR 0x31 */
    st = 0x5200;
    val = 1;
    CHECK(nvmx_x2apic_msr(&a, true, 0x80B, &val, page, &st) == NVMX_X2_GP);
    val = 0;
    CHECK(nvmx_x2apic_msr(&a, true, 0x80B, &val, page, &st) == NVMX_X2_DONE);
    CHECK(st == 0x3100 && vp_rd(page, 0x120) == 0 && vp_rd(page, 0x110) == 1u << 0x11);
    a.eoi_exit[0] = 1ULL << 0x31;               /* EOI-exit bitmap bit 0x31 */
    val = 0;
    CHECK(nvmx_x2apic_msr(&a, true, 0x80B, &val, page, &st) == NVMX_X2_EOI_EXIT);
    CHECK(val == 0x31 && st == 0x0000 && vp_rd(page, 0x110) == 0);
    val = 0;
    CHECK(nvmx_x2apic_msr(&a, true, 0x80C, &val, page, &st) == NVMX_X2_NORMAL);
}

int main(void)
{
    nvmx_host_caps_t h;

    g_l1mem = calloc(1, L1MEM_SIZE);
    g_l0mem = calloc(1, L0MEM_SIZE);
    assert(g_l1mem && g_l0mem);
    host_caps(&h);
    nvmx_caps_build(&h, &g_caps);

    test_field_table();
    test_field_encoding();
    test_vmread_vmwrite();
    test_caps();
    test_insn_checks();
    test_entry_checks();
    test_merge();
    test_exit_owner();
    test_ept();
    test_exit_record_and_host_load();
    test_msr_areas();
    test_ept_ad();
    test_shadow_route();
    test_apicv();

    free(g_l1mem);
    free(g_l0mem);
    printf("test_vmx_nested: %d checks passed\n", g_checks);
    return 0;
}
