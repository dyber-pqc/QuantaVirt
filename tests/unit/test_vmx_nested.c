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
    h->exit1 = 0x003FFFFF;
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

/* A VMCS12 that passes every check: L2 in real mode (unrestricted guest)
 * on EPT12, L1 a 64-bit host. */
static void baseline(nvmx_vmcs12_t *v)
{
    memset(v, 0, sizeof(*v));
    v->revision_id = NVMX_VMCS12_REVISION;
    nvmx_set(v, VMCS_PIN_BASED_CTLS, g_caps.pin0 | VMX_PIN_EXTERNAL_INTR);
    nvmx_set(v, VMCS_PROC_BASED_CTLS, g_caps.proc0 | VMX_PROC_HLT_EXITING |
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
    CHECK(nvmx_field_index(VMCS_POSTED_INTR_NV) < 0);       /* not supported */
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
    CHECK(nvmx_vmwrite(&v, VMCS_POSTED_INTR_NV, 1) == VMX_INSTR_ERROR_VMREAD_VMWRITE_INVALID);
    CHECK(nvmx_vmread(&v, VMCS_POSTED_INTR_NV, &x) == VMX_INSTR_ERROR_VMREAD_VMWRITE_INVALID);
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
    CHECK(!(x & (1ULL << 55)));                 /* no TRUE_* MSRs ... */
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_TRUE_PINBASED_CTLS, &x) == -1);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_TRUE_PROCBASED_CTLS, &x) == -1);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_VMFUNC, &x) == -1);
    CHECK(nvmx_caps_rdmsr(&c, 0x10, &x) == 0);   /* not a VMX MSR */

    /* ... so the default1 controls are must-be-1. */
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_PINBASED_CTLS, &x) == 1);
    CHECK((uint32_t)x == 0x16 && (x >> 32) == (0x16 | 0x9));
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_PROCBASED_CTLS, &x) == 1);
    CHECK((uint32_t)x == 0x0401E172);
    CHECK((x >> 32) & VMX_PROC_SECONDARY_CTLS);
    CHECK(!((x >> 32) & VMX_PROC_TPR_SHADOW));          /* not emulated */
    CHECK(!((x >> 32) & VMX_PROC_MONITOR_TRAP_FLAG));
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_PROCBASED_CTLS2, &x) == 1);
    CHECK((uint32_t)x == 0);
    CHECK((x >> 32) == (VMX_PROC2_EPT | VMX_PROC2_VPID | VMX_PROC2_UNRESTRICTED_GUEST));
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_EXIT_CTLS, &x) == 1);
    CHECK(!((x >> 32) & (VMX_EXIT_SAVE_PAT | VMX_EXIT_LOAD_PAT |
                         VMX_EXIT_SAVE_PREEMPT_TIMER)));
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_MISC, &x) == 1);
    CHECK((x & 0x1C0) == 0);                    /* no HLT/shutdown/SIPI states */
    CHECK(!(x & (1ULL << 29)));                 /* no VMWRITE to RO fields */
    CHECK(((x >> 16) & 0x1FF) == 4);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_CR0_FIXED0, &x) == 1 && x == 0x80000021);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_CR4_FIXED0, &x) == 1 && x == 0x2000);
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_CR4_FIXED1, &x) == 1);
    CHECK((x & 0x2000) && !(x & (1ULL << 14)));         /* VMXE yes, SMXE no */
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_VMCS_ENUM, &x) == 1 && x == (0x15 << 1));
    CHECK(nvmx_caps_rdmsr(&c, MSR_IA32_VMX_EPT_VPID_CAP, &x) == 1);
    CHECK(x & NVMX_EPT_CAP_WALK4 && x & NVMX_EPT_CAP_WB && x & NVMX_EPT_CAP_INVEPT_SINGLE);
    CHECK(!(x & NVMX_EPT_CAP_AD) && !(x & NVMX_EPT_CAP_EXEC_ONLY));
    CHECK(x & NVMX_VPID_CAP_INVVPID && x & NVMX_VPID_CAP_SINGLE);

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

static void test_entry_checks(void)
{
    nvmx_vmcs12_t v;
    const int ctl = VMX_INSTR_ERROR_VMENTRY_INVALID_CTL;
    const int host = VMX_INSTR_ERROR_VMENTRY_INVALID_HOST;

    baseline(&v);
    CHECK(nvmx_check_controls(&g_caps, &v) == 0);
    CHECK(nvmx_check_host_state(&g_caps, &v, true) == 0);
    CHECK(nvmx_check_guest_state(&g_caps, &v) == 0);

    /* Controls */
    baseline(&v);
    nvmx_set(&v, VMCS_PIN_BASED_CTLS, g_caps.pin0 | VMX_PIN_POSTED_INTR);
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, VMX_PROC_SECONDARY_CTLS);   /* default1 missing */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, VMX_PROC2_EPT | VMX_PROC2_VMCS_SHADOWING);
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_EPTP, 0x26000 | 6 | (2 << 3));               /* walk length */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    nvmx_set(&v, VMCS_EPTP, 0x26000 | 6 | (3 << 3) | (1 << 6));    /* A/D */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    nvmx_set(&v, VMCS_EPTP, 0x26000 | 1 | (3 << 3));               /* WC memtype */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    nvmx_set(&v, VMCS_EPTP, 0x26000 | 0 | (3 << 3));               /* UC: fine */
    CHECK(nvmx_check_controls(&g_caps, &v) == 0);
    baseline(&v);
    nvmx_set(&v, VMCS_VPID, 0);
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, VMX_PROC2_UNRESTRICTED_GUEST);  /* no EPT */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_CR3_TARGET_COUNT, 5);
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS, nvmx_get(&v, VMCS_PROC_BASED_CTLS) |
                                       VMX_PROC_USE_MSR_BITMAPS);
    nvmx_set(&v, VMCS_MSR_BITMAP, 0x5010);                         /* misaligned */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    baseline(&v);
    nvmx_set(&v, VMCS_ENTRY_MSR_LOAD_COUNT, 1);                    /* not emulated */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);

    /* Event injection */
    baseline(&v);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (2 << 8) | 3);   /* NMI, vec 3 */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (3 << 8) | 13 |
                                       VMX_INTR_INFO_ERROR_CODE_VALID);       /* #GP, real mode */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    nvmx_set(&v, VMCS_GUEST_CR0, 0x31);                                       /* PE=1 */
    CHECK(nvmx_check_controls(&g_caps, &v) == 0);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (3 << 8) | 13);  /* missing EC */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);
    nvmx_set(&v, VMCS_ENTRY_INTR_INFO, VMX_INTR_INFO_VALID | (4 << 8) | 0x80);/* INT n */
    CHECK(nvmx_check_controls(&g_caps, &v) == ctl);                           /* length 0 */
    nvmx_set(&v, VMCS_ENTRY_INSTR_LEN, 2);
    CHECK(nvmx_check_controls(&g_caps, &v) == 0);

    /* Host state */
    baseline(&v);
    CHECK(nvmx_check_host_state(&g_caps, &v, false) == host);      /* 64-bit host, 32-bit L1 */
    nvmx_set(&v, VMCS_HOST_CS_SELECTOR, 0);
    CHECK(nvmx_check_host_state(&g_caps, &v, true) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_SS_SELECTOR, 0x13);                     /* RPL 3 */
    CHECK(nvmx_check_host_state(&g_caps, &v, true) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_TR_SELECTOR, 0);
    CHECK(nvmx_check_host_state(&g_caps, &v, true) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_RIP, 0x0000800000000000ULL);
    CHECK(nvmx_check_host_state(&g_caps, &v, true) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_HOST_CR4, 0x0020);                           /* VMXE clear */
    CHECK(nvmx_check_host_state(&g_caps, &v, true) == host);
    baseline(&v);
    nvmx_set(&v, VMCS_EXIT_CTLS, nvmx_get(&v, VMCS_EXIT_CTLS) | VMX_EXIT_LOAD_EFER);
    nvmx_set(&v, VMCS_HOST_EFER, 0x500);                           /* LME|LMA */
    CHECK(nvmx_check_host_state(&g_caps, &v, true) == 0);
    nvmx_set(&v, VMCS_HOST_EFER, 0x100);                           /* LME only */
    CHECK(nvmx_check_host_state(&g_caps, &v, true) == host);

    /* Guest state */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_RFLAGS, 0);                            /* bit 1 clear */
    CHECK(nvmx_check_guest_state(&g_caps, &v) == NV_GS_RFLAGS);
    baseline(&v);
    nvmx_set(&v, VMCS_VMCS_LINK_PTR, 0);
    CHECK(nvmx_check_guest_state(&g_caps, &v) == NV_GS_LINK_PTR);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_ACTIVITY_STATE, VMX_GUEST_ACTIVITY_HLT);
    CHECK(nvmx_check_guest_state(&g_caps, &v) == NV_GS_ACTIVITY);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_CR0, 0x10);                            /* NE clear */
    CHECK(nvmx_check_guest_state(&g_caps, &v) == NV_GS_CR0);
    baseline(&v);
    nvmx_set(&v, VMCS_PROC_BASED_CTLS2, VMX_PROC2_EPT);            /* no UG: PE/PG fixed */
    CHECK(nvmx_check_guest_state(&g_caps, &v) == NV_GS_CR0);
    baseline(&v);
    nvmx_set(&v, VMCS_ENTRY_CTLS, g_caps.entry0 | VMX_ENTRY_IA32E_MODE);
    CHECK(nvmx_check_guest_state(&g_caps, &v) == NV_GS_IA32E_PAGING); /* paging off */
    nvmx_set(&v, VMCS_GUEST_CR0, 0x80000031);
    CHECK(nvmx_check_guest_state(&g_caps, &v) == NV_GS_IA32E_PAGING); /* no PAE */
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_INTERRUPTIBILITY, 3);                  /* STI + MOV SS */
    CHECK(nvmx_check_guest_state(&g_caps, &v) == NV_GS_INTR_STATE);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_TR_ACCESS_RIGHTS, 0x10000);            /* TR unusable */
    CHECK(nvmx_check_guest_state(&g_caps, &v) == NV_GS_TR);
    baseline(&v);
    nvmx_set(&v, VMCS_GUEST_RIP, 0x100000000ULL);                  /* not 64-bit code */
    CHECK(nvmx_check_guest_state(&g_caps, &v) == NV_GS_RIP);
    CHECK(strcmp(nvmx_guest_check_name(NV_GS_RIP), "RIP") == 0);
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
}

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

    free(g_l1mem);
    free(g_l0mem);
    printf("test_vmx_nested: %d checks passed\n", g_checks);
    return 0;
}
