/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 boot test: FP/SIMD switching
 * File: hypervisor/arch/aarch64/test/qv_test_fp.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Two vCPUs of one VM (vm/vm.c) take turns on this CPU, both using the
 * FP/SIMD registers (guest.S: fp_guest_entry). The hypervisor switches
 * the registers lazily: CPTR_EL2.TFP traps a vCPU's first FP instruction
 * after another vCPU had them, and el2/fpsimd.S saves the other's and
 * loads its own. Each vCPU must find its own values when it runs again.
 * ===========================================================================
 */

#include <stdint.h>

#include "../vm/vm.h"
#include "qv_test.h"

extern char __guest_start[], __guest_end[], fp_guest_entry[];

#define SEED_A 0x1111111111111111ULL
#define SEED_B 0x2222222222222222ULL

static vm_t vm;
static uint64_t got[2][4];
static int reported[2];

static int fp_hvc(vm_t *v, vm_vcpu_t *c) {
    (void)v;
    uint32_t imm = (uint32_t)(c->st.esr_el2 & 0xFFFF);
    if (imm == 3 && c->id < 2) {
        for (int i = 0; i < 4; i++)
            got[c->id][i] = c->st.gp.x[i + 1];
        reported[c->id] = 1;
    }
    return VM_RUN_HOST; /* hvc #2 and #3: back here, the other one runs */
}

static int ok_for(int id, uint64_t seed) {
    return reported[id] && got[id][0] == seed && got[id][1] == seed && got[id][2] == seed &&
           got[id][3] == (seed & 0xC00000);
}

void qv_test_fp(void) {
    uint64_t base = (uint64_t)(uintptr_t)__guest_start;
    uint64_t size = (uint64_t)(__guest_end - __guest_start);
    uint64_t entry = GUEST_CODE_IPA + (uint64_t)(fp_guest_entry - __guest_start);

    if (vm_init(&vm, 2, 2, 0, 40) < 0 || vm_map(&vm, GUEST_CODE_IPA, base, size, VM_S2_RAM) < 0) {
        check(0, "FP test: VM with two vCPUs set up");
        return;
    }
    vm.hvc = fp_hvc;
    vm.vcpu[1].pcpu = 0; /* both on this CPU */
    vm_vcpu_start(&vm, 0, entry, SEED_A);
    vm_vcpu_start(&vm, 1, entry, SEED_B);

    /* A fills its registers; B fills them over A's; A, then B, look. */
    int r = vm_vcpu_run(&vm, 0);
    r |= vm_vcpu_run(&vm, 1) << 4;
    r |= vm_vcpu_run(&vm, 0) << 8;
    r |= vm_vcpu_run(&vm, 1) << 12;
    check_val(r == (VM_RUN_HOST | VM_RUN_HOST << 4 | VM_RUN_HOST << 8 | VM_RUN_HOST << 12),
              "FP test: two vCPUs time-share this CPU, yielding by HVC", (uint64_t)r);
    /* each loads twice: its first FP instruction, and its first after
     * the other had the registers */
    check_val(vm.vcpu[0].stats.fp_switches == 2 && vm.vcpu[1].stats.fp_switches == 2,
              "FP/SIMD registers switched lazily, on each first use after the other",
              vm.vcpu[0].stats.fp_switches << 32 | vm.vcpu[1].stats.fp_switches);
    check_val(ok_for(0, SEED_A), "vCPU A finds its V0/V15/V31 and FPCR after B ran",
              got[0][0] ^ SEED_A);
    check_val(ok_for(1, SEED_B), "vCPU B finds its own after A ran again", got[1][0] ^ SEED_B);
}
