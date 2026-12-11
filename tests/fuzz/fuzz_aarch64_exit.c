/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - libFuzzer harness: AArch64 exit decoding and MMIO emulation
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Every guest exit hands el2_handle_exit() (hypervisor/arch/aarch64/el2/
 * el2_exit.c) a guest-controlled ESR_EL2, FAR_EL2, HPFAR_EL2 and register
 * file; data aborts are then decoded by el2_decode_dabt() and finished by
 * el2_mmio_complete(). The input supplies all of that, and the result
 * contract is checked:
 *
 *   - the PC moves by 0, 2 or 4 bytes, and never for an HVC
 *   - a decoded access has size 1/2/4/8, a register number <= 31, and an
 *     IPA whose page is HPFAR's and offset FAR's
 *   - a completed load leaves exactly the value the instruction would:
 *     truncated to the access size, then sign-extended to 32 or 64 bits
 *     (SF) or zero-extended; XZR loads change nothing
 *   - a store value is the register truncated to the size (0 for XZR)
 *
 * Runs on the build host through tests/unit/aarch64_host.h.
 */

#include "../unit/aarch64_host.h"

#include "../../hypervisor/arch/aarch64/el2/el2_exit.c"

#include <stdlib.h>

static uint64_t take64(const uint8_t **p, size_t *n) {
    uint64_t v = 0;
    size_t k = *n < 8 ? *n : 8;
    memcpy(&v, *p, k);
    *p += k;
    *n -= k;
    return v;
}

static uint64_t expect_load(const el2_mmio_t *m, uint64_t value) {
    unsigned bits = m->size * 8u;
    uint64_t v = bits == 64 ? value : (value & ((1ULL << bits) - 1));
    if (m->sign_extend && bits < 64 && (v >> (bits - 1)) & 1)
        v |= ~0ULL << bits;
    if (!m->sf)
        v &= 0xFFFFFFFFULL;
    return v;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static vcpu_state_t vcpu;

    if (size < 25)
        return 0;

    host_log_reset();
    memset(&vcpu, 0, sizeof(vcpu));
    vcpu.exit_reason = data[0] & 3;
    data++;
    size--;
    vcpu.esr_el2 = take64(&data, &size) & 0xFFFFFFFFULL;
    vcpu.far_el2 = take64(&data, &size);
    vcpu.hpfar_el2 = take64(&data, &size);
    for (int i = 0; i < 31 && size; i++)
        vcpu.gp.x[i] = take64(&data, &size);
    vcpu.gp.pc = 0x40000000;

    /* --- the whole exit path --------------------------------------------- */
    vcpu_state_t before = vcpu;
    el2_handle_exit(&vcpu);
    uint64_t moved = vcpu.gp.pc - before.gp.pc;
    if (moved != 0 && moved != 2 && moved != 4)
        abort();
    uint32_t ec = (uint32_t)(before.esr_el2 >> 26) & 0x3F;
    if (before.exit_reason == EL2_EXC_SYNC && ec == ESR_EC_HVC64 && moved != 0)
        abort(); /* ELR_EL2 is already past an HVC */

    /* --- data-abort decode and completion --------------------------------- */
    el2_mmio_t m;
    if (el2_decode_dabt(before.esr_el2, before.far_el2, before.hpfar_el2, &m) == 0) {
        if (m.size != 1 && m.size != 2 && m.size != 4 && m.size != 8)
            abort();
        if (m.srt > 31)
            abort();
        if ((m.ipa & 0xFFF) != (before.far_el2 & 0xFFF) ||
            (m.ipa >> 12) != ((before.hpfar_el2 >> 4) & 0xFFFFFFFFFFULL))
            abort();

        vcpu = before;
        if (m.is_write) {
            uint64_t sv = el2_mmio_store_value(&vcpu, &m);
            uint64_t reg = m.srt == 31 ? 0 : vcpu.gp.x[m.srt];
            uint64_t want = m.size == 8 ? reg : reg & ((1ULL << (m.size * 8)) - 1);
            if (sv != want)
                abort();
        }

        uint64_t value = take64(&data, &size);
        el2_mmio_complete(&vcpu, &m, value);
        for (int i = 0; i < 31; i++) {
            uint64_t want = before.gp.x[i];
            if (!m.is_write && i == m.srt)
                want = expect_load(&m, value);
            if (vcpu.gp.x[i] != want)
                abort();
        }
        moved = vcpu.gp.pc - before.gp.pc;
        if (moved != 2 && moved != 4)
            abort();
    }

    return 0;
}
