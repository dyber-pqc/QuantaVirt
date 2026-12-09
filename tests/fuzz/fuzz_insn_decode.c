/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - libFuzzer harness: MMIO instruction decoder
 * Copyright (c) 2024 Dyber, Inc.
 *
 * insn_decode_mmio() parses guest-controlled instruction bytes on every MMIO
 * exit (boot/common/insn_decode.c). The bytes are copied into an exactly
 * sized heap buffer so AddressSanitizer flags any read past max_len, and the
 * decoder's output contract is checked on every successful decode.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <boot/insn_decode.h>

#define MAX_X86_INSN 15

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const int modes[3] = { INSN_MODE_16, INSN_MODE_32, INSN_MODE_64 };

    if (size < 1)
        return 0;

    int mode = modes[data[0] % 3];
    size_t n = size - 1;
    if (n > MAX_X86_INSN)
        n = MAX_X86_INSN;

    uint8_t *insn = malloc(n ? n : 1);
    if (!insn)
        return 0;
    memcpy(insn, data + 1, n);

    insn_mmio_decode_t out;
    memset(&out, 0xA5, sizeof(out));
    int rc = insn_decode_mmio(insn, (int)n, mode, &out);

    if (rc == 0 && out.valid) {
        /* Contract the VM-exit handlers rely on before touching guest regs. */
        if (out.insn_len < 1 || out.insn_len > (int)n)
            abort();
        if (out.access_size != 1 && out.access_size != 2 &&
            out.access_size != 4 && out.access_size != 8)
            abort();
        /* -1 means "immediate operand" and is only legal on stores
         * (MOV r/m, imm); loads always need a real destination register. */
        if (out.reg_index == -1) {
            if (!out.is_write || !out.has_imm)
                abort();
            /* The immediate must fit the access (imm32 sign-extended for
             * 64-bit stores). */
            if (out.access_size < 8 &&
                (out.imm >> (out.access_size * 8)) != 0)
                abort();
            if (out.access_size == 8 &&
                out.imm != (uint64_t)(int64_t)(int32_t)(uint32_t)out.imm)
                abort();
        } else if (out.reg_index < 0 || out.reg_index > 15) {
            abort();
        } else if (out.has_imm) {
            abort();
        }
        if (out.high_byte &&
            (out.access_size != 1 || out.reg_index < 0 || out.reg_index > 3))
            abort();
    }

    free(insn);
    return 0;
}
