/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - MMIO Instruction Decoder Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Compiles the real decoder used by the VMX (EPT) and SVM (NPT) MMIO exit
 * handlers. Regressions covered:
 *   - MOV r/m, imm (C6/C7) stored 0 instead of the immediate, because the
 *     decoder skipped the immediate bytes without reading them;
 *   - 8-bit moves without REX to/from AH/CH/DH/BH used SPL/BPL/SIL/DIL.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Compile the real implementation into this test binary. */
#include "../../boot/common/insn_decode.c"

static insn_mmio_decode_t decode_ok(const uint8_t *b, int n, int mode)
{
    insn_mmio_decode_t d;
    memset(&d, 0xA5, sizeof(d));
    int rc = insn_decode_mmio(b, n, mode, &d);
    assert(rc == 0 && d.valid);
    return d;
}

static void test_store_immediates(void)
{
    /* mov dword [rax+4], 0x12345678  ->  C7 40 04 78 56 34 12 */
    const uint8_t a[] = {0xC7, 0x40, 0x04, 0x78, 0x56, 0x34, 0x12};
    insn_mmio_decode_t d = decode_ok(a, sizeof(a), INSN_MODE_64);
    assert(d.is_write && d.has_imm && d.reg_index == -1);
    assert(d.access_size == 4 && d.insn_len == 7);
    assert(d.imm == 0x12345678);
    assert(insn_mmio_store_value(&d, NULL) == 0x12345678);

    /* mov byte [rdi], 0xAB  ->  C6 07 AB */
    const uint8_t b[] = {0xC6, 0x07, 0xAB};
    d = decode_ok(b, sizeof(b), INSN_MODE_64);
    assert(d.access_size == 1 && d.insn_len == 3 && d.imm == 0xAB);
    assert(insn_mmio_store_value(&d, NULL) == 0xAB);

    /* mov word [rbx], 0xBEEF  ->  66 C7 03 EF BE */
    const uint8_t c[] = {0x66, 0xC7, 0x03, 0xEF, 0xBE};
    d = decode_ok(c, sizeof(c), INSN_MODE_64);
    assert(d.access_size == 2 && d.insn_len == 5 && d.imm == 0xBEEF);

    /* mov qword [rcx], -2  ->  48 C7 01 FE FF FF FF (imm32 sign-extended) */
    const uint8_t e[] = {0x48, 0xC7, 0x01, 0xFE, 0xFF, 0xFF, 0xFF};
    d = decode_ok(e, sizeof(e), INSN_MODE_64);
    assert(d.access_size == 8 && d.insn_len == 7);
    assert(d.imm == 0xFFFFFFFFFFFFFFFEULL);
    assert(insn_mmio_store_value(&d, NULL) == 0xFFFFFFFFFFFFFFFEULL);

    /* 16-bit mode: mov word [0x1234], 0x5678 -> C7 06 34 12 78 56 */
    const uint8_t f[] = {0xC7, 0x06, 0x34, 0x12, 0x78, 0x56};
    d = decode_ok(f, sizeof(f), INSN_MODE_16);
    assert(d.access_size == 2 && d.insn_len == 6 && d.imm == 0x5678);

    /* 32-bit mode with disp32 + SIB: mov dword [eax+ecx*4+0x10], 7 */
    const uint8_t g[] = {0xC7, 0x44, 0x88, 0x10, 0x07, 0x00, 0x00, 0x00};
    d = decode_ok(g, sizeof(g), INSN_MODE_32);
    assert(d.access_size == 4 && d.insn_len == 8 && d.imm == 7);
    printf("  [PASS] MOV r/m, imm stores the immediate (all sizes/modes)\n");
}

static void test_bad_immediates(void)
{
    insn_mmio_decode_t d;
    /* truncated immediate */
    const uint8_t a[] = {0xC7, 0x00, 0x78, 0x56};
    assert(insn_decode_mmio(a, sizeof(a), INSN_MODE_64, &d) != 0);
    /* C7 /1 is not MOV */
    const uint8_t b[] = {0xC7, 0x08, 0x01, 0x00, 0x00, 0x00};
    assert(insn_decode_mmio(b, sizeof(b), INSN_MODE_64, &d) != 0);
    /* C7 F8 is XBEGIN (register form), never an MMIO store */
    const uint8_t c[] = {0xC7, 0xF8, 0x00, 0x00, 0x00, 0x00};
    assert(insn_decode_mmio(c, sizeof(c), INSN_MODE_64, &d) != 0);
    printf("  [PASS] truncated or non-MOV C6/C7 forms are rejected\n");
}

static void test_register_moves(void)
{
    uint64_t rax = 0x1122334455667788ULL;

    /* mov [rdx], eax -> 89 02 */
    const uint8_t a[] = {0x89, 0x02};
    insn_mmio_decode_t d = decode_ok(a, sizeof(a), INSN_MODE_64);
    assert(d.is_write && !d.has_imm && d.reg_index == 0 && d.access_size == 4);
    assert(insn_mmio_store_value(&d, &rax) == 0x55667788);

    /* mov [rdx], ah -> 88 22 (no REX: reg 4 = AH) */
    const uint8_t b[] = {0x88, 0x22};
    d = decode_ok(b, sizeof(b), INSN_MODE_64);
    assert(d.high_byte && d.reg_index == 0 && d.access_size == 1);
    assert(insn_mmio_store_value(&d, &rax) == 0x77);

    /* mov [rdx], spl -> 40 88 22 (REX present: reg 4 = SPL) */
    const uint8_t c[] = {0x40, 0x88, 0x22};
    d = decode_ok(c, sizeof(c), INSN_MODE_64);
    assert(!d.high_byte && d.reg_index == 4);

    /* mov ch, [rdx] -> 8A 2A ; loads into bits 15:8 of RCX only */
    const uint8_t e[] = {0x8A, 0x2A};
    d = decode_ok(e, sizeof(e), INSN_MODE_64);
    assert(!d.is_write && d.high_byte && d.reg_index == 1);
    uint64_t rcx = 0xAAAAAAAAAAAAAAAAULL;
    insn_mmio_load_apply(&d, 0x3C, &rcx);
    assert(rcx == 0xAAAAAAAAAAAA3CAAULL);

    /* mov eax, [rdx] zero-extends; mov ax, [rdx] merges */
    const uint8_t f[] = {0x8B, 0x02};
    d = decode_ok(f, sizeof(f), INSN_MODE_64);
    uint64_t r = ~0ULL;
    insn_mmio_load_apply(&d, 0xDEADBEEF, &r);
    assert(r == 0xDEADBEEFULL);
    const uint8_t g[] = {0x66, 0x8B, 0x02};
    d = decode_ok(g, sizeof(g), INSN_MODE_64);
    r = ~0ULL;
    insn_mmio_load_apply(&d, 0x1234, &r);
    assert(r == 0xFFFFFFFFFFFF1234ULL);

    /* movsx eax, byte [rdx] -> 0F BE 02 */
    const uint8_t h[] = {0x0F, 0xBE, 0x02};
    d = decode_ok(h, sizeof(h), INSN_MODE_64);
    r = 0;
    insn_mmio_load_apply(&d, 0x80, &r);
    assert(r == 0xFFFFFF80ULL);
    printf("  [PASS] register stores/loads, AH..BH and extension semantics\n");
}

int main(void)
{
    printf("QuantaVirt MMIO decoder tests\n");
    test_store_immediates();
    test_bad_immediates();
    test_register_moves();
    printf("All MMIO decoder tests passed.\n");
    return 0;
}
