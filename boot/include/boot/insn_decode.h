/* ===========================================================================
 * QuantaVirt Hypervisor - x86 Instruction Decoder for MMIO Emulation
 * File: boot/include/boot/insn_decode.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_INSN_DECODE_H
#define QUANTAVIRT_BOOT_INSN_DECODE_H

#include <boot/types.h>

/* CPU mode for instruction decoding */
#define INSN_MODE_16    16      /* Real mode / 16-bit protected */
#define INSN_MODE_32    32      /* 32-bit protected mode */
#define INSN_MODE_64    64      /* 64-bit long mode */

/**
 * Decoded MMIO instruction information.
 *
 * x86 register encoding:
 *   0=RAX, 1=RCX, 2=RDX, 3=RBX, 4=RSP, 5=RBP, 6=RSI, 7=RDI, 8-15=R8-R15
 */
typedef struct insn_mmio_decode {
    bool    valid;          /* true if decode succeeded */
    bool    is_write;       /* true = store to memory, false = load from memory */
    int     access_size;    /* 1, 2, 4, or 8 bytes */
    int     reg_index;      /* x86 register number (0-15) */
    int     insn_len;       /* total instruction length in bytes */
    bool    sign_extend;    /* true for MOVSX (sign-extend result) */
    int     extend_size;    /* for MOVZX/MOVSX: size the result extends to */
} insn_mmio_decode_t;

/**
 * Decode an x86 instruction that caused an MMIO fault.
 *
 * Supports:
 *   MOV moffs (A0-A3): load/store with absolute address
 *   MOV r/m,r (88-8B): load/store via ModRM
 *   MOV r/m,imm (C6-C7): store immediate to memory
 *   MOVZX (0F B6-B7): zero-extending load
 *   MOVSX (0F BE-BF): sign-extending load
 *
 * @param insn      Pointer to instruction bytes at guest RIP
 * @param max_len   Maximum bytes available (up to 15)
 * @param mode      CPU mode: INSN_MODE_16, INSN_MODE_32, or INSN_MODE_64
 * @param out       Output: decoded instruction info
 * @return          0 on success, -1 if instruction not recognized
 */
int insn_decode_mmio(const uint8_t *insn, int max_len,
                     int mode, insn_mmio_decode_t *out);

#endif /* QUANTAVIRT_BOOT_INSN_DECODE_H */
