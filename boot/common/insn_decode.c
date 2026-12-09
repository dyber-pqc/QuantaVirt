/* ===========================================================================
 * QuantaVirt Hypervisor - x86 Instruction Decoder for MMIO Emulation
 * File: boot/common/insn_decode.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Minimal x86 instruction decoder for MMIO emulation.
 * Decodes MOV and MOVZX/MOVSX instructions that access memory, extracting
 * the direction (read/write), access size, register operand, and total
 * instruction length.
 *
 * The memory address itself is not decoded — it comes from the NPT/EPT
 * fault information (GPA).
 * ===========================================================================
 */

#include <boot/insn_decode.h>

/* ===========================================================================
 * ModRM/SIB Displacement Length Calculator
 * ===========================================================================
 * Returns the number of bytes consumed by ModRM + SIB + displacement,
 * NOT including the ModRM byte itself (caller already consumed it).
 */
static int modrm_extra_bytes(const uint8_t *modrm_ptr, int remaining, int addr_size)
{
    if (remaining < 1)
        return -1;

    uint8_t modrm = modrm_ptr[0];
    uint8_t mod = (modrm >> 6) & 3;
    uint8_t rm  = modrm & 7;
    int extra = 0;

    /* mod=3 is register-to-register — not a memory access */
    if (mod == 3)
        return -1;

    if (addr_size == 2) {
        /* 16-bit addressing: no SIB byte */
        if (mod == 0 && rm == 6)
            extra += 2;     /* disp16 */
        else if (mod == 1)
            extra += 1;     /* disp8 */
        else if (mod == 2)
            extra += 2;     /* disp16 */
    } else {
        /* 32-bit or 64-bit addressing */
        if (rm == 4) {
            /* SIB byte present */
            if (remaining < 2)
                return -1;
            uint8_t sib_base = modrm_ptr[1] & 7;
            extra += 1;     /* SIB byte */

            if (mod == 0 && sib_base == 5)
                extra += 4; /* disp32 */
        } else if (mod == 0 && rm == 5) {
            extra += 4;     /* disp32 (or RIP-relative in 64-bit) */
        }

        if (mod == 1)
            extra += 1;     /* disp8 */
        else if (mod == 2)
            extra += 4;     /* disp32 */
    }

    return extra;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int insn_decode_mmio(const uint8_t *insn, int max_len,
                     int mode, insn_mmio_decode_t *out)
{
    int pos = 0;
    bool has_66 = false;
    bool has_67 = false;
    uint8_t rex = 0;

    /* Clear output */
    out->valid = false;
    out->is_write = false;
    out->access_size = 0;
    out->reg_index = 0;
    out->insn_len = 0;
    out->sign_extend = false;
    out->extend_size = 0;
    out->has_imm = false;
    out->imm = 0;
    out->high_byte = false;

    if (max_len < 1)
        return -1;

    /* --- Parse prefixes --- */
    while (pos < max_len) {
        uint8_t b = insn[pos];
        switch (b) {
        case 0x66:  has_66 = true;  pos++; continue;
        case 0x67:  has_67 = true;  pos++; continue;
        case 0xF2:  /* REPNE */     pos++; continue;
        case 0xF3:  /* REP */       pos++; continue;
        case 0x26:  /* ES: */       pos++; continue;
        case 0x2E:  /* CS: */       pos++; continue;
        case 0x36:  /* SS: */       pos++; continue;
        case 0x3E:  /* DS: */       pos++; continue;
        case 0x64:  /* FS: */       pos++; continue;
        case 0x65:  /* GS: */       pos++; continue;
        default:
            /* REX prefix (0x40-0x4F) — only valid in 64-bit mode */
            if (mode == INSN_MODE_64 && (b & 0xF0) == 0x40) {
                rex = b;
                pos++;
                continue;
            }
            break;
        }
        break;
    }

    if (pos >= max_len)
        return -1;

    /* --- Determine default operand and address sizes --- */
    int op_size, addr_size;

    switch (mode) {
    case INSN_MODE_16:
        op_size   = has_66 ? 4 : 2;
        addr_size = has_67 ? 4 : 2;
        break;
    case INSN_MODE_32:
        op_size   = has_66 ? 2 : 4;
        addr_size = has_67 ? 2 : 4;
        break;
    case INSN_MODE_64:
    default:
        op_size   = has_66 ? 2 : 4;
        addr_size = has_67 ? 4 : 8;
        break;
    }

    /* REX.W overrides operand size to 64-bit */
    if (rex & 0x08)
        op_size = 8;

    /* --- Decode opcode --- */
    uint8_t opcode = insn[pos++];

    switch (opcode) {
    /* ---------------------------------------------------------------
     * MOV moffs: A0/A1 (load), A2/A3 (store)
     * Address is an immediate absolute offset (size = addr_size)
     * --------------------------------------------------------------- */
    case 0xA0:  /* MOV AL, moffs */
        out->is_write = false;
        out->access_size = 1;
        out->reg_index = 0;    /* AL/AX/EAX/RAX */
        pos += addr_size;
        break;

    case 0xA1:  /* MOV AX/EAX/RAX, moffs */
        out->is_write = false;
        out->access_size = op_size;
        out->reg_index = 0;
        pos += addr_size;
        break;

    case 0xA2:  /* MOV moffs, AL */
        out->is_write = true;
        out->access_size = 1;
        out->reg_index = 0;
        pos += addr_size;
        break;

    case 0xA3:  /* MOV moffs, AX/EAX/RAX */
        out->is_write = true;
        out->access_size = op_size;
        out->reg_index = 0;
        pos += addr_size;
        break;

    /* ---------------------------------------------------------------
     * MOV r/m,r and MOV r,r/m: 88/89 (store), 8A/8B (load)
     * --------------------------------------------------------------- */
    case 0x88:  /* MOV r/m8, r8 */
    case 0x89:  /* MOV r/m16/32/64, r16/32/64 */
    case 0x8A:  /* MOV r8, r/m8 */
    case 0x8B:  /* MOV r16/32/64, r/m16/32/64 */
    {
        if (pos >= max_len) return -1;

        uint8_t modrm = insn[pos];
        uint8_t reg = (modrm >> 3) & 7;
        if (rex & 0x04) reg |= 8;  /* REX.R extends reg field */

        out->reg_index = reg;

        if (opcode == 0x88 || opcode == 0x8A) {
            out->access_size = 1;
            /* Without any REX prefix, 8-bit register numbers 4-7 are
             * AH/CH/DH/BH (bits 15:8 of RAX..RBX), not SPL/BPL/SIL/DIL. */
            if (rex == 0 && reg >= 4 && reg <= 7) {
                out->reg_index = reg - 4;
                out->high_byte = true;
            }
        } else {
            out->access_size = op_size;
        }

        out->is_write = (opcode == 0x88 || opcode == 0x89);

        /* Skip ModRM + SIB + displacement */
        int extra = modrm_extra_bytes(&insn[pos], max_len - pos, addr_size);
        if (extra < 0) return -1;
        pos += 1 + extra;  /* +1 for ModRM byte itself */
        break;
    }

    /* ---------------------------------------------------------------
     * MOV r/m, imm: C6/C7 (store immediate to memory)
     * reg_index = -1 and the value is returned in out->imm. (The immediate
     * used to be skipped without being read, so these stores wrote 0.)
     * --------------------------------------------------------------- */
    case 0xC6:  /* MOV r/m8, imm8 */
    case 0xC7:  /* MOV r/m16/32/64, imm16/32 */
    {
        if (pos >= max_len) return -1;

        uint8_t modrm = insn[pos];
        /* C6 /0 and C7 /0 are MOV; other reg values are not (C6 F8 is
         * XABORT, C7 F8 is XBEGIN), and a register operand (mod == 3)
         * cannot fault on MMIO. */
        if (((modrm >> 3) & 7) != 0 || (modrm >> 6) == 3)
            return -1;

        out->is_write = true;
        out->reg_index = -1;  /* Indicates immediate operand */
        out->access_size = (opcode == 0xC6) ? 1 : op_size;

        /* Skip ModRM + SIB + displacement */
        int extra = modrm_extra_bytes(&insn[pos], max_len - pos, addr_size);
        if (extra < 0) return -1;
        pos += 1 + extra;

        /* Read the immediate: imm8, imm16, or imm32 (sign-extended to 64
         * bits when REX.W makes the operand 64-bit). */
        int imm_len = (opcode == 0xC6) ? 1 : ((op_size == 8) ? 4 : op_size);
        if (pos + imm_len > max_len)
            return -1;
        uint64_t imm = 0;
        for (int i = 0; i < imm_len; i++)
            imm |= (uint64_t)insn[pos + i] << (8 * i);
        if (op_size == 8 && opcode == 0xC7)
            imm = (uint64_t)(int64_t)(int32_t)(uint32_t)imm;
        out->has_imm = true;
        out->imm = imm;
        pos += imm_len;
        break;
    }

    /* ---------------------------------------------------------------
     * Two-byte opcodes: MOVZX, MOVSX
     * --------------------------------------------------------------- */
    case 0x0F:
    {
        if (pos >= max_len) return -1;
        uint8_t opcode2 = insn[pos++];

        if (pos >= max_len) return -1;
        uint8_t modrm = insn[pos];
        uint8_t reg = (modrm >> 3) & 7;
        if (rex & 0x04) reg |= 8;

        out->reg_index = reg;
        out->is_write = false;  /* MOVZX/MOVSX are always loads */

        switch (opcode2) {
        case 0xB6:  /* MOVZX r, r/m8 */
            out->access_size = 1;
            out->extend_size = op_size;
            break;
        case 0xB7:  /* MOVZX r, r/m16 */
            out->access_size = 2;
            out->extend_size = op_size;
            break;
        case 0xBE:  /* MOVSX r, r/m8 */
            out->access_size = 1;
            out->sign_extend = true;
            out->extend_size = op_size;
            break;
        case 0xBF:  /* MOVSX r, r/m16 */
            out->access_size = 2;
            out->sign_extend = true;
            out->extend_size = op_size;
            break;
        default:
            return -1;
        }

        /* Skip ModRM + SIB + displacement */
        int extra = modrm_extra_bytes(&insn[pos], max_len - pos, addr_size);
        if (extra < 0) return -1;
        pos += 1 + extra;
        break;
    }

    default:
        return -1;
    }

    /* The opcode cases above skip displacement/immediate/moffs bytes without
     * reading them, so pos can run past the bytes we were given (and past the
     * architectural 15-byte limit, e.g. 14 prefixes + A0 + moffs64). Reject
     * that instead of letting the VM-exit handler advance guest RIP by a
     * length that was never decoded. Found by tests/fuzz/fuzz_insn_decode. */
    if (pos > max_len)
        return -1;

    out->valid = true;
    out->insn_len = pos;
    return 0;
}

/* ===========================================================================
 * Register helpers shared by the VMX and SVM MMIO exit handlers
 * ===========================================================================
 */

static uint64_t size_mask(int size)
{
    return (size >= 8) ? ~0ULL : ((1ULL << (size * 8)) - 1);
}

uint64_t insn_mmio_store_value(const insn_mmio_decode_t *d, const uint64_t *reg)
{
    uint64_t mask = size_mask(d->access_size);
    if (d->has_imm)
        return d->imm & mask;
    if (!reg)
        return 0;
    uint64_t v = *reg;
    if (d->high_byte)
        v >>= 8;
    return v & mask;
}

void insn_mmio_load_apply(const insn_mmio_decode_t *d, uint64_t val, uint64_t *reg)
{
    if (!reg)
        return;
    int size = d->access_size;
    val &= size_mask(size);
    if (d->sign_extend && size < 8) {
        int shift = 64 - (size * 8);
        val = (uint64_t)((int64_t)(val << shift) >> shift);
    }
    if (d->high_byte) {
        *reg = (*reg & ~0xFF00ULL) | ((val & 0xFF) << 8);
        return;
    }
    int ws = d->extend_size ? d->extend_size : size;
    if (ws >= 8)
        *reg = val;
    else if (ws == 4)
        *reg = val & 0xFFFFFFFFULL;      /* 32-bit writes zero bits 63:32 */
    else
        *reg = (*reg & ~size_mask(ws)) | (val & size_mask(ws));
}
