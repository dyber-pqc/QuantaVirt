/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Bitmap Operations
 *
 * Bitmap manipulation routines for managing sets of bits used throughout
 * the hypervisor for CPU masks, IRQ allocation, memory tracking, etc.
 */

#include <quantavirt/types.h>

#define BITS_PER_LONG       64
#define BITMAP_WORD(bit)    ((bit) / BITS_PER_LONG)
#define BITMAP_BIT(bit)     ((bit) % BITS_PER_LONG)
#define BITMAP_MASK(bit)    (1UL << BITMAP_BIT(bit))
#define BITMAP_WORDS(bits)  (((bits) + BITS_PER_LONG - 1) / BITS_PER_LONG)

/* ===========================================================================
 * Single Bit Operations
 * =========================================================================== */

void bitmap_set_bit(unsigned long *bitmap, unsigned int bit)
{
    bitmap[BITMAP_WORD(bit)] |= BITMAP_MASK(bit);
}

void bitmap_clear_bit(unsigned long *bitmap, unsigned int bit)
{
    bitmap[BITMAP_WORD(bit)] &= ~BITMAP_MASK(bit);
}

bool bitmap_test_bit(const unsigned long *bitmap, unsigned int bit)
{
    return (bitmap[BITMAP_WORD(bit)] & BITMAP_MASK(bit)) != 0;
}

bool bitmap_test_and_set(unsigned long *bitmap, unsigned int bit)
{
    unsigned long mask = BITMAP_MASK(bit);
    unsigned long *word = &bitmap[BITMAP_WORD(bit)];
    bool old = (*word & mask) != 0;

    *word |= mask;
    return old;
}

bool bitmap_test_and_clear(unsigned long *bitmap, unsigned int bit)
{
    unsigned long mask = BITMAP_MASK(bit);
    unsigned long *word = &bitmap[BITMAP_WORD(bit)];
    bool old = (*word & mask) != 0;

    *word &= ~mask;
    return old;
}

/* ===========================================================================
 * Range Operations
 * =========================================================================== */

void bitmap_set_range(unsigned long *bitmap, unsigned int start,
                      unsigned int count)
{
    unsigned int i;

    for (i = 0; i < count; i++)
        bitmap_set_bit(bitmap, start + i);
}

void bitmap_clear_range(unsigned long *bitmap, unsigned int start,
                        unsigned int count)
{
    unsigned int i;

    for (i = 0; i < count; i++)
        bitmap_clear_bit(bitmap, start + i);
}

/* ===========================================================================
 * Whole-Bitmap Operations
 * =========================================================================== */

void bitmap_zero(unsigned long *bitmap, unsigned int nbits)
{
    unsigned int words = BITMAP_WORDS(nbits);
    unsigned int i;

    for (i = 0; i < words; i++)
        bitmap[i] = 0UL;
}

void bitmap_fill(unsigned long *bitmap, unsigned int nbits)
{
    unsigned int full_words = nbits / BITS_PER_LONG;
    unsigned int remaining = nbits % BITS_PER_LONG;
    unsigned int i;

    for (i = 0; i < full_words; i++)
        bitmap[i] = ~0UL;

    if (remaining > 0)
        bitmap[full_words] = (1UL << remaining) - 1;
}

void bitmap_copy(unsigned long *dst, const unsigned long *src,
                 unsigned int nbits)
{
    unsigned int words = BITMAP_WORDS(nbits);
    unsigned int i;

    for (i = 0; i < words; i++)
        dst[i] = src[i];
}

/* ===========================================================================
 * Logical Operations
 * =========================================================================== */

void bitmap_and(unsigned long *dst, const unsigned long *a,
                const unsigned long *b, unsigned int nbits)
{
    unsigned int words = BITMAP_WORDS(nbits);
    unsigned int i;

    for (i = 0; i < words; i++)
        dst[i] = a[i] & b[i];
}

void bitmap_or(unsigned long *dst, const unsigned long *a,
               const unsigned long *b, unsigned int nbits)
{
    unsigned int words = BITMAP_WORDS(nbits);
    unsigned int i;

    for (i = 0; i < words; i++)
        dst[i] = a[i] | b[i];
}

void bitmap_xor(unsigned long *dst, const unsigned long *a,
                const unsigned long *b, unsigned int nbits)
{
    unsigned int words = BITMAP_WORDS(nbits);
    unsigned int i;

    for (i = 0; i < words; i++)
        dst[i] = a[i] ^ b[i];
}

void bitmap_complement(unsigned long *dst, const unsigned long *src,
                       unsigned int nbits)
{
    unsigned int full_words = nbits / BITS_PER_LONG;
    unsigned int remaining = nbits % BITS_PER_LONG;
    unsigned int i;

    for (i = 0; i < full_words; i++)
        dst[i] = ~src[i];

    if (remaining > 0)
        dst[full_words] = ~src[full_words] & ((1UL << remaining) - 1);
}

/* ===========================================================================
 * Search Operations
 * =========================================================================== */

static unsigned int bitmap_ffs_word(unsigned long word)
{
    unsigned int bit = 0;

    if (word == 0)
        return BITS_PER_LONG;

    if (!(word & 0xFFFFFFFF)) { bit += 32; word >>= 32; }
    if (!(word & 0x0000FFFF)) { bit += 16; word >>= 16; }
    if (!(word & 0x000000FF)) { bit += 8;  word >>= 8;  }
    if (!(word & 0x0000000F)) { bit += 4;  word >>= 4;  }
    if (!(word & 0x00000003)) { bit += 2;  word >>= 2;  }
    if (!(word & 0x00000001)) { bit += 1; }

    return bit;
}

unsigned int bitmap_find_first_set(const unsigned long *bitmap,
                                   unsigned int nbits)
{
    unsigned int words = BITMAP_WORDS(nbits);
    unsigned int i;

    for (i = 0; i < words; i++) {
        if (bitmap[i] != 0) {
            unsigned int bit = i * BITS_PER_LONG + bitmap_ffs_word(bitmap[i]);
            return (bit < nbits) ? bit : nbits;
        }
    }

    return nbits;
}

unsigned int bitmap_find_first_zero(const unsigned long *bitmap,
                                    unsigned int nbits)
{
    unsigned int words = BITMAP_WORDS(nbits);
    unsigned int i;

    for (i = 0; i < words; i++) {
        if (bitmap[i] != ~0UL) {
            unsigned int bit = i * BITS_PER_LONG + bitmap_ffs_word(~bitmap[i]);
            return (bit < nbits) ? bit : nbits;
        }
    }

    return nbits;
}

unsigned int bitmap_find_next_set(const unsigned long *bitmap,
                                  unsigned int nbits, unsigned int start)
{
    unsigned int word_idx, bit;
    unsigned long word;

    if (start >= nbits)
        return nbits;

    word_idx = BITMAP_WORD(start);
    word = bitmap[word_idx] & (~0UL << BITMAP_BIT(start));

    while (word == 0) {
        word_idx++;
        if (word_idx >= BITMAP_WORDS(nbits))
            return nbits;
        word = bitmap[word_idx];
    }

    bit = word_idx * BITS_PER_LONG + bitmap_ffs_word(word);
    return (bit < nbits) ? bit : nbits;
}

unsigned int bitmap_find_contiguous_zeros(const unsigned long *bitmap,
                                          unsigned int nbits,
                                          unsigned int count)
{
    unsigned int start = 0;
    unsigned int found = 0;
    unsigned int i;

    for (i = 0; i < nbits; i++) {
        if (!bitmap_test_bit(bitmap, i)) {
            if (found == 0)
                start = i;
            found++;
            if (found == count)
                return start;
        } else {
            found = 0;
        }
    }

    return nbits;
}

/* ===========================================================================
 * Counting Operations
 * =========================================================================== */

static unsigned int bitmap_popcount_word(unsigned long word)
{
    unsigned int count = 0;

    while (word) {
        count++;
        word &= word - 1;
    }

    return count;
}

unsigned int bitmap_weight(const unsigned long *bitmap, unsigned int nbits)
{
    unsigned int full_words = nbits / BITS_PER_LONG;
    unsigned int remaining = nbits % BITS_PER_LONG;
    unsigned int count = 0;
    unsigned int i;

    for (i = 0; i < full_words; i++)
        count += bitmap_popcount_word(bitmap[i]);

    if (remaining > 0) {
        unsigned long mask = (1UL << remaining) - 1;
        count += bitmap_popcount_word(bitmap[full_words] & mask);
    }

    return count;
}

bool bitmap_empty(const unsigned long *bitmap, unsigned int nbits)
{
    return bitmap_weight(bitmap, nbits) == 0;
}

bool bitmap_full(const unsigned long *bitmap, unsigned int nbits)
{
    return bitmap_weight(bitmap, nbits) == nbits;
}

bool bitmap_equal(const unsigned long *a, const unsigned long *b,
                  unsigned int nbits)
{
    unsigned int full_words = nbits / BITS_PER_LONG;
    unsigned int remaining = nbits % BITS_PER_LONG;
    unsigned int i;

    for (i = 0; i < full_words; i++) {
        if (a[i] != b[i])
            return false;
    }

    if (remaining > 0) {
        unsigned long mask = (1UL << remaining) - 1;
        if ((a[full_words] & mask) != (b[full_words] & mask))
            return false;
    }

    return true;
}
