/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * X25519 (RFC 7748) and Ed25519 (RFC 8032).
 *
 * Field elements of GF(2^255 - 19) are 16 signed 64-bit limbs of 16 bits
 * (the TweetNaCl representation, public domain). All operations on secret
 * data are branch-free and use no secret-dependent memory indices; the only
 * branches are in verification, on public values.
 * Constants were generated from their definitions (d = -121665/121666,
 * I = sqrt(-1), B = (x, 4/5)), not copied.
 */

#include "curve25519.h"

#include <string.h>

/* SHA-512 from the vendored slhdsa-c, under its QuantaVirt names. */
#include "../slhdsa/qv_slhdsa_namespace.h"
#include "../../../third_party/pqca/slhdsa-c/sha2_api.h"

typedef int64_t gf[16];

static const gf gf0;
static const gf gf1 = { 1 };
static const gf c121665 = { 0xDB41, 1 };
static const gf D = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203 };
static const gf D2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406 };
static const gf BX = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169 };
static const gf BY = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666 };
static const gf SQRTM1 = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83 };

/* Group order L = 2^252 + 27742317777372353535851937790883648493, LE bytes */
static const int64_t L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 };

static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--)
        *v++ = 0;
}

static void set25519(gf r, const gf a)
{
    for (int i = 0; i < 16; i++)
        r[i] = a[i];
}

static void car25519(gf o)
{
    for (int i = 0; i < 16; i++) {
        o[i] += (int64_t)1 << 16;
        int64_t c = o[i] >> 16;            /* arithmetic shift */
        if (i < 15)
            o[i + 1] += c - 1;
        else
            o[0] += 38 * (c - 1);
        o[i] -= c * 65536;
    }
}

/* Swap p and q if b == 1, in constant time. */
static void sel25519(gf p, gf q, int64_t b)
{
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t o[32], const gf n)
{
    gf m, t;
    set25519(t, n);
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int64_t b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
    }
}

static int neq25519(const gf a, const gf b)
{
    uint8_t c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++)
        acc |= (uint8_t)(c[i] ^ d[i]);
    return acc != 0;
}

static uint8_t par25519(const gf a)
{
    uint8_t d[32];
    pack25519(d, a);
    return d[0] & 1;
}

static void unpack25519(gf o, const uint8_t n[32])
{
    for (int i = 0; i < 16; i++)
        o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void A(gf o, const gf a, const gf b)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] + b[i];
}

static void Z(gf o, const gf a, const gf b)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] - b[i];
}

static void M(gf o, const gf a, const gf b)
{
    int64_t t[31];
    for (int i = 0; i < 31; i++)
        t[i] = 0;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++)
        o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void S(gf o, const gf a)
{
    M(o, a, a);
}

static void inv25519(gf o, const gf i)
{
    gf c;
    set25519(c, i);
    for (int a = 253; a >= 0; a--) {
        S(c, c);
        if (a != 2 && a != 4)
            M(c, c, i);
    }
    set25519(o, c);
}

static void pow2523(gf o, const gf i)
{
    gf c;
    set25519(c, i);
    for (int a = 250; a >= 0; a--) {
        S(c, c);
        if (a != 1)
            M(c, c, i);
    }
    set25519(o, c);
}

/* ===========================================================================
 * X25519
 * ======================================================================== */

static void x25519_ladder(uint8_t q[32], const uint8_t n[32], const uint8_t p[32])
{
    uint8_t z[32];
    gf x, a, b, c, d, e, f;

    memcpy(z, n, 32);
    z[31] = (uint8_t)((n[31] & 127) | 64);
    z[0] &= 248;
    unpack25519(x, p);
    set25519(b, x);
    set25519(a, gf1);
    set25519(c, gf0);
    set25519(d, gf1);
    for (int i = 254; i >= 0; --i) {
        int64_t r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        A(e, a, c);
        Z(a, a, c);
        A(c, b, d);
        Z(b, b, d);
        S(d, e);
        S(f, a);
        M(a, c, a);
        M(c, b, e);
        A(e, a, c);
        Z(a, a, c);
        S(b, a);
        Z(c, d, f);
        M(a, c, c121665);
        A(a, a, d);
        M(c, c, a);
        M(a, d, f);
        M(d, b, x);
        S(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }
    inv25519(c, c);
    M(a, a, c);
    pack25519(q, a);

    wipe(z, sizeof(z));
    wipe(a, sizeof(a)); wipe(b, sizeof(b)); wipe(c, sizeof(c));
    wipe(d, sizeof(d)); wipe(e, sizeof(e)); wipe(f, sizeof(f));
}

int qv_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    uint8_t acc = 0;
    x25519_ladder(out, scalar, point);
    for (int i = 0; i < 32; i++)
        acc |= out[i];
    if (acc == 0)
        return -1;
    return 0;
}

void qv_x25519_base(uint8_t pk[32], const uint8_t sk[32])
{
    static const uint8_t nine[32] = { 9 };
    x25519_ladder(pk, sk, nine);
}

/* ===========================================================================
 * Ed25519
 * ======================================================================== */

typedef gf ge[4];   /* extended coordinates (X, Y, Z, T) */

static void ge_add(ge p, ge q)
{
    gf a, b, c, d, t, e, f, g, h;

    Z(a, p[1], p[0]);
    Z(t, q[1], q[0]);
    M(a, a, t);
    A(b, p[0], p[1]);
    A(t, q[0], q[1]);
    M(b, b, t);
    M(c, p[3], q[3]);
    M(c, c, D2);
    M(d, p[2], q[2]);
    A(d, d, d);
    Z(e, b, a);
    Z(f, d, c);
    A(g, d, c);
    A(h, b, a);
    M(p[0], e, f);
    M(p[1], h, g);
    M(p[2], g, f);
    M(p[3], e, h);
}

static void ge_cswap(ge p, ge q, uint8_t b)
{
    for (int i = 0; i < 4; i++)
        sel25519(p[i], q[i], b);
}

static void ge_pack(uint8_t r[32], ge p)
{
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    M(tx, p[0], zi);
    M(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= (uint8_t)(par25519(tx) << 7);
}

/* p = s * q, constant time in s. q is clobbered. */
static void ge_scalarmult(ge p, ge q, const uint8_t s[32])
{
    set25519(p[0], gf0);
    set25519(p[1], gf1);
    set25519(p[2], gf1);
    set25519(p[3], gf0);
    for (int i = 255; i >= 0; --i) {
        uint8_t b = (s[i / 8] >> (i & 7)) & 1;
        ge_cswap(p, q, b);
        ge_add(q, p);
        ge_add(p, p);
        ge_cswap(p, q, b);
    }
}

static void ge_scalarbase(ge p, const uint8_t s[32])
{
    ge q;
    set25519(q[0], BX);
    set25519(q[1], BY);
    set25519(q[2], gf1);
    M(q[3], BX, BY);
    ge_scalarmult(p, q, s);
}

/* r = x mod L, for x of up to 64 limbs (bytes) */
static void modL(uint8_t r[32], int64_t x[64])
{
    int64_t carry;
    int i, j;

    for (i = 63; i >= 32; --i) {
        carry = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; j++)
        x[j] -= carry * L[j];
    for (i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void reduce64(uint8_t r[64])
{
    int64_t x[64];
    for (int i = 0; i < 64; i++)
        x[i] = r[i];
    memset(r, 0, 64);
    modL(r, x);
    wipe(x, sizeof(x));
}

static void sha512_3(uint8_t out[64],
                     const uint8_t *a, size_t alen,
                     const uint8_t *b, size_t blen,
                     const uint8_t *c, size_t clen)
{
    sha2_512_t ctx;
    sha2_512_init(&ctx);
    if (alen)
        sha2_512_update(&ctx, a, alen);
    if (blen)
        sha2_512_update(&ctx, b, blen);
    if (clen)
        sha2_512_update(&ctx, c, clen);
    sha2_512_final(&ctx, out);
    wipe(&ctx, sizeof(ctx));
}

static void ed25519_expand(uint8_t d[64], const uint8_t seed[32])
{
    sha512_3(d, seed, 32, NULL, 0, NULL, 0);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;
}

void qv_ed25519_pubkey(uint8_t pk[32], const uint8_t seed[32])
{
    uint8_t d[64];
    ge p;
    ed25519_expand(d, seed);
    ge_scalarbase(p, d);
    ge_pack(pk, p);
    wipe(d, sizeof(d));
    wipe(p, sizeof(p));
}

void qv_ed25519_sign(uint8_t sig[64], const uint8_t *msg, size_t msg_len,
                     const uint8_t seed[32], const uint8_t pk[32])
{
    uint8_t d[64], r[64], h[64];
    int64_t x[64];
    ge p;

    ed25519_expand(d, seed);

    /* r = H(prefix || M) mod L; R = rB */
    sha512_3(r, d + 32, 32, msg, msg_len, NULL, 0);
    reduce64(r);
    ge_scalarbase(p, r);
    ge_pack(sig, p);

    /* k = H(R || A || M) mod L; S = r + k*s mod L */
    sha512_3(h, sig, 32, pk, 32, msg, msg_len);
    reduce64(h);
    for (int i = 0; i < 64; i++)
        x[i] = 0;
    for (int i = 0; i < 32; i++)
        x[i] = r[i];
    for (int i = 0; i < 32; i++)
        for (int j = 0; j < 32; j++)
            x[i + j] += (int64_t)h[i] * d[j];
    modL(sig + 32, x);

    wipe(d, sizeof(d));
    wipe(r, sizeof(r));
    wipe(x, sizeof(x));
    wipe(p, sizeof(p));
}

/* Decode pk to -A (negated, for verification). Returns -1 if invalid. */
static int ge_unpackneg(ge r, const uint8_t p[32])
{
    gf t, chk, num, den, den2, den4, den6;

    set25519(r[2], gf1);
    unpack25519(r[1], p);
    S(num, r[1]);
    M(den, num, D);
    Z(num, num, r[2]);
    A(den, r[2], den);

    S(den2, den);
    S(den4, den2);
    M(den6, den4, den2);
    M(t, den6, num);
    M(t, t, den);

    pow2523(t, t);
    M(t, t, num);
    M(t, t, den);
    M(t, t, den);
    M(r[0], t, den);

    S(chk, r[0]);
    M(chk, chk, den);
    if (neq25519(chk, num))
        M(r[0], r[0], SQRTM1);

    S(chk, r[0]);
    M(chk, chk, den);
    if (neq25519(chk, num))
        return -1;

    if (par25519(r[0]) == (p[31] >> 7))
        Z(r[0], gf0, r[0]);

    M(r[3], r[0], r[1]);
    return 0;
}

/* 1 if the little-endian 32-byte s is < L */
static int scalar_is_canonical(const uint8_t s[32])
{
    for (int i = 31; i >= 0; i--) {
        if (s[i] < L[i])
            return 1;
        if (s[i] > L[i])
            return 0;
    }
    return 0;   /* equal to L */
}

int qv_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t msg_len,
                      const uint8_t pk[32])
{
    uint8_t h[64], t[32];
    ge p, q;

    if (!scalar_is_canonical(sig + 32))
        return -1;
    if (ge_unpackneg(q, pk) != 0)
        return -1;

    sha512_3(h, sig, 32, pk, 32, msg, msg_len);
    reduce64(h);

    /* t = encode(S*B - k*A); valid iff t == R */
    ge_scalarmult(p, q, h);
    ge_scalarbase(q, sig + 32);
    ge_add(p, q);
    ge_pack(t, p);

    uint8_t acc = 0;
    for (int i = 0; i < 32; i++)
        acc |= (uint8_t)(t[i] ^ sig[i]);
    return acc == 0 ? 0 : -1;
}
