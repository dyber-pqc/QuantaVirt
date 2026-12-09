/*
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 *
 * qv_pqc_randombytes(): the one randomness source for ML-KEM, ML-DSA and
 * SLH-DSA (the vendored PQCA libraries call it through their
 * *_CONFIG_CUSTOM_RANDOMBYTES hooks) and for any other key generation.
 *
 * Kernel: the QRNG/DRBG subsystem (pqc/rng/qrng.c) once it is initialized;
 * before that, the CPU's RDSEED or RDRAND. With neither available it fails:
 * there is deliberately no fallback to timestamps or other guessable data.
 *
 * Host (tools, tests): getrandom(2), or BCryptGenRandom on Windows.
 *
 * Returns 0 on success; on failure returns -1 and zeroes the buffer.
 */

#include <stddef.h>
#include <stdint.h>

int qv_pqc_randombytes(uint8_t *out, size_t outlen);

static inline void qv_rb_wipe(uint8_t *out, size_t outlen)
{
    volatile uint8_t *p = out;
    while (outlen--)
        *p++ = 0;
}

#if defined(QUANTAVIRT_KERNEL)

#include <stdbool.h>

int qrng_get_bytes(uint8_t *buf, size_t len);
bool qrng_is_ready(void);

#define QV_RB_QRNG_CHUNK 4096   /* <= QRNG_MAX_REQUEST */
#define QV_RB_HW_RETRIES 64

static void qv_cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
    __asm__ volatile("cpuid"
                     : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                     : "a"(leaf), "c"(sub));
}

static int qv_hw_rng_kind(void)
{
    /* 0 = none, 1 = RDRAND, 2 = RDSEED */
    static int kind = -1;
    uint32_t r[4];
    if (kind >= 0)
        return kind;
    kind = 0;
    qv_cpuid(0, 0, r);
    if (r[0] >= 7) {
        uint32_t l7[4];
        qv_cpuid(7, 0, l7);
        if (l7[1] & (1u << 18)) {
            kind = 2;
            return kind;
        }
    }
    qv_cpuid(1, 0, r);
    if (r[2] & (1u << 30))
        kind = 1;
    return kind;
}

static bool qv_hw_rand64(int kind, uint64_t *v)
{
    int i;
    for (i = 0; i < QV_RB_HW_RETRIES; i++) {
        unsigned char ok;
        if (kind == 2)
            __asm__ volatile("rdseed %0; setc %1" : "=r"(*v), "=qm"(ok));
        else
            __asm__ volatile("rdrand %0; setc %1" : "=r"(*v), "=qm"(ok));
        if (ok)
            return true;
        __asm__ volatile("pause");
    }
    return false;
}

int qv_pqc_randombytes(uint8_t *out, size_t outlen)
{
    size_t off = 0;
    int kind;

    if (!out)
        return -1;

    if (qrng_is_ready()) {
        while (off < outlen) {
            size_t n = outlen - off;
            if (n > QV_RB_QRNG_CHUNK)
                n = QV_RB_QRNG_CHUNK;
            if (qrng_get_bytes(out + off, n) != 0)
                goto fail;
            off += n;
        }
        return 0;
    }

    kind = qv_hw_rng_kind();
    if (kind == 0)
        goto fail;
    while (off < outlen) {
        uint64_t v;
        size_t i;
        if (!qv_hw_rand64(kind, &v))
            goto fail;
        for (i = 0; i < 8 && off < outlen; i++, off++)
            out[off] = (uint8_t)(v >> (8 * i));
        v = 0;
    }
    return 0;

fail:
    qv_rb_wipe(out, outlen);
    return -1;
}

#elif defined(_WIN32)

#include <windows.h>
#include <bcrypt.h>

int qv_pqc_randombytes(uint8_t *out, size_t outlen)
{
    if (!out)
        return -1;
    while (outlen) {
        ULONG n = outlen > 0x10000000u ? 0x10000000u : (ULONG)outlen;
        if (BCryptGenRandom(NULL, out, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            return -1;
        out += n;
        outlen -= n;
    }
    return 0;
}

#else /* hosted POSIX */

#include <errno.h>
#include <sys/random.h>

int qv_pqc_randombytes(uint8_t *out, size_t outlen)
{
    uint8_t *start = out;
    size_t total = outlen;
    if (!out)
        return -1;
    while (outlen) {
        ssize_t n = getrandom(out, outlen, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            qv_rb_wipe(start, total);
            return -1;
        }
        out += n;
        outlen -= (size_t)n;
    }
    return 0;
}

#endif

/* crypto_random_bytes (pqc/include/pqc/crypto.h): the name the keystore,
 * attestation and VM-isolation code use. Same source, same failure rule. */
int crypto_random_bytes(uint8_t *buf, size_t len)
{
    return qv_pqc_randombytes(buf, len);
}
