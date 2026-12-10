/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Boot Signature Verification
 * File: boot/common/pqc_boot_verify.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Verifies the QVSH v4 boot manifest (boot/include/boot/qvsig.h), loaded by
 * GRUB as a multiboot2 module and produced by tools/pqc-sign/sign-kernel:
 *
 * 1. pqc_boot_measure_image(), called from the entry code before any other
 *    C code, hashes the hypervisor image as loaded (.multiboot ..
 *    .trampoline, .rodata, .data) with SHA3-512. It has to run that early:
 *    .data is written as soon as the kernel starts, so it can only be
 *    hashed as GRUB loaded it before then. The entry code keeps the
 *    multiboot values out of .data and the boot GDT's accessed bits are
 *    preset, so nothing writes .data before this.
 * 2. pqc_verify_boot() finds the signature module and checks the manifest's
 *    ML-DSA-65 signature with the public key compiled in at build time
 *    (QV_BOOT_PUBKEY).
 * 3. It checks the hypervisor hash, the security version (rollback), the
 *    hypervisor's command line (one of the signed ones), and every other
 *    boot module (guest kernel, initrd, disk image) against the manifest:
 *    same order, size, contents and command line.
 *
 * Whether a missing or invalid manifest stops the boot is decided by
 * kernel_main (QV_SECURE_BOOT_ENFORCE).
 * ===========================================================================
 */

#include <boot/pqc_boot_verify.h>
#include <boot/qvsig.h>
#include <boot/types.h>
#include <boot/string.h>
#include <boot/multiboot2.h>

/* PQC crypto functions (from libpqc.a, already linked) */
#include <pqc/sha3.h>

#ifndef QV_MIN_SVN
#define QV_MIN_SVN 1
#endif

extern int mldsa_65_verify(const uint8_t *sig, size_t siglen,
                           const uint8_t *m, size_t mlen,
                           const uint8_t pk[QVSIG_MLDSA65_PK_BYTES]);

/* Public key generated at build time from QV_BOOT_PUBKEY (CMake). */
#include "boot_pk_embed.h"

extern void kprintf(const char *fmt, ...);

/* ===========================================================================
 * Helpers
 * ===========================================================================
 */

static void sha3_512_buf(const void *data, size_t len, uint8_t out[QVSIG_HASH_BYTES])
{
    sha3_ctx_t ctx;
    sha3_512_init(&ctx);
    sha3_update(&ctx, (const uint8_t *)data, len);
    sha3_final(&ctx, out);
}

static size_t cmdline_len(const char *s)
{
    size_t n = 0;
    while (n < 4096 && s[n])
        n++;
    return n;
}

bool pqc_boot_is_signature_module(const multiboot2_tag_module_t *mod)
{
    if (mod->mod_end < mod->mod_start ||
        mod->mod_end - mod->mod_start < sizeof(qvsig_header_t))
        return false;
    uint32_t magic;
    memcpy(&magic, (const void *)(uintptr_t)mod->mod_start, sizeof(magic));
    return magic == QVSIG_MAGIC;
}

/* ===========================================================================
 * Module search and per-module check
 * ===========================================================================
 */

typedef struct {
    const uint8_t *sig_data;
    uint32_t       sig_size;
    int            sig_count;
} sig_search_ctx_t;

static void find_sig_module(multiboot2_tag_module_t *mod, void *user_data)
{
    sig_search_ctx_t *ctx = (sig_search_ctx_t *)user_data;
    if (!pqc_boot_is_signature_module(mod))
        return;
    if (ctx->sig_count++ == 0) {
        ctx->sig_data = (const uint8_t *)(uintptr_t)mod->mod_start;
        ctx->sig_size = mod->mod_end - mod->mod_start;
    }
}

typedef struct {
    const qvsig_module_t *entries;
    uint32_t              n_entries;
    uint32_t              index;
    int                   failed;
} module_check_ctx_t;

static void check_module(multiboot2_tag_module_t *mod, void *user_data)
{
    module_check_ctx_t *ctx = (module_check_ctx_t *)user_data;
    if (ctx->failed || pqc_boot_is_signature_module(mod))
        return;

    uint32_t i = ctx->index++;
    if (i >= ctx->n_entries) {
        kprintf("[PQC]   ERROR: boot module %u (\"%s\") is not in the signed manifest\n",
                i, mod->cmdline);
        ctx->failed = 1;
        return;
    }

    const qvsig_module_t *e = &ctx->entries[i];
    uint64_t size = (uint64_t)(mod->mod_end - mod->mod_start);
    uint8_t h[QVSIG_HASH_BYTES];

    if (mod->mod_end < mod->mod_start || size != e->size) {
        kprintf("[PQC]   ERROR: boot module %u size %llu, signed %llu\n", i,
                (unsigned long long)size, (unsigned long long)e->size);
        ctx->failed = 1;
        return;
    }
    sha3_512_buf((const void *)(uintptr_t)mod->mod_start, (size_t)size, h);
    if (memcmp(h, e->hash, QVSIG_HASH_BYTES) != 0) {
        kprintf("[PQC]   ERROR: boot module %u contents do not match the manifest\n", i);
        ctx->failed = 1;
        return;
    }
    /* Some GRUB builds put the module's path before its arguments. The path
     * does not matter (the contents are hashed), so the manifest hashes the
     * arguments only. */
    const char *args = mod->cmdline;
    if (args[0] == '/') {
        while (*args && *args != ' ')
            args++;
        while (*args == ' ')
            args++;
    }
    sha3_512_buf(args, cmdline_len(args), h);
    if (memcmp(h, e->cmdline_hash, QVSIG_HASH_BYTES) != 0) {
        kprintf("[PQC]   ERROR: boot module %u command line \"%s\" does not match the manifest\n",
                i, mod->cmdline);
        ctx->failed = 1;
        return;
    }
    kprintf("[PQC]   Module %u verified (%llu bytes, \"%s\")\n", i,
            (unsigned long long)size, mod->cmdline);
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/* Zero-initialized, so in .bss: writing them does not change .data. */
static uint8_t g_boot_kernel_hash[QVSIG_HASH_BYTES];
static int     g_boot_kernel_hash_valid;
static bool    g_boot_verified;

/* A .data array that nothing reads. scripts/testing/secure-boot-tests.sh
 * flips a byte of it to check that a changed .data is refused, without
 * corrupting state the kernel uses before it gets to the check. */
static volatile uint8_t pqc_boot_data_marker[16] __attribute__((used)) = {
    'Q', 'V', 'S', 'H', ' ', '.', 'd', 'a', 't', 'a', ' ', 't', 'e', 's', 't', 0
};

void pqc_boot_measure_image(void)
{
    /* The hypervisor bytes GRUB loaded from the ELF: .multiboot through
     * .trampoline, .rodata and .data (the gaps between them are alignment
     * padding). tools/pqc-sign reads the same ranges from the ELF file.
     * Called from entry.asm before any other C code, so .data is still as
     * loaded; SHA3 itself only writes the stack. */
    extern char __kernel_start[];
    extern char __trampoline_end[];
    extern char __rodata_start[];
    extern char __rodata_end[];
    extern char __data_start[];
    extern char __data_end[];

    sha3_ctx_t ctx;
    sha3_512_init(&ctx);
    sha3_update(&ctx, (const uint8_t *)__kernel_start,
                (size_t)(__trampoline_end - __kernel_start));
    sha3_update(&ctx, (const uint8_t *)__rodata_start,
                (size_t)(__rodata_end - __rodata_start));
    sha3_update(&ctx, (const uint8_t *)__data_start,
                (size_t)(__data_end - __data_start));
    sha3_final(&ctx, g_boot_kernel_hash);
    g_boot_kernel_hash_valid = 1;
}

const uint8_t *pqc_boot_get_kernel_hash(void)
{
    return g_boot_kernel_hash_valid ? g_boot_kernel_hash : NULL;
}

bool pqc_boot_signature_verified(void)
{
    return g_boot_verified;
}

/* The signed layout (which loaders such as boot/efi rely on) must be this
 * kernel's own: the addresses it was linked at. */
static int check_layout(const qvsig_header_t *hdr)
{
    extern char __kernel_start[];
    extern char __trampoline_end[];
    extern char __rodata_start[];
    extern char __rodata_end[];
    extern char __data_start[];
    extern char __data_end[];
    extern char _start[];
    uint64_t want[QVSIG_LAYOUT_WORDS] = {
        [QVSIG_LAYOUT_KERNEL_START]   = (uint64_t)(uintptr_t)__kernel_start,
        [QVSIG_LAYOUT_TRAMPOLINE_END] = (uint64_t)(uintptr_t)__trampoline_end,
        [QVSIG_LAYOUT_RODATA_START]   = (uint64_t)(uintptr_t)__rodata_start,
        [QVSIG_LAYOUT_RODATA_END]     = (uint64_t)(uintptr_t)__rodata_end,
        [QVSIG_LAYOUT_DATA_START]     = (uint64_t)(uintptr_t)__data_start,
        [QVSIG_LAYOUT_DATA_END]       = (uint64_t)(uintptr_t)__data_end,
        [QVSIG_LAYOUT_ENTRY]          = (uint64_t)(uintptr_t)_start,
    };
    return memcmp(hdr->hv_layout, want, sizeof(want)) == 0 ? 0 : -1;
}

/* The hypervisor's own command line must be one the manifest lists. */
static int check_hypervisor_cmdline(multiboot2_info_t *info,
                                    const qvsig_cmdline_t *allowed, uint32_t n)
{
    const char *cl = multiboot2_get_cmdline(info);
    if (!cl)
        cl = "";
    size_t len = cmdline_len(cl);
    if (cl[len] != '\0') {
        kprintf("[PQC]   ERROR: hypervisor command line is too long\n");
        return -1;
    }
    uint8_t h[QVSIG_HASH_BYTES];
    sha3_512_buf(cl, len, h);
    for (uint32_t i = 0; i < n; i++) {
        if (memcmp(h, allowed[i].hash, QVSIG_HASH_BYTES) == 0) {
            kprintf("[PQC]   Hypervisor command line \"%s\" verified\n", cl);
            return 0;
        }
    }
    kprintf("[PQC]   ERROR: hypervisor command line \"%s\" is not in the signed manifest\n", cl);
    return -1;
}

int pqc_verify_boot(multiboot2_info_t *info)
{
    g_boot_verified = false;
    kprintf("[PQC] Verifying boot manifest (ML-DSA-65)\n");
    if (!g_boot_kernel_hash_valid) {
        kprintf("[PQC]   ERROR: the hypervisor image was not measured at entry\n");
        return -1;
    }
    const uint8_t *hash = g_boot_kernel_hash;
    kprintf("[PQC]   Hypervisor SHA3-512: %02x%02x%02x%02x%02x%02x%02x%02x...\n",
            hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7]);

    sig_search_ctx_t s;
    memset(&s, 0, sizeof(s));
    multiboot2_foreach_module(info, find_sig_module, &s);
    if (s.sig_count == 0) {
        kprintf("[PQC]   No signature module found\n");
        return -2;
    }
    if (s.sig_count > 1) {
        kprintf("[PQC]   ERROR: %d signature modules present\n", s.sig_count);
        return -1;
    }

    /* Parse and bound every length before using it. */
    qvsig_header_t hdr;
    memcpy(&hdr, s.sig_data, sizeof(hdr));
    if (hdr.version != QVSIG_VERSION) {
        kprintf("[PQC]   ERROR: unsupported manifest version %u (need %u; re-sign with "
                "tools/pqc-sign)\n", hdr.version, QVSIG_VERSION);
        return -1;
    }
    if (hdr.signature_level != QVSIG_LEVEL_MLDSA65 || hdr.flags != 0 ||
        hdr.reserved != 0 ||
        hdr.n_modules > QVSIG_MAX_MODULES ||
        hdr.n_cmdlines == 0 || hdr.n_cmdlines > QVSIG_MAX_CMDLINES ||
        hdr.header_size != sizeof(qvsig_header_t) +
                           hdr.n_modules * sizeof(qvsig_module_t) +
                           hdr.n_cmdlines * sizeof(qvsig_cmdline_t) ||
        hdr.signature_size == 0 || hdr.signature_size > QVSIG_MLDSA65_SIG_MAX ||
        (uint64_t)hdr.header_size + hdr.signature_size > s.sig_size) {
        kprintf("[PQC]   ERROR: malformed boot manifest\n");
        return -1;
    }

    /* The signature covers the header and both lists. Nothing in them is
     * trusted until it verifies. */
    if (mldsa_65_verify(s.sig_data + hdr.header_size, hdr.signature_size,
                        s.sig_data, hdr.header_size, g_boot_public_key) != 0) {
        kprintf("[PQC]   ERROR: manifest signature is not valid for this kernel's key\n");
        return -1;
    }
    if (memcmp(hdr.hypervisor_hash, hash, QVSIG_HASH_BYTES) != 0) {
        kprintf("[PQC]   ERROR: hypervisor image does not match the signed manifest\n");
        return -1;
    }
    if (check_layout(&hdr) != 0) {
        kprintf("[PQC]   ERROR: hypervisor layout does not match the signed manifest\n");
        return -1;
    }
    if (hdr.security_version < QV_MIN_SVN) {
        kprintf("[PQC]   ERROR: security version %u is below the minimum %u (rollback)\n",
                hdr.security_version, (unsigned)QV_MIN_SVN);
        return -1;
    }
    const qvsig_cmdline_t *cmdlines = (const qvsig_cmdline_t *)
        (s.sig_data + sizeof(qvsig_header_t) + hdr.n_modules * sizeof(qvsig_module_t));
    if (check_hypervisor_cmdline(info, cmdlines, hdr.n_cmdlines) != 0)
        return -1;

    module_check_ctx_t m;
    m.entries = (const qvsig_module_t *)(s.sig_data + sizeof(qvsig_header_t));
    m.n_entries = hdr.n_modules;
    m.index = 0;
    m.failed = 0;
    multiboot2_foreach_module(info, check_module, &m);
    if (m.failed)
        return -1;
    if (m.index != hdr.n_modules) {
        kprintf("[PQC]   ERROR: %u signed boot module(s) missing\n", hdr.n_modules - m.index);
        return -1;
    }

    kprintf("[PQC]   Manifest VALID (security version %u, %u module(s))\n",
            hdr.security_version, hdr.n_modules);
    g_boot_verified = true;
    return 0;
}
