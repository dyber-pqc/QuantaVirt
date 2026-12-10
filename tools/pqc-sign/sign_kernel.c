/* ===========================================================================
 * QuantaVirt Hypervisor - Boot Manifest Signer (QVSH v4)
 * File: tools/pqc-sign/sign_kernel.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Usage:
 *   sign-kernel --key boot_sk.bin --elf quantavirt-mb.elf --output quantavirt.sig
 *               [--svn N] [--cmdline ARGS]... [--module FILE[=CMDLINE]]...
 *
 * Writes the signature manifest GRUB loads as a multiboot2 module (format in
 * boot/include/boot/qvsig.h). The hypervisor hash is computed from the ELF
 * itself: the bytes from __kernel_start to __trampoline_end, __rodata_start
 * to __rodata_end and __data_start to __data_end, exactly what the kernel
 * hashes at entry.
 *
 * Each --cmdline is a hypervisor command line the kernel may be booted with:
 * the text after the path on a grub.cfg "multiboot2" line. Give one per menu
 * entry. Without --cmdline, only the empty command line is allowed.
 *
 * Each --module is a boot module in the order grub.cfg loads it, with the
 * command line grub.cfg gives it after the path (empty if none; the kernel
 * ignores a leading path if GRUB passes one). Every
 * module the kernel is booted with must be listed, or the boot is refused.
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <boot/qvsig.h>

#define MLDSA_65_SECRETKEYBYTES 4032

extern int mldsa_65_sign(uint8_t *sig, size_t *siglen,
                         const uint8_t *m, size_t mlen,
                         const uint8_t sk[MLDSA_65_SECRETKEYBYTES]);

/* SHA3-512 from pqc/crypto/sha3.c */
#include <pqc/sha3.h>

static void die(const char *msg)
{
    fprintf(stderr, "sign-kernel: %s\n", msg);
    exit(1);
}

static uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "sign-kernel: cannot open %s\n", path);
        exit(1);
    }
    if (fseek(f, 0, SEEK_END) != 0) die("seek failed");
    long n = ftell(f);
    if (n < 0) die("tell failed");
    rewind(f);
    uint8_t *buf = malloc(n ? (size_t)n : 1);
    if (!buf) die("out of memory");
    if (n && fread(buf, 1, (size_t)n, f) != (size_t)n) die("read failed");
    fclose(f);
    *len = (size_t)n;
    return buf;
}

/* ---------------------------------------------------------------------------
 * Minimal ELF32/ELF64 reader (little-endian): symbols and PT_LOAD mapping
 * ------------------------------------------------------------------------ */

typedef struct {
    const uint8_t *d;
    size_t len;
    int is64;
} elf_t;

static uint64_t rd(const elf_t *e, size_t off, int size)
{
    if (off > e->len || (size_t)size > e->len - off) die("ELF is truncated");
    uint64_t v = 0;
    for (int i = 0; i < size; i++)
        v |= (uint64_t)e->d[off + i] << (8 * i);
    return v;
}

static uint64_t elf_symbol(const elf_t *e, const char *want)
{
    uint64_t shoff = e->is64 ? rd(e, 0x28, 8) : rd(e, 0x20, 4);
    unsigned shentsize = (unsigned)rd(e, e->is64 ? 0x3A : 0x2E, 2);
    unsigned shnum = (unsigned)rd(e, e->is64 ? 0x3C : 0x30, 2);

    for (unsigned i = 0; i < shnum; i++) {
        size_t sh = (size_t)(shoff + (uint64_t)i * shentsize);
        if (rd(e, sh + 4, 4) != 2 /* SHT_SYMTAB */)
            continue;
        uint64_t off = e->is64 ? rd(e, sh + 0x18, 8) : rd(e, sh + 0x10, 4);
        uint64_t size = e->is64 ? rd(e, sh + 0x20, 8) : rd(e, sh + 0x14, 4);
        unsigned link = (unsigned)rd(e, sh + (e->is64 ? 0x28 : 0x18), 4);
        uint64_t entsize = e->is64 ? rd(e, sh + 0x38, 8) : rd(e, sh + 0x24, 4);
        size_t strsh = (size_t)(shoff + (uint64_t)link * shentsize);
        uint64_t stroff = e->is64 ? rd(e, strsh + 0x18, 8) : rd(e, strsh + 0x10, 4);
        if (!entsize) die("bad symbol table");
        for (uint64_t s = 0; s < size / entsize; s++) {
            size_t sym = (size_t)(off + s * entsize);
            uint64_t name = rd(e, sym, 4);
            uint64_t value = e->is64 ? rd(e, sym + 8, 8) : rd(e, sym + 4, 4);
            size_t p = (size_t)(stroff + name);
            if (p < e->len && strncmp((const char *)e->d + p, want,
                                      e->len - p) == 0)
                return value;
        }
    }
    fprintf(stderr, "sign-kernel: symbol %s not found (unstripped kernel ELF needed)\n", want);
    exit(1);
}

/* File offset of [vaddr, vaddr+len), which must lie in one PT_LOAD's file
 * bytes (not .bss), since that is what the bootloader copies into memory. */
static size_t elf_file_offset(const elf_t *e, uint64_t vaddr, uint64_t len)
{
    uint64_t phoff = e->is64 ? rd(e, 0x20, 8) : rd(e, 0x1C, 4);
    unsigned phentsize = (unsigned)rd(e, e->is64 ? 0x36 : 0x2A, 2);
    unsigned phnum = (unsigned)rd(e, e->is64 ? 0x38 : 0x2C, 2);

    for (unsigned i = 0; i < phnum; i++) {
        size_t ph = (size_t)(phoff + (uint64_t)i * phentsize);
        if (rd(e, ph, 4) != 1 /* PT_LOAD */)
            continue;
        uint64_t off, va, filesz;
        if (e->is64) {
            off = rd(e, ph + 0x08, 8);
            va = rd(e, ph + 0x10, 8);
            filesz = rd(e, ph + 0x20, 8);
        } else {
            off = rd(e, ph + 0x04, 4);
            va = rd(e, ph + 0x08, 4);
            filesz = rd(e, ph + 0x10, 4);
        }
        if (vaddr >= va && vaddr - va <= filesz && len <= filesz - (vaddr - va)) {
            if (off + (vaddr - va) + len > e->len) die("PT_LOAD beyond end of file");
            return (size_t)(off + (vaddr - va));
        }
    }
    die("hypervisor range is not fully inside one loaded segment");
    return 0;
}

static void hash_hypervisor(const char *elf_path, uint8_t out[QVSIG_HASH_BYTES],
                            uint64_t layout[QVSIG_LAYOUT_WORDS])
{
    elf_t e;
    e.d = read_file(elf_path, &e.len);
    if (e.len < 0x40 || memcmp(e.d, "\x7f" "ELF", 4) != 0) die("not an ELF file");
    if (e.d[5] != 1) die("only little-endian ELF is supported");
    e.is64 = (e.d[4] == 2);

    uint64_t ks = elf_symbol(&e, "__kernel_start");
    uint64_t te = elf_symbol(&e, "__trampoline_end");
    uint64_t rs = elf_symbol(&e, "__rodata_start");
    uint64_t re = elf_symbol(&e, "__rodata_end");
    uint64_t ds = elf_symbol(&e, "__data_start");
    uint64_t de = elf_symbol(&e, "__data_end");
    if (te < ks || re < rs || de < ds) die("bad section symbols");

    memset(layout, 0, QVSIG_LAYOUT_WORDS * sizeof(uint64_t));
    layout[QVSIG_LAYOUT_KERNEL_START] = ks;
    layout[QVSIG_LAYOUT_TRAMPOLINE_END] = te;
    layout[QVSIG_LAYOUT_RODATA_START] = rs;
    layout[QVSIG_LAYOUT_RODATA_END] = re;
    layout[QVSIG_LAYOUT_DATA_START] = ds;
    layout[QVSIG_LAYOUT_DATA_END] = de;
    layout[QVSIG_LAYOUT_ENTRY] = e.is64 ? rd(&e, 0x18, 8) : rd(&e, 0x18, 4);
    if (layout[QVSIG_LAYOUT_ENTRY] < ks || layout[QVSIG_LAYOUT_ENTRY] >= te)
        die("ELF entry point is not in the signed code range");

    size_t o0 = elf_file_offset(&e, ks, te - ks);
    size_t o1 = elf_file_offset(&e, rs, re - rs);
    size_t o2 = elf_file_offset(&e, ds, de - ds);

    sha3_ctx_t ctx;
    sha3_512_init(&ctx);
    sha3_update(&ctx, e.d + o0, (size_t)(te - ks));
    sha3_update(&ctx, e.d + o1, (size_t)(re - rs));
    sha3_update(&ctx, e.d + o2, (size_t)(de - ds));
    sha3_final(&ctx, out);
    printf("  Hypervisor: %llu + %llu + %llu bytes (code, .rodata, .data) from %s\n",
           (unsigned long long)(te - ks), (unsigned long long)(re - rs),
           (unsigned long long)(de - ds), elf_path);
    free((void *)e.d);
}

static void sha3_512_buf(const void *d, size_t n, uint8_t out[QVSIG_HASH_BYTES])
{
    sha3_ctx_t ctx;
    sha3_512_init(&ctx);
    sha3_update(&ctx, (const uint8_t *)d, n);
    sha3_final(&ctx, out);
}

static void usage(void)
{
    fprintf(stderr,
        "usage: sign-kernel --key boot_sk.bin --elf quantavirt-mb.elf --output quantavirt.sig\n"
        "                   [--svn N] [--cmdline ARGS]... [--module FILE[=CMDLINE]]...\n");
    exit(2);
}

int main(int argc, char **argv)
{
    const char *key = NULL, *elf = NULL, *output = NULL;
    const char *mods[QVSIG_MAX_MODULES];
    const char *cmdlines[QVSIG_MAX_CMDLINES];
    unsigned n_mods = 0, n_cmdlines = 0;
    unsigned long svn = 1;

    for (int i = 1; i < argc; i++) {
        if (i + 1 >= argc) usage();
        if (!strcmp(argv[i], "--key")) key = argv[++i];
        else if (!strcmp(argv[i], "--elf")) elf = argv[++i];
        else if (!strcmp(argv[i], "--output")) output = argv[++i];
        else if (!strcmp(argv[i], "--svn")) svn = strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--cmdline")) {
            if (n_cmdlines >= QVSIG_MAX_CMDLINES) die("too many --cmdline");
            cmdlines[n_cmdlines++] = argv[++i];
        } else if (!strcmp(argv[i], "--module")) {
            if (n_mods >= QVSIG_MAX_MODULES) die("too many modules");
            mods[n_mods++] = argv[++i];
        } else usage();
    }
    if (!key || !elf || !output) usage();
    if (svn == 0 || svn > 0xFFFFFFFFul) die("--svn must be 1..4294967295");
    if (n_cmdlines == 0)
        cmdlines[n_cmdlines++] = "";    /* default: the empty command line only */
    for (unsigned c = 0; c < n_cmdlines; c++)
        if (strlen(cmdlines[c]) > 4096) die("--cmdline longer than 4096 characters");

    size_t sk_len;
    uint8_t *sk = read_file(key, &sk_len);
    if (sk_len != MLDSA_65_SECRETKEYBYTES) die("secret key must be 4032 bytes (ML-DSA-65)");

    size_t header_size = sizeof(qvsig_header_t) + n_mods * sizeof(qvsig_module_t) +
                         n_cmdlines * sizeof(qvsig_cmdline_t);
    uint8_t *manifest = calloc(1, header_size + QVSIG_MLDSA65_SIG_MAX);
    if (!manifest) die("out of memory");

    qvsig_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = QVSIG_MAGIC;
    hdr.version = QVSIG_VERSION;
    hdr.header_size = (uint32_t)header_size;
    hdr.signature_level = QVSIG_LEVEL_MLDSA65;
    hdr.security_version = (uint32_t)svn;
    hdr.n_modules = n_mods;
    hdr.n_cmdlines = n_cmdlines;
    printf("Signing boot manifest (ML-DSA-65, security version %lu)\n", svn);
    {
        uint64_t layout[QVSIG_LAYOUT_WORDS];
        hash_hypervisor(elf, hdr.hypervisor_hash, layout);
        memcpy(hdr.hv_layout, layout, sizeof(layout));
    }

    uint8_t *cmd_list = manifest + sizeof(hdr) + n_mods * sizeof(qvsig_module_t);
    for (unsigned c = 0; c < n_cmdlines; c++) {
        qvsig_cmdline_t ent;
        sha3_512_buf(cmdlines[c], strlen(cmdlines[c]), ent.hash);
        memcpy(cmd_list + c * sizeof(ent), &ent, sizeof(ent));
        printf("  Hypervisor command line %u: \"%s\"\n", c, cmdlines[c]);
    }

    for (unsigned m = 0; m < n_mods; m++) {
        char spec[1024];
        snprintf(spec, sizeof(spec), "%s", mods[m]);
        char *cmdline = strchr(spec, '=');
        if (cmdline) *cmdline++ = '\0';
        else cmdline = "";

        qvsig_module_t ent;
        memset(&ent, 0, sizeof(ent));
        size_t len;
        uint8_t *data = read_file(spec, &len);
        ent.size = len;
        sha3_512_buf(data, len, ent.hash);
        sha3_512_buf(cmdline, strlen(cmdline), ent.cmdline_hash);
        free(data);
        memcpy(manifest + sizeof(hdr) + m * sizeof(ent), &ent, sizeof(ent));
        printf("  Module %u: %s (%zu bytes, cmdline \"%s\")\n", m, spec, len, cmdline);
    }

    /* Sign everything before the signature. signature_size is part of the
     * signed header, so fill it with the fixed maximum first and fix it up
     * only if the implementation returns a shorter signature. */
    size_t siglen = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        hdr.signature_size = attempt == 0 ? QVSIG_MLDSA65_SIG_MAX : (uint32_t)siglen;
        memcpy(manifest, &hdr, sizeof(hdr));
        if (mldsa_65_sign(manifest + header_size, &siglen, manifest, header_size, sk) != 0)
            die("ML-DSA-65 signing failed");
        if (siglen == hdr.signature_size)
            break;
        if (attempt == 1) die("signature length is not stable");
    }

    volatile uint8_t *v = sk;
    for (size_t i = 0; i < sk_len; i++) v[i] = 0;
    free(sk);

    FILE *f = fopen(output, "wb");
    if (!f || fwrite(manifest, 1, header_size + siglen, f) != header_size + siglen)
        die("cannot write output");
    fclose(f);
    printf("  Wrote %s (%zu-byte manifest + %zu-byte signature)\n", output, header_size, siglen);
    free(manifest);
    return 0;
}
