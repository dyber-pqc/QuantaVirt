/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Kernel Signing Tool
 * File: tools/pqc-sign/sign_kernel.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Host tool to sign the QuantaVirt kernel with ML-DSA-65.
 *
 * Usage: sign-kernel --key <sk.bin> --image <kernel.bin> --output <sig.bin>
 *
 * The --image should be a concatenation of the two immutable PT_LOAD segments:
 *   objcopy -O binary -j .multiboot -j .multiboot2 -j .text -j .trampoline ELF seg0.bin
 *   objcopy -O binary -j .rodata ELF seg1.bin
 *   cat seg0.bin seg1.bin > quantavirt-flat.bin
 * This concatenates the actually-loaded segment content, skipping the inter-
 * segment gap and excluding .data (modified by init before verification).
 *
 * Output is a QUANTAVIRT_SIGNED_HEADER followed by the ML-DSA-65 signature.
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

/* ML-DSA-65 sizes */
#define MLDSA_65_SECRETKEYBYTES     4032
#define MLDSA_65_SIGNATUREBYTES     3309
#define MLDSA_SEEDBYTES             32

/* SHA3-512 digest size */
#define SHA3_512_DIGEST_SIZE        64

/* Signature header format (matches boot/uefi/pqc_verify.c) */
#define QUANTAVIRT_SIGNED_MAGIC     0x48535651  /* 'QVSH' */
#define QUANTAVIRT_SIGNED_VERSION   1

typedef struct __attribute__((packed)) {
    uint32_t    magic;              /* 'QVSH' = 0x48535651 */
    uint32_t    version;            /* Header version */
    uint32_t    header_size;        /* Size of this header */
    uint32_t    image_size;         /* Size of the image data */
    uint8_t     image_hash[64];     /* SHA3-512 hash of image */
    uint32_t    signature_level;    /* 65 = ML-DSA-65 */
    uint32_t    signature_offset;   /* Offset to signature after header */
    uint32_t    signature_size;     /* Size of signature */
    uint32_t    public_key_offset;  /* 0 = use embedded key */
    uint32_t    public_key_size;    /* 0 = use embedded key */
    uint64_t    timestamp;          /* Unix timestamp */
    uint8_t     reserved[32];       /* Future use */
} quantavirt_signed_header_t;

/* External: ML-DSA-65 signing (from mldsa_65.c) */
extern int mldsa_65_sign(uint8_t *sig, size_t *siglen,
                         const uint8_t *m, size_t mlen,
                         const uint8_t sk[MLDSA_65_SECRETKEYBYTES]);

/* External: SHA3-512 (from sha3.c) */
extern void sha3_512(const uint8_t *data, size_t len,
                     uint8_t digest[SHA3_512_DIGEST_SIZE]);

static uint8_t *read_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (len <= 0) {
        fprintf(stderr, "Error: %s is empty\n", path);
        fclose(f);
        return NULL;
    }
    uint8_t *buf = malloc(len);
    if (!buf) {
        fprintf(stderr, "Error: out of memory (%ld bytes)\n", len);
        fclose(f);
        return NULL;
    }
    if (fread(buf, 1, len, f) != (size_t)len) {
        perror("fread");
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = (size_t)len;
    return buf;
}

int main(int argc, char **argv)
{
    const char *key_path = NULL;
    const char *image_path = NULL;
    const char *output_path = NULL;

    /* Parse arguments */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            key_path = argv[++i];
        } else if (strcmp(argv[i], "--image") == 0 && i + 1 < argc) {
            image_path = argv[++i];
        } else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            output_path = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: sign-kernel --key <sk.bin> --image <kernel.bin> --output <sig.bin>\n");
            printf("  Signs a QuantaVirt kernel image with ML-DSA-65.\n\n");
            printf("  --key     Secret key file (4032 bytes, from pqc-keygen)\n");
            printf("  --image   Flat binary of kernel sections to hash\n");
            printf("  --output  Output signature file (QVSH header + signature)\n");
            return 0;
        }
    }

    if (!key_path || !image_path || !output_path) {
        fprintf(stderr, "Usage: sign-kernel --key <sk.bin> --image <kernel.bin> --output <sig.bin>\n");
        return 1;
    }

    printf("QuantaVirt PQC Kernel Signer (ML-DSA-65)\n");
    printf("========================================\n\n");

    /* Read secret key */
    size_t sk_len;
    uint8_t *sk = read_file(key_path, &sk_len);
    if (!sk) return 1;
    if (sk_len != MLDSA_65_SECRETKEYBYTES) {
        fprintf(stderr, "Error: secret key is %zu bytes, expected %d\n",
                sk_len, MLDSA_65_SECRETKEYBYTES);
        free(sk);
        return 1;
    }
    printf("  Secret key:  %s (%zu bytes)\n", key_path, sk_len);

    /* Read kernel image */
    size_t image_len;
    uint8_t *image = read_file(image_path, &image_len);
    if (!image) { free(sk); return 1; }
    printf("  Image:       %s (%zu bytes)\n", image_path, image_len);

    /* Hash the image with SHA3-512 */
    uint8_t hash[SHA3_512_DIGEST_SIZE];
    printf("  Hashing image (SHA3-512)...\n");
    sha3_512(image, image_len, hash);

    printf("  Hash:        ");
    for (int i = 0; i < 16; i++) printf("%02x", hash[i]);
    printf("...\n");

    /* Sign the hash with ML-DSA-65 */
    uint8_t sig[MLDSA_65_SIGNATUREBYTES];
    size_t sig_len = 0;

    printf("  Signing with ML-DSA-65...\n");
    int ret = mldsa_65_sign(sig, &sig_len, hash, SHA3_512_DIGEST_SIZE, sk);
    if (ret != 0) {
        fprintf(stderr, "Error: signing failed (ret=%d)\n", ret);
        free(sk); free(image);
        return 1;
    }
    printf("  Signature:   %zu bytes\n", sig_len);

    /* Build QUANTAVIRT_SIGNED_HEADER */
    quantavirt_signed_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = QUANTAVIRT_SIGNED_MAGIC;
    hdr.version = QUANTAVIRT_SIGNED_VERSION;
    hdr.header_size = sizeof(hdr);
    hdr.image_size = (uint32_t)image_len;
    memcpy(hdr.image_hash, hash, SHA3_512_DIGEST_SIZE);
    hdr.signature_level = 65;
    hdr.signature_offset = sizeof(hdr);
    hdr.signature_size = (uint32_t)sig_len;
    hdr.public_key_offset = 0;  /* Use embedded key */
    hdr.public_key_size = 0;
    hdr.timestamp = (uint64_t)time(NULL);

    /* Write output file: header + signature */
    FILE *out = fopen(output_path, "wb");
    if (!out) {
        perror(output_path);
        free(sk); free(image);
        return 1;
    }
    fwrite(&hdr, 1, sizeof(hdr), out);
    fwrite(sig, 1, sig_len, out);
    fclose(out);

    printf("  Output:      %s (%zu bytes)\n", output_path,
           sizeof(hdr) + sig_len);

    /* Cleanup */
    volatile uint8_t *skp = (volatile uint8_t *)sk;
    for (size_t i = 0; i < sk_len; i++) skp[i] = 0;
    free(sk);
    free(image);

    printf("\nKernel signed successfully (ML-DSA-65, NIST Level 3).\n");
    return 0;
}
