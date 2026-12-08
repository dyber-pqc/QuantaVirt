/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - standalone driver for the libFuzzer harnesses
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Lets the harnesses build with any C compiler (gcc, MSVC-less Windows, etc.)
 * without libFuzzer:
 *   ./fuzz_x file1 file2 ...   replay corpus / crash files
 *   ./fuzz_x                   run FUZZ_ITERS (default 20000) random inputs
 * In CI the harnesses are built with clang -fsanitize=fuzzer instead.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerInitialize(int *argc, char ***argv) __attribute__((weak));

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;
static uint64_t rng(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

int main(int argc, char **argv)
{
    if (LLVMFuzzerInitialize)
        LLVMFuzzerInitialize(&argc, &argv);

    if (argc > 1) {
        for (int a = 1; a < argc; a++) {
            FILE *f = fopen(argv[a], "rb");
            if (!f) {
                perror(argv[a]);
                return 1;
            }
            static uint8_t buf[1 << 20];
            size_t n = fread(buf, 1, sizeof(buf), f);
            fclose(f);
            LLVMFuzzerTestOneInput(buf, n);
        }
        printf("replayed %d input(s)\n", argc - 1);
        return 0;
    }

    const char *it = getenv("FUZZ_ITERS");
    long iters = it ? atol(it) : 20000;
    static uint8_t buf[4096];
    for (long k = 0; k < iters; k++) {
        size_t n = (size_t)(rng() % sizeof(buf));
        for (size_t j = 0; j < n; j++)
            buf[j] = (uint8_t)rng();
        LLVMFuzzerTestOneInput(buf, n);
    }
    printf("ran %ld random input(s) without a crash\n", iters);
    return 0;
}
