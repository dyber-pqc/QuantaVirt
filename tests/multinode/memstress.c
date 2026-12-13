// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
//
// memstress: guest memory load for the multi-node live-migration test.
//
// Fills a buffer, then forever: for each cache line, check that it holds
// what the previous pass wrote there, count a mismatch as an error, and
// write this pass's value. Every pass dirties every page, so a migration
// must copy pages the guest keeps rewriting; a page lost or stale after the
// switch-over shows up as an error in the next pass.
//
// After each pass it rewrites STATUS_FILE (atomically):
//   pass=<n> errors=<n> boot_id=<id> mb=<n> words=<n>
// The guest's web server serves it to the test harness.
//
//   memstress [MB] [STATUS_FILE] [USLEEP_PER_MB]

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define WORDS_PER_LINE 8 /* 64-byte cache line of uint64_t */

static uint64_t tag(uint64_t pass, uint64_t i)
{
    return (pass << 40) ^ (i * 0x9E3779B97F4A7C15ull);
}

int main(int argc, char **argv)
{
    size_t mb = argc > 1 ? (size_t)strtoul(argv[1], NULL, 10) : 128;
    const char *status = argc > 2 ? argv[2] : "/www/status.txt";
    useconds_t pause = argc > 3 ? (useconds_t)strtoul(argv[3], NULL, 10) : 10000;
    size_t words = mb * 1024 * 1024 / sizeof(uint64_t);
    size_t per_mb = 1024 * 1024 / sizeof(uint64_t);
    uint64_t *buf = malloc(words * sizeof(uint64_t));
    char boot_id[64] = "unknown";
    char tmp[256];
    uint64_t pass = 0, errors = 0;
    FILE *f;

    if (!buf) {
        perror("malloc");
        return 1;
    }
    f = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (f) {
        if (fgets(boot_id, sizeof boot_id, f))
            boot_id[strcspn(boot_id, "\n")] = 0;
        fclose(f);
    }
    for (size_t i = 0; i < words; i += WORDS_PER_LINE)
        buf[i] = tag(0, i);
    snprintf(tmp, sizeof tmp, "%s.tmp", status);

    for (;;) {
        pass++;
        for (size_t i = 0; i < words; i += WORDS_PER_LINE) {
            if (buf[i] != tag(pass - 1, i))
                errors++;
            buf[i] = tag(pass, i);
            if (pause && i % per_mb == 0)
                usleep(pause);
        }
        f = fopen(tmp, "w");
        if (f) {
            fprintf(f, "pass=%llu errors=%llu boot_id=%s mb=%zu words=%zu\n",
                    (unsigned long long)pass, (unsigned long long)errors,
                    boot_id, mb, words / WORDS_PER_LINE);
            fclose(f);
            rename(tmp, status);
        }
    }
}
