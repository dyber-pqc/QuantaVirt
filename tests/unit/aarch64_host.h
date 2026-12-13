/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - host-side harness for the AArch64 unit tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * The AArch64 sources reach hardware only through
 * hypervisor/arch/aarch64/include/aarch64_hw.h. Built with QV_AARCH64_HOST
 * that header calls the hooks below, so a test on an x86-64 build host can
 * run the real stage-2 / vGIC / exit / SMMU code and look at what it did:
 *
 *   system registers  a name -> value table (host_sysreg_set/get), with a
 *                     log of every write
 *   TLB invalidation  a log of every TLBI op and its argument
 *   MMIO              a sparse register file by default; a test can
 *                     install its own read/write functions (the SMMU test
 *                     models CR0ACK, GBPA and the command queue that way)
 *   memory            a pool of 4 KiB pages, with a live-page count so a
 *                     test can check that destroy/free return everything
 *
 * Include this once, from the test's single translation unit, before the
 * AArch64 .c files it tests.
 */

#ifndef QV_AARCH64_HOST_H
#define QV_AARCH64_HOST_H

#ifndef QV_AARCH64_HOST
#define QV_AARCH64_HOST 1
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* --- results ------------------------------------------------------------ */

static int host_checks, host_failures;

#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        host_checks++;                                                         \
        if (cond) {                                                            \
            printf("  PASS  ");                                                \
        } else {                                                               \
            host_failures++;                                                   \
            printf("  FAIL  (%s:%d: %s) ", __FILE__, __LINE__, #cond);         \
        }                                                                      \
        printf(__VA_ARGS__);                                                   \
        printf("\n");                                                          \
    } while (0)

static __attribute__((unused)) int host_test_done(const char *name) {
    printf("\n%s: %d checks, %d failed\n", name, host_checks, host_failures);
    return host_failures ? 1 : 0;
}

/* --- system registers --------------------------------------------------- */

#define HOST_MAX_SYSREGS 128
#define HOST_MAX_SYSREG_LOG 512

static struct {
    char name[32];
    uint64_t val;
} host_sysregs[HOST_MAX_SYSREGS];
static int host_nsysregs;

static struct {
    char name[32];
    uint64_t val;
} host_sysreg_log[HOST_MAX_SYSREG_LOG];
static int host_nsysreg_log;

static int host_sysreg_slot(const char *name, int create) {
    for (int i = 0; i < host_nsysregs; i++) {
        if (strcmp(host_sysregs[i].name, name) == 0)
            return i;
    }
    if (!create || host_nsysregs == HOST_MAX_SYSREGS)
        return -1;
    snprintf(host_sysregs[host_nsysregs].name, sizeof(host_sysregs[0].name),
             "%s", name);
    host_sysregs[host_nsysregs].val = 0;
    return host_nsysregs++;
}

static __attribute__((unused)) void host_sysreg_set(const char *name, uint64_t val) {
    int i = host_sysreg_slot(name, 1);
    if (i >= 0)
        host_sysregs[i].val = val;
}

static __attribute__((unused)) uint64_t host_sysreg_get(const char *name) {
    int i = host_sysreg_slot(name, 0);
    return i < 0 ? 0 : host_sysregs[i].val;
}

/* Number of logged writes to name (since the last host_log_reset). */
static __attribute__((unused)) int host_sysreg_writes(const char *name) {
    int n = 0;
    for (int i = 0; i < host_nsysreg_log; i++)
        if (strcmp(host_sysreg_log[i].name, name) == 0)
            n++;
    return n;
}

/* A test may supply reads itself (a register whose value changes on each
 * read, like ICC_IAR1_EL1): return 1 and set *val to take the read. */
static int (*host_sysreg_read_hook)(const char *name, uint64_t *val);

uint64_t qv_hw_read_sysreg(const char *name) {
    uint64_t v;
    if (host_sysreg_read_hook && host_sysreg_read_hook(name, &v))
        return v;
    return host_sysreg_get(name);
}

void qv_hw_write_sysreg(const char *name, uint64_t val) {
    host_sysreg_set(name, val);
    if (host_nsysreg_log < HOST_MAX_SYSREG_LOG) {
        snprintf(host_sysreg_log[host_nsysreg_log].name,
                 sizeof(host_sysreg_log[0].name), "%s", name);
        host_sysreg_log[host_nsysreg_log].val = val;
        host_nsysreg_log++;
    }
}

/* --- TLB invalidation ---------------------------------------------------- */

#define HOST_MAX_TLBI 4096

static struct {
    char op[24];
    uint64_t arg;
    uint64_t vttbr; /* VTTBR_EL2 when it was issued */
} host_tlbi_log[HOST_MAX_TLBI];
static int host_ntlbi;

void qv_hw_tlbi(const char *op, uint64_t arg) {
    if (host_ntlbi < HOST_MAX_TLBI) {
        snprintf(host_tlbi_log[host_ntlbi].op, sizeof(host_tlbi_log[0].op),
                 "%s", op);
        host_tlbi_log[host_ntlbi].arg = arg;
        host_tlbi_log[host_ntlbi].vttbr = host_sysreg_get("vttbr_el2");
    }
    if (host_ntlbi < 0x7FFFFFFF) /* counts past the log, never wraps */
        host_ntlbi++;
}

/* Was "op arg" issued (arg ignored when any_arg) under VTTBR vttbr? */
static __attribute__((unused)) int host_tlbi_seen(const char *op, uint64_t arg, int any_arg,
                          uint64_t vttbr) {
    for (int i = 0; i < host_ntlbi && i < HOST_MAX_TLBI; i++) {
        if (strcmp(host_tlbi_log[i].op, op) == 0 &&
            (any_arg || host_tlbi_log[i].arg == arg) &&
            host_tlbi_log[i].vttbr == vttbr)
            return 1;
    }
    return 0;
}

/* --- cache maintenance (dcache_* / icache_inval_all) ------------------- */

#define HOST_MAX_CACHE_OPS 256

static struct {
    const char *op; /* "clean", "civac", "ivac", "ic" */
    uint64_t start, size;
} host_cache_log[HOST_MAX_CACHE_OPS];
static int host_ncache_ops;

void qv_hw_cache_op(const char *op, uint64_t start, uint64_t size) {
    if (host_ncache_ops < HOST_MAX_CACHE_OPS) {
        host_cache_log[host_ncache_ops].op = op;
        host_cache_log[host_ncache_ops].start = start;
        host_cache_log[host_ncache_ops].size = size;
        host_ncache_ops++;
    }
}

/* 1 if an operation op covered [start, start + size). */
static __attribute__((unused)) int host_cache_covered(const char *op, uint64_t start,
                                                      uint64_t size) {
    for (int i = 0; i < host_ncache_ops; i++)
        if (!strcmp(host_cache_log[i].op, op) && host_cache_log[i].start <= start &&
            host_cache_log[i].start + host_cache_log[i].size >= start + size)
            return 1;
    return 0;
}

static __attribute__((unused)) void host_log_reset(void) {
    host_nsysreg_log = 0;
    host_ntlbi = 0;
    host_ncache_ops = 0;
}

/* --- MMIO -------------------------------------------------------------- */

#define HOST_MAX_MMIO 1024

static struct {
    uint64_t addr;
    uint64_t val;
} host_mmio_mem[HOST_MAX_MMIO];
static int host_nmmio;

static uint64_t host_mmio_default_read(uint64_t addr, int size) {
    (void)size;
    for (int i = 0; i < host_nmmio; i++)
        if (host_mmio_mem[i].addr == addr)
            return host_mmio_mem[i].val;
    return 0;
}

static void host_mmio_default_write(uint64_t addr, uint64_t val, int size) {
    (void)size;
    for (int i = 0; i < host_nmmio; i++) {
        if (host_mmio_mem[i].addr == addr) {
            host_mmio_mem[i].val = val;
            return;
        }
    }
    if (host_nmmio < HOST_MAX_MMIO) {
        host_mmio_mem[host_nmmio].addr = addr;
        host_mmio_mem[host_nmmio].val = val;
        host_nmmio++;
    }
}

static uint64_t (*host_mmio_read)(uint64_t addr, int size) =
    host_mmio_default_read;
static void (*host_mmio_write)(uint64_t addr, uint64_t val, int size) =
    host_mmio_default_write;

uint32_t qv_hw_mmio_read32(uint64_t addr) {
    return (uint32_t)host_mmio_read(addr, 4);
}
void qv_hw_mmio_write32(uint64_t addr, uint32_t val) {
    host_mmio_write(addr, val, 4);
}
uint64_t qv_hw_mmio_read64(uint64_t addr) { return host_mmio_read(addr, 8); }
void qv_hw_mmio_write64(uint64_t addr, uint64_t val) {
    host_mmio_write(addr, val, 8);
}

/* --- memory ------------------------------------------------------------- */

#define HOST_POOL_PAGES 2048

static uint8_t host_pool[HOST_POOL_PAGES][4096] __attribute__((aligned(4096)));
static uint8_t host_page_used[HOST_POOL_PAGES];
static int host_pages_live;
static int host_alloc_fail_after = -1; /* >= 0: fail after this many allocs */

static void *host_alloc_run(size_t npages, size_t align_pages) {
    if (host_alloc_fail_after == 0)
        return NULL;
    if (host_alloc_fail_after > 0)
        host_alloc_fail_after--;
    if (align_pages == 0)
        align_pages = 1;
    /* Alignment is of the address (the pool itself is only page-aligned). */
    uintptr_t amask = (uintptr_t)align_pages * 4096 - 1;
    for (size_t i = 0; i + npages <= HOST_POOL_PAGES; i++) {
        size_t j;
        if ((uintptr_t)host_pool[i] & amask)
            continue;
        for (j = 0; j < npages; j++)
            if (host_page_used[i + j])
                break;
        if (j == npages) {
            for (j = 0; j < npages; j++)
                host_page_used[i + j] = (uint8_t)(j == 0 ? 2 : 1);
            host_pages_live += (int)npages;
            /* Fill with garbage: callers must not rely on fresh pages
             * being zero. */
            memset(host_pool[i], 0xA5, npages * 4096);
            return host_pool[i];
        }
    }
    return NULL;
}

static void host_free_run(void *p) {
    if (!p)
        return;
    size_t i = (size_t)((uint8_t(*)[4096])p - host_pool);
    if (i >= HOST_POOL_PAGES || host_page_used[i] != 2)
        return;
    do {
        host_page_used[i] = 0;
        host_pages_live--;
        i++;
    } while (i < HOST_POOL_PAGES && host_page_used[i] == 1);
}

void *page_alloc(void) { return host_alloc_run(1, 1); }
void page_free(void *page) { host_free_run(page); }

void *alloc_pages(size_t size, size_t align) {
    size_t n = (size + 4095) / 4096;
    return host_alloc_run(n ? n : 1, align > 4096 ? align / 4096 : 1);
}
void free_pages_impl(void *ptr) { host_free_run(ptr); }

/* kmalloc: whole pages too, so the live count covers it. */
void *kmalloc(size_t size) { return alloc_pages(size, 4096); }
void kfree(void *ptr) { host_free_run(ptr); }

uint64_t virt_to_phys_impl(void *virt) { return (uint64_t)(uintptr_t)virt; }
void *phys_to_virt_impl(uint64_t phys) { return (void *)(uintptr_t)phys; }

#endif /* QV_AARCH64_HOST_H */
