/* ===========================================================================
 * QuantaVirt Hypervisor - QCOW2 Backend Userspace Test
 * File: tests/userspace/qcow2_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Standalone Linux test for the QCOW2 storage backend.
 * Tests image creation, header validation, read/write, sparse allocation,
 * geometry, and persistence across close/reopen.
 *
 * Build:  make qcow2_test   (from tests/userspace/)
 * Run:    ./qcow2_test
 * ===========================================================================
 */

/* Must come first to define kernel-compat macros BEFORE qcow2.c headers */
#include "compat.h"
#include <stdarg.h>
#include <assert.h>

/* Need va_list for compat header's qv_printk */
#include <stdarg.h>

/* ===========================================================================
 * Stubs for blk_backend_* functions called from qcow2.c
 * ===========================================================================
 */

/* Pull in the backend types from the real header.
 * compat.h already satisfies the quantavirt/ includes. */
#include "../../devices/storage/backends/backend.h"

/* Stub: blk_backend_open (for backing file support) */
blk_backend_t *blk_backend_open(const char *path, uint32_t flags)
{
    (void)path;
    (void)flags;
    return NULL;  /* No backing file support in test */
}

/* Stub: blk_backend_close */
void blk_backend_close(blk_backend_t *backend)
{
    (void)backend;
}

/* Stub: blk_read (for backing file COW) */
ssize_t blk_read(blk_backend_t *backend, uint64_t offset, void *buf,
                 size_t len)
{
    (void)backend;
    (void)offset;
    memset(buf, 0, len);
    return (ssize_t)len;
}

/* ===========================================================================
 * Test Helpers
 * ===========================================================================
 */

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST_CHECK(name, cond, reason) do {                         \
    if (cond) {                                                     \
        printf("  [PASS] %s\n", (name));                            \
        tests_passed++;                                             \
    } else {                                                        \
        fprintf(stderr, "  [FAIL] %s: %s\n", (name), (reason));    \
        tests_failed++;                                             \
    }                                                               \
} while (0)

/* ===========================================================================
 * Externs from qcow2.c (public API)
 * ===========================================================================
 */

extern int blk_qcow2_create(const char *path, uint64_t size,
                             uint32_t cluster_size, const char *backing_file);
extern blk_backend_t *blk_backend_create_qcow2(const char *path,
                                                uint32_t flags);
extern blk_backend_ops_t *blk_backend_qcow2_get_ops(void);

/* ===========================================================================
 * QCOW2 Header (for manual validation)
 * ===========================================================================
 */

#define QCOW2_MAGIC     0x514649FB

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t backing_file_offset;
    uint32_t backing_file_size;
    uint32_t cluster_bits;
    uint64_t size;
    uint32_t crypt_method;
    uint32_t l1_size;
    uint64_t l1_table_offset;
    uint64_t refcount_table_offset;
    uint32_t refcount_table_clusters;
    uint32_t nb_snapshots;
    uint64_t snapshots_offset;
    uint64_t incompatible_features;
    uint64_t compatible_features;
    uint64_t autoclear_features;
    uint32_t refcount_order;
    uint32_t header_length;
} __attribute__((packed)) test_qcow2_header_t;

static inline uint32_t test_be32(uint32_t x)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap32(x);
#else
    return x;
#endif
}

static inline uint64_t test_be64(uint64_t x)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap64(x);
#else
    return x;
#endif
}

/* ===========================================================================
 * Test Constants
 * ===========================================================================
 */

#define TEST_IMAGE_PATH     "/tmp/quantavirt_qcow2_test.qcow2"
#define TEST_IMAGE_SIZE     (64ULL * 1024 * 1024)   /* 64 MB */
#define TEST_CLUSTER_SIZE   65536                     /* 64 KB */
#define TEST_PATTERN_SIZE   4096                      /* 4 KB */

/* ===========================================================================
 * Tests
 * ===========================================================================
 */

static void test_create_image(void)
{
    int ret;

    printf("\n--- QCOW2 Image Creation ---\n");

    /* Clean up any previous test */
    unlink(TEST_IMAGE_PATH);

    /* Test 1: Create a 64MB QCOW2 image */
    ret = blk_qcow2_create(TEST_IMAGE_PATH, TEST_IMAGE_SIZE,
                            TEST_CLUSTER_SIZE, NULL);
    TEST_CHECK("create_image", ret == 0, "blk_qcow2_create failed");

    /* Test 2: Validate header by reading raw file */
    {
        int fd = open(TEST_IMAGE_PATH, O_RDONLY);
        TEST_CHECK("file_exists", fd >= 0, "image file not found");
        if (fd >= 0) {
            test_qcow2_header_t hdr;
            ssize_t n = pread(fd, &hdr, sizeof(hdr), 0);
            TEST_CHECK("read_header", n == sizeof(hdr),
                        "could not read full header");

            uint32_t magic = test_be32(hdr.magic);
            TEST_CHECK("magic_valid", magic == QCOW2_MAGIC,
                        "wrong magic value");

            uint32_t version = test_be32(hdr.version);
            TEST_CHECK("version_3", version == 3,
                        "expected QCOW2 v3");

            uint64_t virt_size = test_be64(hdr.size);
            TEST_CHECK("virtual_size", virt_size == TEST_IMAGE_SIZE,
                        "wrong virtual size");

            uint32_t cluster_bits = test_be32(hdr.cluster_bits);
            TEST_CHECK("cluster_bits", cluster_bits == 16,
                        "expected cluster_bits=16 for 64KB");

            close(fd);
        }
    }
}

static void test_read_write(void)
{
    blk_backend_t *backend;
    uint8_t write_buf[TEST_PATTERN_SIZE];
    uint8_t read_buf[TEST_PATTERN_SIZE];
    ssize_t n;
    int i;

    printf("\n--- QCOW2 Read/Write ---\n");

    /* Open backend */
    backend = blk_backend_create_qcow2(TEST_IMAGE_PATH, 0);
    TEST_CHECK("open_backend", backend != NULL, "open failed");
    if (!backend) return;

    /* Test 1: Read unallocated area (should return zeros) */
    memset(read_buf, 0xAA, TEST_PATTERN_SIZE);
    n = backend->ops->read(backend, 0, read_buf, TEST_PATTERN_SIZE);
    TEST_CHECK("read_unalloc_ret", n == TEST_PATTERN_SIZE,
               "read returned wrong size");

    {
        int all_zero = 1;
        for (i = 0; i < TEST_PATTERN_SIZE; i++) {
            if (read_buf[i] != 0) { all_zero = 0; break; }
        }
        TEST_CHECK("read_unalloc_zero", all_zero,
                    "unallocated area should be zero");
    }

    /* Test 2: Write pattern at offset 0 */
    for (i = 0; i < TEST_PATTERN_SIZE; i++) {
        write_buf[i] = (uint8_t)(i & 0xFF);
    }
    n = backend->ops->write(backend, 0, write_buf, TEST_PATTERN_SIZE);
    TEST_CHECK("write_offset0", n == TEST_PATTERN_SIZE,
               "write returned wrong size");

    /* Test 3: Read back and verify */
    memset(read_buf, 0, TEST_PATTERN_SIZE);
    n = backend->ops->read(backend, 0, read_buf, TEST_PATTERN_SIZE);
    TEST_CHECK("read_back_ret", n == TEST_PATTERN_SIZE,
               "read-back returned wrong size");

    {
        int match = 1;
        for (i = 0; i < TEST_PATTERN_SIZE; i++) {
            if (read_buf[i] != write_buf[i]) { match = 0; break; }
        }
        TEST_CHECK("read_back_match", match,
                    "read-back data mismatch");
    }

    /* Test 4: Write at 1MB offset (sparse — triggers L2 allocation) */
    for (i = 0; i < TEST_PATTERN_SIZE; i++) {
        write_buf[i] = (uint8_t)((i + 0x42) & 0xFF);
    }
    n = backend->ops->write(backend, 1024 * 1024, write_buf, TEST_PATTERN_SIZE);
    TEST_CHECK("write_sparse", n == TEST_PATTERN_SIZE,
               "sparse write failed");

    /* Test 5: Read back sparse area */
    memset(read_buf, 0, TEST_PATTERN_SIZE);
    n = backend->ops->read(backend, 1024 * 1024, read_buf, TEST_PATTERN_SIZE);
    TEST_CHECK("read_sparse_ret", n == TEST_PATTERN_SIZE,
               "sparse read returned wrong size");

    {
        int match = 1;
        for (i = 0; i < TEST_PATTERN_SIZE; i++) {
            if (read_buf[i] != write_buf[i]) { match = 0; break; }
        }
        TEST_CHECK("read_sparse_match", match,
                    "sparse read-back mismatch");
    }

    /* Test 6: Read middle of unallocated region (512KB) — should be zeros */
    memset(read_buf, 0xBB, TEST_PATTERN_SIZE);
    n = backend->ops->read(backend, 512 * 1024, read_buf, TEST_PATTERN_SIZE);
    TEST_CHECK("read_gap_ret", n == TEST_PATTERN_SIZE,
               "gap read wrong size");

    {
        int all_zero = 1;
        for (i = 0; i < TEST_PATTERN_SIZE; i++) {
            if (read_buf[i] != 0) { all_zero = 0; break; }
        }
        TEST_CHECK("read_gap_zero", all_zero,
                    "gap area should be zero");
    }

    /* Test 7: Flush */
    {
        int ret = backend->ops->flush(backend);
        TEST_CHECK("flush", ret == 0, "flush failed");
    }

    /* Close */
    backend->ops->close(backend);
    kfree(backend->path);
    kfree(backend);
}

static void test_geometry(void)
{
    blk_backend_t *backend;
    blk_geometry_t geom;
    int ret;

    printf("\n--- QCOW2 Geometry ---\n");

    backend = blk_backend_create_qcow2(TEST_IMAGE_PATH, 0);
    TEST_CHECK("geo_open", backend != NULL, "open failed");
    if (!backend) return;

    ret = backend->ops->get_geometry(backend, &geom);
    TEST_CHECK("get_geometry", ret == 0, "get_geometry failed");

    TEST_CHECK("geo_size", backend->size == TEST_IMAGE_SIZE,
               "wrong backend size");

    TEST_CHECK("geo_sectors",
               geom.total_sectors == TEST_IMAGE_SIZE / 512,
               "wrong sector count");

    TEST_CHECK("geo_sector_size", geom.sector_size == 512,
               "wrong sector size");

    TEST_CHECK("geo_optimal_io", geom.optimal_io_size == TEST_CLUSTER_SIZE,
               "optimal I/O should match cluster size");

    printf("  Geometry: %lu sectors, %u bytes/sector, optimal I/O=%u\n",
           (unsigned long)geom.total_sectors, geom.sector_size,
           geom.optimal_io_size);

    backend->ops->close(backend);
    kfree(backend->path);
    kfree(backend);
}

static void test_persistence(void)
{
    blk_backend_t *backend;
    uint8_t read_buf[TEST_PATTERN_SIZE];
    ssize_t n;
    int i;

    printf("\n--- QCOW2 Persistence ---\n");

    /* Reopen the image that was written to earlier */
    backend = blk_backend_create_qcow2(TEST_IMAGE_PATH, 0);
    TEST_CHECK("persist_open", backend != NULL, "reopen failed");
    if (!backend) return;

    /* Read offset 0 — should still have the pattern from test_read_write */
    memset(read_buf, 0, TEST_PATTERN_SIZE);
    n = backend->ops->read(backend, 0, read_buf, TEST_PATTERN_SIZE);
    TEST_CHECK("persist_read_ret", n == TEST_PATTERN_SIZE,
               "read returned wrong size");

    {
        int match = 1;
        for (i = 0; i < TEST_PATTERN_SIZE; i++) {
            if (read_buf[i] != (uint8_t)(i & 0xFF)) {
                match = 0;
                break;
            }
        }
        TEST_CHECK("persist_data_intact", match,
                    "data at offset 0 not persisted");
    }

    /* Read at 1MB — sparse data should persist too */
    memset(read_buf, 0, TEST_PATTERN_SIZE);
    n = backend->ops->read(backend, 1024 * 1024, read_buf, TEST_PATTERN_SIZE);
    TEST_CHECK("persist_sparse_ret", n == TEST_PATTERN_SIZE,
               "sparse read returned wrong size");

    {
        int match = 1;
        for (i = 0; i < TEST_PATTERN_SIZE; i++) {
            if (read_buf[i] != (uint8_t)((i + 0x42) & 0xFF)) {
                match = 0;
                break;
            }
        }
        TEST_CHECK("persist_sparse_intact", match,
                    "sparse data at 1MB not persisted");
    }

    /* Stats check */
    TEST_CHECK("persist_stats_read",
               backend->stats.read_ops >= 2,
               "expected at least 2 read ops");

    backend->ops->close(backend);
    kfree(backend->path);
    kfree(backend);
}

static void test_boundary_write(void)
{
    blk_backend_t *backend;
    uint8_t write_buf[TEST_PATTERN_SIZE];
    uint8_t read_buf[TEST_PATTERN_SIZE];
    ssize_t n;
    int i;
    uint64_t boundary;

    printf("\n--- QCOW2 Boundary Write ---\n");

    backend = blk_backend_create_qcow2(TEST_IMAGE_PATH, 0);
    TEST_CHECK("boundary_open", backend != NULL, "open failed");
    if (!backend) return;

    /* Write straddling cluster boundary (cluster_size - 2048 to cluster_size + 2048) */
    boundary = TEST_CLUSTER_SIZE - 2048;
    for (i = 0; i < TEST_PATTERN_SIZE; i++) {
        write_buf[i] = (uint8_t)(0xDE ^ (i & 0xFF));
    }
    n = backend->ops->write(backend, boundary, write_buf, TEST_PATTERN_SIZE);
    TEST_CHECK("boundary_write", n == TEST_PATTERN_SIZE,
               "boundary write failed");

    /* Read back */
    memset(read_buf, 0, TEST_PATTERN_SIZE);
    n = backend->ops->read(backend, boundary, read_buf, TEST_PATTERN_SIZE);
    TEST_CHECK("boundary_read", n == TEST_PATTERN_SIZE,
               "boundary read failed");

    {
        int match = 1;
        for (i = 0; i < TEST_PATTERN_SIZE; i++) {
            if (read_buf[i] != write_buf[i]) { match = 0; break; }
        }
        TEST_CHECK("boundary_match", match,
                    "boundary write/read mismatch");
    }

    backend->ops->close(backend);
    kfree(backend->path);
    kfree(backend);
}

static void test_cleanup(void)
{
    printf("\n--- Cleanup ---\n");
    int ret = unlink(TEST_IMAGE_PATH);
    TEST_CHECK("cleanup", ret == 0, "could not remove test image");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void)
{
    printf("========================================\n");
    printf("  QCOW2 Backend Userspace Test Suite\n");
    printf("========================================\n");

    test_create_image();
    test_read_write();
    test_geometry();
    test_persistence();
    test_boundary_write();
    test_cleanup();

    printf("\n========================================\n");
    printf("  QCOW2: %d/%d PASSED", tests_passed,
           tests_passed + tests_failed);
    if (tests_failed > 0) {
        printf(" (%d FAILED)", tests_failed);
    }
    printf("\n========================================\n");

    return tests_failed;
}
