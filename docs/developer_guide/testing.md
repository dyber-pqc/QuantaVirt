# Testing Guide

## Test Categories

| Category     | Scope                         | Frequency    | Framework        |
|-------------|-------------------------------|--------------|------------------|
| Unit         | Single function/module        | Every commit | assert + printf  |
| Integration  | Multi-module interaction      | Every PR     | Custom harness   |
| Compliance   | PQC algorithm correctness     | Every PR     | NIST test vectors|
| Performance  | Throughput and latency        | Weekly       | Custom benchmark |
| Fuzzing      | Input validation, edge cases  | Continuous   | libFuzzer / AFL  |

## Running Tests

### C Unit Tests

```bash
cd build
cmake .. -DQUANTAVIRT_ENABLE_TESTS=ON
make -j$(nproc)
ctest --output-on-failure
```

To run a specific test:
```bash
ctest -R test_buddy_allocator --output-on-failure
```

### Rust Tests

```bash
cd cli
cargo test --all
```

### Full Test Suite

```bash
make test   # runs both C and Rust tests
```

## Writing C Unit Tests

Tests use a simple assert-and-printf pattern. Each test file lives alongside
the source it tests with a `_test.c` suffix.

### Test File Structure

```c
/*
 * QuantaVirt Hypervisor
 * Copyright (c) Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 *
 * Unit tests for buddy allocator
 */

#include "qv_test.h"
#include "qv_buddy.h"

static void test_alloc_single_page(void) {
    qv_buddy_t alloc;
    qv_buddy_init(&alloc, test_memory, TEST_POOL_SIZE);

    void *page = qv_buddy_alloc(&alloc, 0); /* order 0 = 4 KiB */
    QV_ASSERT(page != NULL, "single page allocation must succeed");

    qv_buddy_free(&alloc, page, 0);
    QV_TEST_PASS();
}

static void test_alloc_large_block(void) {
    qv_buddy_t alloc;
    qv_buddy_init(&alloc, test_memory, TEST_POOL_SIZE);

    void *block = qv_buddy_alloc(&alloc, 9); /* order 9 = 2 MiB */
    QV_ASSERT(block != NULL, "large block allocation must succeed");
    QV_ASSERT(((uintptr_t)block % (2 * 1024 * 1024)) == 0,
              "2 MiB block must be aligned");

    qv_buddy_free(&alloc, block, 9);
    QV_TEST_PASS();
}

static void test_coalesce(void) {
    qv_buddy_t alloc;
    qv_buddy_init(&alloc, test_memory, TEST_POOL_SIZE);

    void *a = qv_buddy_alloc(&alloc, 0);
    void *b = qv_buddy_alloc(&alloc, 0);
    qv_buddy_free(&alloc, a, 0);
    qv_buddy_free(&alloc, b, 0);

    /* After freeing both buddies, they should coalesce into order 1 */
    void *merged = qv_buddy_alloc(&alloc, 1);
    QV_ASSERT(merged != NULL, "coalesced block must be available");

    qv_buddy_free(&alloc, merged, 1);
    QV_TEST_PASS();
}

int main(void) {
    QV_TEST_BEGIN("buddy_allocator");

    test_alloc_single_page();
    test_alloc_large_block();
    test_coalesce();

    QV_TEST_END();
    return 0;
}
```

### Test Macros

| Macro                        | Description                            |
|------------------------------|----------------------------------------|
| `QV_TEST_BEGIN(suite_name)`  | Print suite header, initialize counters|
| `QV_TEST_PASS()`            | Mark current test as passed            |
| `QV_ASSERT(cond, msg)`      | Assert condition; fail test if false   |
| `QV_ASSERT_EQ(a, b, msg)`   | Assert equality                        |
| `QV_ASSERT_NE(a, b, msg)`   | Assert inequality                      |
| `QV_ASSERT_NULL(ptr, msg)`  | Assert pointer is NULL                 |
| `QV_ASSERT_NONNULL(ptr, msg)`| Assert pointer is not NULL            |
| `QV_TEST_END()`             | Print summary, return exit code        |

## CMake Test Integration

Tests are registered in CMakeLists.txt using `add_test()`:

```cmake
enable_testing()

add_executable(test_buddy_allocator
    src/memory/buddy_test.c
    src/memory/buddy.c
)
target_link_libraries(test_buddy_allocator qv_test_lib)
add_test(NAME test_buddy_allocator COMMAND test_buddy_allocator)
```

## Compliance Tests

PQC compliance tests validate algorithm implementations against NIST Known
Answer Test (KAT) vectors.

```bash
ctest -R compliance --output-on-failure
```

Test vectors are stored in `tests/vectors/` as JSON files. The compliance
test runner loads each vector, runs the algorithm, and compares the output
to the expected result.

## Performance Tests

Performance benchmarks measure operations per second and latency percentiles.

```bash
cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make benchmark_pqc
./benchmark_pqc --iterations 10000 --warmup 1000
```

Output format:
```
ML-KEM-768 keygen:   18,247 ops/sec  (p50: 52us  p99: 78us)
ML-KEM-768 encaps:   22,431 ops/sec  (p50: 43us  p99: 61us)
ML-DSA-65  sign:      6,512 ops/sec  (p50: 148us p99: 201us)
```

## Fuzzing

Fuzz targets are built with libFuzzer (Clang) or AFL.

```bash
cmake .. -DQUANTAVIRT_ENABLE_FUZZING=ON \
         -DCMAKE_C_COMPILER=clang
make fuzz_vm_config
./fuzz_vm_config -max_len=4096 -runs=1000000 corpus/vm_config/
```

Fuzz targets exist for:
- VM configuration parsing (`fuzz_vm_config`)
- PCI config space emulation (`fuzz_pci_config`)
- VirtIO descriptor chain handling (`fuzz_virtio`)
- Migration protocol parsing (`fuzz_migration`)
- REST API request parsing (`fuzz_rest_api`)

## CI Pipeline

The CI pipeline runs on every push and pull request:

1. **Build**: Compile for x86_64 (GCC and Clang) and ARM64 (cross).
2. **Unit tests**: Run all unit tests under ASAN and UBSAN.
3. **Integration tests**: Run multi-module integration tests.
4. **Compliance tests**: Validate PQC against NIST vectors.
5. **Linting**: `cargo clippy`, `cargo fmt --check`, `clang-format --dry-run`.
6. **Fuzzing**: Run fuzz targets for 10 minutes each.

## Further Reading

- [Building](building.md)
- [Coding Style](coding_style.md)
- [Crypto Specification](../specifications/crypto_spec.md)
