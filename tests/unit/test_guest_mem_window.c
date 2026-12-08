/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Guest RAM Window Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * The guest RAM window is the single chokepoint the VirtIO backends use to
 * turn guest-supplied descriptor addresses into host pointers. These tests
 * compile the real implementation and pin down its security properties:
 *   - it fails CLOSED when no window is published (regression: it used to
 *     fail open, which let the VMX/EPT Linux path treat guest addresses as
 *     raw host addresses);
 *   - ranges are bounds-checked without integer overflow;
 *   - release only clears the window it was asked to clear.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

/* Compile the real implementation into this test binary. */
#include "../../boot/common/guest_mem_window.c"

#define MB (1ULL << 20)

static void test_unconfigured_fails_closed(void)
{
    guest_mem_window_set(0, 0);
    assert(!guest_mem_window_valid(0, 1));
    assert(!guest_mem_window_valid(0x8000, 16));
    /* A host kernel address handed in as a "GPA" must not be accepted. */
    assert(!guest_mem_window_valid(0xFFFF800000100000ULL, 8));
    printf("  [PASS] unconfigured window rejects every access\n");
}

static void test_bounds(void)
{
    const uint64_t base = 0x40000000ULL;
    const uint64_t size = 512 * MB;

    guest_mem_window_set(base, size);

    assert(guest_mem_window_valid(0, 1));
    assert(guest_mem_window_valid(0, size));
    assert(guest_mem_window_valid(size - 1, 1));
    assert(guest_mem_window_valid(size - 4096, 4096));
    assert(guest_mem_window_valid(size, 0));

    assert(!guest_mem_window_valid(size, 1));
    assert(!guest_mem_window_valid(size - 1, 2));
    assert(!guest_mem_window_valid(0, size + 1));
    assert(!guest_mem_window_valid(base, 1)); /* host address as a GPA */
    printf("  [PASS] in-range accepted, out-of-range rejected\n");
}

static void test_overflow(void)
{
    guest_mem_window_set(0x40000000ULL, 512 * MB);

    /* gpa + len wraps around 2^64: must still be rejected. */
    assert(!guest_mem_window_valid(UINT64_MAX, 2));
    assert(!guest_mem_window_valid(UINT64_MAX - 1, UINT64_MAX));
    assert(!guest_mem_window_valid(16, UINT64_MAX));
    assert(!guest_mem_window_valid(UINT64_MAX, 0));
    printf("  [PASS] wrapping ranges rejected\n");
}

static void test_translation(void)
{
    const uint64_t base = 0x40000000ULL;

    guest_mem_window_set(base, 512 * MB);
    assert((uintptr_t)guest_mem_window_host(0) == base);
    assert((uintptr_t)guest_mem_window_host(0x1234) == base + 0x1234);
    printf("  [PASS] GPA -> host translation adds the window base\n");
}

static void test_release(void)
{
    const uint64_t base = 0x40000000ULL;

    guest_mem_window_set(base, 512 * MB);

    /* Releasing some other context's RAM must not unpublish ours. */
    guest_mem_window_release(0x80000000ULL);
    assert(guest_mem_window_valid(0, 4096));

    guest_mem_window_release(base);
    assert(!guest_mem_window_valid(0, 1));
    printf("  [PASS] release clears only the matching window\n");
}

static void test_selftest_identity_window(void)
{
    /* The built-in real-mode self-tests publish a 1MB identity window. */
    guest_mem_window_set(0, SELFTEST_GUEST_WINDOW_SIZE);
    assert(guest_mem_window_valid(0x8000, 0x1000));
    assert((uintptr_t)guest_mem_window_host(0x8600) == 0x8600);
    assert(!guest_mem_window_valid(SELFTEST_GUEST_WINDOW_SIZE, 1));

    guest_mem_window_release(0);
    assert(!guest_mem_window_valid(0x8000, 1));
    printf("  [PASS] self-test identity window is bounded and releasable\n");
}

int main(void)
{
    printf("QuantaVirt guest RAM window tests\n");
    test_unconfigured_fails_closed();
    test_bounds();
    test_overflow();
    test_translation();
    test_release();
    test_selftest_identity_window();
    printf("All guest RAM window tests passed.\n");
    return 0;
}
