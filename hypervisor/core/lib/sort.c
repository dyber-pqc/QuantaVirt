/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Sorting Algorithms
 *
 * Generic sorting implementations for kernel use. Provides heapsort
 * (guaranteed O(n log n), no extra memory) and insertion sort (efficient
 * for small or nearly-sorted arrays).
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

static void sort_swap(void *a, void *b, size_t size)
{
    unsigned char *pa = (unsigned char *)a;
    unsigned char *pb = (unsigned char *)b;
    unsigned char tmp;

    if (size == sizeof(uint64_t)) {
        uint64_t t = *(uint64_t *)a;
        *(uint64_t *)a = *(uint64_t *)b;
        *(uint64_t *)b = t;
        return;
    }

    if (size == sizeof(uint32_t)) {
        uint32_t t = *(uint32_t *)a;
        *(uint32_t *)a = *(uint32_t *)b;
        *(uint32_t *)b = t;
        return;
    }

    while (size > 0) {
        tmp = *pa;
        *pa = *pb;
        *pb = tmp;
        pa++;
        pb++;
        size--;
    }
}

static inline void *sort_elem(void *base, size_t idx, size_t size)
{
    return (unsigned char *)base + idx * size;
}

/* ===========================================================================
 * Heapsort
 * =========================================================================== */

static void sift_down(void *base, size_t idx, size_t count, size_t size,
                       int (*cmp)(const void *, const void *))
{
    size_t child;

    while ((child = 2 * idx + 1) < count) {
        if (child + 1 < count &&
            cmp(sort_elem(base, child, size),
                sort_elem(base, child + 1, size)) < 0) {
            child++;
        }

        if (cmp(sort_elem(base, idx, size),
                sort_elem(base, child, size)) >= 0)
            break;

        sort_swap(sort_elem(base, idx, size),
                  sort_elem(base, child, size), size);
        idx = child;
    }
}

void sort_heapsort(void *base, size_t count, size_t size,
                   int (*cmp)(const void *, const void *))
{
    size_t i;

    if (count <= 1)
        return;

    for (i = count / 2; i > 0; i--)
        sift_down(base, i - 1, count, size, cmp);

    for (i = count - 1; i > 0; i--) {
        sort_swap(sort_elem(base, 0, size),
                  sort_elem(base, i, size), size);
        sift_down(base, 0, i, size, cmp);
    }
}

/* ===========================================================================
 * Insertion Sort
 * =========================================================================== */

void sort_insertion(void *base, size_t count, size_t size,
                    int (*cmp)(const void *, const void *))
{
    size_t i, j;

    for (i = 1; i < count; i++) {
        j = i;
        while (j > 0 &&
               cmp(sort_elem(base, j - 1, size),
                   sort_elem(base, j, size)) > 0) {
            sort_swap(sort_elem(base, j - 1, size),
                      sort_elem(base, j, size), size);
            j--;
        }
    }
}

/* ===========================================================================
 * Hybrid Sort
 * =========================================================================== */

#define SORT_INSERTION_THRESHOLD 16

void sort_array(void *base, size_t count, size_t size,
                int (*cmp)(const void *, const void *))
{
    if (!base || count <= 1 || size == 0 || !cmp)
        return;

    if (count <= SORT_INSERTION_THRESHOLD)
        sort_insertion(base, count, size, cmp);
    else
        sort_heapsort(base, count, size, cmp);
}

/* ===========================================================================
 * Binary Search
 * =========================================================================== */

void *sort_bsearch(const void *key, const void *base, size_t count,
                   size_t size, int (*cmp)(const void *, const void *))
{
    size_t low = 0;
    size_t high = count;

    if (!key || !base || count == 0 || !cmp)
        return NULL;

    while (low < high) {
        size_t mid = low + (high - low) / 2;
        const void *pivot = (const unsigned char *)base + mid * size;
        int result = cmp(key, pivot);

        if (result < 0)
            high = mid;
        else if (result > 0)
            low = mid + 1;
        else
            return (void *)pivot;
    }

    return NULL;
}

/* ===========================================================================
 * Merge Utility
 * =========================================================================== */

void sort_merge(void *dst, const void *a, size_t a_count,
                const void *b, size_t b_count, size_t size,
                int (*cmp)(const void *, const void *))
{
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    unsigned char *pd = (unsigned char *)dst;
    size_t i = 0, j = 0, k;

    while (i < a_count && j < b_count) {
        if (cmp(pa + i * size, pb + j * size) <= 0) {
            for (k = 0; k < size; k++)
                pd[k] = pa[i * size + k];
            i++;
        } else {
            for (k = 0; k < size; k++)
                pd[k] = pb[j * size + k];
            j++;
        }
        pd += size;
    }

    while (i < a_count) {
        for (k = 0; k < size; k++)
            pd[k] = pa[i * size + k];
        pd += size;
        i++;
    }

    while (j < b_count) {
        for (k = 0; k < size; k++)
            pd[k] = pb[j * size + k];
        pd += size;
        j++;
    }
}

/* ===========================================================================
 * Common Comparison Functions
 * =========================================================================== */

int sort_cmp_uint32(const void *a, const void *b)
{
    uint32_t va = *(const uint32_t *)a;
    uint32_t vb = *(const uint32_t *)b;

    if (va < vb) return -1;
    if (va > vb) return 1;
    return 0;
}

int sort_cmp_uint64(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;

    if (va < vb) return -1;
    if (va > vb) return 1;
    return 0;
}

int sort_cmp_int(const void *a, const void *b)
{
    int va = *(const int *)a;
    int vb = *(const int *)b;

    if (va < vb) return -1;
    if (va > vb) return 1;
    return 0;
}
