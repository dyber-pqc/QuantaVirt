/*
 * QuantaVirt Hypervisor - Secure Memory API
 * 
 * Memory protection for cryptographic key material.
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef QUANTAVIRT_SECURE_MEMORY_H
#define QUANTAVIRT_SECURE_MEMORY_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =============================================================================
 * Error Codes
 * ============================================================================= */

#define SECMEM_SUCCESS          0
#define SECMEM_ERR_INVALID_ARG  -1
#define SECMEM_ERR_NO_MEMORY    -2
#define SECMEM_ERR_MLOCK_FAILED -3
#define SECMEM_ERR_MPROTECT_FAIL -4
#define SECMEM_ERR_CORRUPTED    -5
#define SECMEM_ERR_NOT_FOUND    -6
#define SECMEM_ERR_POOL_FULL    -7
#define SECMEM_ERR_ALREADY_INIT -8
#define SECMEM_ERR_NOT_INIT     -9

/* =============================================================================
 * Security Flags
 * ============================================================================= */

#define SECMEM_LOCKED           (1 << 0)    /* Memory is locked (no swap) */
#define SECMEM_GUARD_PAGES      (1 << 1)    /* Has guard pages */
#define SECMEM_ENCRYPTED        (1 << 2)    /* Hardware encrypted */
#define SECMEM_CANARY           (1 << 3)    /* Has canary values */
#define SECMEM_READONLY         (1 << 4)    /* Marked read-only */
#define SECMEM_NO_DUMP          (1 << 5)    /* Exclude from core dumps */
#define SECMEM_ZEROED           (1 << 6)    /* Has been securely zeroed */

/* =============================================================================
 * Statistics Structure
 * ============================================================================= */

typedef struct secure_memory_stats {
    size_t pool_size;               /* Total pool size */
    size_t used_size;               /* Currently used memory */
    size_t free_size;               /* Available memory */
    uint32_t num_allocations;       /* Active allocation count */
    uint32_t total_allocations;     /* Total allocations ever made */
    uint64_t alloc_count;           /* Number of alloc calls */
    uint64_t free_count;            /* Number of free calls */
    uint64_t zero_count;            /* Number of zero operations */
    uint64_t lock_failures;         /* Memory lock failures */
    bool pool_locked;               /* Whether pool is locked */
} secure_memory_stats_t;

/* =============================================================================
 * Pool Management
 * ============================================================================= */

/**
 * Initialize the secure memory pool
 * 
 * Must be called before any other secure memory functions.
 * 
 * @return SECMEM_SUCCESS on success, error code on failure
 */
int secure_memory_init(void);

/**
 * Cleanup the secure memory pool
 * 
 * Securely wipes all allocations and releases resources.
 * 
 * @return SECMEM_SUCCESS on success, error code on failure
 */
int secure_memory_cleanup(void);

/* =============================================================================
 * Allocation Functions
 * ============================================================================= */

/**
 * Allocate secure memory with specified protection flags
 * 
 * @param size  Size in bytes to allocate
 * @param flags Security flags (SECMEM_LOCKED, SECMEM_GUARD_PAGES, etc.)
 * @return Pointer to allocated memory, NULL on failure
 */
void *secure_alloc(size_t size, uint32_t flags);

/**
 * Allocate secure memory specifically for cryptographic keys
 * 
 * Equivalent to secure_alloc with full protection flags:
 * SECMEM_LOCKED | SECMEM_GUARD_PAGES | SECMEM_CANARY | SECMEM_NO_DUMP
 * 
 * @param key_size Size of the key in bytes
 * @return Pointer to allocated memory, NULL on failure
 */
void *secure_key_alloc(size_t key_size);

/**
 * Free secure memory
 * 
 * Securely wipes the memory before releasing it.
 * 
 * @param ptr Pointer previously returned by secure_alloc/secure_key_alloc
 * @return SECMEM_SUCCESS on success, error code on failure
 */
int secure_free(void *ptr);

/* =============================================================================
 * Memory Zeroing Functions
 * ============================================================================= */

/**
 * Securely zero memory (cannot be optimized away)
 * 
 * Uses multiple passes and memory barriers to ensure zeroing.
 * 
 * @param ptr  Pointer to memory to zero
 * @param size Size in bytes to zero
 */
void secure_zero(void *ptr, size_t size);

/**
 * Securely zero memory with verification
 * 
 * @param ptr  Pointer to memory to zero
 * @param size Size in bytes to zero
 * @return SECMEM_SUCCESS if zeroed and verified, error code on failure
 */
int secure_zero_verify(void *ptr, size_t size);

/**
 * Secure wipe with random overwrite before zeroing
 * 
 * Provides additional security by overwriting with random data first.
 * 
 * @param ptr  Pointer to memory to wipe
 * @param size Size in bytes to wipe
 */
void secure_wipe(void *ptr, size_t size);

/* =============================================================================
 * Memory Protection Functions
 * ============================================================================= */

/**
 * Make secure memory read-only
 * 
 * @param ptr Pointer to secure memory allocation
 * @return SECMEM_SUCCESS on success, error code on failure
 */
int secure_memory_protect_readonly(void *ptr);

/**
 * Make secure memory read-write
 * 
 * @param ptr Pointer to secure memory allocation
 * @return SECMEM_SUCCESS on success, error code on failure
 */
int secure_memory_protect_readwrite(void *ptr);

/**
 * Increment reference count on secure memory
 * 
 * @param ptr Pointer to secure memory allocation
 * @return SECMEM_SUCCESS on success, error code on failure
 */
int secure_memory_addref(void *ptr);

/* =============================================================================
 * Integrity Verification Functions
 * ============================================================================= */

/**
 * Verify integrity of a secure allocation
 * 
 * Checks magic numbers, canaries, and optional checksum.
 * 
 * @param ptr Pointer to secure memory allocation
 * @return SECMEM_SUCCESS if valid, SECMEM_ERR_CORRUPTED if corrupted
 */
int secure_memory_verify(void *ptr);

/**
 * Finalize secure memory by setting checksum
 * 
 * Call after writing key material. Later calls to secure_memory_verify
 * will check the checksum.
 * 
 * @param ptr Pointer to secure memory allocation
 * @return SECMEM_SUCCESS on success, error code on failure
 */
int secure_memory_finalize(void *ptr);

/* =============================================================================
 * Information Functions
 * ============================================================================= */

/**
 * Get secure memory statistics
 * 
 * @param stats Pointer to stats structure to fill
 * @return SECMEM_SUCCESS on success, error code on failure
 */
int secure_memory_get_stats(secure_memory_stats_t *stats);

/**
 * Get information about a secure allocation
 * 
 * @param ptr   Pointer to secure memory allocation
 * @param size  Output: size of allocation (may be NULL)
 * @param flags Output: flags of allocation (may be NULL)
 * @return SECMEM_SUCCESS on success, error code on failure
 */
int secure_memory_get_info(void *ptr, size_t *size, uint32_t *flags);

/* =============================================================================
 * Constant-Time Operations (Timing Attack Resistant)
 * ============================================================================= */

/**
 * Constant-time memory comparison
 * 
 * Compares memory in constant time to prevent timing attacks.
 * 
 * @param a    First memory region
 * @param b    Second memory region
 * @param size Size to compare
 * @return 0 if equal, non-zero if different
 */
int secure_compare(const void *a, const void *b, size_t size);

/**
 * Check if memory is all zeros (constant-time)
 * 
 * @param ptr  Pointer to memory
 * @param size Size to check
 * @return true if all zeros, false otherwise
 */
bool secure_is_zero(const void *ptr, size_t size);

/* =============================================================================
 * Secure Copy Operations
 * ============================================================================= */

/**
 * Secure memory copy with bounds checking
 * 
 * @param dest      Destination buffer
 * @param dest_size Size of destination buffer
 * @param src       Source buffer
 * @param count     Number of bytes to copy
 * @return SECMEM_SUCCESS on success, error code on failure
 */
int secure_copy(void *dest, size_t dest_size, const void *src, size_t count);

/* =============================================================================
 * Debug Functions (Only Available in Debug Builds)
 * ============================================================================= */

#ifdef DEBUG

/**
 * Dump secure memory statistics to stdout
 */
void secure_memory_dump_stats(void);

/**
 * Dump list of active secure allocations to stdout
 */
void secure_memory_dump_allocations(void);

#endif /* DEBUG */

#ifdef __cplusplus
}
#endif

#endif /* QUANTAVIRT_SECURE_MEMORY_H */
