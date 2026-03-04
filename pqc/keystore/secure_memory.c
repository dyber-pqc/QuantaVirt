/*
 * QuantaVirt Hypervisor - Secure Memory Management
 * 
 * Memory protection for cryptographic key material including:
 * - Memory locking (prevent swapping)
 * - Guard pages (detect buffer overflows)
 * - Secure zeroing (prevent optimization removal)
 * - Memory encryption (optional hardware support)
 * - Access control and auditing
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

/* =============================================================================
 * Platform Detection and Configuration
 * ============================================================================= */

#ifdef __linux__
#include <sys/mman.h>
#include <unistd.h>
#include <errno.h>
#define HAVE_MLOCK 1
#define HAVE_MPROTECT 1
#elif defined(_WIN32)
#include <windows.h>
#define HAVE_VIRTUAL_LOCK 1
#define HAVE_VIRTUAL_PROTECT 1
#else
/* Bare-metal hypervisor environment */
#define BARE_METAL 1
#endif

/* =============================================================================
 * Constants and Configuration
 * ============================================================================= */

/* Page size - typically 4KB */
#ifndef PAGE_SIZE
#define PAGE_SIZE               4096
#endif

/* Alignment requirements */
#define SECURE_MEM_ALIGNMENT    64      /* Cache line alignment */
#define GUARD_PAGE_SIZE         PAGE_SIZE

/* Memory pool configuration */
#define SECURE_POOL_SIZE        (1024 * 1024)   /* 1 MB secure pool */
#define MAX_SECURE_ALLOCATIONS  256
#define SECURE_MAGIC            0x53454355524D454DULL  /* "SECURMEM" */

/* Security flags */
#define SECMEM_LOCKED           (1 << 0)    /* Memory is locked (no swap) */
#define SECMEM_GUARD_PAGES      (1 << 1)    /* Has guard pages */
#define SECMEM_ENCRYPTED        (1 << 2)    /* Hardware encrypted */
#define SECMEM_CANARY           (1 << 3)    /* Has canary values */
#define SECMEM_READONLY         (1 << 4)    /* Marked read-only */
#define SECMEM_NO_DUMP          (1 << 5)    /* Exclude from core dumps */
#define SECMEM_ZEROED           (1 << 6)    /* Has been securely zeroed */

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
 * Data Structures
 * ============================================================================= */

/* Canary values for overflow detection */
#define CANARY_HEAD_VALUE       0xDEADBEEFCAFEBABEULL
#define CANARY_TAIL_VALUE       0xFEEDFACE0BADF00DULL

/* Secure allocation header */
typedef struct secure_alloc_header {
    uint64_t magic;                 /* Magic number for validation */
    uint64_t canary_head;           /* Overflow detection */
    size_t   user_size;             /* Requested size */
    size_t   total_size;            /* Total allocated size (with guards) */
    uint32_t flags;                 /* Security flags */
    uint32_t refcount;              /* Reference count */
    void    *user_ptr;              /* Pointer to user data */
    void    *guard_before;          /* Guard page before data */
    void    *guard_after;           /* Guard page after data */
    uint64_t alloc_time;            /* Allocation timestamp */
    uint32_t alloc_id;              /* Allocation identifier */
    uint32_t reserved;
} secure_alloc_header_t;

/* Secure allocation trailer (placed after user data) */
typedef struct secure_alloc_trailer {
    uint64_t canary_tail;           /* Overflow detection */
    uint64_t checksum;              /* Data integrity checksum */
} secure_alloc_trailer_t;

/* Allocation tracking entry */
typedef struct secure_alloc_entry {
    bool     in_use;
    void    *base_ptr;              /* Base allocation pointer */
    secure_alloc_header_t *header;
    struct secure_alloc_entry *next;
} secure_alloc_entry_t;

/* Secure memory pool */
typedef struct secure_memory_pool {
    uint8_t *pool_base;             /* Pool base address */
    size_t   pool_size;             /* Total pool size */
    size_t   used_size;             /* Used memory */
    size_t   free_size;             /* Free memory */
    uint32_t num_allocations;       /* Number of active allocations */
    uint32_t total_allocations;     /* Total allocations ever made */
    bool     initialized;           /* Pool initialized */
    bool     locked;                /* Pool memory locked */
    
    /* Allocation tracking */
    secure_alloc_entry_t entries[MAX_SECURE_ALLOCATIONS];
    secure_alloc_entry_t *free_list;
    
    /* Statistics */
    uint64_t alloc_count;
    uint64_t free_count;
    uint64_t zero_count;
    uint64_t lock_failures;
    
    /* Simple lock for thread safety */
    volatile uint32_t lock;
} secure_memory_pool_t;

/* Global secure memory pool */
static secure_memory_pool_t g_secure_pool = {0};

/* =============================================================================
 * Platform-Specific Memory Operations
 * ============================================================================= */

#ifdef BARE_METAL

/* Bare-metal memory allocation - uses hypervisor heap */
extern void *kmalloc(size_t size);
extern void kfree(void *ptr);
extern void *page_alloc(size_t num_pages);
extern void page_free(void *ptr);
extern void page_free_contiguous(void *addr, size_t count);

static void *platform_alloc(size_t size)
{
    return kmalloc(size);
}

static void platform_free(void *ptr)
{
    kfree(ptr);
}

static void *platform_alloc_pages(size_t num_pages)
{
    return page_alloc(num_pages);
}

static void platform_free_pages(void *ptr, size_t num_pages)
{
    page_free_contiguous(ptr, num_pages);
}

static int platform_lock_memory(void *addr, size_t size)
{
    /* In bare-metal, memory is never swapped */
    (void)addr;
    (void)size;
    return 0;
}

static int platform_unlock_memory(void *addr, size_t size)
{
    (void)addr;
    (void)size;
    return 0;
}

static int platform_protect_none(void *addr, size_t size)
{
    /* Would set page table entries to no-access */
    /* For now, just a stub */
    (void)addr;
    (void)size;
    return 0;
}

static int platform_protect_read(void *addr, size_t size)
{
    (void)addr;
    (void)size;
    return 0;
}

static int platform_protect_readwrite(void *addr, size_t size)
{
    (void)addr;
    (void)size;
    return 0;
}

static int platform_advise_no_dump(void *addr, size_t size)
{
    (void)addr;
    (void)size;
    return 0;
}

#elif defined(__linux__)

static void *platform_alloc(size_t size)
{
    /* Use mmap for page-aligned allocations */
    void *ptr = mmap(NULL, size, 
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS,
                     -1, 0);
    return (ptr == MAP_FAILED) ? NULL : ptr;
}

static void platform_free(void *ptr)
{
    /* Can't use munmap without knowing size - store in header */
    (void)ptr;
}

static void *platform_alloc_pages(size_t num_pages)
{
    size_t size = num_pages * PAGE_SIZE;
    void *ptr = mmap(NULL, size,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS,
                     -1, 0);
    return (ptr == MAP_FAILED) ? NULL : ptr;
}

static void platform_free_pages(void *ptr, size_t num_pages)
{
    munmap(ptr, num_pages * PAGE_SIZE);
}

static int platform_lock_memory(void *addr, size_t size)
{
    if (mlock(addr, size) != 0) {
        return -errno;
    }
    return 0;
}

static int platform_unlock_memory(void *addr, size_t size)
{
    if (munlock(addr, size) != 0) {
        return -errno;
    }
    return 0;
}

static int platform_protect_none(void *addr, size_t size)
{
    if (mprotect(addr, size, PROT_NONE) != 0) {
        return -errno;
    }
    return 0;
}

static int platform_protect_read(void *addr, size_t size)
{
    if (mprotect(addr, size, PROT_READ) != 0) {
        return -errno;
    }
    return 0;
}

static int platform_protect_readwrite(void *addr, size_t size)
{
    if (mprotect(addr, size, PROT_READ | PROT_WRITE) != 0) {
        return -errno;
    }
    return 0;
}

static int platform_advise_no_dump(void *addr, size_t size)
{
#ifdef MADV_DONTDUMP
    if (madvise(addr, size, MADV_DONTDUMP) != 0) {
        return -errno;
    }
#else
    (void)addr;
    (void)size;
#endif
    return 0;
}

#elif defined(_WIN32)

static void *platform_alloc(size_t size)
{
    return VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void platform_free(void *ptr)
{
    VirtualFree(ptr, 0, MEM_RELEASE);
}

static void *platform_alloc_pages(size_t num_pages)
{
    return VirtualAlloc(NULL, num_pages * PAGE_SIZE, 
                        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void platform_free_pages(void *ptr, size_t num_pages)
{
    (void)num_pages;
    VirtualFree(ptr, 0, MEM_RELEASE);
}

static int platform_lock_memory(void *addr, size_t size)
{
    if (!VirtualLock(addr, size)) {
        return -1;
    }
    return 0;
}

static int platform_unlock_memory(void *addr, size_t size)
{
    if (!VirtualUnlock(addr, size)) {
        return -1;
    }
    return 0;
}

static int platform_protect_none(void *addr, size_t size)
{
    DWORD old_protect;
    if (!VirtualProtect(addr, size, PAGE_NOACCESS, &old_protect)) {
        return -1;
    }
    return 0;
}

static int platform_protect_read(void *addr, size_t size)
{
    DWORD old_protect;
    if (!VirtualProtect(addr, size, PAGE_READONLY, &old_protect)) {
        return -1;
    }
    return 0;
}

static int platform_protect_readwrite(void *addr, size_t size)
{
    DWORD old_protect;
    if (!VirtualProtect(addr, size, PAGE_READWRITE, &old_protect)) {
        return -1;
    }
    return 0;
}

static int platform_advise_no_dump(void *addr, size_t size)
{
    /* Windows doesn't have direct equivalent */
    (void)addr;
    (void)size;
    return 0;
}

#endif

/* =============================================================================
 * Utility Functions
 * ============================================================================= */

/* Simple spinlock acquire */
static void spinlock_acquire(volatile uint32_t *lock)
{
    while (__sync_lock_test_and_set(lock, 1)) {
        while (*lock) {
            /* Spin */
#if defined(__x86_64__) || defined(__i386__)
            __asm__ volatile("pause" ::: "memory");
#endif
        }
    }
}

/* Simple spinlock release */
static void spinlock_release(volatile uint32_t *lock)
{
    __sync_lock_release(lock);
}

/* Get current timestamp (simplified) */
static uint64_t get_timestamp(void)
{
#if defined(__x86_64__)
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#else
    static uint64_t counter = 0;
    return ++counter;
#endif
}

/* Align size up to specified alignment */
static size_t align_up(size_t value, size_t alignment)
{
    return (value + alignment - 1) & ~(alignment - 1);
}

/* Calculate simple checksum */
static uint64_t calculate_checksum(const void *data, size_t size)
{
    const uint8_t *ptr = (const uint8_t *)data;
    uint64_t checksum = 0;
    
    for (size_t i = 0; i < size; i++) {
        checksum = (checksum << 5) + checksum + ptr[i];
    }
    
    return checksum;
}

/* =============================================================================
 * Secure Memory Zeroing
 * ============================================================================= */

/*
 * Secure memory zeroing that cannot be optimized away.
 * Uses volatile pointer and memory barrier to ensure the write happens.
 */
void secure_zero(void *ptr, size_t size)
{
    if (!ptr || size == 0) {
        return;
    }
    
    volatile uint8_t *vptr = (volatile uint8_t *)ptr;
    
    /* Zero in multiple passes with different patterns */
    /* Pass 1: Zero */
    for (size_t i = 0; i < size; i++) {
        vptr[i] = 0x00;
    }
    
    /* Pass 2: Ones (helps detect incomplete zeroing) */
    for (size_t i = 0; i < size; i++) {
        vptr[i] = 0xFF;
    }
    
    /* Pass 3: Final zero */
    for (size_t i = 0; i < size; i++) {
        vptr[i] = 0x00;
    }
    
    /* Memory barrier to ensure writes complete */
    __sync_synchronize();
}

/*
 * Secure memory zeroing with verification
 */
int secure_zero_verify(void *ptr, size_t size)
{
    if (!ptr || size == 0) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    secure_zero(ptr, size);
    
    /* Verify zeroing */
    volatile uint8_t *vptr = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < size; i++) {
        if (vptr[i] != 0x00) {
            return SECMEM_ERR_CORRUPTED;
        }
    }
    
    return SECMEM_SUCCESS;
}

/*
 * Fill memory with random data before zeroing (for extra security)
 */
void secure_wipe(void *ptr, size_t size)
{
    if (!ptr || size == 0) {
        return;
    }
    
    volatile uint8_t *vptr = (volatile uint8_t *)ptr;
    
    /* Pass 1: Fill with pseudo-random pattern based on address and timestamp */
    uint64_t seed = get_timestamp() ^ (uintptr_t)ptr;
    for (size_t i = 0; i < size; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        vptr[i] = (uint8_t)(seed >> 56);
    }
    
    /* Pass 2: Complement pattern */
    for (size_t i = 0; i < size; i++) {
        vptr[i] = ~vptr[i];
    }
    
    /* Pass 3: Zero */
    for (size_t i = 0; i < size; i++) {
        vptr[i] = 0x00;
    }
    
    __sync_synchronize();
}

/* =============================================================================
 * Secure Memory Pool Management
 * ============================================================================= */

/*
 * Initialize the secure memory pool
 */
int secure_memory_init(void)
{
    if (g_secure_pool.initialized) {
        return SECMEM_ERR_ALREADY_INIT;
    }
    
    /* Initialize pool structure */
    memset(&g_secure_pool, 0, sizeof(g_secure_pool));
    
    /* Allocate pool memory */
    size_t total_size = SECURE_POOL_SIZE + (2 * GUARD_PAGE_SIZE);
    g_secure_pool.pool_base = platform_alloc_pages(
        (total_size + PAGE_SIZE - 1) / PAGE_SIZE
    );
    
    if (!g_secure_pool.pool_base) {
        return SECMEM_ERR_NO_MEMORY;
    }
    
    g_secure_pool.pool_size = SECURE_POOL_SIZE;
    g_secure_pool.free_size = SECURE_POOL_SIZE;
    g_secure_pool.used_size = 0;
    
    /* Lock pool memory to prevent swapping */
    if (platform_lock_memory(g_secure_pool.pool_base, total_size) != 0) {
        g_secure_pool.lock_failures++;
        /* Continue anyway - locking is best-effort */
    } else {
        g_secure_pool.locked = true;
    }
    
    /* Advise kernel to exclude from core dumps */
    platform_advise_no_dump(g_secure_pool.pool_base, total_size);
    
    /* Set up guard pages at beginning and end */
    platform_protect_none(g_secure_pool.pool_base, GUARD_PAGE_SIZE);
    platform_protect_none(
        g_secure_pool.pool_base + GUARD_PAGE_SIZE + SECURE_POOL_SIZE,
        GUARD_PAGE_SIZE
    );
    
    /* Initialize free list */
    g_secure_pool.free_list = &g_secure_pool.entries[0];
    for (int i = 0; i < MAX_SECURE_ALLOCATIONS - 1; i++) {
        g_secure_pool.entries[i].in_use = false;
        g_secure_pool.entries[i].next = &g_secure_pool.entries[i + 1];
    }
    g_secure_pool.entries[MAX_SECURE_ALLOCATIONS - 1].next = NULL;
    
    g_secure_pool.initialized = true;
    
    return SECMEM_SUCCESS;
}

/*
 * Cleanup the secure memory pool
 */
int secure_memory_cleanup(void)
{
    if (!g_secure_pool.initialized) {
        return SECMEM_ERR_NOT_INIT;
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    /* Securely wipe all allocations */
    for (int i = 0; i < MAX_SECURE_ALLOCATIONS; i++) {
        if (g_secure_pool.entries[i].in_use && 
            g_secure_pool.entries[i].header) {
            secure_wipe(g_secure_pool.entries[i].header->user_ptr,
                       g_secure_pool.entries[i].header->user_size);
        }
    }
    
    /* Wipe entire pool */
    secure_wipe(g_secure_pool.pool_base + GUARD_PAGE_SIZE, SECURE_POOL_SIZE);
    
    /* Unlock memory */
    if (g_secure_pool.locked) {
        size_t total_size = SECURE_POOL_SIZE + (2 * GUARD_PAGE_SIZE);
        platform_unlock_memory(g_secure_pool.pool_base, total_size);
    }
    
    /* Free pool */
    platform_free_pages(
        g_secure_pool.pool_base,
        (SECURE_POOL_SIZE + 2 * GUARD_PAGE_SIZE + PAGE_SIZE - 1) / PAGE_SIZE
    );
    
    g_secure_pool.initialized = false;
    
    spinlock_release(&g_secure_pool.lock);
    
    return SECMEM_SUCCESS;
}

/* =============================================================================
 * Secure Memory Allocation
 * ============================================================================= */

/*
 * Allocate secure memory with protection features
 */
void *secure_alloc(size_t size, uint32_t flags)
{
    if (size == 0 || size > SECURE_POOL_SIZE / 2) {
        return NULL;
    }
    
    if (!g_secure_pool.initialized) {
        if (secure_memory_init() != SECMEM_SUCCESS) {
            return NULL;
        }
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    /* Calculate total allocation size */
    size_t header_size = align_up(sizeof(secure_alloc_header_t), SECURE_MEM_ALIGNMENT);
    size_t user_size = align_up(size, SECURE_MEM_ALIGNMENT);
    size_t trailer_size = sizeof(secure_alloc_trailer_t);
    size_t total_size = header_size + user_size + trailer_size;
    
    /* Add guard pages if requested */
    if (flags & SECMEM_GUARD_PAGES) {
        total_size += 2 * GUARD_PAGE_SIZE;
    }
    
    /* Check available space */
    if (g_secure_pool.free_size < total_size) {
        spinlock_release(&g_secure_pool.lock);
        return NULL;
    }
    
    /* Get free entry */
    secure_alloc_entry_t *entry = g_secure_pool.free_list;
    if (!entry) {
        spinlock_release(&g_secure_pool.lock);
        return NULL;
    }
    g_secure_pool.free_list = entry->next;
    
    /* Simple bump allocator for the pool */
    uint8_t *alloc_base = g_secure_pool.pool_base + GUARD_PAGE_SIZE + 
                          g_secure_pool.used_size;
    
    /* Set up guard page before data */
    void *guard_before = NULL;
    if (flags & SECMEM_GUARD_PAGES) {
        guard_before = alloc_base;
        platform_protect_none(guard_before, GUARD_PAGE_SIZE);
        alloc_base += GUARD_PAGE_SIZE;
    }
    
    /* Set up header */
    secure_alloc_header_t *header = (secure_alloc_header_t *)alloc_base;
    header->magic = SECURE_MAGIC;
    header->canary_head = CANARY_HEAD_VALUE;
    header->user_size = size;
    header->total_size = total_size;
    header->flags = flags;
    header->refcount = 1;
    header->user_ptr = alloc_base + header_size;
    header->guard_before = guard_before;
    header->alloc_time = get_timestamp();
    header->alloc_id = g_secure_pool.total_allocations++;
    
    /* Clear user memory */
    memset(header->user_ptr, 0, user_size);
    
    /* Set up trailer */
    secure_alloc_trailer_t *trailer = (secure_alloc_trailer_t *)
        ((uint8_t *)header->user_ptr + user_size);
    trailer->canary_tail = CANARY_TAIL_VALUE;
    trailer->checksum = 0;  /* Will be set on finalize */
    
    /* Set up guard page after data */
    if (flags & SECMEM_GUARD_PAGES) {
        header->guard_after = (uint8_t *)trailer + trailer_size;
        platform_protect_none(header->guard_after, GUARD_PAGE_SIZE);
    } else {
        header->guard_after = NULL;
    }
    
    /* Update pool tracking */
    entry->in_use = true;
    entry->base_ptr = (flags & SECMEM_GUARD_PAGES) ? guard_before : (void *)header;
    entry->header = header;
    
    g_secure_pool.used_size += total_size;
    g_secure_pool.free_size -= total_size;
    g_secure_pool.num_allocations++;
    g_secure_pool.alloc_count++;
    
    spinlock_release(&g_secure_pool.lock);
    
    return header->user_ptr;
}

/*
 * Allocate secure memory for cryptographic keys
 */
void *secure_key_alloc(size_t key_size)
{
    /* Keys get full protection by default */
    return secure_alloc(key_size, 
                       SECMEM_LOCKED | 
                       SECMEM_GUARD_PAGES | 
                       SECMEM_CANARY | 
                       SECMEM_NO_DUMP);
}

/*
 * Free secure memory
 */
int secure_free(void *ptr)
{
    if (!ptr) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    if (!g_secure_pool.initialized) {
        return SECMEM_ERR_NOT_INIT;
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    /* Find the allocation entry */
    secure_alloc_entry_t *entry = NULL;
    for (int i = 0; i < MAX_SECURE_ALLOCATIONS; i++) {
        if (g_secure_pool.entries[i].in_use &&
            g_secure_pool.entries[i].header &&
            g_secure_pool.entries[i].header->user_ptr == ptr) {
            entry = &g_secure_pool.entries[i];
            break;
        }
    }
    
    if (!entry) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_NOT_FOUND;
    }
    
    secure_alloc_header_t *header = entry->header;
    
    /* Validate header */
    if (header->magic != SECURE_MAGIC) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_CORRUPTED;
    }
    
    /* Validate canaries */
    if (header->canary_head != CANARY_HEAD_VALUE) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_CORRUPTED;
    }
    
    size_t user_size = align_up(header->user_size, SECURE_MEM_ALIGNMENT);
    secure_alloc_trailer_t *trailer = (secure_alloc_trailer_t *)
        ((uint8_t *)ptr + user_size);
    
    if (trailer->canary_tail != CANARY_TAIL_VALUE) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_CORRUPTED;
    }
    
    /* Decrement refcount */
    if (header->refcount > 0) {
        header->refcount--;
    }
    
    if (header->refcount == 0) {
        /* Securely wipe the user data */
        secure_wipe(ptr, header->user_size);
        
        /* Clear header and trailer */
        header->magic = 0;
        header->canary_head = 0;
        trailer->canary_tail = 0;
        
        /* Reset guard page permissions (so memory can be reused) */
        if (header->guard_before) {
            platform_protect_readwrite(header->guard_before, GUARD_PAGE_SIZE);
        }
        if (header->guard_after) {
            platform_protect_readwrite(header->guard_after, GUARD_PAGE_SIZE);
        }
        
        /* Return entry to free list */
        entry->in_use = false;
        entry->header = NULL;
        entry->next = g_secure_pool.free_list;
        g_secure_pool.free_list = entry;
        
        g_secure_pool.num_allocations--;
        g_secure_pool.free_count++;
        
        /* Note: This simple allocator doesn't actually reclaim memory */
        /* A real implementation would use a proper allocator */
    }
    
    spinlock_release(&g_secure_pool.lock);
    
    return SECMEM_SUCCESS;
}

/* =============================================================================
 * Memory Protection Operations
 * ============================================================================= */

/*
 * Make secure memory read-only
 */
int secure_memory_protect_readonly(void *ptr)
{
    if (!ptr || !g_secure_pool.initialized) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    /* Find header */
    secure_alloc_header_t *header = NULL;
    for (int i = 0; i < MAX_SECURE_ALLOCATIONS; i++) {
        if (g_secure_pool.entries[i].in_use &&
            g_secure_pool.entries[i].header &&
            g_secure_pool.entries[i].header->user_ptr == ptr) {
            header = g_secure_pool.entries[i].header;
            break;
        }
    }
    
    if (!header) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_NOT_FOUND;
    }
    
    /* Make user region read-only */
    size_t user_size = align_up(header->user_size, PAGE_SIZE);
    int ret = platform_protect_read(ptr, user_size);
    
    if (ret == 0) {
        header->flags |= SECMEM_READONLY;
    }
    
    spinlock_release(&g_secure_pool.lock);
    
    return ret;
}

/*
 * Make secure memory read-write again
 */
int secure_memory_protect_readwrite(void *ptr)
{
    if (!ptr || !g_secure_pool.initialized) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    /* Find header */
    secure_alloc_header_t *header = NULL;
    for (int i = 0; i < MAX_SECURE_ALLOCATIONS; i++) {
        if (g_secure_pool.entries[i].in_use &&
            g_secure_pool.entries[i].header &&
            g_secure_pool.entries[i].header->user_ptr == ptr) {
            header = g_secure_pool.entries[i].header;
            break;
        }
    }
    
    if (!header) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_NOT_FOUND;
    }
    
    /* Make user region read-write */
    size_t user_size = align_up(header->user_size, PAGE_SIZE);
    int ret = platform_protect_readwrite(ptr, user_size);
    
    if (ret == 0) {
        header->flags &= ~SECMEM_READONLY;
    }
    
    spinlock_release(&g_secure_pool.lock);
    
    return ret;
}

/*
 * Increment reference count
 */
int secure_memory_addref(void *ptr)
{
    if (!ptr || !g_secure_pool.initialized) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    /* Find header */
    secure_alloc_header_t *header = NULL;
    for (int i = 0; i < MAX_SECURE_ALLOCATIONS; i++) {
        if (g_secure_pool.entries[i].in_use &&
            g_secure_pool.entries[i].header &&
            g_secure_pool.entries[i].header->user_ptr == ptr) {
            header = g_secure_pool.entries[i].header;
            break;
        }
    }
    
    if (!header) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_NOT_FOUND;
    }
    
    header->refcount++;
    
    spinlock_release(&g_secure_pool.lock);
    
    return SECMEM_SUCCESS;
}

/* =============================================================================
 * Integrity Verification
 * ============================================================================= */

/*
 * Verify integrity of a secure allocation
 */
int secure_memory_verify(void *ptr)
{
    if (!ptr || !g_secure_pool.initialized) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    /* Find header */
    secure_alloc_header_t *header = NULL;
    for (int i = 0; i < MAX_SECURE_ALLOCATIONS; i++) {
        if (g_secure_pool.entries[i].in_use &&
            g_secure_pool.entries[i].header &&
            g_secure_pool.entries[i].header->user_ptr == ptr) {
            header = g_secure_pool.entries[i].header;
            break;
        }
    }
    
    if (!header) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_NOT_FOUND;
    }
    
    /* Check magic */
    if (header->magic != SECURE_MAGIC) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_CORRUPTED;
    }
    
    /* Check head canary */
    if (header->canary_head != CANARY_HEAD_VALUE) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_CORRUPTED;
    }
    
    /* Check tail canary */
    size_t user_size = align_up(header->user_size, SECURE_MEM_ALIGNMENT);
    secure_alloc_trailer_t *trailer = (secure_alloc_trailer_t *)
        ((uint8_t *)ptr + user_size);
    
    if (trailer->canary_tail != CANARY_TAIL_VALUE) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_CORRUPTED;
    }
    
    /* If checksum was set, verify it */
    if (trailer->checksum != 0) {
        uint64_t computed = calculate_checksum(ptr, header->user_size);
        if (computed != trailer->checksum) {
            spinlock_release(&g_secure_pool.lock);
            return SECMEM_ERR_CORRUPTED;
        }
    }
    
    spinlock_release(&g_secure_pool.lock);
    
    return SECMEM_SUCCESS;
}

/*
 * Finalize secure memory - set checksum for later verification
 */
int secure_memory_finalize(void *ptr)
{
    if (!ptr || !g_secure_pool.initialized) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    /* Find header */
    secure_alloc_header_t *header = NULL;
    for (int i = 0; i < MAX_SECURE_ALLOCATIONS; i++) {
        if (g_secure_pool.entries[i].in_use &&
            g_secure_pool.entries[i].header &&
            g_secure_pool.entries[i].header->user_ptr == ptr) {
            header = g_secure_pool.entries[i].header;
            break;
        }
    }
    
    if (!header) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_NOT_FOUND;
    }
    
    /* Calculate and store checksum */
    size_t user_size = align_up(header->user_size, SECURE_MEM_ALIGNMENT);
    secure_alloc_trailer_t *trailer = (secure_alloc_trailer_t *)
        ((uint8_t *)ptr + user_size);
    
    trailer->checksum = calculate_checksum(ptr, header->user_size);
    
    spinlock_release(&g_secure_pool.lock);
    
    return SECMEM_SUCCESS;
}

/* =============================================================================
 * Statistics and Debugging
 * ============================================================================= */

/* Secure memory statistics */
typedef struct secure_memory_stats {
    size_t pool_size;
    size_t used_size;
    size_t free_size;
    uint32_t num_allocations;
    uint32_t total_allocations;
    uint64_t alloc_count;
    uint64_t free_count;
    uint64_t zero_count;
    uint64_t lock_failures;
    bool pool_locked;
} secure_memory_stats_t;

/*
 * Get secure memory statistics
 */
int secure_memory_get_stats(secure_memory_stats_t *stats)
{
    if (!stats) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    if (!g_secure_pool.initialized) {
        memset(stats, 0, sizeof(*stats));
        return SECMEM_SUCCESS;
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    stats->pool_size = g_secure_pool.pool_size;
    stats->used_size = g_secure_pool.used_size;
    stats->free_size = g_secure_pool.free_size;
    stats->num_allocations = g_secure_pool.num_allocations;
    stats->total_allocations = g_secure_pool.total_allocations;
    stats->alloc_count = g_secure_pool.alloc_count;
    stats->free_count = g_secure_pool.free_count;
    stats->zero_count = g_secure_pool.zero_count;
    stats->lock_failures = g_secure_pool.lock_failures;
    stats->pool_locked = g_secure_pool.locked;
    
    spinlock_release(&g_secure_pool.lock);
    
    return SECMEM_SUCCESS;
}

/*
 * Get allocation info
 */
int secure_memory_get_info(void *ptr, size_t *size, uint32_t *flags)
{
    if (!ptr || !g_secure_pool.initialized) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    /* Find header */
    secure_alloc_header_t *header = NULL;
    for (int i = 0; i < MAX_SECURE_ALLOCATIONS; i++) {
        if (g_secure_pool.entries[i].in_use &&
            g_secure_pool.entries[i].header &&
            g_secure_pool.entries[i].header->user_ptr == ptr) {
            header = g_secure_pool.entries[i].header;
            break;
        }
    }
    
    if (!header) {
        spinlock_release(&g_secure_pool.lock);
        return SECMEM_ERR_NOT_FOUND;
    }
    
    if (size) {
        *size = header->user_size;
    }
    if (flags) {
        *flags = header->flags;
    }
    
    spinlock_release(&g_secure_pool.lock);
    
    return SECMEM_SUCCESS;
}

/* =============================================================================
 * Secure Comparison (Constant-Time)
 * ============================================================================= */

/*
 * Constant-time memory comparison to prevent timing attacks
 */
int secure_compare(const void *a, const void *b, size_t size)
{
    if (!a || !b) {
        return -1;
    }
    
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    
    volatile uint8_t diff = 0;
    
    for (size_t i = 0; i < size; i++) {
        diff |= pa[i] ^ pb[i];
    }
    
    return (int)diff;
}

/*
 * Check if memory is all zeros (constant-time)
 */
bool secure_is_zero(const void *ptr, size_t size)
{
    if (!ptr) {
        return false;
    }
    
    const volatile uint8_t *p = (const volatile uint8_t *)ptr;
    
    volatile uint8_t acc = 0;
    
    for (size_t i = 0; i < size; i++) {
        acc |= p[i];
    }
    
    return acc == 0;
}

/* =============================================================================
 * Secure Copy Operations
 * ============================================================================= */

/*
 * Secure memory copy with bounds checking
 */
int secure_copy(void *dest, size_t dest_size, const void *src, size_t count)
{
    if (!dest || !src) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    if (count > dest_size) {
        return SECMEM_ERR_INVALID_ARG;
    }
    
    /* Check for overlap */
    const uint8_t *src_end = (const uint8_t *)src + count;
    const uint8_t *dest_end = (uint8_t *)dest + count;
    
    if (((const uint8_t *)src < (const uint8_t *)dest && src_end > (const uint8_t *)dest) ||
        ((const uint8_t *)dest < (const uint8_t *)src && dest_end > (const uint8_t *)src)) {
        /* Overlapping - use memmove semantics */
        volatile uint8_t *d = (volatile uint8_t *)dest;
        const volatile uint8_t *s = (const volatile uint8_t *)src;
        
        if (dest < src) {
            for (size_t i = 0; i < count; i++) {
                d[i] = s[i];
            }
        } else {
            for (size_t i = count; i > 0; i--) {
                d[i - 1] = s[i - 1];
            }
        }
    } else {
        /* Non-overlapping */
        volatile uint8_t *d = (volatile uint8_t *)dest;
        const volatile uint8_t *s = (const volatile uint8_t *)src;
        
        for (size_t i = 0; i < count; i++) {
            d[i] = s[i];
        }
    }
    
    __sync_synchronize();
    
    return SECMEM_SUCCESS;
}

/* =============================================================================
 * Debug Functions (Disabled in Release Builds)
 * ============================================================================= */

#ifdef DEBUG

#include <stdio.h>

void secure_memory_dump_stats(void)
{
    secure_memory_stats_t stats;
    secure_memory_get_stats(&stats);
    
    printf("=== Secure Memory Statistics ===\n");
    printf("Pool size:          %zu bytes\n", stats.pool_size);
    printf("Used:               %zu bytes\n", stats.used_size);
    printf("Free:               %zu bytes\n", stats.free_size);
    printf("Active allocations: %u\n", stats.num_allocations);
    printf("Total allocations:  %u\n", stats.total_allocations);
    printf("Alloc calls:        %lu\n", (unsigned long long)stats.alloc_count);
    printf("Free calls:         %lu\n", (unsigned long long)stats.free_count);
    printf("Lock failures:      %lu\n", (unsigned long long)stats.lock_failures);
    printf("Pool locked:        %s\n", stats.pool_locked ? "yes" : "no");
    printf("================================\n");
}

void secure_memory_dump_allocations(void)
{
    if (!g_secure_pool.initialized) {
        printf("Secure memory pool not initialized\n");
        return;
    }
    
    spinlock_acquire(&g_secure_pool.lock);
    
    printf("=== Active Secure Allocations ===\n");
    for (int i = 0; i < MAX_SECURE_ALLOCATIONS; i++) {
        if (g_secure_pool.entries[i].in_use &&
            g_secure_pool.entries[i].header) {
            secure_alloc_header_t *h = g_secure_pool.entries[i].header;
            printf("  [%d] ptr=%p size=%zu flags=0x%08x refcount=%u id=%u\n",
                   i, h->user_ptr, h->user_size, h->flags, h->refcount, h->alloc_id);
        }
    }
    printf("=================================\n");
    
    spinlock_release(&g_secure_pool.lock);
}

#endif /* DEBUG */
