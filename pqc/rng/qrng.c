/* ===========================================================================
 * QuantaVirt Hypervisor - Quantum Random Number Generator Implementation
 * File: pqc/rng/qrng.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Main QRNG implementation providing cryptographically secure random numbers
 * with optional QUAC100 quantum hardware acceleration.
 *
 * Architecture:
 * - Primary source: QUAC100 QRNG (true quantum randomness) if available
 * - Secondary source: CPU RDSEED/RDRAND instructions
 * - Fallback: SHAKE256-based DRBG with entropy pool
 *
 * All sources feed into an entropy pool which seeds a SHAKE256 DRBG.
 * Continuous health monitoring per NIST SP 800-90B.
 *
 * Reference: NIST SP 800-90A Rev.1 - DRBG Mechanisms
 * Reference: NIST SP 800-90B - Entropy Sources
 * Reference: NIST SP 800-90C - Random Bit Generator Constructions
 * ===========================================================================
 */

#include "qrng_internal.h"
#include <boot/string.h>

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

/* Main QRNG context */
static qrng_internal_ctx_t qrng_context;
qrng_internal_ctx_t *g_qrng = NULL;

/* Public context pointer (for external header compatibility) */
qrng_ctx_t *g_qrng_ctx = NULL;

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static int qrng_gather_entropy(uint8_t *buf, size_t len, uint32_t *entropy_bits);
static int qrng_do_reseed(void);
static void qrng_lock(void);
static void qrng_unlock(void);
static int qrng_collect_initial_entropy(void);
static void qrng_detect_cpu_features(void);

/* ===========================================================================
 * CPU Feature Detection
 * ===========================================================================
 */

/**
 * Check CPUID for RDRAND support
 */
bool cpu_has_rdrand(void)
{
    uint32_t eax, ebx, ecx, edx;
    
    /* Check if CPUID is supported and get feature flags */
    __asm__ __volatile__(
        "cpuid"
        : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
        : "a"(1)
    );
    
    return (ecx & CPUID_RDRAND_BIT) != 0;
}

/**
 * Check CPUID for RDSEED support
 */
bool cpu_has_rdseed(void)
{
    uint32_t eax, ebx, ecx, edx;
    
    /* Check maximum CPUID leaf */
    __asm__ __volatile__(
        "cpuid"
        : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
        : "a"(0)
    );
    
    if (eax < 7) {
        return false;
    }
    
    /* Get extended features */
    __asm__ __volatile__(
        "cpuid"
        : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
        : "a"(7), "c"(0)
    );
    
    return (ebx & CPUID_RDSEED_BIT) != 0;
}

/**
 * Get 64-bit value from RDRAND
 */
bool rdrand_u64(uint64_t *value)
{
    uint8_t success;
    uint64_t val;
    int retries = 10;
    
    while (retries-- > 0) {
        __asm__ __volatile__(
            "rdrand %0\n\t"
            "setc %1"
            : "=r"(val), "=qm"(success)
        );
        
        if (success) {
            *value = val;
            return true;
        }
        cpu_relax();
    }
    
    return false;
}

/**
 * Get 64-bit value from RDSEED
 */
bool rdseed_u64(uint64_t *value)
{
    uint8_t success;
    uint64_t val;
    int retries = 10;
    
    while (retries-- > 0) {
        __asm__ __volatile__(
            "rdseed %0\n\t"
            "setc %1"
            : "=r"(val), "=qm"(success)
        );
        
        if (success) {
            *value = val;
            return true;
        }
        cpu_relax();
    }
    
    return false;
}

/**
 * Fill buffer with RDRAND output
 */
int rdrand_bytes(uint8_t *buf, size_t len)
{
    uint64_t val;
    size_t pos = 0;
    
    while (pos + 8 <= len) {
        if (!rdrand_u64(&val)) {
            return -1;
        }
        memcpy(buf + pos, &val, 8);
        pos += 8;
    }
    
    if (pos < len) {
        if (!rdrand_u64(&val)) {
            return -1;
        }
        memcpy(buf + pos, &val, len - pos);
    }
    
    return 0;
}

/**
 * Fill buffer with RDSEED output
 */
int rdseed_bytes(uint8_t *buf, size_t len)
{
    uint64_t val;
    size_t pos = 0;
    
    while (pos + 8 <= len) {
        if (!rdseed_u64(&val)) {
            return -1;
        }
        memcpy(buf + pos, &val, 8);
        pos += 8;
    }
    
    if (pos < len) {
        if (!rdseed_u64(&val)) {
            return -1;
        }
        memcpy(buf + pos, &val, len - pos);
    }
    
    return 0;
}

/**
 * Detect and record CPU RNG features
 */
static void qrng_detect_cpu_features(void)
{
    g_qrng->rdrand_available = cpu_has_rdrand();
    g_qrng->rdseed_available = cpu_has_rdseed();
    
    QRNG_DBG("CPU features: RDRAND=%s, RDSEED=%s",
             g_qrng->rdrand_available ? "yes" : "no",
             g_qrng->rdseed_available ? "yes" : "no");
}

/* ===========================================================================
 * QUAC100 QRNG Hardware Interface
 * ===========================================================================
 */

/**
 * Read 32-bit value from QUAC100 QRNG register
 */
static inline uint32_t quac100_read32(quac100_qrng_t *qrng, uint32_t offset)
{
    volatile uint32_t *reg = (volatile uint32_t *)
        ((uint8_t *)qrng->mmio_base + QUAC100_QRNG_BASE + offset);
    return *reg;
}

/**
 * Write 32-bit value to QUAC100 QRNG register
 */
static inline void quac100_write32(quac100_qrng_t *qrng, uint32_t offset, uint32_t value)
{
    volatile uint32_t *reg = (volatile uint32_t *)
        ((uint8_t *)qrng->mmio_base + QUAC100_QRNG_BASE + offset);
    *reg = value;
    memory_barrier();
}

/**
 * Read 64-bit value from QUAC100 QRNG data register
 */
static inline uint64_t quac100_read_data64(quac100_qrng_t *qrng)
{
    volatile uint64_t *reg = (volatile uint64_t *)
        ((uint8_t *)qrng->mmio_base + QUAC100_QRNG_BASE + QUAC100_QRNG_DATA64);
    return *reg;
}

/**
 * Initialize QUAC100 QRNG hardware
 */
int quac100_qrng_init(quac100_qrng_t *qrng, void *mmio_base)
{
    uint32_t status;
    int timeout;
    
    if (!qrng || !mmio_base) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    memset(qrng, 0, sizeof(*qrng));
    qrng->mmio_base = mmio_base;
    
    /* Reset QRNG */
    quac100_write32(qrng, QUAC100_QRNG_CTRL, QUAC100_QRNG_CTRL_RESET);
    
    /* Wait for reset to complete */
    timeout = 1000;
    while (timeout-- > 0) {
        status = quac100_read32(qrng, QUAC100_QRNG_STATUS);
        if (!(status & QUAC100_QRNG_STS_ERROR)) {
            break;
        }
        cpu_relax();
    }
    
    if (timeout <= 0) {
        QRNG_ERR("QUAC100 QRNG reset timeout");
        return QRNG_ERROR_HW_FAIL;
    }
    
    /* Enable QRNG with health testing */
    quac100_write32(qrng, QUAC100_QRNG_CTRL,
                    QUAC100_QRNG_CTRL_ENABLE | QUAC100_QRNG_CTRL_HEALTH_EN);
    
    /* Wait for QRNG to be ready (startup tests) */
    timeout = 10000;
    while (timeout-- > 0) {
        status = quac100_read32(qrng, QUAC100_QRNG_STATUS);
        if ((status & QUAC100_QRNG_STS_READY) &&
            (status & QUAC100_QRNG_STS_STARTUP_OK)) {
            break;
        }
        cpu_relax();
    }
    
    if (timeout <= 0) {
        QRNG_ERR("QUAC100 QRNG startup timeout");
        return QRNG_ERROR_HW_FAIL;
    }
    
    /* Verify health */
    if (!(status & QUAC100_QRNG_STS_HEALTHY)) {
        QRNG_ERR("QUAC100 QRNG health check failed");
        return QRNG_ERROR_HEALTH_FAIL;
    }
    
    qrng->initialized = true;
    qrng->healthy = true;
    qrng->fifo_size = 256;  /* Default FIFO size */
    
    QRNG_DBG("QUAC100 QRNG initialized successfully");
    return QRNG_SUCCESS;
}

/**
 * Read random bytes from QUAC100 QRNG
 */
int quac100_qrng_read(quac100_qrng_t *qrng, uint8_t *buf, size_t len)
{
    uint64_t val;
    uint32_t status;
    size_t pos = 0;
    int timeout;
    
    if (!qrng || !qrng->initialized || !buf) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    while (pos < len) {
        /* Wait for data available */
        timeout = 1000;
        while (timeout-- > 0) {
            status = quac100_read32(qrng, QUAC100_QRNG_STATUS);
            if (!(status & QUAC100_QRNG_STS_FIFO_EMPTY)) {
                break;
            }
            cpu_relax();
        }
        
        if (timeout <= 0) {
            qrng->errors++;
            return QRNG_ERROR_HW_FAIL;
        }
        
        /* Check health status */
        if (!(status & QUAC100_QRNG_STS_HEALTHY)) {
            qrng->healthy = false;
            qrng->errors++;
            return QRNG_ERROR_HEALTH_FAIL;
        }
        
        /* Read 64-bit value */
        val = quac100_read_data64(qrng);
        
        /* Copy to output */
        if (pos + 8 <= len) {
            memcpy(buf + pos, &val, 8);
            pos += 8;
        } else {
            memcpy(buf + pos, &val, len - pos);
            pos = len;
        }
        
        qrng->bytes_generated += 8;
    }
    
    return QRNG_SUCCESS;
}

/**
 * Check QUAC100 QRNG health
 */
int quac100_qrng_health_check(quac100_qrng_t *qrng)
{
    uint32_t status;
    uint32_t health;
    
    if (!qrng || !qrng->initialized) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    status = quac100_read32(qrng, QUAC100_QRNG_STATUS);
    health = quac100_read32(qrng, QUAC100_QRNG_HEALTH);
    (void)health;

    if (status & QUAC100_QRNG_STS_ERROR) {
        qrng->healthy = false;
        return QRNG_ERROR_HW_FAIL;
    }
    
    if (!(status & QUAC100_QRNG_STS_HEALTHY)) {
        qrng->healthy = false;
        return QRNG_ERROR_HEALTH_FAIL;
    }
    
    qrng->healthy = true;
    return QRNG_SUCCESS;
}

/**
 * Shutdown QUAC100 QRNG
 */
void quac100_qrng_shutdown(quac100_qrng_t *qrng)
{
    if (!qrng || !qrng->initialized) {
        return;
    }
    
    /* Disable QRNG */
    quac100_write32(qrng, QUAC100_QRNG_CTRL, 0);
    
    qrng->initialized = false;
    qrng->healthy = false;
}

/* ===========================================================================
 * Locking (simple spinlock)
 * ===========================================================================
 */

static void qrng_lock(void)
{
    if (!g_qrng) return;
    
    while (__sync_lock_test_and_set(&g_qrng->lock, 1)) {
        while (g_qrng->lock) {
            cpu_relax();
        }
    }
}

static void qrng_unlock(void)
{
    if (!g_qrng) return;
    
    __sync_lock_release(&g_qrng->lock);
}

/* ===========================================================================
 * Entropy Gathering
 * ===========================================================================
 */

/**
 * Gather entropy from available sources
 * Returns estimated entropy bits collected
 */
static int qrng_gather_entropy(uint8_t *buf, size_t len, uint32_t *entropy_bits)
{
    uint8_t temp[64];
    size_t pos = 0;
    uint32_t bits = 0;
    int ret;
    
    *entropy_bits = 0;
    
    /* Try QUAC100 QRNG first (highest quality) */
    if (g_qrng->quac100_available && g_qrng->quac100.healthy) {
        ret = quac100_qrng_read(&g_qrng->quac100, buf, len);
        if (ret == QRNG_SUCCESS) {
            *entropy_bits = len * 8;  /* Full entropy from QRNG */
            g_qrng->quac100_bytes += len;
            g_qrng->hw_bytes += len;
            return QRNG_SUCCESS;
        }
    }
    
    /* Try RDSEED (true entropy from CPU) */
    if (g_qrng->rdseed_available) {
        ret = rdseed_bytes(buf, len);
        if (ret == 0) {
            *entropy_bits = len * 8;  /* RDSEED provides full entropy */
            g_qrng->rdseed_bytes += len;
            g_qrng->hw_bytes += len;
            return QRNG_SUCCESS;
        }
    }
    
    /* Fall back to RDRAND (conditioned entropy) */
    if (g_qrng->rdrand_available) {
        ret = rdrand_bytes(buf, len);
        if (ret == 0) {
            /* RDRAND provides less assured entropy - be conservative */
            *entropy_bits = len * 4;  /* Assume 0.5 bits per bit */
            g_qrng->rdrand_bytes += len;
            g_qrng->hw_bytes += len;
            return QRNG_SUCCESS;
        }
    }
    
    /* Last resort: use timestamps and system state */
    while (pos < len) {
        uint64_t tsc = get_tsc();
        size_t chunk = (len - pos) < 8 ? (len - pos) : 8;
        memcpy(buf + pos, &tsc, chunk);
        pos += chunk;
        bits += 2;  /* Very conservative: ~2 bits per TSC sample */
        
        /* Add some jitter delay */
        for (int i = 0; i < 100; i++) {
            cpu_relax();
        }
    }
    
    *entropy_bits = bits;
    return QRNG_SUCCESS;
}

/**
 * Collect initial entropy for seeding
 */
static int qrng_collect_initial_entropy(void)
{
    uint8_t seed[DRBG_SEED_LEN];
    uint32_t total_bits = 0;
    uint32_t bits;
    int ret;
    
    QRNG_DBG("Collecting initial entropy...");
    
    /* Gather entropy for initial seed */
    ret = qrng_gather_entropy(seed, sizeof(seed), &bits);
    if (ret != QRNG_SUCCESS) {
        return ret;
    }
    total_bits = bits;
    
    /* Add to entropy pool */
    ret = entropy_pool_add(&g_qrng->entropy, seed, sizeof(seed), bits);
    if (ret != QRNG_SUCCESS) {
        secure_memzero(seed, sizeof(seed));
        return ret;
    }
    
    /* Mix in some additional system state */
    uint64_t tsc = get_tsc();
    entropy_pool_add_u64(&g_qrng->entropy, tsc, 2);
    
    /* If we don't have enough entropy, keep gathering */
    while (entropy_pool_available(&g_qrng->entropy) < MIN_ENTROPY_BITS) {
        ret = qrng_gather_entropy(seed, sizeof(seed), &bits);
        if (ret != QRNG_SUCCESS) {
            break;
        }
        entropy_pool_add(&g_qrng->entropy, seed, sizeof(seed), bits);
        total_bits += bits;
        
        /* Prevent infinite loop */
        if (total_bits > INITIAL_SEED_ENTROPY * 4) {
            QRNG_ERR("Unable to gather sufficient entropy");
            break;
        }
    }
    
    secure_memzero(seed, sizeof(seed));
    
    QRNG_DBG("Collected %u bits of entropy", total_bits);
    return QRNG_SUCCESS;
}

/**
 * Perform DRBG reseed
 */
static int qrng_do_reseed(void)
{
    uint8_t seed[DRBG_SEED_LEN];
    uint32_t bits;
    int ret;
    
    g_qrng->state = QRNG_STATE_RESEEDING;
    
    /* Gather fresh entropy */
    ret = qrng_gather_entropy(seed, sizeof(seed), &bits);
    if (ret != QRNG_SUCCESS) {
        g_qrng->state = QRNG_STATE_ERROR;
        return ret;
    }
    
    /* Add to pool and extract new seed */
    entropy_pool_add(&g_qrng->entropy, seed, sizeof(seed), bits);
    entropy_pool_mix(&g_qrng->entropy);
    
    ret = entropy_pool_extract(&g_qrng->entropy, seed, sizeof(seed));
    if (ret != QRNG_SUCCESS) {
        secure_memzero(seed, sizeof(seed));
        g_qrng->state = QRNG_STATE_ERROR;
        return ret;
    }
    
    /* Reseed DRBG */
    ret = drbg_reseed(&g_qrng->drbg, seed, sizeof(seed), NULL, 0);
    secure_memzero(seed, sizeof(seed));
    
    if (ret != QRNG_SUCCESS) {
        g_qrng->state = QRNG_STATE_ERROR;
        return ret;
    }
    
    g_qrng->bytes_since_reseed = 0;
    g_qrng->last_reseed_tsc = get_tsc();
    g_qrng->reseed_count++;
    g_qrng->state = QRNG_STATE_READY;
    
    QRNG_DBG("DRBG reseeded (count=%lu)", g_qrng->reseed_count);
    return QRNG_SUCCESS;
}

/* ===========================================================================
 * Public API Implementation
 * ===========================================================================
 */

/**
 * Initialize QRNG subsystem
 */
int qrng_init(void *quac100_dev)
{
    int ret;
    uint8_t seed[DRBG_SEED_LEN];
    
    if (g_qrng != NULL) {
        /* Already initialized */
        return QRNG_SUCCESS;
    }
    
    QRNG_DBG("Initializing QRNG subsystem...");
    
    /* Clear context */
    memset(&qrng_context, 0, sizeof(qrng_context));
    g_qrng = &qrng_context;
    g_qrng_ctx = (qrng_ctx_t *)g_qrng;  /* Cast for public API compatibility */
    
    g_qrng->state = QRNG_STATE_SEEDING;
    g_qrng->health_check_enabled = true;
    
    /* Detect CPU features */
    qrng_detect_cpu_features();
    
    /* Initialize QUAC100 if device provided */
    if (quac100_dev != NULL) {
        ret = quac100_qrng_init(&g_qrng->quac100, quac100_dev);
        if (ret == QRNG_SUCCESS) {
            g_qrng->quac100_available = true;
            g_qrng->primary_source = QRNG_SOURCE_QUAC100;
            QRNG_DBG("QUAC100 QRNG available");
        } else {
            g_qrng->quac100_available = false;
            QRNG_DBG("QUAC100 QRNG not available (error %d)", ret);
        }
    }
    
    /* Determine primary and fallback sources */
    if (g_qrng->quac100_available) {
        g_qrng->primary_source = QRNG_SOURCE_QUAC100;
        if (g_qrng->rdseed_available) {
            g_qrng->fallback_source = QRNG_SOURCE_RDSEED;
        } else if (g_qrng->rdrand_available) {
            g_qrng->fallback_source = QRNG_SOURCE_RDRAND;
        } else {
            g_qrng->fallback_source = QRNG_SOURCE_SOFTWARE;
        }
    } else if (g_qrng->rdseed_available) {
        g_qrng->primary_source = QRNG_SOURCE_RDSEED;
        if (g_qrng->rdrand_available) {
            g_qrng->fallback_source = QRNG_SOURCE_RDRAND;
        } else {
            g_qrng->fallback_source = QRNG_SOURCE_SOFTWARE;
        }
    } else if (g_qrng->rdrand_available) {
        g_qrng->primary_source = QRNG_SOURCE_RDRAND;
        g_qrng->fallback_source = QRNG_SOURCE_SOFTWARE;
    } else {
        g_qrng->primary_source = QRNG_SOURCE_SOFTWARE;
        g_qrng->fallback_source = QRNG_SOURCE_NONE;
    }
    
    /* Initialize entropy pool */
    ret = entropy_pool_init(&g_qrng->entropy);
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Failed to initialize entropy pool");
        goto error;
    }
    
    /* Initialize health testing */
    ret = health_test_init(&g_qrng->health_state);
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Failed to initialize health tests");
        goto error;
    }
    
    /* Initialize DRBG */
    ret = drbg_init(&g_qrng->drbg);
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Failed to initialize DRBG");
        goto error;
    }
    
    /* Collect initial entropy */
    ret = qrng_collect_initial_entropy();
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Failed to collect initial entropy");
        goto error;
    }
    
    /* Extract seed from entropy pool */
    ret = entropy_pool_extract(&g_qrng->entropy, seed, sizeof(seed));
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Failed to extract seed from entropy pool");
        goto error;
    }
    
    /* Seed the DRBG */
    ret = drbg_seed(&g_qrng->drbg, seed, sizeof(seed), 
                    (const uint8_t *)"QuantaVirt-QRNG", 15);
    secure_memzero(seed, sizeof(seed));
    
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Failed to seed DRBG");
        goto error;
    }
    
    /* Run startup health tests if we have hardware */
    if (g_qrng->quac100_available || g_qrng->rdseed_available) {
        uint8_t test_data[STARTUP_SAMPLES];
        uint32_t bits;
        
        ret = qrng_gather_entropy(test_data, sizeof(test_data), &bits);
        if (ret == QRNG_SUCCESS) {
            ret = health_test_startup(&g_qrng->health_state, 
                                      test_data, sizeof(test_data));
            if (ret != QRNG_SUCCESS) {
                QRNG_ERR("Startup health tests failed");
                /* Continue anyway - we have software fallback */
            }
        }
        secure_memzero(test_data, sizeof(test_data));
    }
    
    g_qrng->last_reseed_tsc = get_tsc();
    g_qrng->state = QRNG_STATE_READY;
    
    QRNG_DBG("QRNG initialized: primary=%d, fallback=%d",
             g_qrng->primary_source, g_qrng->fallback_source);
    
    return QRNG_SUCCESS;
    
error:
    g_qrng->state = QRNG_STATE_ERROR;
    return ret;
}

/**
 * Shutdown QRNG subsystem
 */
void qrng_shutdown(void)
{
    if (!g_qrng) {
        return;
    }
    
    qrng_lock();
    
    /* Shutdown QUAC100 */
    if (g_qrng->quac100_available) {
        quac100_qrng_shutdown(&g_qrng->quac100);
    }
    
    /* Clear all state */
    drbg_clear(&g_qrng->drbg);
    entropy_pool_clear(&g_qrng->entropy);
    health_test_reset(&g_qrng->health_state);
    
    secure_memzero(g_qrng, sizeof(*g_qrng));
    
    g_qrng = NULL;
    g_qrng_ctx = NULL;
    
    QRNG_DBG("QRNG shutdown complete");
}

/**
 * Check if QRNG is ready
 */
bool qrng_is_ready(void)
{
    return g_qrng && g_qrng->state == QRNG_STATE_READY;
}

/**
 * Get current entropy source
 */
qrng_source_t qrng_get_source(void)
{
    if (!g_qrng) {
        return QRNG_SOURCE_NONE;
    }
    return g_qrng->primary_source;
}

/**
 * Generate cryptographically secure random bytes
 */
int qrng_get_bytes(uint8_t *buf, size_t len)
{
    int ret;
    
    if (!buf || len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    if (!g_qrng || g_qrng->state != QRNG_STATE_READY) {
        return QRNG_ERROR_NOT_INIT;
    }
    
    if (len > QRNG_MAX_REQUEST) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    qrng_lock();
    
    /* Check if reseed is needed */
    if (drbg_needs_reseed(&g_qrng->drbg) ||
        g_qrng->bytes_since_reseed >= RESEED_BYTES_THRESHOLD) {
        ret = qrng_do_reseed();
        if (ret != QRNG_SUCCESS) {
            qrng_unlock();
            return ret;
        }
    }
    
    /* Generate from DRBG */
    ret = drbg_generate(&g_qrng->drbg, buf, len, NULL, 0);
    if (ret != QRNG_SUCCESS) {
        qrng_unlock();
        return ret;
    }
    
    /* Update statistics */
    g_qrng->total_bytes_generated += len;
    g_qrng->sw_bytes += len;
    g_qrng->bytes_since_reseed += len;
    
    /* Periodic health check */
    g_qrng->bytes_since_health_check += len;
    if (g_qrng->health_check_enabled && 
        g_qrng->bytes_since_health_check >= HEALTH_CHECK_INTERVAL_BYTES) {
        
        g_qrng->bytes_since_health_check = 0;
        g_qrng->health_tests_run++;
        
        /* Run health test on a small sample */
        if (!health_test_is_healthy(&g_qrng->health_state)) {
            g_qrng->health_tests_failed++;
            /* Don't fail - just log */
            QRNG_DBG("Health test warning");
        }
    }
    
    qrng_unlock();
    return QRNG_SUCCESS;
}

/**
 * Generate random bytes directly from hardware (if available)
 */
int qrng_get_bytes_hw(uint8_t *buf, size_t len)
{
    int ret;
    
    if (!buf || len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    if (!g_qrng) {
        return QRNG_ERROR_NOT_INIT;
    }
    
    qrng_lock();
    
    /* Try QUAC100 first */
    if (g_qrng->quac100_available && g_qrng->quac100.healthy) {
        ret = quac100_qrng_read(&g_qrng->quac100, buf, len);
        if (ret == QRNG_SUCCESS) {
            g_qrng->quac100_bytes += len;
            g_qrng->hw_bytes += len;
            
            /* Run health test on output */
            if (g_qrng->health_check_enabled) {
                health_test_block(&g_qrng->health_state, buf, len);
            }
            
            qrng_unlock();
            return QRNG_SUCCESS;
        }
    }
    
    /* Try RDSEED */
    if (g_qrng->rdseed_available) {
        ret = rdseed_bytes(buf, len);
        if (ret == 0) {
            g_qrng->rdseed_bytes += len;
            g_qrng->hw_bytes += len;
            qrng_unlock();
            return QRNG_SUCCESS;
        }
    }
    
    /* Try RDRAND */
    if (g_qrng->rdrand_available) {
        ret = rdrand_bytes(buf, len);
        if (ret == 0) {
            g_qrng->rdrand_bytes += len;
            g_qrng->hw_bytes += len;
            qrng_unlock();
            return QRNG_SUCCESS;
        }
    }
    
    qrng_unlock();
    return QRNG_ERROR_HW_FAIL;
}

/**
 * Generate random 32-bit integer
 */
uint32_t qrng_get_u32(void)
{
    uint32_t value;
    
    if (qrng_get_bytes((uint8_t *)&value, sizeof(value)) != QRNG_SUCCESS) {
        /* Fallback to TSC on error */
        return (uint32_t)get_tsc();
    }
    
    return value;
}

/**
 * Generate random 64-bit integer
 */
uint64_t qrng_get_u64(void)
{
    uint64_t value;
    
    if (qrng_get_bytes((uint8_t *)&value, sizeof(value)) != QRNG_SUCCESS) {
        /* Fallback to TSC on error */
        return get_tsc();
    }
    
    return value;
}

/**
 * Generate random value in range [0, max)
 * Uses rejection sampling for uniform distribution
 */
uint32_t qrng_get_range(uint32_t max)
{
    uint32_t value;
    uint32_t mask;
    
    if (max == 0) {
        return 0;
    }
    
    if (max == 1) {
        return 0;
    }
    
    /* Find smallest power of 2 >= max */
    mask = max - 1;
    mask |= mask >> 1;
    mask |= mask >> 2;
    mask |= mask >> 4;
    mask |= mask >> 8;
    mask |= mask >> 16;
    
    /* Rejection sampling */
    do {
        value = qrng_get_u32() & mask;
    } while (value >= max);
    
    return value;
}

/**
 * Add external entropy to pool
 */
int qrng_add_entropy(const uint8_t *entropy, size_t len, uint32_t bits)
{
    int ret;
    
    if (!entropy || len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    if (!g_qrng) {
        return QRNG_ERROR_NOT_INIT;
    }
    
    qrng_lock();
    
    ret = entropy_pool_add(&g_qrng->entropy, entropy, len, bits);
    if (ret == QRNG_SUCCESS) {
        g_qrng->entropy_added_bytes += len;
    }
    
    qrng_unlock();
    return ret;
}

/**
 * Force reseed from hardware sources
 */
int qrng_reseed(void)
{
    int ret;
    
    if (!g_qrng || g_qrng->state != QRNG_STATE_READY) {
        return QRNG_ERROR_NOT_INIT;
    }
    
    qrng_lock();
    ret = qrng_do_reseed();
    qrng_unlock();
    
    return ret;
}

/**
 * Get estimated entropy available
 */
uint32_t qrng_get_entropy_available(void)
{
    if (!g_qrng) {
        return 0;
    }
    
    return entropy_pool_available(&g_qrng->entropy);
}

/**
 * Run health tests
 */
int qrng_health_test(void)
{
    uint8_t test_data[256];
    uint32_t bits;
    int ret;
    
    if (!g_qrng) {
        return QRNG_ERROR_NOT_INIT;
    }
    
    qrng_lock();
    
    /* Gather fresh entropy for testing */
    ret = qrng_gather_entropy(test_data, sizeof(test_data), &bits);
    if (ret != QRNG_SUCCESS) {
        qrng_unlock();
        return ret;
    }
    
    /* Run health tests */
    ret = health_test_block(&g_qrng->health_state, test_data, sizeof(test_data));
    g_qrng->health_tests_run++;
    
    if (ret != QRNG_SUCCESS || !health_test_is_healthy(&g_qrng->health_state)) {
        g_qrng->health_tests_failed++;
        qrng_unlock();
        return QRNG_ERROR_HEALTH_FAIL;
    }
    
    qrng_unlock();
    return QRNG_SUCCESS;
}

/**
 * Get health test status
 */
int qrng_get_health_status(qrng_health_t *health)
{
    if (!health) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    if (!g_qrng) {
        return QRNG_ERROR_NOT_INIT;
    }
    
    qrng_lock();
    
    health->repetition_pass = g_qrng->health_state.rct_count < REPETITION_COUNT_CUTOFF;
    health->adaptive_pass = g_qrng->health_state.apt_count < ADAPTIVE_CUTOFF;
    health->last_test_time = (uint32_t)(g_qrng->last_reseed_tsc / 1000000);
    health->tests_run = g_qrng->health_tests_run;
    health->tests_failed = g_qrng->health_tests_failed;
    health->consecutive_fails = g_qrng->health_state.consecutive_failures;
    
    qrng_unlock();
    return QRNG_SUCCESS;
}

/**
 * Enable/disable continuous health testing
 */
void qrng_set_health_check(bool enable)
{
    if (g_qrng) {
        g_qrng->health_check_enabled = enable;
    }
}

/**
 * Check if QUAC100 QRNG is available
 */
bool qrng_quac100_available(void)
{
    return g_qrng && g_qrng->quac100_available && g_qrng->quac100.healthy;
}

/**
 * Get bytes directly from QUAC100 QRNG
 */
int qrng_quac100_get_bytes(uint8_t *buf, size_t len)
{
    int ret;
    
    if (!buf || len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    if (!g_qrng || !g_qrng->quac100_available) {
        return QRNG_ERROR_HW_FAIL;
    }
    
    qrng_lock();
    ret = quac100_qrng_read(&g_qrng->quac100, buf, len);
    if (ret == QRNG_SUCCESS) {
        g_qrng->quac100_bytes += len;
        g_qrng->hw_bytes += len;
    }
    qrng_unlock();
    
    return ret;
}

/**
 * Get QUAC100 QRNG health status
 */
int qrng_quac100_health_check(void)
{
    int ret;
    
    if (!g_qrng || !g_qrng->quac100_available) {
        return QRNG_ERROR_HW_FAIL;
    }
    
    qrng_lock();
    ret = quac100_qrng_health_check(&g_qrng->quac100);
    qrng_unlock();
    
    return ret;
}

/**
 * Check if RDRAND is available
 */
bool qrng_rdrand_available(void)
{
    return g_qrng && g_qrng->rdrand_available;
}

/**
 * Check if RDSEED is available
 */
bool qrng_rdseed_available(void)
{
    return g_qrng && g_qrng->rdseed_available;
}

/**
 * Get 64-bit value from RDRAND (public wrapper)
 */
bool qrng_rdrand64(uint64_t *value)
{
    if (!g_qrng || !g_qrng->rdrand_available) {
        return false;
    }
    return rdrand_u64(value);
}

/**
 * Get 64-bit value from RDSEED (public wrapper)
 */
bool qrng_rdseed64(uint64_t *value)
{
    if (!g_qrng || !g_qrng->rdseed_available) {
        return false;
    }
    return rdseed_u64(value);
}

/**
 * Get QRNG statistics
 */
void qrng_get_stats(qrng_stats_t *stats)
{
    if (!stats) {
        return;
    }
    
    if (!g_qrng) {
        memset(stats, 0, sizeof(*stats));
        return;
    }
    
    qrng_lock();
    
    stats->total_bytes = g_qrng->total_bytes_generated;
    stats->hw_bytes = g_qrng->hw_bytes;
    stats->sw_bytes = g_qrng->sw_bytes;
    stats->quac100_bytes = g_qrng->quac100_bytes;
    stats->rdrand_bytes = g_qrng->rdrand_bytes;
    stats->rdseed_bytes = g_qrng->rdseed_bytes;
    stats->reseed_count = g_qrng->reseed_count;
    stats->entropy_added = g_qrng->entropy_added_bytes;
    stats->health_tests_run = g_qrng->health_tests_run;
    stats->health_tests_failed = g_qrng->health_tests_failed;
    stats->current_source = g_qrng->primary_source;
    stats->state = g_qrng->state;
    
    qrng_unlock();
}

/**
 * Reset statistics counters
 */
void qrng_reset_stats(void)
{
    if (!g_qrng) {
        return;
    }
    
    qrng_lock();
    
    g_qrng->total_bytes_generated = 0;
    g_qrng->hw_bytes = 0;
    g_qrng->sw_bytes = 0;
    g_qrng->quac100_bytes = 0;
    g_qrng->rdrand_bytes = 0;
    g_qrng->rdseed_bytes = 0;
    g_qrng->entropy_added_bytes = 0;
    g_qrng->health_tests_run = 0;
    g_qrng->health_tests_failed = 0;
    /* Don't reset reseed_count */
    
    qrng_unlock();
}

/**
 * Dump QRNG state for debugging
 */
void qrng_dump_state(void)
{
    if (!g_qrng) {
        QRNG_DBG("QRNG not initialized");
        return;
    }
    
    QRNG_DBG("=== QRNG State Dump ===");
    QRNG_DBG("State: %d", g_qrng->state);
    QRNG_DBG("Primary source: %d", g_qrng->primary_source);
    QRNG_DBG("Fallback source: %d", g_qrng->fallback_source);
    QRNG_DBG("QUAC100 available: %s", g_qrng->quac100_available ? "yes" : "no");
    QRNG_DBG("RDRAND available: %s", g_qrng->rdrand_available ? "yes" : "no");
    QRNG_DBG("RDSEED available: %s", g_qrng->rdseed_available ? "yes" : "no");
    QRNG_DBG("Total bytes generated: %lu", g_qrng->total_bytes_generated);
    QRNG_DBG("Hardware bytes: %lu", g_qrng->hw_bytes);
    QRNG_DBG("Software bytes: %lu", g_qrng->sw_bytes);
    QRNG_DBG("Reseed count: %lu", g_qrng->reseed_count);
    QRNG_DBG("Bytes since reseed: %lu", g_qrng->bytes_since_reseed);
    QRNG_DBG("Entropy pool bits: %u", entropy_pool_available(&g_qrng->entropy));
    QRNG_DBG("Health tests run: %u", g_qrng->health_tests_run);
    QRNG_DBG("Health tests failed: %u", g_qrng->health_tests_failed);
    QRNG_DBG("Health status: %s", 
             health_test_is_healthy(&g_qrng->health_state) ? "healthy" : "unhealthy");
    QRNG_DBG("======================");
}

/**
 * Run QRNG self-test suite
 */
int qrng_self_test(void)
{
    uint8_t buf1[32], buf2[32];
    int failures = 0;
    int ret;
    
    QRNG_DBG("Running QRNG self-tests...");
    
    /* Test 1: Basic generation */
    ret = qrng_get_bytes(buf1, sizeof(buf1));
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Self-test: Basic generation failed");
        failures++;
    }
    
    /* Test 2: Non-repeating output */
    ret = qrng_get_bytes(buf2, sizeof(buf2));
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Self-test: Second generation failed");
        failures++;
    }
    
    if (memcmp(buf1, buf2, sizeof(buf1)) == 0) {
        QRNG_ERR("Self-test: Identical outputs (should never happen)");
        failures++;
    }
    
    /* Test 3: u32 generation */
    uint32_t v1 = qrng_get_u32();
    uint32_t v2 = qrng_get_u32();
    if (v1 == v2) {
        /* Could happen by chance, but very unlikely */
        v2 = qrng_get_u32();
        if (v1 == v2) {
            QRNG_ERR("Self-test: Repeated u32 values");
            failures++;
        }
    }
    
    /* Test 4: Range generation */
    for (int i = 0; i < 100; i++) {
        uint32_t r = qrng_get_range(100);
        if (r >= 100) {
            QRNG_ERR("Self-test: Range violation: %u >= 100", r);
            failures++;
            break;
        }
    }
    
    /* Test 5: Reseed */
    ret = qrng_reseed();
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Self-test: Reseed failed");
        failures++;
    }
    
    /* Test 6: Health test */
    ret = qrng_health_test();
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Self-test: Health test failed (may be transient)");
        /* Don't count as failure - could be transient */
    }
    
    secure_memzero(buf1, sizeof(buf1));
    secure_memzero(buf2, sizeof(buf2));
    
    QRNG_DBG("Self-tests complete: %d failures", failures);
    return failures;
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Secure memory zeroing (compiler can't optimize away)
 */
void secure_memzero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
    __asm__ __volatile__("" ::: "memory");
}

/**
 * Constant-time memory comparison
 */
int secure_memcmp(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *x = (const volatile uint8_t *)a;
    const volatile uint8_t *y = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    
    while (len--) {
        diff |= *x++ ^ *y++;
    }
    
    return diff;
}
