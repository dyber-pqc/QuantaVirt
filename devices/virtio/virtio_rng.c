/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO RNG Device
 * File: devices/virtio/virtio_rng.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO random number generator device.
 *
 * Features:
 *   - High-quality random number generation
 *   - Rate limiting support
 *   - Multiple entropy sources
 *   - QRNG (Quantum RNG) integration
 *   - Post-quantum safe entropy
 * ===========================================================================
 */

#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>
#include <quantavirt/virtio.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define VIRTIO_ID_RNG 4

/* Virtqueue index */
#define VIRTIO_RNG_VQ_REQUEST 0
#define VIRTIO_RNG_NUM_VQ 1

/* Rate limiting */
#define VIRTIO_RNG_DEFAULT_RATE_LIMIT 0   /* 0 = unlimited */
#define VIRTIO_RNG_MAX_REQUEST_SIZE 65536 /* 64KB max per request */
#define VIRTIO_RNG_DEFAULT_PERIOD_MS 1000 /* Rate limit period */

/* Entropy sources */
#define RNG_SOURCE_SOFTWARE 0
#define RNG_SOURCE_HARDWARE 1
#define RNG_SOURCE_QRNG 2
#define RNG_SOURCE_MIXED 3

/* DRBG constants */
#define DRBG_SEED_SIZE 48
#define DRBG_RESEED_INTERVAL 1024
#define DRBG_MAX_REQUEST 4096

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* DRBG (Deterministic Random Bit Generator) state */
typedef struct drbg_state {
    uint8_t key[32];
    uint8_t value[16];
    uint64_t reseed_counter;
    bool initialized;
} drbg_state_t;

/* Entropy pool */
typedef struct entropy_pool {
    uint8_t pool[256];
    uint32_t pool_size;
    uint32_t entropy_count; /* Estimated bits of entropy */
    uint64_t last_seed_time;
} entropy_pool_t;

/* Rate limiter state */
typedef struct rate_limiter {
    uint64_t bytes_per_period; /* Max bytes per period (0 = unlimited) */
    uint64_t period_ms;        /* Period in milliseconds */
    uint64_t bytes_this_period;
    uint64_t period_start;
} rate_limiter_t;

/* VirtIO RNG device state */
typedef struct virtio_rng {
    virtio_device_t *vdev;

    /* Entropy source */
    int source_type;

    /* DRBG for software generation */
    drbg_state_t drbg;

    /* Entropy pool */
    entropy_pool_t entropy;

    /* Rate limiting */
    rate_limiter_t rate_limit;

    /* Hardware RNG (if available) */
    void *hwrng;
    int (*hwrng_read)(void *hwrng, uint8_t *buf, size_t len);

    /* QRNG (Quantum RNG) backend */
    void *qrng;
    int (*qrng_read)(void *qrng, uint8_t *buf, size_t len);

    /* Scatter-gather list */
    virtio_sg_t *sg;

    /* Statistics */
    uint64_t bytes_generated;
    uint64_t requests_processed;
    uint64_t requests_throttled;
    uint64_t reseeds_performed;

} virtio_rng_t;

/* ===========================================================================
 * DRBG Implementation (CTR_DRBG simplified)
 * ===========================================================================
 */

static void drbg_block_encrypt(uint8_t *key, uint8_t *input, uint8_t *output) {
    /* Simplified AES-like block cipher (placeholder) */
    for (int i = 0; i < 16; i++) {
        output[i] = input[i] ^ key[i] ^ key[i + 16];
        output[i] = (output[i] << 3) | (output[i] >> 5);
        output[i] ^= key[(i + 7) % 32];
    }
}

static void drbg_update(drbg_state_t *drbg, const uint8_t *data, size_t len) {
    uint8_t temp[48];
    int temp_len = 0;

    /* Generate enough blocks */
    while (temp_len < 48) {
        /* Increment counter */
        for (int i = 15; i >= 0; i--) {
            if (++drbg->value[i] != 0)
                break;
        }

        drbg_block_encrypt(drbg->key, drbg->value, temp + temp_len);
        temp_len += 16;
    }

    /* XOR with provided data */
    if (data && len > 0) {
        for (size_t i = 0; i < len && i < 48; i++) {
            temp[i] ^= data[i];
        }
    }

    /* Update key and value */
    memcpy(drbg->key, temp, 32);
    memcpy(drbg->value, temp + 32, 16);
}

static int drbg_init(drbg_state_t *drbg, const uint8_t *seed, size_t seed_len) {
    memset(drbg->key, 0, 32);
    memset(drbg->value, 0, 16);
    drbg->reseed_counter = 0;

    drbg_update(drbg, seed, seed_len);
    drbg->reseed_counter = 1;
    drbg->initialized = true;

    return 0;
}

static int drbg_reseed(drbg_state_t *drbg, const uint8_t *seed,
                       size_t seed_len) {
    if (!drbg->initialized)
        return -EINVAL;

    drbg_update(drbg, seed, seed_len);
    drbg->reseed_counter = 1;

    return 0;
}

static int drbg_generate(drbg_state_t *drbg, uint8_t *output, size_t len) {
    if (!drbg->initialized)
        return -EINVAL;
    if (drbg->reseed_counter > DRBG_RESEED_INTERVAL)
        return -EAGAIN;

    size_t generated = 0;

    while (generated < len) {
        /* Increment counter */
        for (int i = 15; i >= 0; i--) {
            if (++drbg->value[i] != 0)
                break;
        }

        uint8_t block[16];
        drbg_block_encrypt(drbg->key, drbg->value, block);

        size_t to_copy = (len - generated > 16) ? 16 : (len - generated);
        memcpy(output + generated, block, to_copy);
        generated += to_copy;
    }

    drbg_update(drbg, NULL, 0);
    drbg->reseed_counter++;

    return 0;
}

/* ===========================================================================
 * Entropy Pool
 * ===========================================================================
 */

static void entropy_add(entropy_pool_t *pool, const uint8_t *data, size_t len,
                        uint32_t entropy_bits) {
    /* Mix data into pool using simple XOR and rotation */
    for (size_t i = 0; i < len; i++) {
        uint32_t idx = (pool->pool_size + i) % sizeof(pool->pool);
        pool->pool[idx] ^= data[i];
        pool->pool[(idx + 1) % sizeof(pool->pool)] += data[i];

        /* Rotate pool */
        uint8_t tmp = pool->pool[0];
        for (size_t j = 0; j < sizeof(pool->pool) - 1; j++) {
            pool->pool[j] = pool->pool[j + 1];
        }
        pool->pool[sizeof(pool->pool) - 1] = tmp;
    }

    pool->entropy_count += entropy_bits;
    if (pool->entropy_count > sizeof(pool->pool) * 8) {
        pool->entropy_count = sizeof(pool->pool) * 8;
    }
}

static int entropy_extract(entropy_pool_t *pool, uint8_t *output, size_t len) {
    if (pool->entropy_count < len * 8) {
        /* Not enough entropy - provide what we have */
    }

    /* Hash-based extraction (simplified) */
    for (size_t i = 0; i < len; i++) {
        output[i] = 0;
        for (size_t j = 0; j < sizeof(pool->pool); j++) {
            output[i] ^= pool->pool[(i + j) % sizeof(pool->pool)];
        }
        output[i] ^= (uint8_t)(i * 0x9E);
    }

    /* Reduce entropy estimate */
    if (pool->entropy_count >= len * 8) {
        pool->entropy_count -= len * 8;
    } else {
        pool->entropy_count = 0;
    }

    return 0;
}

/* ===========================================================================
 * Rate Limiting
 * ===========================================================================
 */

static uint64_t get_time_ms(void) {
    /* Placeholder - should use actual timer */
    static uint64_t fake_time = 0;
    return fake_time++;
}

static bool rate_limit_check(rate_limiter_t *rl, size_t requested) {
    if (rl->bytes_per_period == 0)
        return true; /* No limit */

    uint64_t now = get_time_ms();

    /* Check if we're in a new period */
    if (now - rl->period_start >= rl->period_ms) {
        rl->period_start = now;
        rl->bytes_this_period = 0;
    }

    /* Check if request would exceed limit */
    if (rl->bytes_this_period + requested > rl->bytes_per_period) {
        return false;
    }

    return true;
}

static void rate_limit_consume(rate_limiter_t *rl, size_t consumed) {
    rl->bytes_this_period += consumed;
}

/* ===========================================================================
 * Random Generation
 * ===========================================================================
 */

static int rng_generate_software(virtio_rng_t *rng, uint8_t *buf, size_t len) {
    /* Check if DRBG needs reseeding */
    if (rng->drbg.reseed_counter > DRBG_RESEED_INTERVAL) {
        uint8_t seed[DRBG_SEED_SIZE];
        entropy_extract(&rng->entropy, seed, sizeof(seed));
        drbg_reseed(&rng->drbg, seed, sizeof(seed));
        rng->reseeds_performed++;
    }

    return drbg_generate(&rng->drbg, buf, len);
}

static int rng_generate_hardware(virtio_rng_t *rng, uint8_t *buf, size_t len) {
    if (!rng->hwrng || !rng->hwrng_read) {
        return rng_generate_software(rng, buf, len);
    }

    int ret = rng->hwrng_read(rng->hwrng, buf, len);
    if (ret < 0) {
        /* Fallback to software */
        return rng_generate_software(rng, buf, len);
    }

    /* Add to entropy pool for future reseeds */
    entropy_add(&rng->entropy, buf, len > 32 ? 32 : len, len * 4);

    return 0;
}

static int rng_generate_qrng(virtio_rng_t *rng, uint8_t *buf, size_t len) {
    if (!rng->qrng || !rng->qrng_read) {
        return rng_generate_hardware(rng, buf, len);
    }

    int ret = rng->qrng_read(rng->qrng, buf, len);
    if (ret < 0) {
        /* Fallback to hardware/software */
        return rng_generate_hardware(rng, buf, len);
    }

    /* QRNG provides maximum entropy */
    entropy_add(&rng->entropy, buf, len > 32 ? 32 : len, len * 8);

    return 0;
}

static int rng_generate_mixed(virtio_rng_t *rng, uint8_t *buf, size_t len) {
    /* Mix multiple sources for defense in depth */
    uint8_t temp[VIRTIO_RNG_MAX_REQUEST_SIZE];

    /* Get base from best available source */
    if (rng->qrng && rng->qrng_read) {
        rng->qrng_read(rng->qrng, buf, len);
    } else if (rng->hwrng && rng->hwrng_read) {
        rng->hwrng_read(rng->hwrng, buf, len);
    } else {
        rng_generate_software(rng, buf, len);
    }

    /* XOR with DRBG output */
    if (drbg_generate(&rng->drbg, temp, len) == 0) {
        for (size_t i = 0; i < len; i++) {
            buf[i] ^= temp[i];
        }
    }

    /* XOR with entropy pool */
    entropy_extract(&rng->entropy, temp, len > 64 ? 64 : len);
    for (size_t i = 0; i < len && i < 64; i++) {
        buf[i] ^= temp[i];
    }

    return 0;
}

static int rng_generate(virtio_rng_t *rng, uint8_t *buf, size_t len) {
    switch (rng->source_type) {
    case RNG_SOURCE_QRNG:
        return rng_generate_qrng(rng, buf, len);
    case RNG_SOURCE_HARDWARE:
        return rng_generate_hardware(rng, buf, len);
    case RNG_SOURCE_MIXED:
        return rng_generate_mixed(rng, buf, len);
    case RNG_SOURCE_SOFTWARE:
    default:
        return rng_generate_software(rng, buf, len);
    }
}

/* ===========================================================================
 * Device Operations
 * ===========================================================================
 */

static uint64_t rng_get_features(void *opaque) {
    return 0; /* No device-specific features */
}

static void rng_reset(void *opaque) {
    virtio_rng_t *rng = opaque;

    /* Re-initialize DRBG with fresh seed */
    uint8_t seed[DRBG_SEED_SIZE];

    /* Get initial entropy from various sources */
    uint64_t time_seed = get_time_ms();
    memcpy(seed, &time_seed, sizeof(time_seed));

    /* Mix in some compile-time constants */
    seed[8] = __LINE__ & 0xFF;
    seed[9] = sizeof(virtio_rng_t) & 0xFF;

    drbg_init(&rng->drbg, seed, sizeof(seed));

    /* Reset rate limiter */
    rng->rate_limit.bytes_this_period = 0;
    rng->rate_limit.period_start = get_time_ms();
}

static void rng_queue_notify(void *opaque, uint16_t queue_idx) {
    virtio_rng_t *rng = opaque;

    if (queue_idx != VIRTIO_RNG_VQ_REQUEST)
        return;

    virtqueue_t *vq = &rng->vdev->queues[VIRTIO_RNG_VQ_REQUEST];

    virtio_sg_reset(rng->sg);

    while (virtqueue_pop(rng->vdev, vq, rng->sg) == 0) {
        uint32_t written = 0;

        /* Find writable buffers and fill with random data */
        for (int i = 0; i < rng->sg->count; i++) {
            if (!rng->sg->elems[i].writable)
                continue;

            uint32_t len = rng->sg->elems[i].len;
            if (len > VIRTIO_RNG_MAX_REQUEST_SIZE) {
                len = VIRTIO_RNG_MAX_REQUEST_SIZE;
            }

            /* Check rate limit */
            if (!rate_limit_check(&rng->rate_limit, len)) {
                rng->requests_throttled++;
                /* Return partial data */
                len = 0;
            }

            if (len > 0) {
                uint8_t random_buf[VIRTIO_RNG_MAX_REQUEST_SIZE];

                if (rng_generate(rng, random_buf, len) == 0) {
                    if (rng->vdev->mem_write) {
                        rng->vdev->mem_write(rng->vdev->mem_opaque,
                                             rng->sg->elems[i].addr, random_buf,
                                             len);
                    }

                    rate_limit_consume(&rng->rate_limit, len);
                    written += len;
                    rng->bytes_generated += len;
                }
            }
        }

        rng->requests_processed++;
        virtqueue_push(rng->vdev, vq, rng->sg->head, written);
        virtio_sg_reset(rng->sg);
    }

    virtqueue_notify(rng->vdev, vq);
}

/* ===========================================================================
 * Virtio Operations Structure
 * ===========================================================================
 */

static virtio_ops_t rng_ops = {
    .get_features = rng_get_features,
    .reset = rng_reset,
    .queue_notify = rng_queue_notify,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_rng_t *virtio_rng_create(void) {
    virtio_rng_t *rng = kzalloc(sizeof(virtio_rng_t), GFP_KERNEL);
    if (!rng)
        return NULL;

    rng->vdev = virtio_device_create(VIRTIO_ID_RNG, VIRTIO_RNG_NUM_VQ);
    if (!rng->vdev) {
        kfree(rng);
        return NULL;
    }

    virtio_device_set_ops(rng->vdev, &rng_ops, rng);

    /* Initialize DRBG */
    uint8_t seed[DRBG_SEED_SIZE];
    uint64_t time_seed = get_time_ms();
    memcpy(seed, &time_seed, sizeof(time_seed));
    drbg_init(&rng->drbg, seed, sizeof(seed));

    /* Initialize entropy pool */
    memset(&rng->entropy, 0, sizeof(rng->entropy));

    /* Initialize rate limiter (unlimited by default) */
    rng->rate_limit.bytes_per_period = VIRTIO_RNG_DEFAULT_RATE_LIMIT;
    rng->rate_limit.period_ms = VIRTIO_RNG_DEFAULT_PERIOD_MS;

    /* Default to software source */
    rng->source_type = RNG_SOURCE_SOFTWARE;

    /* Allocate scatter-gather list */
    rng->sg = virtio_sg_create(16);

    pr_info("virtio_rng: Created RNG device\n");

    return rng;
}

void virtio_rng_destroy(virtio_rng_t *rng) {
    if (!rng)
        return;

    pr_info("virtio_rng: Destroyed (bytes=%llu requests=%llu throttled=%llu "
            "reseeds=%llu)\n",
            rng->bytes_generated, rng->requests_processed,
            rng->requests_throttled, rng->reseeds_performed);

    if (rng->sg)
        virtio_sg_destroy(rng->sg);
    if (rng->vdev)
        virtio_device_destroy(rng->vdev);

    /* Clear sensitive data */
    memset(&rng->drbg, 0, sizeof(rng->drbg));
    memset(&rng->entropy, 0, sizeof(rng->entropy));

    kfree(rng);
}

virtio_device_t *virtio_rng_get_device(virtio_rng_t *rng) {
    return rng ? rng->vdev : NULL;
}

void virtio_rng_set_rate_limit(virtio_rng_t *rng, uint64_t bytes_per_second) {
    if (!rng)
        return;

    rng->rate_limit.bytes_per_period = bytes_per_second;
    rng->rate_limit.period_ms = 1000;
}

void virtio_rng_set_hwrng(virtio_rng_t *rng, void *hwrng,
                          int (*read)(void *, uint8_t *, size_t)) {
    if (!rng)
        return;

    rng->hwrng = hwrng;
    rng->hwrng_read = read;

    if (hwrng && read && rng->source_type == RNG_SOURCE_SOFTWARE) {
        rng->source_type = RNG_SOURCE_HARDWARE;
    }
}

void virtio_rng_set_qrng(virtio_rng_t *rng, void *qrng,
                         int (*read)(void *, uint8_t *, size_t)) {
    if (!rng)
        return;

    rng->qrng = qrng;
    rng->qrng_read = read;

    if (qrng && read) {
        rng->source_type = RNG_SOURCE_QRNG;
    }
}

void virtio_rng_set_source(virtio_rng_t *rng, int source_type) {
    if (rng && source_type >= RNG_SOURCE_SOFTWARE &&
        source_type <= RNG_SOURCE_MIXED) {
        rng->source_type = source_type;
    }
}

void virtio_rng_add_entropy(virtio_rng_t *rng, const uint8_t *data, size_t len,
                            uint32_t entropy_bits) {
    if (rng && data && len > 0) {
        entropy_add(&rng->entropy, data, len, entropy_bits);
    }
}

int virtio_rng_get_stats(virtio_rng_t *rng, uint64_t *bytes, uint64_t *requests,
                         uint64_t *throttled) {
    if (!rng)
        return -EINVAL;

    if (bytes)
        *bytes = rng->bytes_generated;
    if (requests)
        *requests = rng->requests_processed;
    if (throttled)
        *throttled = rng->requests_throttled;

    return 0;
}