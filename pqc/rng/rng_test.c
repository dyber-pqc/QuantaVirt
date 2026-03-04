/* ===========================================================================
 * QuantaVirt Hypervisor - RNG Health and Statistical Tests
 * File: pqc/rng/rng_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * NIST SP 800-90B continuous health tests and SP 800-22 statistical tests
 * for entropy source validation.
 *
 * Continuous Health Tests (NIST SP 800-90B Section 4.4):
 * - Repetition Count Test: Detects stuck-at faults
 * - Adaptive Proportion Test: Detects severe bias
 *
 * Statistical Tests (NIST SP 800-22 subset):
 * - Monobit (Frequency) Test
 * - Runs Test
 * - Longest Run of Ones Test
 * - Chi-Square Test
 *
 * These tests run continuously on entropy source output to ensure
 * the source remains healthy and produces quality randomness.
 *
 * Reference: NIST SP 800-90B - Entropy Source Requirements
 * Reference: NIST SP 800-22 Rev.1a - Statistical Test Suite
 * ===========================================================================
 */

#include "qrng_internal.h"
#include <boot/string.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Repetition Count Test parameters */
/* Cutoff C for alpha=2^-40 with H=1 (full entropy) */
/* C = 1 + ceiling(-40 * log(2) / log(2^(-H))) = 1 + ceiling(40/1) = 41 */
/* Using more conservative value for real-world sources */
#define RCT_CUTOFF              20      /* Conservative cutoff */

/* Adaptive Proportion Test parameters */
/* Window size W = 512 samples */
/* Cutoff for H=4 (4 bits entropy per 8-bit sample), alpha=2^-30 */
/* Using binomial distribution: cutoff where P(X >= cutoff) < alpha */
#define APT_WINDOW              512
#define APT_CUTOFF              325     /* ~63% of window */

/* Statistical test parameters */
#define MIN_TEST_BITS           128     /* Minimum bits for statistical tests */
#define SIGNIFICANCE_LEVEL      0.01    /* Alpha = 1% */

/* ===========================================================================
 * Math Helper Functions
 * ===========================================================================
 */

/**
 * Approximate square root (Newton's method)
 */
static double approx_sqrt(double x)
{
    if (x <= 0) return 0;
    
    double guess = x / 2.0;
    for (int i = 0; i < 20; i++) {
        guess = (guess + x / guess) / 2.0;
    }
    return guess;
}

/**
 * Approximate natural logarithm
 * Using Taylor series: ln(x) = 2 * sum((((x-1)/(x+1))^(2n+1))/(2n+1))
 */
static double approx_ln(double x)
{
    if (x <= 0) return -1e308;  /* -infinity approximation */
    if (x == 1.0) return 0;
    
    /* Normalize to range [0.5, 2] for convergence */
    int exp = 0;
    while (x > 2.0) { x /= 2.0; exp++; }
    while (x < 0.5) { x *= 2.0; exp--; }
    
    double y = (x - 1) / (x + 1);
    double y2 = y * y;
    double result = 0;
    double term = y;
    
    for (int n = 0; n < 50; n++) {
        result += term / (2 * n + 1);
        term *= y2;
        if (term < 1e-15 && term > -1e-15) break;
    }
    
    result *= 2;
    result += exp * 0.693147180559945309;  /* ln(2) */
    
    return result;
}

/**
 * Approximate error function (erf)
 * Using Horner's method approximation
 */
static double approx_erf(double x)
{
    /* Constants for Horner approximation */
    const double a1 =  0.254829592;
    const double a2 = -0.284496736;
    const double a3 =  1.421413741;
    const double a4 = -1.453152027;
    const double a5 =  1.061405429;
    const double p  =  0.3275911;
    
    int sign = 1;
    if (x < 0) {
        sign = -1;
        x = -x;
    }
    
    double t = 1.0 / (1.0 + p * x);
    double y = 1.0 - (((((a5 * t + a4) * t) + a3) * t + a2) * t + a1) * t * 
               approx_sqrt(1.0) * (x > 5 ? 0 : 1);  /* exp(-x*x) approx */
    
    /* Better approximation for exp(-x^2) */
    double exp_neg_x2 = 1.0;
    double term = 1.0;
    double x2 = x * x;
    for (int n = 1; n < 30; n++) {
        term *= -x2 / n;
        exp_neg_x2 += term;
        if (term < 1e-15 && term > -1e-15) break;
    }
    
    y = 1.0 - (((((a5 * t + a4) * t) + a3) * t + a2) * t + a1) * t * exp_neg_x2;
    
    return sign * y;
}

/**
 * Complementary error function
 */
static double approx_erfc(double x)
{
    return 1.0 - approx_erf(x);
}

/**
 * Approximate incomplete gamma function P(a, x)
 * Using series expansion for small x
 */
static double igamc_series(double a, double x)
{
    if (x < 0 || a <= 0) return 0;
    if (x == 0) return 0;
    
    double sum = 1.0 / a;
    double term = 1.0 / a;
    
    for (int n = 1; n < 100; n++) {
        term *= x / (a + n);
        sum += term;
        if (term < sum * 1e-15) break;
    }
    
    /* Approximate exp(-x) * x^a / Gamma(a) */
    double exp_neg_x = 1.0;
    double term2 = 1.0;
    for (int n = 1; n < 50 && n < x + 10; n++) {
        term2 *= -x / n;
        exp_neg_x += term2;
    }
    
    /* Stirling approximation for Gamma(a) */
    double ln_gamma_a = (a - 0.5) * approx_ln(a) - a + 0.5 * approx_ln(2 * 3.14159265359);
    double gamma_a = 1.0;
    for (int i = 0; i < 30; i++) {
        double term3 = ln_gamma_a / (i + 1);
        gamma_a += term3;
        if (term3 < 1e-10) break;
    }
    
    /* Very rough approximation */
    double result = sum * exp_neg_x;
    for (int i = 1; i < (int)a; i++) {
        result *= x / i;
    }
    
    return result < 1.0 ? result : 1.0;
}

/* ===========================================================================
 * Continuous Health Tests (NIST SP 800-90B)
 * ===========================================================================
 */

/**
 * Initialize health test state
 */
int health_test_init(health_test_state_t *state)
{
    if (!state) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    memset(state, 0, sizeof(*state));
    state->healthy = true;
    
    QRNG_DBG("Health tests initialized");
    return QRNG_SUCCESS;
}

/**
 * Repetition Count Test (RCT)
 * 
 * Detects if the entropy source has become stuck producing the same value.
 * Fails if the same sample is repeated C or more times consecutively.
 *
 * @param state     Health test state
 * @param sample    New sample to test
 * @return          0 if pass, non-zero if fail
 */
static int rct_test(health_test_state_t *state, uint8_t sample)
{
    if (!state->rct_initialized) {
        state->rct_prev_sample = sample;
        state->rct_count = 1;
        state->rct_initialized = true;
        return 0;
    }
    
    if (sample == state->rct_prev_sample) {
        state->rct_count++;
        
        if (state->rct_count >= RCT_CUTOFF) {
            state->rct_failures++;
            state->total_failures++;
            state->consecutive_failures++;
            QRNG_ERR("RCT failed: %u consecutive 0x%02x", state->rct_count, sample);
            return QRNG_ERROR_HEALTH_FAIL;
        }
    } else {
        state->rct_prev_sample = sample;
        state->rct_count = 1;
    }
    
    return 0;
}

/**
 * Adaptive Proportion Test (APT)
 * 
 * Detects if one value appears too frequently within a window.
 * Uses a sliding window to count occurrences of the first sample.
 *
 * @param state     Health test state
 * @param sample    New sample to test
 * @return          0 if pass, non-zero if fail
 */
static int apt_test(health_test_state_t *state, uint8_t sample)
{
    if (!state->apt_initialized) {
        state->apt_current_sample = sample;
        state->apt_count = 1;
        state->apt_window_pos = 1;
        state->apt_initialized = true;
        return 0;
    }
    
    state->apt_window_pos++;
    
    if (sample == state->apt_current_sample) {
        state->apt_count++;
        
        if (state->apt_count >= APT_CUTOFF) {
            state->apt_failures++;
            state->total_failures++;
            state->consecutive_failures++;
            QRNG_ERR("APT failed: %u occurrences of 0x%02x in window",
                     state->apt_count, sample);
            return QRNG_ERROR_HEALTH_FAIL;
        }
    }
    
    /* Reset at end of window */
    if (state->apt_window_pos >= APT_WINDOW) {
        state->apt_current_sample = sample;
        state->apt_count = 1;
        state->apt_window_pos = 1;
    }
    
    return 0;
}

/**
 * Process single sample through all health tests
 */
int health_test_sample(health_test_state_t *state, uint8_t sample)
{
    int ret;
    
    if (!state) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    state->samples_tested++;
    
    /* Run Repetition Count Test */
    ret = rct_test(state, sample);
    if (ret != 0) {
        state->healthy = false;
        return ret;
    }
    
    /* Run Adaptive Proportion Test */
    ret = apt_test(state, sample);
    if (ret != 0) {
        state->healthy = false;
        return ret;
    }
    
    /* If we passed, reset consecutive failure counter */
    state->consecutive_failures = 0;
    state->healthy = true;
    
    return QRNG_SUCCESS;
}

/**
 * Process block of samples through health tests
 */
int health_test_block(health_test_state_t *state, const uint8_t *data, size_t len)
{
    int ret;
    
    if (!state || !data || len == 0) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    for (size_t i = 0; i < len; i++) {
        ret = health_test_sample(state, data[i]);
        if (ret != QRNG_SUCCESS) {
            return ret;
        }
    }
    
    return QRNG_SUCCESS;
}

/**
 * Run startup health tests
 * 
 * NIST SP 800-90B requires running health tests on initial samples
 * before the source can be used.
 */
int health_test_startup(health_test_state_t *state, const uint8_t *data, size_t len)
{
    if (!state || !data) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    if (len < STARTUP_SAMPLES) {
        QRNG_DBG("Startup test: only %zu samples (need %u)", len, STARTUP_SAMPLES);
        /* Continue with available samples */
    }
    
    /* Reset state for startup */
    health_test_reset(state);
    
    /* Process all samples */
    int ret = health_test_block(state, data, len);
    
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Startup health tests FAILED");
        return ret;
    }
    
    QRNG_DBG("Startup health tests passed (%zu samples)", len);
    return QRNG_SUCCESS;
}

/**
 * Check if source is healthy
 */
bool health_test_is_healthy(const health_test_state_t *state)
{
    if (!state) {
        return false;
    }
    
    /* Check for too many consecutive failures */
    if (state->consecutive_failures > 5) {
        return false;
    }
    
    return state->healthy;
}

/**
 * Reset health test state
 */
void health_test_reset(health_test_state_t *state)
{
    if (!state) {
        return;
    }
    
    /* Keep statistics, reset test state */
    uint64_t samples = state->samples_tested;
    uint64_t rct_fails = state->rct_failures;
    uint64_t apt_fails = state->apt_failures;
    uint64_t total_fails = state->total_failures;
    
    memset(state, 0, sizeof(*state));
    
    state->samples_tested = samples;
    state->rct_failures = rct_fails;
    state->apt_failures = apt_fails;
    state->total_failures = total_fails;
    state->healthy = true;
}

/**
 * Get health test statistics
 */
void health_test_get_stats(const health_test_state_t *state,
                           uint64_t *samples, uint64_t *failures)
{
    if (!state) {
        if (samples) *samples = 0;
        if (failures) *failures = 0;
        return;
    }
    
    if (samples) *samples = state->samples_tested;
    if (failures) *failures = state->total_failures;
}

/* ===========================================================================
 * Statistical Tests (NIST SP 800-22)
 * ===========================================================================
 */

/**
 * Count set bits in byte
 */
static int popcount8(uint8_t b)
{
    int count = 0;
    while (b) {
        count += b & 1;
        b >>= 1;
    }
    return count;
}

/**
 * Monobit (Frequency) Test
 * 
 * Tests whether the number of ones and zeros in a sequence are
 * approximately equal as would be expected for a random sequence.
 *
 * @param data      Input data
 * @param bits      Number of bits to test
 * @param p_value   Output P-value (NULL to skip)
 * @return          0 if pass, non-zero if fail
 */
int rng_test_monobit(const uint8_t *data, size_t bits, double *p_value)
{
    if (!data || bits < MIN_TEST_BITS) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    size_t bytes = (bits + 7) / 8;
    int64_t sum = 0;
    
    /* Count ones (as +1) and zeros (as -1) */
    for (size_t i = 0; i < bytes; i++) {
        uint8_t byte = data[i];
        int ones = popcount8(byte);
        
        /* Adjust for partial last byte */
        int byte_bits = 8;
        if (i == bytes - 1 && (bits % 8) != 0) {
            byte_bits = bits % 8;
            /* Mask unused bits */
            byte &= (1 << byte_bits) - 1;
            ones = popcount8(byte);
        }
        
        /* ones contribute +1 each, zeros contribute -1 each */
        sum += 2 * ones - byte_bits;
    }
    
    /* Calculate test statistic */
    double s_obs = (double)sum / approx_sqrt((double)bits);
    if (s_obs < 0) s_obs = -s_obs;
    
    /* Calculate P-value using complementary error function */
    double p = approx_erfc(s_obs / approx_sqrt(2.0));
    
    if (p_value) {
        *p_value = p;
    }
    
    QRNG_DBG("Monobit test: sum=%ld, s_obs=%.4f, p=%.6f", sum, s_obs, p);
    
    /* Pass if P-value >= significance level */
    return (p >= SIGNIFICANCE_LEVEL) ? QRNG_SUCCESS : QRNG_ERROR_HEALTH_FAIL;
}

/**
 * Frequency Test (block version)
 * 
 * Tests the proportion of ones within M-bit blocks.
 */
int rng_test_frequency(const uint8_t *data, size_t len, double *p_value)
{
    if (!data || len < 16) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    /* Use 8-bit blocks (byte level) */
    size_t n_blocks = len;
    double chi_sq = 0;
    
    for (size_t i = 0; i < n_blocks; i++) {
        int ones = popcount8(data[i]);
        double pi = (double)ones / 8.0;
        double deviation = pi - 0.5;
        chi_sq += deviation * deviation;
    }
    
    chi_sq *= 4 * 8;  /* Scale by 4M where M=8 */
    
    /* P-value from chi-squared distribution with n_blocks degrees of freedom */
    double p = 1.0 - igamc_series(n_blocks / 2.0, chi_sq / 2.0);
    if (p < 0) p = 0;
    if (p > 1) p = 1;
    
    if (p_value) {
        *p_value = p;
    }
    
    QRNG_DBG("Frequency test: chi_sq=%.4f, p=%.6f", chi_sq, p);
    
    return (p >= SIGNIFICANCE_LEVEL) ? QRNG_SUCCESS : QRNG_ERROR_HEALTH_FAIL;
}

/**
 * Runs Test
 * 
 * Tests whether the number of runs (uninterrupted sequences of identical bits)
 * is as expected for a random sequence.
 */
int rng_test_runs(const uint8_t *data, size_t len, double *p_value)
{
    if (!data || len < 16) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    size_t n = len * 8;
    size_t ones = 0;
    size_t runs = 1;
    int prev_bit = -1;
    
    /* Count ones and runs */
    for (size_t i = 0; i < len; i++) {
        for (int j = 7; j >= 0; j--) {
            int bit = (data[i] >> j) & 1;
            ones += bit;
            
            if (prev_bit >= 0 && bit != prev_bit) {
                runs++;
            }
            prev_bit = bit;
        }
    }
    
    double pi = (double)ones / n;
    
    /* Pre-test: check if proportion is within bounds */
    double tau = 2.0 / approx_sqrt((double)n);
    if (pi - 0.5 > tau || 0.5 - pi > tau) {
        if (p_value) *p_value = 0;
        return QRNG_ERROR_HEALTH_FAIL;
    }
    
    /* Calculate expected runs and variance */
    double expected_runs = 2 * n * pi * (1 - pi) + 1;
    double variance = 2 * n * pi * (1 - pi);
    
    if (variance <= 0) {
        if (p_value) *p_value = 0;
        return QRNG_ERROR_HEALTH_FAIL;
    }
    
    /* Calculate test statistic */
    double v_obs = ((double)runs - expected_runs) / approx_sqrt(2 * variance);
    if (v_obs < 0) v_obs = -v_obs;
    
    /* P-value */
    double p = approx_erfc(v_obs);
    
    if (p_value) {
        *p_value = p;
    }
    
    QRNG_DBG("Runs test: runs=%zu, expected=%.2f, p=%.6f", runs, expected_runs, p);
    
    return (p >= SIGNIFICANCE_LEVEL) ? QRNG_SUCCESS : QRNG_ERROR_HEALTH_FAIL;
}

/**
 * Longest Run of Ones Test
 * 
 * Tests whether the longest run of ones within M-bit blocks is consistent
 * with what would be expected in a random sequence.
 */
int rng_test_longest_run(const uint8_t *data, size_t len, double *p_value)
{
    if (!data || len < 16) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    /* Use 8-byte (64-bit) blocks, count longest run in each */
    size_t block_size = 8;
    size_t n_blocks = len / block_size;
    
    if (n_blocks < 8) {
        /* Not enough data */
        if (p_value) *p_value = 1.0;
        return QRNG_SUCCESS;
    }
    
    /* Count longest runs */
    int freq[8] = {0};  /* Bins for longest runs 0-1, 2, 3, 4, 5, 6, 7+ */
    
    for (size_t b = 0; b < n_blocks; b++) {
        int max_run = 0;
        int current_run = 0;
        
        for (size_t i = 0; i < block_size; i++) {
            uint8_t byte = data[b * block_size + i];
            for (int j = 7; j >= 0; j--) {
                if ((byte >> j) & 1) {
                    current_run++;
                    if (current_run > max_run) {
                        max_run = current_run;
                    }
                } else {
                    current_run = 0;
                }
            }
        }
        
        /* Bin the longest run */
        if (max_run <= 1) freq[0]++;
        else if (max_run == 2) freq[1]++;
        else if (max_run == 3) freq[2]++;
        else if (max_run == 4) freq[3]++;
        else if (max_run == 5) freq[4]++;
        else if (max_run == 6) freq[5]++;
        else freq[6]++;
    }
    
    /* Expected probabilities for 64-bit blocks (approximate) */
    double expected[7] = {
        0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.0524, 0.0600
    };
    
    /* Chi-squared statistic */
    double chi_sq = 0;
    for (int i = 0; i < 7; i++) {
        double exp = expected[i] * n_blocks;
        if (exp > 0) {
            chi_sq += (freq[i] - exp) * (freq[i] - exp) / exp;
        }
    }
    
    /* P-value from chi-squared with 6 degrees of freedom */
    double p = 1.0 - igamc_series(3.0, chi_sq / 2.0);
    if (p < 0) p = 0;
    if (p > 1) p = 1;
    
    if (p_value) {
        *p_value = p;
    }
    
    QRNG_DBG("Longest run test: chi_sq=%.4f, p=%.6f", chi_sq, p);
    
    return (p >= SIGNIFICANCE_LEVEL) ? QRNG_SUCCESS : QRNG_ERROR_HEALTH_FAIL;
}

/**
 * Chi-Square Test
 * 
 * Tests whether the byte distribution matches the expected uniform distribution.
 */
int rng_test_chi_square(const uint8_t *data, size_t len, double *p_value)
{
    if (!data || len < 256) {
        return QRNG_ERROR_INVALID_ARG;
    }
    
    /* Count byte frequencies */
    uint32_t freq[256] = {0};
    
    for (size_t i = 0; i < len; i++) {
        freq[data[i]]++;
    }
    
    /* Expected frequency for uniform distribution */
    double expected = (double)len / 256.0;
    
    /* Chi-squared statistic */
    double chi_sq = 0;
    for (int i = 0; i < 256; i++) {
        double diff = freq[i] - expected;
        chi_sq += (diff * diff) / expected;
    }
    
    /* P-value from chi-squared with 255 degrees of freedom */
    /* Using approximation: for large df, chi-squared ~ Normal(df, 2*df) */
    double z = (chi_sq - 255) / approx_sqrt(2 * 255);
    double p = approx_erfc(z / approx_sqrt(2.0)) / 2.0;
    if (z < 0) p = 1.0 - p;
    
    if (p_value) {
        *p_value = p;
    }
    
    QRNG_DBG("Chi-square test: chi_sq=%.4f, p=%.6f", chi_sq, p);
    
    return (p >= SIGNIFICANCE_LEVEL) ? QRNG_SUCCESS : QRNG_ERROR_HEALTH_FAIL;
}

/* ===========================================================================
 * Comprehensive Test Suite
 * ===========================================================================
 */

/**
 * Run full statistical test suite
 *
 * @param data      Data to test
 * @param len       Length in bytes
 * @return          Number of failed tests
 */
int rng_test_suite(const uint8_t *data, size_t len)
{
    int failures = 0;
    double p_value;
    int ret;
    
    if (!data || len < MIN_TEST_BITS / 8) {
        return -1;
    }
    
    QRNG_DBG("Running RNG test suite on %zu bytes...", len);
    
    /* Monobit test */
    ret = rng_test_monobit(data, len * 8, &p_value);
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Monobit test FAILED (p=%.6f)", p_value);
        failures++;
    } else {
        QRNG_DBG("Monobit test PASSED (p=%.6f)", p_value);
    }
    
    /* Frequency test */
    ret = rng_test_frequency(data, len, &p_value);
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Frequency test FAILED (p=%.6f)", p_value);
        failures++;
    } else {
        QRNG_DBG("Frequency test PASSED (p=%.6f)", p_value);
    }
    
    /* Runs test */
    ret = rng_test_runs(data, len, &p_value);
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Runs test FAILED (p=%.6f)", p_value);
        failures++;
    } else {
        QRNG_DBG("Runs test PASSED (p=%.6f)", p_value);
    }
    
    /* Longest run test */
    ret = rng_test_longest_run(data, len, &p_value);
    if (ret != QRNG_SUCCESS) {
        QRNG_ERR("Longest run test FAILED (p=%.6f)", p_value);
        failures++;
    } else {
        QRNG_DBG("Longest run test PASSED (p=%.6f)", p_value);
    }
    
    /* Chi-square test (needs more data) */
    if (len >= 256) {
        ret = rng_test_chi_square(data, len, &p_value);
        if (ret != QRNG_SUCCESS) {
            QRNG_ERR("Chi-square test FAILED (p=%.6f)", p_value);
            failures++;
        } else {
            QRNG_DBG("Chi-square test PASSED (p=%.6f)", p_value);
        }
    }
    
    QRNG_DBG("Test suite complete: %d failures", failures);
    return failures;
}

/**
 * Quick sanity check for RNG output
 * Faster than full suite, suitable for frequent checks
 */
bool rng_quick_check(const uint8_t *data, size_t len)
{
    if (!data || len < 16) {
        return false;
    }
    
    /* Check 1: Not all zeros */
    bool all_zero = true;
    for (size_t i = 0; i < len && all_zero; i++) {
        if (data[i] != 0) all_zero = false;
    }
    if (all_zero) return false;
    
    /* Check 2: Not all ones */
    bool all_ones = true;
    for (size_t i = 0; i < len && all_ones; i++) {
        if (data[i] != 0xFF) all_ones = false;
    }
    if (all_ones) return false;
    
    /* Check 3: Not repeating pattern */
    if (len >= 8) {
        bool repeating = true;
        for (size_t i = 4; i < len && repeating; i++) {
            if (data[i] != data[i % 4]) repeating = false;
        }
        if (repeating) return false;
    }
    
    /* Check 4: Rough balance (at least 25% ones and zeros) */
    size_t ones = 0;
    for (size_t i = 0; i < len; i++) {
        ones += popcount8(data[i]);
    }
    size_t total_bits = len * 8;
    double ratio = (double)ones / total_bits;
    if (ratio < 0.25 || ratio > 0.75) return false;
    
    return true;
}
